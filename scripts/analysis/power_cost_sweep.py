#!/usr/bin/env python3
"""Hardware hours against simulated precision for two-relay evaluation designs (b13 cost sweep, 5 Nov 2026).

  $RESEARCH_PYTHON scripts/analysis/power_cost_sweep.py \
      --device SEL-751=NATIVE_751.csv --device SEL-787=NATIVE_787.csv --protocol-rows C72_ROWS.csv \
      --campaign b13_two_relay_eval_20261105_01 --cross-check-campaign rc01_hw_c72_eval_20261027_01 \
      --output OUT_DIR [--max-blocks N] [--replicates 2000] [--workers 12]

Read-only on every input; writes OUT_DIR/power_cost_sweep.json and OUT_DIR/designs.csv only.

Cost (measured from the campaign, never assumed). Per completed block: run_block.log START->END (wall) and
START->next START (pace, which includes the controller's gap between blocks); per arm the traffic span is first to last
packet over the trial's in.pcap and out.pcap. fixed = pace - traffic. A design's block costs
fixed + 4 x READs x (traffic / READs at the design's D values). The cross-check campaign (c72: the same per-arm cold
bring-up with 65 READ + 64 SBO cycles) tests whether `fixed` depends on the traffic volume.

Precision (simulated with power_two_device's own block_windows, relabel, per_repetition, interval and summarise, so
every score is device_fingerprint.evaluate at K = 8 on clrt_ms and every interval is eval_common.block_bootstrap).
A design is R time-matched pairs per (arm, D) cell, M READs per arm connection, and an analysis:
- split: pairs 1..R/2 train, R/2+1..R test (eval_rows' rule, which fixes R = 16 today);
- crossfit2: train on each half, score the other (all R pairs scored);
- lopo: each pair scored by a model trained on the other R - 1 pairs.
Units: M = 65 -> each native block's first 64 exchanges (8 windows, as power_two_device m = 64); M = 130 -> the whole
native block (16 windows); M = 260 / 520 -> 2 / 4 consecutive native blocks of one relay pooled (32 / 64 windows; a
PROXY: two connections stand in for one long one). Native has 16 blocks per relay, so a mode is infeasible when the
design needs more units than exist; it is then reported as infeasible, never filled by resampling with replacement.
Modes: native (true labels; detection), swap (power_two_device's null_swap: a fair coin per pair swaps the labels,
train and test alike; when R < 16 the block subset is redrawn too), swap_conditional (R < 16 only: 10 fixed block
subsets x 200 coin draws, the mean per-subset half-width, comparable to R = 16 where only the coins vary) and single (both pseudo-devices from one relay, adjacent units paired, random within-pair
assignment). protocol_single repeats `single` on the c72 SEL-751 evaluation rows (bring-up per arm, 25 ms read pause,
33 mixed + 32 integrity READ, about 7 h): the null spread under the defended protocol over hours, for one relay.
Derived (not simulated): binomial floor 1.96 sqrt(1/(8 w n)), and the exact within-pair permutation floor
2^-(R-1) per cell (BA is symmetric under a global label swap), family-wise over nD independent D groups.
"""
import argparse
import csv
import datetime as dt
import hashlib
import json
from multiprocessing import Pool
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys

import numpy as np
from scipy.stats import spearmanr

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_common  # noqa: E402
import power_two_device as ptd  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'two-device-cost-sweep-v1'
K = 8
FEATURE = 'clrt_ms'
Z = 1.959964
D_SETS = {4: (5, 10, 15, 20), 2: (5, 20)}
UNIT = {65: (64, 1), 130: (128, 1), 260: (128, 2), 520: (128, 4)}     # READs -> (native exchanges cut, blocks pooled)
DESIGNS = [  # (R pairs per cell, READs per arm connection, analysis)
    (16, 65, 'split'), (16, 130, 'split'), (12, 65, 'split'), (12, 130, 'split'),
    (8, 65, 'split'), (8, 130, 'split'), (8, 260, 'split'),
    (16, 65, 'crossfit2'), (16, 65, 'lopo'),
    (8, 65, 'crossfit2'), (8, 130, 'crossfit2'), (8, 260, 'crossfit2'),
    (8, 65, 'lopo'), (8, 130, 'lopo'), (8, 260, 'lopo'),
    (4, 520, 'lopo'), (4, 260, 'lopo'),
    (12, 65, 'lopo'), (12, 130, 'crossfit2'), (12, 130, 'lopo'), (10, 130, 'split'), (10, 130, 'lopo')]
SUBSETS, COIN_DRAWS = 10, 200                 # swap_conditional: fixed block subsets, coins only
PROTOCOL = [('off', None, r, a) for r in (8, 12, 16) for a in ('split', 'crossfit2', 'lopo')] + \
    [(arm, d, 8, a) for arm in ('timing_only', 'combined') for d in D_SETS[4] for a in ('split', 'crossfit2', 'lopo')]
PCAP_US_LE = b'\xd4\xc3\xb2\xa1'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ----------------------------------------------------------------------------------------------------------- cost
def pcap_times(path):
    data = Path(path).read_bytes()
    if data[:4] != PCAP_US_LE:
        raise ValueError('%s: not a little-endian microsecond pcap' % path)
    out, off = [], 24
    while off + 16 <= len(data):
        sec, usec, incl, _ = struct.unpack_from('<IIII', data, off)
        out.append(sec + usec * 1e-6)
        off += 16 + incl
    return out


def campaign_cost(log, blocks_root, campaign, max_blocks=None):
    """Per completed block: wall, pace, per-arm traffic span and READs; medians; per-READ seconds by D."""
    pattern = re.compile(r'^(\S+) (START campaign|END) (%s_\S+)' % re.escape(campaign))
    starts, ends = {}, {}
    for line in Path(log).read_text().splitlines():
        m = pattern.match(line)
        if m:
            (starts if m.group(2).startswith('START') else ends)[m.group(3)] = dt.datetime.fromisoformat(
                m.group(1)).timestamp()
    names = sorted(starts, key=starts.get)
    done = [n for n in names if n in ends][:max_blocks]
    blocks = []
    for name in done:
        i = names.index(name)
        arms = []
        for trial in sorted(Path(blocks_root, name, 'physical_relay').glob('*/*/trial.json')):
            times = pcap_times(trial.parent / 'in.pcap') + pcap_times(trial.parent / 'out.pcap')
            arms.append(dict(arm=trial.parent.parent.name, span_s=max(times) - min(times),
                             reads=json.loads(trial.read_text())['reads']))
        traffic = sum(a['span_s'] for a in arms)
        pace = starts[names[i + 1]] - starts[name] if i + 1 < len(names) else None
        blocks.append(dict(block=name, d_ms=int(re.search(r'_d(\d+)_r', name).group(1)), wall_s=ends[name] - starts[name],
                           pace_s=pace, traffic_s=traffic, reads=sum(a['reads'] for a in arms), arms=arms,
                           fixed_s=None if pace is None else pace - traffic, wall_minus_traffic_per_arm_s=(
                               ends[name] - starts[name] - traffic) / len(arms)))
    paced = [b for b in blocks if b['pace_s'] is not None]

    def med(key, rows):
        return float(np.median([b[key] for b in rows]))
    per_read = {str(d): float(np.median([b['traffic_s'] / b['reads'] for b in blocks if b['d_ms'] == d]))
                for d in sorted({b['d_ms'] for b in blocks})}
    per_arm_read = {arm: float(np.median([a['span_s'] / a['reads'] for b in blocks for a in b['arms'] if a['arm'] == arm]))
                    for arm in sorted({a['arm'] for b in blocks for a in b['arms']})}
    return dict(campaign=campaign, log=str(log), log_sha256_at_read=sha(log), completed_blocks=len(blocks),
                paced_blocks=len(paced), wall_s_median=med('wall_s', blocks),
                wall_s_range=[min(b['wall_s'] for b in blocks), max(b['wall_s'] for b in blocks)],
                pace_s_median=med('pace_s', paced), traffic_s_median=med('traffic_s', blocks),
                traffic_s_range=[min(b['traffic_s'] for b in blocks), max(b['traffic_s'] for b in blocks)],
                fixed_s_median=med('fixed_s', paced), wall_minus_traffic_per_arm_s_median=med(
                    'wall_minus_traffic_per_arm_s', blocks), per_read_s_by_d=per_read, per_read_s_by_arm=per_arm_read,
                blocks=blocks)


def block_seconds(cost, reads, d_values):
    return cost['fixed_s_median'] + 4 * reads * float(np.mean([cost['per_read_s_by_d'][str(d)] for d in d_values]))


# ------------------------------------------------------------------------------------------------------ precision
def native_units(device, rows, reads):
    """Units in time order: each a list of windows (K = 8) of one or more native blocks of one relay."""
    m, c = UNIT[reads]
    by_rep = ptd.block_windows(device, rows, K, m, FEATURE)
    reps = sorted(by_rep)
    return [[w for r in reps[i:i + c] for w in by_rep[r]] for i in range(0, len(reps) - c + 1, c)]


def protocol_units(rows, arm, d_ms):
    """c72 SEL-751 READ windows per block (both READ classes, as device_fingerprint groups them), in block order."""
    keep = [r for r in rows if r['arm'] == arm and r['operation'] == 'READ' and (d_ms is None or r['d_ms'] == d_ms)]
    order = {r['block_id']: r['block_index'] for r in keep}
    by_block = {}
    for w in ptd.device_fingerprint.windows('SEL-751', keep, K, FEATURE):
        by_block.setdefault(w['block_id'], []).append(w)
    return [by_block[b] for b in sorted(by_block, key=order.get)]


def score(pairs, labels, analysis, rng):
    """pairs: per pair (time order) its labelled windows. Returns (estimate, lower, upper) over the scored pairs."""
    n = len(pairs)
    if analysis == 'split':
        folds = [(range(n // 2), range(n // 2, n))]
    elif analysis == 'crossfit2':
        folds = [(range(n // 2), range(n // 2, n)), (range(n // 2, n), range(n // 2))]
    else:
        folds = [([j for j in range(n) if j != i], [i]) for i in range(n)]
    per_rep = {}
    for train, test in folds:
        per_rep.update(ptd.per_repetition([w for i in train for w in pairs[i]], [w for i in test for w in pairs[i]],
                                          labels, rng))
    return ptd.interval(per_rep, sorted(per_rep))


def simulate(task):
    """One (design, mode): replicates of score(); infeasible when the design needs more units than the data hold."""
    key, mode, units, r, analysis, replicates, seed = task
    rng = np.random.default_rng(seed)
    triples = []
    if mode == 'swap_conditional':
        labels = sorted(units)
        a, b = (units[l] for l in labels)
        if r >= len(a):
            return dict(key, mode=mode, infeasible='R uses every unit: swap already varies only the coins')
        per_subset = []
        for _ in range(SUBSETS):
            idx = sorted(rng.choice(len(a), size=r, replace=False).tolist())
            draws = []
            for _ in range(COIN_DRAWS):
                coins = rng.integers(0, 2, size=r)
                draws.append(score([ptd.relabel(a[u], labels[c], p) + ptd.relabel(b[u], labels[1 - c], p)
                                    for p, (u, c) in enumerate(zip(idx, coins))], labels, analysis, rng))
            per_subset.append(dict(units=idx, **ptd.summarise(draws)))
        hws = [x['empirical_half_width'] for x in per_subset]
        return dict(key, mode=mode, subsets=SUBSETS, coin_draws=COIN_DRAWS, half_width_mean=float(np.mean(hws)),
                    half_width_min=float(np.min(hws)), half_width_max=float(np.max(hws)),
                    covers_chance_mean=float(np.mean([x['covers_chance'] for x in per_subset])),
                    excludes_chance_above_mean=float(np.mean([x['excludes_chance_above'] for x in per_subset])),
                    per_subset=per_subset)
    if mode in ('native', 'swap'):
        labels = sorted(units)
        a, b = (units[l] for l in labels)
        if r > len(a):
            return dict(key, mode=mode, infeasible='needs %d units per relay, data hold %d' % (r, len(a)))
        runs = 1 if mode == 'native' and r == len(a) else replicates
        for _ in range(runs):
            idx = sorted(rng.choice(len(a), size=r, replace=False).tolist())
            coins = np.zeros(r, int) if mode == 'native' else rng.integers(0, 2, size=r)
            pairs = [ptd.relabel(a[u], labels[c], p) + ptd.relabel(b[u], labels[1 - c], p)
                     for p, (u, c) in enumerate(zip(idx, coins))]
            triples.append(score(pairs, labels, analysis, rng))
    else:
        labels = ['pseudo_A', 'pseudo_B']
        q = len(units) // 2
        if r > q:
            return dict(key, mode=mode, infeasible='needs %d adjacent unit pairs from one relay, data hold %d' % (r, q))
        for _ in range(replicates):
            chosen = sorted(rng.choice(q, size=r, replace=False).tolist())
            flips = rng.integers(0, 2, size=r)
            pairs = [ptd.relabel(units[2 * g + f], labels[0], p) + ptd.relabel(units[2 * g + 1 - f], labels[1], p)
                     for p, (g, f) in enumerate(zip(chosen, flips))]
            triples.append(score(pairs, labels, analysis, rng))
    pools = list(units.values()) if isinstance(units, dict) else [units]
    out = dict(key, mode=mode, windows_per_unit=min(len(unit) for pool in pools for unit in pool),
               **ptd.summarise(triples))
    est = np.array([t[0] for t in triples])
    if len(est) > 1:                                  # Monte Carlo interval of the empirical half-width
        boot = rng.choice(est, size=(1000, len(est)))
        hw = (np.quantile(boot, 0.975, axis=1) - np.quantile(boot, 0.025, axis=1)) / 2
        out['empirical_half_width_mc95'] = [float(np.quantile(hw, 0.025)), float(np.quantile(hw, 0.975))]
    return out


def diagnostics(devices):
    """Native: band-fraction overdispersion between blocks, and lag-1 Spearman within blocks (exchanges, K-window
    medians) against a within-block permutation."""
    rng = np.random.default_rng(eval_common.SEED)
    out = []
    for name, rows in sorted(devices.items()):
        by = {}
        for r in rows:
            if not r['piggyback']:
                by.setdefault(r['repetition'], []).append((r['seq'], r['clrt_ms']))
        blocks = [np.array([v for _, v in sorted(x)]) for _, x in sorted(by.items())]
        edges = [0, 0.5, 2, 5, np.inf]
        frac = np.array([np.histogram(b, edges)[0] / len(b) for b in blocks])
        p, n = frac.mean(axis=0), min(len(b) for b in blocks)

        def lag1(bs):
            return float(np.mean([spearmanr(b[:-1], b[1:])[0] for b in bs]))
        obs = lag1(blocks)
        perm = np.array([lag1([rng.permutation(b) for b in blocks]) for _ in range(500)])
        wmed = [np.median(b[:len(b) // K * K].reshape(-1, K), axis=1) for b in blocks]
        out.append(dict(device=name, blocks=len(blocks), exchanges_per_block=n, band_edges_ms=[0, 0.5, 2, 5, 'inf'],
                        band_mean=p.tolist(), band_between_block_var=frac.var(axis=0, ddof=1).tolist(),
                        band_multinomial_var=(p * (1 - p) / n).tolist(),
                        overdispersion_ratio=(frac.var(axis=0, ddof=1) / (p * (1 - p) / n)).tolist(),
                        lag1_spearman_exchanges=obs, lag1_perm_q975=float(np.quantile(perm, 0.975)),
                        lag1_perm_p=float(np.mean(perm >= obs)), permutations=500,
                        lag1_spearman_k8_window_medians=lag1(wmed)))
    return out


def protocol_bands(rows):
    """c72 SEL-751 off-arm READ: band-fraction overdispersion between blocks (bring-up per arm, about 7 h)."""
    by = {}
    for r in rows:
        if r['arm'] == 'off' and r['operation'] == 'READ' and not r['piggyback']:
            by.setdefault(r['block_id'], []).append(r['clrt_ms'])
    frac = np.array([np.histogram(v, [0, 0.5, 2, 5, np.inf])[0] / len(v) for v in by.values()])
    p, n = frac.mean(axis=0), min(len(v) for v in by.values())
    return dict(arm='off', operation='READ', blocks=len(by), exchanges_per_block=n, band_mean=p.tolist(),
                overdispersion_ratio=(frac.var(axis=0, ddof=1) / (p * (1 - p) / n)).tolist(),
                block_median_ms_sd=float(np.std([np.median(v) for v in by.values()], ddof=1)))


def derived(r, reads, analysis, cost, nd):
    w = UNIT[reads][0] * UNIT[reads][1] // K
    scored = r // 2 if analysis == 'split' else r
    train = r // 2 if analysis == 'split' else (r - r // 2 if analysis == 'crossfit2' else r - 1)
    per_cell = 2.0 ** -(r - 1)
    s = block_seconds(cost, reads, D_SETS[nd])
    return dict(d_values=list(D_SETS[nd]), blocks=2 * nd * r, block_s=s, hours=2 * nd * r * s / 3600,
                reads_total=2 * nd * r * 4 * reads, windows_per_block=w, scored_pairs_per_cell=scored,
                train_pairs_per_model=train, test_windows_per_device_per_cell=scored * w,
                train_windows_per_device_per_model=train * w, binomial_floor_half_width=Z / np.sqrt(8 * w * scored),
                permutation_min_p_per_cell=per_cell, permutation_min_p_familywise=1 - (1 - per_cell) ** nd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--device', action='append', required=True, metavar='NAME=NATIVE_ROWS_CSV')
    parser.add_argument('--protocol-rows', type=Path, required=True, help='c72 evaluation rows.csv (SEL-751)')
    parser.add_argument('--campaign', required=True)
    parser.add_argument('--cross-check-campaign', required=True)
    parser.add_argument('--log', type=Path, default=ROOT / 'results/hardware/control/run_block.log')
    parser.add_argument('--blocks-root', type=Path, default=ROOT / 'results/hardware/blocks')
    parser.add_argument('--max-blocks', type=int, help='use only the first N completed blocks of --campaign')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replicates', type=int, default=ptd.NULL_REPLICATES)
    parser.add_argument('--workers', type=int, default=12)
    args = parser.parse_args(argv)
    os.nice(19)                                       # a hardware campaign shares this host
    paths = dict(item.split('=', 1) for item in args.device)
    devices = {name: eval_common.load_rows(path) for name, path in paths.items()}
    protocol = eval_common.load_rows(args.protocol_rows)
    cost = campaign_cost(args.log, args.blocks_root, args.campaign, args.max_blocks)
    cross = campaign_cost(args.log, args.blocks_root, args.cross_check_campaign)
    cross.pop('blocks')
    tasks = []
    for i, (r, reads, analysis) in enumerate(DESIGNS):
        key = dict(design='R%d_M%d_%s' % (r, reads, analysis), r=r, reads=reads, analysis=analysis)
        units = {d: native_units(d, rows, reads) for d, rows in devices.items()}
        tasks.append((key, 'native', units, r, analysis, args.replicates, [eval_common.SEED, i, 0]))
        tasks.append((key, 'swap', units, r, analysis, args.replicates, [eval_common.SEED, i, 1]))
        tasks.append((key, 'swap_conditional', units, r, analysis, args.replicates, [eval_common.SEED, i, 9]))
        for j, d in enumerate(sorted(units)):
            tasks.append((dict(key, relay=d), 'single', units[d], r, analysis, args.replicates,
                          [eval_common.SEED, i, 2 + j]))
    for i, (arm, d_ms, r, analysis) in enumerate(PROTOCOL):
        key = dict(design='R%d_M65_%s' % (r, analysis), r=r, reads=65, analysis=analysis, arm=arm, d_ms=d_ms)
        tasks.append((key, 'protocol_single', protocol_units(protocol, arm, d_ms), r, analysis, args.replicates,
                      [eval_common.SEED, 100 + i]))
    with Pool(args.workers) as pool:
        sims = pool.map(simulate, tasks, chunksize=1)
    reference = json.loads((ROOT / 'results/analysis/two_device_design/power_two_device.json').read_text())
    ref = [x for x in reference['null_swap'] if x.get('feature') == FEATURE and x.get('block_exchanges') == 64
           and x.get('k') == K and x.get('n_test_blocks') == 8][0]
    designs = []
    for r, reads, analysis in DESIGNS:
        name = 'R%d_M%d_%s' % (r, reads, analysis)
        mine = {(s['mode'], s.get('relay')): s for s in sims if s['design'] == name and 'arm' not in s}
        mine.update({('protocol_off', None): s for s in sims if s['design'] == name and s.get('arm') == 'off'})
        for nd in (4, 2):
            designs.append(dict(design=name, r=r, reads=reads, analysis=analysis, n_d=nd,
                                **derived(r, reads, analysis, cost, nd),
                                **{'%s%s' % (m, '' if d is None else '_' + d): s for (m, d), s in mine.items()}))
    report = dict(
        schema=SCHEMA, command=list(sys.argv if argv is None else ['scripts/analysis/power_cost_sweep.py'] + argv),
        git_head=subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True, cwd=ROOT).stdout.strip(),
        python=platform.python_version(), numpy=np.__version__,
        code_sha256={p: sha(Path(__file__).resolve().parent / p) for p in
                     ('power_cost_sweep.py', 'power_two_device.py', 'device_fingerprint.py', 'eval_common.py')},
        inputs=dict({n: dict(path=p, sha256=sha(p)) for n, p in paths.items()},
                    protocol_rows=dict(path=str(args.protocol_rows), sha256=sha(args.protocol_rows))),
        settings=dict(k=K, feature=FEATURE, replicates=args.replicates, seed=eval_common.SEED,
                      bootstrap_resamples=eval_common.BOOTSTRAP_RESAMPLES, d_sets=D_SETS, units=UNIT),
        cost=cost, cost_cross_check=cross, diagnostics=diagnostics(devices), protocol_bands=protocol_bands(protocol),
        reference_power_two_device_null_swap_m64_k8_n8={f: ref[f] for f in (
            'empirical_half_width', 'bootstrap_half_width_median', 'covers_chance', 'excludes_chance_above')},
        simulations=sims, designs=designs)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'power_cost_sweep.json').write_text(json.dumps(report, indent=1, sort_keys=True, default=float) + '\n')
    cols = ['design', 'n_d', 'blocks', 'hours', 'scored_pairs_per_cell', 'test_windows_per_device_per_cell',
            'binomial_floor_half_width', 'permutation_min_p_familywise']
    pick = [('swap', 'empirical_half_width'), ('swap', 'bootstrap_half_width_median'), ('swap', 'covers_chance'),
            ('swap', 'excludes_chance_above'), ('native', 'excludes_chance_above'), ('native', 'estimate_median'),
            ('native', 'lower_median'), ('single_SEL-751', 'empirical_half_width'),
            ('single_SEL-787', 'empirical_half_width'), ('swap_conditional', 'half_width_mean'),
            ('protocol_off', 'empirical_half_width')]
    with (args.output / 'designs.csv').open('w', newline='') as stream:
        out = csv.writer(stream)
        out.writerow(cols + ['%s.%s' % p for p in pick])
        for d in designs:
            out.writerow([d[c] for c in cols] + [d.get(m, {}).get(f, 'infeasible' if m in d else '')
                                                for m, f in pick])
    for d in designs:
        if d['n_d'] == 4:
            s, nat = d.get('swap', {}), d.get('native', {})
            print('%-18s %5.2f h %3d blk | swap hw %s cover %s >0.5 %s | native det %s lower %s | single %s / %s' % (
                d['design'], d['hours'], d['blocks'], *(('%.3f' % x[f]) if f in x else 'n/a' for x, f in (
                    (s, 'empirical_half_width'), (s, 'covers_chance'), (s, 'excludes_chance_above'),
                    (nat, 'excludes_chance_above'), (nat, 'lower_median'),
                    (d.get('single_SEL-751', {}), 'empirical_half_width'),
                    (d.get('single_SEL-787', {}), 'empirical_half_width')))))
    for s in sims:
        if s['mode'] == 'protocol_single':
            print('protocol %-12s D%-4s %-20s %s' % (s['arm'], s['d_ms'], s['design'], s.get('infeasible') or
                  'hw %.3f boot %.3f cover %.3f' % (s['empirical_half_width'], s['bootstrap_half_width_median'],
                                                    s['covers_chance'])))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
