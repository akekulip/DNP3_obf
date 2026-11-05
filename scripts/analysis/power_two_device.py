#!/usr/bin/env python3
"""Sample sizes for the defended two-device campaign (step-2 R13), simulated on native two-relay rows.

  $RESEARCH_PYTHON scripts/analysis/power_two_device.py --device SEL-751=ROWS.csv --device SEL-787=ROWS.csv \
      --output OUT_DIR [--cost-campaign CAMPAIGN_DIR] [--check-design DESIGN.json]

The unit is the time-matched block pair: both devices' blocks with one repetition index. device_fingerprint scores
balanced accuracy per test repetition (pairing devices by index) and eval_common.block_bootstrap resamples
repetitions, so "n test blocks per device" means n test repetitions. Train repetitions are eval_rows'
TRAIN_REPETITIONS (1-8). Every score comes from device_fingerprint.evaluate (Formby Eq. 1 signature, naive Bayes) on
device_fingerprint.windows, and every interval from eval_common.block_bootstrap, so the numbers are the tool's own.

- native: train on repetitions 1-8; test on EVERY subset of n of the test repetitions (no random draw). Reports how
  often the 95% interval excludes chance (lower > 0.5).
- null_swap: in each repetition the two devices' labels are swapped by a fair coin (seeded), train and test alike,
  so a label carries no device information; one random n-subset per replicate. This null keeps the native
  between-relay difference as block heterogeneity, so its spread is an upper reference.
- null_single_relay: both pseudo-devices come from ONE relay. Its 16 blocks form 8 pairs (repetitions 2p-1, 2p);
  all 2^8 within-pair assignments; pairs 1-4 train, 5-8 test (so at most 4 test blocks, 4 train blocks).
- binomial_floor: half-width when every test window is a fair coin (exact ties or a useless classifier):
  per-repetition variance 1/(8w) for w windows per device per block; derived, not simulated.
block_exchanges truncates every block to its first m exchanges, to mimic the defended per-arm connection
(c72: 65 READ = 33 mixed + 32 integrity, 64 SELECT, 64 OPERATE).
"""
import argparse
import hashlib
from itertools import combinations
import json
import math
from multiprocessing import Pool
from pathlib import Path
import platform
import subprocess
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import device_fingerprint  # noqa: E402
import eval_common  # noqa: E402
import eval_rows  # noqa: E402

SCHEMA = 'two-device-power-v1'
KS = (8, 32, 64)
BLOCK_EXCHANGES = (128, 64, 32)
TEST_BLOCKS = (2, 4, 6, 8)
NULL_REPLICATES = 2000
HALF_WIDTH = 0.05
Z = 1.959964                       # two-sided 95% normal quantile, for the projections only
TRAIN = tuple(eval_rows.TRAIN_REPETITIONS)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def block_windows(device, rows, k, m, feature):
    """{repetition: windows} of one device, every block cut to its first m exchanges."""
    out = {}
    for w in device_fingerprint.windows(device, [r for r in rows if r['seq'] < m], k, feature):
        out.setdefault(w['repetition'], []).append(w)
    return out


def relabel(windows, device, repetition=None, split=None):
    extra = {} if repetition is None else dict(repetition=repetition, split=split)
    return [dict(w, device=device, **extra) for w in windows]


def per_repetition(train, test, labels, rng):
    """{repetition: balanced accuracy}: device_fingerprint.evaluate on one test repetition at a time."""
    out = {}
    for rep in sorted({w['repetition'] for w in test}):
        result = device_fingerprint.evaluate(train, [w for w in test if w['repetition'] == rep], labels, rng)
        if result['ba'] is not None:
            out[rep] = result['ba']['estimate']
    return out


def interval(per_rep, reps):
    ba = eval_common.block_bootstrap({r: per_rep[r] for r in reps})
    return ba['estimate'], ba['lower'], ba['upper']


def summarise(triples, chance=0.5, h=HALF_WIDTH):
    est, low, up = (np.array(x, dtype=float) for x in zip(*triples))
    q = np.quantile(est, [0.025, 0.5, 0.975])
    return dict(count=len(est), estimate_mean=float(est.mean()), estimate_sd=float(est.std(ddof=1)) if len(est) > 1
                else 0.0, estimate_q025=float(q[0]), estimate_median=float(q[1]), estimate_q975=float(q[2]),
                empirical_half_width=float((q[2] - q[0]) / 2), bootstrap_half_width_median=float(np.median((up - low) / 2)),
                bootstrap_half_width_q90=float(np.quantile((up - low) / 2, 0.9)), lower_median=float(np.median(low)),
                lower_min=float(low.min()), upper_median=float(np.median(up)), upper_max=float(up.max()),
                excludes_chance_above=float(np.mean(low > chance)), excludes_chance_below=float(np.mean(up < chance)),
                covers_chance=float(np.mean((low <= chance) & (up >= chance))),
                within_target=float(np.mean((low >= chance - h) & (up <= chance + h))))


def native_cell(task):
    devices, feature, m, k, ns = task
    labels = sorted(devices)
    sets = {d: block_windows(d, rows, k, m, feature) for d, rows in devices.items()}
    per_block = min(len(v) for s in sets.values() for v in s.values()) if all(sets.values()) else 0
    where = dict(feature=feature, block_exchanges=m, k=k, windows_per_block=per_block)
    if per_block == 0:
        return [dict(where, skipped='K exceeds the exchanges per block')], None
    train = [w for d in labels for r in TRAIN for w in sets[d].get(r, [])]
    test = [w for d in labels for r, ws in sets[d].items() if r not in TRAIN for w in ws]
    per_rep = per_repetition(train, test, labels, np.random.default_rng(eval_common.SEED))
    reps = sorted(per_rep)
    rows = [dict(where, n_test_blocks=n, subsets=math.comb(len(reps), n),
                 **summarise([interval(per_rep, s) for s in combinations(reps, n)])) for n in ns if n <= len(reps)]
    check = None
    if m == max(BLOCK_EXCHANGES):
        tool = device_fingerprint.run(devices, ks=(k,), feature=feature)['results'][0]['ba']
        check = dict(feature=feature, k=k, run_estimate=tool['estimate'], run_lower=tool['lower'],
                     run_upper=tool['upper'], per_repetition_mean=float(np.mean([per_rep[r] for r in reps])))
    return rows, check


def null_swap_cell(task):
    devices, feature, m, k, ns, replicates = task
    labels = sorted(devices)
    sets = {d: block_windows(d, rows, k, m, feature) for d, rows in devices.items()}
    per_block = min(len(v) for s in sets.values() for v in s.values()) if all(sets.values()) else 0
    where = dict(feature=feature, block_exchanges=m, k=k, windows_per_block=per_block, replicates=replicates)
    if per_block == 0:
        return [dict(where, skipped='K exceeds the exchanges per block')]
    reps = sorted(set.intersection(*(set(s) for s in sets.values())))
    test_reps = [r for r in reps if r not in TRAIN]
    rng = np.random.default_rng([eval_common.SEED, BLOCK_EXCHANGES.index(m), KS.index(k),
                                 device_fingerprint.FEATURES.index(feature)])
    out = {n: [] for n in ns if n <= len(test_reps)}
    singles = []
    for _ in range(replicates):
        coins = rng.integers(0, 2, size=len(reps))
        windows = [w for r, c in zip(reps, coins) for i, d in enumerate(labels)
                   for w in relabel(sets[d][r], labels[(i + c) % 2])]
        per_rep = per_repetition([w for w in windows if w['repetition'] in TRAIN],
                                 [w for w in windows if w['repetition'] not in TRAIN], labels, rng)
        singles.extend(per_rep.values())
        for n in out:
            out[n].append(interval(per_rep, sorted(rng.choice(test_reps, size=n, replace=False).tolist())))
    sd1 = float(np.std(singles, ddof=1))
    return [dict(where, n_test_blocks=n, per_repetition_sd=sd1, **summarise(v)) for n, v in out.items()]


def null_single_cell(task):
    rows, relay, feature, m, k, ns = task
    sets = block_windows(relay, rows, k, m, feature)
    per_block = min(len(v) for v in sets.values()) if sets else 0
    where = dict(relay=relay, feature=feature, block_exchanges=m, k=k, windows_per_block=per_block)
    if per_block == 0:
        return [dict(where, skipped='K exceeds the exchanges per block')]
    reps = sorted(sets)
    pairs = [(reps[i], reps[i + 1]) for i in range(0, len(reps) - 1, 2)]
    labels = ['pseudo_A', 'pseudo_B']
    rng = np.random.default_rng(eval_common.SEED)
    out = {n: [] for n in ns}
    for assignment in range(2 ** len(pairs)):
        windows = []
        for p, pair in enumerate(pairs, start=1):
            c = (assignment >> (p - 1)) & 1
            split = 'train' if p <= len(pairs) // 2 else 'test'
            windows += relabel(sets[pair[c]], 'pseudo_A', p, split) + relabel(sets[pair[1 - c]], 'pseudo_B', p, split)
        per_rep = per_repetition([w for w in windows if w['split'] == 'train'],
                                 [w for w in windows if w['split'] == 'test'], labels, rng)
        test = sorted(per_rep)
        for n in out:
            out[n].extend(interval(per_rep, s) for s in combinations(test, n) if n <= len(test))
    return [dict(where, train_blocks_per_device=len(pairs) // 2, assignments=2 ** len(pairs), n_test_blocks=n,
                 **summarise(v)) for n, v in out.items() if v]


def binomial_floor(ks, ms, ns, h=HALF_WIDTH):
    out = []
    for m in ms:
        for k in ks:
            w = m // k
            if w == 0:
                continue
            sd = 1 / math.sqrt(8 * w)
            out.append(dict(block_exchanges=m, k=k, windows_per_block=w, per_repetition_sd=sd,
                            half_width={str(n): Z * sd / math.sqrt(n) for n in ns},
                            n_test_blocks_for_target=math.ceil((Z * sd / h) ** 2)))
    return out


def projections(null_rows, h=HALF_WIDTH, pooled=(16, 32, 64)):
    """Blocks for a +-h interval, and the half-width at larger block counts, if the half-width falls as 1/sqrt(n)
    (independent blocks): an extrapolation beyond the 8 native test blocks, not a simulation."""
    out = []
    for r in null_rows:
        if 'skipped' in r or r['n_test_blocks'] != max(TEST_BLOCKS):
            continue
        n0, hw = r['n_test_blocks'], r['empirical_half_width']
        out.append(dict(feature=r['feature'], block_exchanges=r['block_exchanges'], k=r['k'],
                        from_per_repetition_sd=math.ceil((Z * r['per_repetition_sd'] / h) ** 2),
                        from_empirical_half_width_at_8=math.ceil(n0 * (hw / h) ** 2),
                        from_bootstrap_half_width_at_8=math.ceil(n0 * (r['bootstrap_half_width_median'] / h) ** 2),
                        empirical_half_width_at={str(n): hw * math.sqrt(n0 / n) for n in pooled},
                        sd_half_width_at={str(n): Z * r['per_repetition_sd'] / math.sqrt(n) for n in pooled}))
    return out


def late_fraction(devices, d_values):
    """Per device and D: the fraction of native CLRTs above D, i.e. responses that arrive after ACK + D."""
    out = []
    for name, rows in sorted(devices.items()):
        clrt = np.array([r['clrt_ms'] for r in rows if not r['piggyback']])
        out.extend(dict(device=name, d_ms=d, exchanges=len(clrt), above_d=int((clrt > d).sum()),
                        fraction=float((clrt > d).mean())) for d in d_values)
    return out


def campaign_cost(campaign):
    """Durations of a completed campaign's blocks, from each step's terminal.json (finished - started)."""
    paths = sorted(Path(campaign).glob('*/steps/*/terminal.json'))
    steps = [json.loads(p.read_text()) for p in paths]
    durations = np.array([s['finished'] - s['started'] for s in steps if s.get('status') == 'completed'])
    digest = hashlib.sha256(''.join('%s %s\n' % (p, sha(p)) for p in paths).encode()).hexdigest()
    return dict(campaign=str(campaign), terminal_files=len(paths), terminal_digest_sha256=digest,
                completed=len(durations), block_s_median=float(np.median(durations)),
                block_s_min=float(durations.min()), block_s_max=float(durations.max()),
                wall_s=float(max(s['finished'] for s in steps) - min(s['started'] for s in steps)))


def campaign_d_values(campaign):
    """The D values (ms) of a campaign's block configs: timing_params_ns.gap."""
    return sorted({json.loads(p.read_text())['timing_params_ns']['gap'] // 1000000
                   for p in Path(campaign).glob('configs/*.json')})


def block_order(repetitions, d_values, devices):
    """A-B-B-A order in one time-matched campaign. D cycles block pair by block pair (as c72); pair (r, D_i) runs
    devices[0] first when r - 1 + i is even. IDs keep eval_rows' eNNN_dD_rRR, so block_identity gives D, repetition
    and split unchanged; the device lives in the block config (eval_rows.block_device), never in the ID."""
    steps = []
    for r in range(1, repetitions + 1):
        for i, d in enumerate(d_values):
            for device in (devices if (r - 1 + i) % 2 == 0 else devices[::-1]):
                steps.append(dict(id='e%03d_d%d_r%02d' % (len(steps) + 1, d, r), device=device, d_ms=d,
                                  repetition=r, arm_rotation=r % 4))
    parsed = [eval_rows.block_identity(s['id']) for s in steps]
    first = {'%d|%s' % (d, dev): sum(1 for a, b in zip(steps[::2], steps[1::2]) if a['d_ms'] == d and a['device'] == dev)
             for d in d_values for dev in devices}
    return dict(steps=steps, ids_parse=all(x == (s['d_ms'], s['repetition'], 'train' if s['repetition'] in TRAIN
                                                  else 'test') for x, s in zip(parsed, steps)),
                first_in_pair_per_d_device=first, blocks=len(steps),
                train_blocks_per_device_d=sum(1 for r in range(1, repetitions + 1) if r in TRAIN),
                test_blocks_per_device_d=sum(1 for r in range(1, repetitions + 1) if r not in TRAIN))


def check_design(design, report):
    """Every {"value", "source": {"table", "match", "field"}} in DESIGN.json must equal the report's value (floats to
    5e-4, so a design may cite three decimals)."""
    found, problems = [], []

    def walk(node, path):
        if isinstance(node, dict):
            if 'source' in node and 'value' in node and isinstance(node['source'], dict) and 'table' in node['source']:
                found.append((path, node))
            for key, value in node.items():
                walk(value, path + [str(key)])
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, path + [str(i)])
    walk(design, [])
    for path, node in found:
        src = node['source']
        table = report[src['table']]
        hits = [r for r in table if all(r.get(f) == v for f, v in src['match'].items())] if isinstance(table, list) \
            else [table]
        got = hits[0] if len(hits) == 1 else None
        for part in src['field'].split('.'):                             # a dotted field reaches into a nested dict
            got = got.get(part) if isinstance(got, dict) else None
        if len(hits) != 1 or got is None or (isinstance(got, float) and abs(got - node['value']) > 5e-4) \
                or (not isinstance(got, float) and got != node['value']):
            problems.append('%s: design %r, report %r (%d matching rows)' % ('/'.join(path), node['value'], got,
                                                                              len(hits)))
    return dict(cited_values=len(found), problems=problems)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--device', action='append', required=True, metavar='NAME=ROWS_CSV')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--k', type=int, nargs='+', default=list(KS))
    parser.add_argument('--null-replicates', type=int, default=NULL_REPLICATES)
    parser.add_argument('--cost-campaign', type=Path)
    parser.add_argument('--check-design', type=Path, help='only verify DESIGN.json against OUTPUT/power_two_device.json')
    parser.add_argument('--workers', type=int, default=16)
    parser.add_argument('--order-repetitions', type=int, nargs='+', default=[16, 24, 32],
                        help='repetitions per D for the A-B-B-A block orders written to the report')
    args = parser.parse_args(argv)
    if args.check_design:
        result = check_design(json.loads(args.check_design.read_text()),
                              json.loads((args.output / 'power_two_device.json').read_text()))
        print(json.dumps(result, indent=1))
        return 1 if result['problems'] else 0
    paths = dict(item.split('=', 1) for item in args.device)
    if len(paths) != 2:
        parser.error('exactly two distinct --device NAME=ROWS_CSV')
    devices = {name: eval_common.load_rows(path) for name, path in paths.items()}
    for name, rows in devices.items():
        wrong = [r for r in rows if r['split'] != ('train' if r['repetition'] in TRAIN else 'test')]
        if wrong:
            raise SystemExit('%s: %d rows whose split disagrees with eval_rows.TRAIN_REPETITIONS' % (name, len(wrong)))
    cells = [(f, m, k) for f in device_fingerprint.FEATURES for m in BLOCK_EXCHANGES for k in args.k]
    with Pool(args.workers) as pool:
        native = pool.map(native_cell, [(devices, f, m, k, TEST_BLOCKS) for f, m, k in cells])
        swap = pool.map(null_swap_cell, [(devices, f, m, k, TEST_BLOCKS, args.null_replicates) for f, m, k in cells])
        single = pool.map(null_single_cell, [(devices[d], d, f, m, k, (1, 2, 4)) for d in sorted(devices)
                                             for f, m, k in cells])
    null_swap = [r for rows in swap for r in rows]
    report = dict(
        schema=SCHEMA, command=list(sys.argv if argv is None else ['scripts/analysis/power_two_device.py'] + argv),
        git_head=subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True,
                                cwd=Path(__file__).resolve().parent).stdout.strip(),
        python=platform.python_version(), numpy=np.__version__,
        code_sha256={p: sha(Path(__file__).resolve().parent / p) for p in
                     ('power_two_device.py', 'device_fingerprint.py', 'eval_common.py', 'eval_rows.py')},
        inputs={name: dict(path=path, sha256=sha(path)) for name, path in paths.items()},
        settings=dict(ks=args.k, block_exchanges=BLOCK_EXCHANGES, test_blocks=TEST_BLOCKS, train_repetitions=TRAIN,
                      null_replicates=args.null_replicates, seed=eval_common.SEED,
                      bootstrap_resamples=eval_common.BOOTSTRAP_RESAMPLES, half_width_target=HALF_WIDTH, chance=0.5),
        consistency=[c for _, c in native if c], native=[r for rows, _ in native for r in rows],
        null_swap=null_swap, null_single_relay=[r for rows in single for r in rows],
        binomial_floor=binomial_floor(args.k, BLOCK_EXCHANGES, TEST_BLOCKS), projection_null_swap=projections(null_swap))
    if args.cost_campaign:
        report['cost'] = campaign_cost(args.cost_campaign)
        report['cost']['d_values_ms'] = campaign_d_values(args.cost_campaign)
        report['block_order'] = [dict(repetitions=n, **block_order(n, report['cost']['d_values_ms'], sorted(paths)))
                                 for n in args.order_repetitions]
        report['native_clrt_above_d'] = late_fraction(devices, report['cost']['d_values_ms'])
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'power_two_device.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    for r in report['native']:
        if 'skipped' not in r and r['feature'] == 'clrt_ms':
            print('native %s m%-3d K%-2d n%d  BA med %.3f  lower med %.3f min %.3f  excl.chance %.2f' % (
                r['feature'], r['block_exchanges'], r['k'], r['n_test_blocks'], r['estimate_median'],
                r['lower_median'], r['lower_min'], r['excludes_chance_above']))
    for r in null_swap:
        if 'skipped' not in r and r['feature'] == 'clrt_ms':
            print('null_swap %s m%-3d K%-2d n%d  emp.hw %.3f  boot.hw %.3f  cover %.3f  >0.5 %.3f  within %.3f' % (
                r['feature'], r['block_exchanges'], r['k'], r['n_test_blocks'], r['empirical_half_width'],
                r['bootstrap_half_width_median'], r['covers_chance'], r['excludes_chance_above'], r['within_target']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
