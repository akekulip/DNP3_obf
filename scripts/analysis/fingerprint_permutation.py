#!/usr/bin/env python3
"""F5 and F6 of results/analysis/two_device_design/DESIGN.json: can an observer still name the relay on a defended arm?

  $RESEARCH_PYTHON scripts/analysis/fingerprint_permutation.py ROWS.csv --output OUT.json \
      [--feature clrt_ms|ack_ms|rt_ms] [--k 8] [--arms timing_only combined] [--permutations 10000]

ROWS.csv is one two-device eval_rows.py output (its device column). Statistic per cell (arm x D x operation): the
retrained observer of device_fingerprint.py, unchanged (train on repetitions 1-8 of the arm, test on 9-16; Formby Eq. 1
signature of K consecutive exchanges; multinomial naive Bayes): balanced accuracy over the two devices per test
repetition, averaged over test repetitions.
- F5 (primary): within-pair label permutation. A pair is the two devices' blocks with one (D, repetition), run
  back to back in A-B-B-A order. A swap vector flips the device label of every window of a pair, train and test alike,
  in every cell; seeded swap vectors; one-sided; the family-wise p of a cell is the share of swap vectors whose
  maximum over all cells reaches the cell's observed score (Westfall-Young max-T), with the +1 correction. Exact under
  H0 when the two blocks of a pair are exchangeable.
- F6 (secondary): per arm and operation, the per-repetition scores of every D pooled; a bootstrap over (D, repetition)
  gives the interval. "within 0.05 of chance" only when it lies inside [0.45, 0.55].
Ties between the two class scores are broken at random (seeded), as device_fingerprint does.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import device_fingerprint as fp  # noqa: E402
import eval_common  # noqa: E402

SCHEMA = 'fingerprint-permutation-v1'


def cells(devices, k, feature, arms):
    """Per (arm, D, operation): the windows' signatures, device index, pair index and test repetition."""
    labels = sorted(devices)
    windows = [w for name in labels for w in fp.windows(name, devices[name], k, feature)]
    pairs = sorted({(w['d_ms'], w['repetition']) for w in windows})
    index = {p: i for i, p in enumerate(pairs)}
    out, skipped = {}, []
    for key in sorted({(w['arm'], w['d_ms'], w['operation']) for w in windows if w['arm'] in arms}):
        mine = [w for w in windows if (w['arm'], w['d_ms'], w['operation']) == key]
        train = [w for w in mine if w['split'] == 'train']
        test = [w for w in mine if w['split'] == 'test']
        missing = [l for l in labels if not any(w['device'] == l for w in train) or not any(w['device'] == l for w in test)]
        if missing:
            skipped.append(dict(arm=key[0], d_ms=key[1], operation=key[2], reason='no windows for %s' % missing))
            continue
        high = 1.05 * float(np.quantile(np.concatenate([w['values'] for w in train]), fp.H_QUANTILE))
        pack = lambda ws: dict(sig=np.array([fp.signature(w['values'], high) for w in ws], dtype=float),
                               y=np.array([labels.index(w['device']) for w in ws]),
                               pair=np.array([index[(w['d_ms'], w['repetition'])] for w in ws]),
                               rep=np.array([w['repetition'] for w in ws]))
        out[key] = dict(train=pack(train), test=pack(test), high=high)
    return labels, pairs, out, skipped


def score(cell, flip, rng):
    """(mean balanced accuracy over test repetitions, {repetition: balanced accuracy}) with pair labels flipped."""
    tr, te = cell['train'], cell['test']
    ytr, yte = tr['y'] ^ flip[tr['pair']], te['y'] ^ flip[te['pair']]
    logs = []
    for label in (0, 1):
        counts = tr['sig'][ytr == label].sum(axis=0)
        logs.append(np.log((ytr == label).sum() / len(ytr)) +
                    te['sig'] @ np.log((counts + fp.ALPHA) / (counts.sum() + fp.ALPHA * fp.BINS)))
    a, b = logs
    pred = np.where(a > b, 0, np.where(b > a, 1, rng.integers(0, 2, size=len(a))))
    per_rep = {}
    for rep in np.unique(te['rep']):
        recalls = []
        for label in (0, 1):
            mask = (te['rep'] == rep) & (yte == label)
            recalls.append((pred[mask] == label).mean() if mask.any() else None)
        if None not in recalls:
            per_rep[int(rep)] = float(np.mean(recalls))
    return (float(np.mean(list(per_rep.values()))) if per_rep else float('nan')), per_rep


def run(devices, k=8, feature='clrt_ms', arms=('timing_only', 'combined'), permutations=10000,
        seed=eval_common.SEED):
    if len(devices) != 2:
        raise ValueError('the within-pair permutation needs exactly two devices, got %d' % len(devices))
    labels, pairs, packed, skipped = cells(devices, k, feature, set(arms))
    rng = np.random.default_rng(seed)
    keys = sorted(packed)
    zero = np.zeros(len(pairs), dtype=int)
    observed = {key: score(packed[key], zero, rng) for key in keys}
    maxima, exceed = np.empty(permutations), {key: 0 for key in keys}
    for p in range(permutations):
        flip = rng.integers(0, 2, size=len(pairs))
        values = {key: score(packed[key], flip, rng)[0] for key in keys}
        maxima[p] = max(values.values()) if values else float('nan')
        for key in keys:
            exceed[key] += values[key] >= observed[key][0]
    result_cells = []
    for key in keys:
        ba, per_rep = observed[key]
        result_cells.append(dict(arm=key[0], d_ms=key[1], operation=key[2], ba=ba,
                                 interval=eval_common.block_bootstrap(per_rep, seed=seed),
                                 p_unadjusted=(1 + exceed[key]) / (permutations + 1),
                                 p_familywise=(1 + int((maxima >= ba).sum())) / (permutations + 1),
                                 train_windows=len(packed[key]['train']['y']),
                                 test_windows=len(packed[key]['test']['y']), h_ms=packed[key]['high']))
    pooled = []
    for arm, operation in sorted({(c['arm'], c['operation']) for c in result_cells}):
        per = {(key[1], rep): v for key in keys if key[0] == arm and key[2] == operation
               for rep, v in observed[key][1].items()}
        interval = eval_common.block_bootstrap(per, seed=seed)
        pooled.append(dict(arm=arm, operation=operation, **interval,
                           within_005_of_chance=0.45 <= interval['lower'] and interval['upper'] <= 0.55))
    return dict(schema=SCHEMA, labels=labels, feature=feature, k=k, arms=list(arms), permutations=permutations,
                seed=seed, pairs=len(pairs), cells=result_cells, pooled=pooled, skipped=skipped,
                test='within-pair label permutation, one-sided, Westfall-Young max-T over %d cells' % len(keys))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('rows', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--feature', choices=fp.FEATURES, default='clrt_ms')
    parser.add_argument('--k', type=int, default=8)
    parser.add_argument('--arms', nargs='+', default=['timing_only', 'combined'])
    parser.add_argument('--permutations', type=int, default=10000)
    parser.add_argument('--by-read-class', action='store_true', help='strata READ:mixed and READ:integrity')
    args = parser.parse_args(argv)
    rows = eval_common.load_rows(args.rows, combined=True)
    devices = eval_common.rows_by_device(eval_common.by_read_class(rows) if args.by_read_class else rows)
    report = run(devices, k=args.k, feature=args.feature, arms=args.arms, permutations=args.permutations)
    report['rows'] = str(args.rows)
    report['rows_sha256'] = hashlib.sha256(args.rows.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(report, indent=1) + '\n')
    for c in report['cells']:
        print('%-12s D %2d %-6s BA %.3f [%.3f, %.3f]  p %.4f  p_fw %.4f' % (
            c['arm'], c['d_ms'], c['operation'], c['ba'], c['interval']['lower'], c['interval']['upper'],
            c['p_unadjusted'], c['p_familywise']))
    for p in report['pooled']:
        print('pooled %-12s %-6s %.3f [%.3f, %.3f] within 0.05 of chance: %s' % (
            p['arm'], p['operation'], p['estimate'], p['lower'], p['upper'], p['within_005_of_chance']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
