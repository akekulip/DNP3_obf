#!/usr/bin/env python3
"""Device fingerprinting from CLRT, as Formby et al. (NDSS 2016) threaten it: the label is the DEVICE.

  $RESEARCH_PYTHON scripts/analysis/device_fingerprint.py --device SEL-751=ROWS.csv --device OpenDNP3=ROWS.csv \
      --output OUT_DIR [--k 8 32 64]

Each ROWS.csv is one device's eval_rows.py output (same arms, D values and train/test split). The adversary reads the
function code, so it fingerprints per operation: for each operation it builds Formby's Eq. 1 signature (199 bins on
[0, H) plus overflow) of K consecutive transactions, and a multinomial naive Bayes over those signatures names the
device. The operation is never a label (CLAUDE.md).

Observers: pre_deployment (trained on the off arm, tested on every arm) and retrained (trained and tested on the same
non-off arm). Score: balanced accuracy over devices per test repetition, averaged, with a bootstrap over repetitions
(chance 1/devices). Repetitions are paired by index; devices from different campaigns are not time-matched.

Reading a result:
- H = 1.05 x the 99.5th percentile of the training CLRT (one outlier cannot widen every bin); `above_h_train` counts
  training values in the overflow bin.
- `overflow_test` is the fraction of test values at or above H. When every test signature is identical (`saturated`),
  the classifier can only guess: chance then means the observer never saw this timing, NOT that the device is hidden.
  Only the retrained observer measures what the defense removes.
- Exact score ties are broken at random (seeded). Repetitions lacking a device's test windows, and combinations without
  training or test windows for every device, are skipped and listed in `skipped`. Piggybacked exchanges are excluded.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_common  # noqa: E402

KS = (8, 32, 64)
BINS = 200
ALPHA = 1.0                      # Laplace smoothing of the multinomial naive Bayes
H_QUANTILE = 0.995


def signature(values, high):
    """Formby Eq. 1: 199 equal half-open bins on [0, H) and one overflow bin for x >= H."""
    values = np.asarray(values, dtype=float)
    if not np.isfinite(high) or high <= 0 or not np.isfinite(values).all() or (values < 0).any():
        raise ValueError('signature needs finite non-negative CLRT and a positive H')
    return np.bincount(np.minimum(np.floor(values / high * (BINS - 1)), BINS - 1).astype(int), minlength=BINS)


FEATURES = ('clrt_ms', 'ack_ms', 'rt_ms')     # CLRT (Formby), request->ACK, request->response (R12 observers)


def windows(device, rows, k, feature='clrt_ms'):
    """Consecutive windows of k values of one timing feature, never crossing a device, block, arm or operation."""
    groups = {}
    for row in rows:
        if not row['piggyback']:
            groups.setdefault((row['block_id'], row['arm'], row['operation']), []).append(row)
    out = []
    for (block_id, arm, operation), members in sorted(groups.items()):
        members.sort(key=lambda r: r['seq'])
        for start in range(0, len(members) - k + 1, k):
            chunk = members[start:start + k]
            out.append(dict(device=device, block_id=block_id, arm=arm, operation=operation, d_ms=chunk[0]['d_ms'],
                            repetition=chunk[0]['repetition'], split=chunk[0]['split'],
                            values=[r[feature] for r in chunk]))
    return out


def evaluate(train, test, labels, rng):
    """Fit the naive Bayes on train, score test: balanced accuracy per repetition plus the saturation evidence."""
    train_values = np.concatenate([w['values'] for w in train])
    high = 1.05 * float(np.quantile(train_values, H_QUANTILE))
    counts = {label: np.zeros(BINS) for label in labels}
    for w in train:
        counts[w['device']] += signature(w['values'], high)
    n = {label: sum(w['device'] == label for w in train) for label in labels}
    log_theta = {l: np.log((c + ALPHA) / (c.sum() + ALPHA * BINS)) for l, c in counts.items()}
    sigs = [signature(w['values'], high) for w in test]
    predictions = []
    for sig in sigs:
        scores = np.array([np.log(n[l] / len(train)) + float(sig @ log_theta[l]) for l in labels])
        best = np.flatnonzero(scores == scores.max())
        predictions.append(labels[int(rng.choice(best))])
    per_rep, skipped_reps = {}, []
    for rep in sorted({w['repetition'] for w in test}):
        recalls = []
        for label in labels:
            mine = [p == label for w, p in zip(test, predictions) if w['repetition'] == rep and w['device'] == label]
            recalls.append(sum(mine) / len(mine) if mine else None)
        if None in recalls:
            skipped_reps.append(rep)
        else:
            per_rep[rep] = sum(recalls) / len(recalls)
    test_values = np.concatenate([w['values'] for w in test])
    return dict(h_ms=high, above_h_train=int((train_values >= high).sum()),
                overflow_test=float((test_values >= high).mean()),
                saturated=all(np.array_equal(sigs[0], s) for s in sigs[1:]),
                ba=eval_common.block_bootstrap(per_rep) if per_rep else None, skipped_repetitions=skipped_reps)


def run(devices, ks=KS, seed=eval_common.SEED, feature='clrt_ms'):
    """devices: {name: rows}. Balanced accuracy over devices per (observer, D, arm, operation, K)."""
    if feature not in FEATURES:
        raise ValueError('feature must be one of %s' % ', '.join(FEATURES))
    if len(devices) < 2:
        raise ValueError('device fingerprinting needs at least two devices (the label is the device)')
    if any(k < 1 for k in ks):
        raise ValueError('window size K must be at least 1')
    labels = sorted(devices)
    rng = np.random.default_rng(seed)
    results, skipped = [], []
    for k in ks:
        pool = {}
        for name, rows in devices.items():
            for w in windows(name, rows, k, feature):
                pool.setdefault((w['d_ms'], w['operation'], w['arm'], w['split']), []).append(w)
        arms = sorted({key[2] for key in pool})
        combos = [(o, d, a, op) for d in sorted({key[0] for key in pool}) for op in sorted({key[1] for key in pool})
                  for o in ('pre_deployment', 'retrained') for a in arms if not (o == 'retrained' and a == 'off')]
        for observer, d, arm, operation in combos:
            train = pool.get((d, operation, 'off' if observer == 'pre_deployment' else arm, 'train'), [])
            test = pool.get((d, operation, arm, 'test'), [])
            where = dict(observer=observer, d_ms=d, arm=arm, operation=operation, k=k)
            missing = [l for l in labels if not any(w['device'] == l for w in train)
                       or not any(w['device'] == l for w in test)]
            if missing:
                skipped.append(dict(where, reason='no train or test windows for %s' % ', '.join(missing)))
                continue
            results.append(dict(where, train_windows=len(train), test_windows=len(test),
                                **evaluate(train, test, labels, rng)))
    return dict(schema='device-fingerprint-v2', label='device', labels=labels, chance=1 / len(labels),
                feature='%s per operation (Formby Eq. 1 signature)' % feature, h_rule='1.05 x q%.3f of training %s'
                % (H_QUANTILE, 'CLRT' if feature == 'clrt_ms' else feature), seed=seed, results=results, skipped=skipped)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--device', action='append', metavar='NAME=ROWS_CSV')
    source.add_argument('--rows', type=Path, metavar='ROWS_CSV', help='one rows file, split by its device column')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--k', type=int, nargs='+', default=list(KS))
    parser.add_argument('--feature', choices=FEATURES, default='clrt_ms')
    parser.add_argument('--by-read-class', action='store_true', help='strata READ:mixed and READ:integrity (--rows)')
    args = parser.parse_args(argv)
    if args.rows is not None:
        rows = eval_common.load_rows(args.rows, combined=True)
        devices = eval_common.rows_by_device(eval_common.by_read_class(rows) if args.by_read_class else rows)
        inputs = dict(rows=dict(path=str(args.rows), sha256=hashlib.sha256(args.rows.read_bytes()).hexdigest()))
    else:
        pairs = [item.split('=', 1) for item in args.device]
        if len({name for name, _ in pairs}) != len(pairs):
            parser.error('each --device NAME must be unique')
        paths = dict(pairs)
        devices = {name: eval_common.load_rows(path) for name, path in paths.items()}
        inputs = {name: dict(path=path, sha256=hashlib.sha256(Path(path).read_bytes()).hexdigest())
                  for name, path in paths.items()}
    report = run(devices, ks=tuple(args.k), feature=args.feature)
    report['inputs'] = inputs
    report['command'] = list(sys.argv[1:] if argv is None else argv)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'device_fingerprint.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    for r in report['results']:
        ba = r['ba'] or dict(estimate=float('nan'), lower=float('nan'), upper=float('nan'))
        print('%-15s D%-3d %-12s %-8s K%-3d BA %.3f [%.3f, %.3f]%s' % (
            r['observer'], r['d_ms'], r['arm'], r['operation'], r['k'], ba['estimate'], ba['lower'], ba['upper'],
            '  SATURATED (unseen timing)' if r['saturated'] else ''))
    print('skipped combinations: %d' % len(report['skipped']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
