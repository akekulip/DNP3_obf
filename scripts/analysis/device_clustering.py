#!/usr/bin/env python3
"""Unsupervised device clustering from CLRT, as Formby et al. (NDSS 2016, Sec. IV-A3) do it.

  $RESEARCH_PYTHON scripts/analysis/device_clustering.py --device SEL-751=ROWS.csv --device SEL-787=ROWS.csv \
      --output OUT_DIR [--k 8 32 64 128]

Formby et al. summarise each time slice of CLRT measurements by its mean and variance. They fit a Gaussian mixture
model with a full covariance matrix to those (mean, variance) vectors, without labels. Then they compare the learned
clusters with the true device classes by accuracy, precision and recall, per class, reported as the average and the
minimum over classes (their Eqs. 2-4). Here a time slice is K consecutive non-piggybacked exchanges of one block
(device_fingerprint.windows: never across a device, block, arm or operation), and the GMM has one component per
device. Clusters are mapped to devices by the best one-to-one assignment. The adjusted Rand index is added as a
mapping-free check (1 = the clusters are the devices; 0 = chance).
"""
import argparse
import hashlib
from itertools import permutations
import json
from pathlib import Path
import sys

import numpy as np
from sklearn.metrics import adjusted_rand_score
from sklearn.mixture import GaussianMixture

sys.path.insert(0, str(Path(__file__).resolve().parent))
import device_fingerprint  # noqa: E402
import eval_common  # noqa: E402

KS = (8, 32, 64)
METHODS = ('formby_gmm',)
N_INIT = 10


def best_mapping(truth, clusters):
    """{cluster: label} maximising agreement, one-to-one."""
    labels, groups = sorted(set(truth)), sorted(set(clusters))
    best, chosen = -1, {}
    for mapping in permutations(labels, len(groups)) if len(groups) <= len(labels) else []:
        assign = dict(zip(groups, mapping))
        hits = sum(assign[c] == t for c, t in zip(clusters, truth))
        if hits > best:
            best, chosen = hits, assign
    return chosen


def purity(truth, clusters):
    """Accuracy of the best one-to-one assignment of clusters to labels."""
    assign = best_mapping(truth, clusters)
    return sum(assign.get(c) == t for c, t in zip(clusters, truth)) / len(truth)


def formby_metrics(truth, predicted, labels):
    """Per-class accuracy, precision and recall (Formby Eqs. 2-4), with their average and minimum over classes."""
    per = {}
    for label in labels:
        tp = sum(t == label and p == label for t, p in zip(truth, predicted))
        fp = sum(t != label and p == label for t, p in zip(truth, predicted))
        fn = sum(t == label and p != label for t, p in zip(truth, predicted))
        tn = len(truth) - tp - fp - fn
        per[label] = dict(accuracy=(tp + tn) / len(truth), precision=tp / (tp + fp) if tp + fp else 0.0,
                          recall=tp / (tp + fn) if tp + fn else 0.0)
    summary = {m: dict(average=sum(v[m] for v in per.values()) / len(per), minimum=min(v[m] for v in per.values()))
               for m in ('accuracy', 'precision', 'recall')}
    return per, summary


def mean_variance(windows):
    return np.array([[float(np.mean(w['values'])), float(np.var(w['values']))] for w in windows], dtype=float)


def run(devices, ks=KS, seed=eval_common.SEED, feature='clrt_ms'):
    """devices: {name: rows}. ARI and purity of an unlabelled grouping of the windows, per (method, K)."""
    if feature not in device_fingerprint.FEATURES:
        raise ValueError('feature must be one of %s' % ', '.join(device_fingerprint.FEATURES))
    if len(devices) < 2:
        raise ValueError('device clustering needs at least two devices (the label is the device)')
    if any(k < 1 for k in ks):
        raise ValueError('window size K must be at least 1')
    labels = sorted(devices)
    excluded = {name: sum(1 for r in rows if r['piggyback']) for name, rows in devices.items()}
    results = []
    for k in ks:
        windows = [w for name in labels for w in device_fingerprint.windows(name, devices[name], k, feature)]
        counts = {name: sum(w['device'] == name for w in windows) for name in labels}
        if min(counts.values()) < 2:
            results.append(dict(k=k, method=None, skipped='a device has fewer than two windows', windows=counts))
            continue
        features = mean_variance(windows)
        truth = [w['device'] for w in windows]
        gmm = GaussianMixture(n_components=len(labels), covariance_type='full', n_init=N_INIT, random_state=seed)
        groups = [int(g) for g in gmm.fit(features).predict(features)]
        assign = best_mapping(truth, groups)
        predicted = [assign[g] for g in groups]
        per_class, summary = formby_metrics(truth, predicted, labels)
        results.append(dict(k=k, method='formby_gmm', feature='(mean, variance) of %s per window' % ('CLRT' if feature == 'clrt_ms' else feature), windows=counts,
                            per_class=per_class, summary=summary, ari=float(adjusted_rand_score(truth, groups)),
                            purity=purity(truth, groups), cluster_to_device={str(g): d for g, d in assign.items()},
                            gmm_means={assign[g]: [float(v) for v in gmm.means_[g]] for g in range(len(labels))}))
    return dict(schema='device-clustering-v1', label='device', labels_used_for='scoring only', labels=labels,
                feature='(mean, variance) of %s per window of K (Formby Sec. IV-A3)'
                % ('CLRT' if feature == 'clrt_ms' else feature), seed=seed,
                excluded_piggyback=excluded, results=results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--device', action='append', metavar='NAME=ROWS_CSV')
    source.add_argument('--rows', type=Path, metavar='ROWS_CSV', help='one rows file, split by its device column')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--k', type=int, nargs='+', default=list(KS))
    parser.add_argument('--feature', choices=device_fingerprint.FEATURES, default='clrt_ms')
    parser.add_argument('--arm', help='cluster only this arm\'s rows (default: every arm)')
    args = parser.parse_args(argv)
    if args.rows is not None:
        devices = eval_common.rows_by_device(eval_common.load_rows(args.rows, combined=True))
        inputs = dict(rows=dict(path=str(args.rows), sha256=hashlib.sha256(args.rows.read_bytes()).hexdigest()))
    else:
        pairs = [item.split('=', 1) for item in args.device]
        if len({name for name, _ in pairs}) != len(pairs):
            parser.error('each --device NAME must be unique')
        paths = dict(pairs)
        devices = {name: eval_common.load_rows(path) for name, path in paths.items()}
        inputs = {name: dict(path=path, sha256=hashlib.sha256(Path(path).read_bytes()).hexdigest())
                  for name, path in paths.items()}
    if args.arm:
        devices = {name: [r for r in rows if r['arm'] == args.arm] for name, rows in devices.items()}
    report = run(devices, ks=tuple(args.k), feature=args.feature)
    if args.arm:
        report['arm'] = args.arm
    report['inputs'] = inputs
    report['command'] = list(sys.argv[1:] if argv is None else argv)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'device_clustering.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    for r in report['results']:
        if r['method']:
            m = r['summary']
            print('K%-3d %s  accuracy %.3f (min %.3f)  precision %.3f (min %.3f)  recall %.3f (min %.3f)  ARI %.3f  '
                  'windows %s' % (r['k'], r['method'], m['accuracy']['average'], m['accuracy']['minimum'],
                                  m['precision']['average'], m['precision']['minimum'], m['recall']['average'],
                                  m['recall']['minimum'], r['ari'], r['windows']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
