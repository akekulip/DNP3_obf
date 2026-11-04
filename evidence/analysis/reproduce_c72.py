"""Reproduce timing/cost summaries from retained c72 rows without drawing figures.

The retained frame-byte numerators are checked arithmetically, not re-extracted
from the hardware captures. This script creates no hardware traffic.
"""
import argparse
from collections import defaultdict
import csv
import hashlib
import json
from pathlib import Path

import numpy as np


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def interval(values):
    """Original block-bootstrap formula: 2,000 resamples, fixed original seed."""
    values = np.asarray(values, dtype=float)
    rng = np.random.default_rng(20261027)
    boot = values[rng.integers(0, len(values), size=(2000, len(values)))].mean(axis=1)
    lo, hi = np.quantile(boot, [.025, .975])
    return dict(estimate=float(values.mean()), lower=float(lo), upper=float(hi))


def reproduce(project):
    ep = project / 'build/clrt_clusters/data/evidence.json'
    rp = project / 'build/refine_40min/data/rows.csv'
    old = json.loads(ep.read_text())
    rows = list(csv.DictReader(rp.open(newline='', encoding='utf-8')))
    for r in rows:
        for field in ('d_ms', 'seq', 'piggyback', 'req_len', 'resp_len', 'observed_at_ns', 'resp_segments'):
            r[field] = int(r[field])
        for field in ('clrt_ms', 'rt_ms'):
            r[field] = float(r[field])
    failures = []

    def same(name, got, expected):
        if not np.isclose(got, expected, rtol=1e-12, atol=1e-10):
            failures.append(dict(check=name, got=float(got), expected=float(expected)))

    if sha(rp) != old['inputs']['rows_sha256']:
        failures.append({'check': 'row SHA-256 differs from retained evidence'})
    groups = defaultdict(list)
    for r in rows:
        if not r['piggyback']:
            groups[(r['d_ms'], r['arm'], r['operation'], r['block_id'])].append(r)
    windows = defaultdict(list)
    for (d, arm, op, block), members in sorted(groups.items()):
        if arm not in ('off', 'combined'):
            continue
        members.sort(key=lambda r: r['seq'])
        for start in range(0, len(members) - 7, 8):
            values = [r['clrt_ms'] for r in members[start:start + 8]]
            windows[(str(d), arm, op)].append((block, float(np.mean(values)), float(np.var(values, ddof=1))))
    centres = {}
    for (d, arm, op), points in sorted(windows.items()):
        mean = float(np.mean([p[1] for p in points]))
        logvar = float(np.mean([np.log10(max(p[2], 1e-6)) for p in points]))
        expected = old['centers'][d][arm][op]
        same('window-mean centre %s/%s/%s' % (d, arm, op), mean, expected['mean_window_mean_ms'])
        same('log-variance centre %s/%s/%s' % (d, arm, op), logvar, expected['mean_log10_window_variance'])
        centres.setdefault(d, {}).setdefault(arm, {})[op] = dict(mean_window_mean_ms=mean, mean_log10_window_variance=logvar)
    absolute, added, cadence, payload, clrt_medians = {}, {}, {}, {}, {}
    for d in (5, 10, 15, 20):
        ds = str(d)
        absolute[ds], added[ds], cadence[ds], payload[ds] = {}, {}, {}, {}
        clrt_medians[ds] = {}
        native = [r for r in rows if r['d_ms'] == d and r['arm'] == 'off']
        native_bytes = sum(r['req_len'] + r['resp_len'] for r in native)
        for arm in ('off', 'timing_only', 'size_only', 'combined'):
            cell = [r for r in rows if r['d_ms'] == d and r['arm'] == arm]
            clean = [r for r in cell if not r['piggyback']]
            blocks = sorted({r['block_id'] for r in cell})
            clrt_medians[ds][arm] = {}
            for op in ('READ', 'SELECT', 'OPERATE'):
                med = float(np.median([r['clrt_ms'] for r in clean if r['operation'] == op]))
                clrt_medians[ds][arm][op] = med
                if arm in old['pooled_class_medians_ms'][ds]:
                    same('CLRT median %s/%s/%s' % (d, arm, op), med, old['pooled_class_medians_ms'][ds][arm][op])
            absolute[ds][arm] = {}
            for p in (50, 95, 99):
                key = 'p%d_ms' % p
                value = float(np.percentile([r['rt_ms'] for r in clean], p))
                same('absolute %s/%s/%s' % (d, arm, key), value, old['latency']['absolute'][ds][arm][key])
                absolute[ds][arm][key] = value
            if arm != 'off':
                added[ds][arm] = {}
                for p in (50, 95, 99):
                    delta = []
                    for block in blocks:
                        a = [r['rt_ms'] for r in cell if r['block_id'] == block]
                        b = [r['rt_ms'] for r in native if r['block_id'] == block]
                        delta.append(float(np.percentile(a, p) - np.percentile(b, p)))
                    ci = interval(delta)
                    expected = old['latency']['added'][ds][arm]['p%d' % p]
                    for k, v in ci.items():
                        same('paired latency %s/%s/p%d/%s' % (d, arm, p, k), v, expected[k + '_ms'])
                    added[ds][arm]['p%d' % p] = ci
            rates = []
            for block in blocks:
                b = [r for r in cell if r['block_id'] == block]
                span = (max(r['observed_at_ns'] + r['rt_ms'] * 1e6 for r in b) - min(r['observed_at_ns'] for r in b)) / 1e9
                rates.append(len(b) / span)
            cadence[ds][arm] = interval(rates)
            for key, expected_key in (('estimate', 'estimate_exchanges_per_s'), ('lower', 'lower'), ('upper', 'upper')):
                same('cadence %s/%s/%s' % (d, arm, key), cadence[ds][arm][key], old['cadence']['by_d'][ds][arm][expected_key])
            arm_bytes = sum(r['req_len'] + r['resp_len'] for r in cell)
            pct = 100 * (arm_bytes / native_bytes - 1)
            payload[ds][arm] = dict(native_bytes=native_bytes, arm_bytes=arm_bytes, overhead_pct=pct)
            same('payload cost %s/%s' % (d, arm), pct, old['traffic']['by_d'][ds][arm]['payload_request_response_overhead_pct']['value_pct'])
    for d, arms in old['traffic']['by_d'].items():
        for arm, fields in arms.items():
            for name, x in fields.items():
                same('retained byte arithmetic %s/%s/%s' % (d, arm, name),
                     100 * (x['arm_bytes'] / x['native_denominator_bytes'] - 1), x['value_pct'])
    figure_hashes = {}
    for name, figure in old['figures'].items():
        actual = sha(project / figure['png'])
        figure_hashes[name] = dict(path=figure['png'], sha256=actual, matches_retained=actual == figure['sha256'])
        if actual != figure['sha256']:
            failures.append({'check': 'original figure SHA-256 ' + name})
    return dict(schema='lin-c72-timing-cost-reproduction-v1', status='FAIL' if failures else 'PASS',
                candidate_hardware=False, data_origin='Retained c72 hardware rows; fresh offline arithmetic only',
                inputs={'rows_sha256': sha(rp), 'retained_evidence_sha256': sha(ep)},
                analysis_source_sha256=sha(Path(__file__)), numpy_version=np.__version__,
                c72_response_tcp_piece_counts=sorted({r['resp_segments'] for r in rows}),
                response_size_original={'path': 'assets/evaluation/originals/fig03_response_size.png',
                                        'sha256': sha(project / 'assets/evaluation/originals/fig03_response_size.png')},
                centre_definition='Mean of non-overlapping eight-exchange window means, grouped within block/arm/operation; ddof=1 variance; both READ classes together.',
                centres=centres, absolute_response_ms=absolute, paired_added_response_ms=added,
                pooled_clrt_medians_ms=clrt_medians,
                maximum_combined_median_offset_us=1000 * max(abs(value - int(d)) for d, arms in clrt_medians.items() for value in arms['combined'].values()),
                cadence_exchanges_per_s=cadence, payload_bytes=payload, original_figures=figure_hashes,
                retained_frame_cost_scope='Arithmetic verified from frozen numerators; full hardware-PCAP re-extraction was not performed in this lane.',
                failures=failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    parser.add_argument('--output', type=Path, default=Path(__file__).with_name('c72_timing_cost.json'))
    args = parser.parse_args()
    result = reproduce(args.project)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({k: result[k] for k in ('status', 'inputs', 'retained_frame_cost_scope', 'failures')}, indent=2))
    raise SystemExit(result['status'] != 'PASS')


if __name__ == '__main__':
    main()
