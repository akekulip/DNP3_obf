#!/usr/bin/env python3
"""Deterministic falsifiers F1-F3 of the b13 two-relay evaluation (docs/B13_PLAN.md, adapted from
results/analysis/two_device_design/DESIGN.json), from the pooled eval rows and the trials' own captures.

  $RESEARCH_PYTHON scripts/analysis/b13_eval_verdicts.py ROWS.csv TRIAL_DIR [TRIAL_DIR ...] --output OUT.json

- F1 (size only, Philip's claim scope): on size_only and combined, every READ is 293 (mixed) / 294 (integrity) on
  both relays. The link-frame split is not part of F1 (reported by split_answers.py).
- F2 (expected to fail): IP DF and TCP TSval rate of the relay's segments, per relay and arm, from each trial's in.pcap.
- F3: per relay, class, D and timed arm, the CLRT median and its distance from D, against the off arm's spread of the
  two relays' medians at the same class and D (c72's rule, scripts/analysis/eval_tables.py timing_verdict, applied
  across relays). Late fractions (CLRT above D + 1, + 2 and + 5 ms) are reported; no threshold was stated before the
  run, so they are not judged.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'checks'))
import wire_check as wc  # noqa: E402

TARGET = {'mixed': 293, 'integrity': 294}
TIMED = ('timing_only', 'combined')


def tsopt(frame, ihl):
    """TSval of a TCP segment's timestamp option, or None."""
    tcp = 14 + ihl
    opts, i = frame[tcp + 20:tcp + (frame[tcp + 12] >> 4) * 4], 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if kind == 8 and i + 10 <= len(opts):
            return int.from_bytes(opts[i + 2:i + 6], 'big')
        i += max(2, opts[i + 1] if i + 1 < len(opts) else 2)
    return None


def f2(trials, port=20000):
    out = {}
    for trial in trials:
        arm = Path(trial).parent.name
        segs = [s for s in wc.parse(Path(trial) / 'in.pcap')[0] if s['sport'] == port]
        if not segs:
            continue
        relay = segs[0]['src']
        df = {bool(s['frame'][20] & 0x40) for s in segs}
        ts = [(s['timestamp_ns'], tsopt(s['frame'], (s['frame'][14] & 0x0f) * 4)) for s in segs]
        ts = [(t, v) for t, v in ts if v is not None]
        rate = ((ts[-1][1] - ts[0][1]) % 2 ** 32) / ((ts[-1][0] - ts[0][0]) / 1e9) if len(ts) > 1 and ts[-1][0] > ts[0][0] else None
        cell = out.setdefault('%s/%s' % (relay, arm), dict(df=set(), tsval_per_s=[]))
        cell['df'] |= df
        if rate:
            cell['tsval_per_s'].append(rate)
    return {k: dict(df=sorted(v['df']), tsval_per_s_median=statistics.median(v['tsval_per_s']) if v['tsval_per_s'] else None,
                    trials=len(v['tsval_per_s'])) for k, v in sorted(out.items())}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('rows', type=Path)
    ap.add_argument('trials', nargs='+', type=Path)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args(argv)
    rows = list(csv.DictReader(a.rows.open()))
    devices = sorted({r['device'] for r in rows})
    sizes = {}
    for r in rows:
        if r['arm'] in ('size_only', 'combined') and r['operation'] == 'READ':
            sizes.setdefault((r['device'], r['arm'], r['read_class']), set()).add(int(r['resp_len']))
    f1_bad = {'%s/%s/%s' % k: sorted(v) for k, v in sizes.items() if v != {TARGET[k[2]]}}
    clean = [r for r in rows if r['operation'] == 'READ' and r['piggyback'] in ('0', 'False', '')]
    med = {}
    for r in clean:
        med.setdefault((r['device'], r['read_class'], int(r['d_ms']), r['arm']), []).append(float(r['clrt_ms']))
    f3 = []
    for (dev, cls, d, arm), v in sorted(med.items()):
        if arm not in TIMED:
            continue
        offs = [statistics.median(med[(x, cls, d, 'off')]) for x in devices if (x, cls, d, 'off') in med]
        off_spread = max(offs) - min(offs) if len(offs) == 2 else None
        timed = [statistics.median(med[(x, cls, d, arm)]) for x in devices if (x, cls, d, arm) in med]
        arm_spread = max(timed) - min(timed) if len(timed) == 2 else None
        m = statistics.median(v)
        f3.append(dict(device=dev, read_class=cls, d_ms=d, arm=arm, n=len(v), median_ms=m, minus_d_ms=m - d,
                       off_spread_ms=off_spread, relay_spread_ms=arm_spread,
                       falsified=None if off_spread is None else (abs(m - d) > off_spread or arm_spread > off_spread),
                       late={'>D+%d' % t: sum(x > d + t for x in v) / len(v) for t in (1, 2, 5)}))
    report = dict(schema='b13-eval-verdicts-v1', rows=str(a.rows), rows_sha256=hashlib.sha256(a.rows.read_bytes()).hexdigest(),
                  tool_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), devices=devices,
                  F1=dict(falsified=bool(f1_bad), violations=f1_bad, cells=len(sizes)),
                  F2=f2(a.trials), F3=dict(falsified=any(c['falsified'] for c in f3), cells=f3))
    a.output.write_text(json.dumps(report, indent=1) + '\n')
    print('F1 falsified: %s (%d cells)' % (report['F1']['falsified'], len(sizes)))
    for k, v in report['F2'].items():
        print('F2 %-28s DF %s TSval/s %s' % (k, v['df'], v['tsval_per_s_median'] and round(v['tsval_per_s_median'], 1)))
    print('F3 falsified: %s' % report['F3']['falsified'])
    for c in f3:
        print('F3 %-38s %-9s D%-2d %-11s med %.3f (%+.3f) off-spread %s relay-spread %s %s late>D+2 %.3f' % (
            c['device'][-21:], c['read_class'], c['d_ms'], c['arm'], c['median_ms'], c['minus_d_ms'],
            c['off_spread_ms'] and round(c['off_spread_ms'], 3), c['relay_spread_ms'] and round(c['relay_spread_ms'], 3),
            'FALSIFIED' if c['falsified'] else 'ok', c['late']['>D+2']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
