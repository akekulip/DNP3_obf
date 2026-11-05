#!/usr/bin/env python3
"""Late fractions of candidate ACK-release rules, per relay, from untimed captures already on disk (read-only).

  $RESEARCH_PYTHON scripts/analysis/ack_delay_design_estimate.py [--json OUT]

Inputs (untimed, so each exchange shows the relay's own timing as seen at Vision's NIC):
  - native collection results/hardware/native/clrt_two_relays_20261104_01/rows/rows_<relay>.csv
    (ack_ms = request to the relay's bare ACK, rt_ms = request to response, clrt_ms = ACK to response; seq = index in
    the block's connection);
  - campaign b13_two_relay_read_20261105_02: arms with T = 0 (off; size_only reported separately), relay_wire.json
    exchanges (request.first_timestamp_ns, ack_timestamp_ns, response.complete_timestamp_ns), non-piggybacked;
  - the same campaign's timed arms (T = 1), for the measured request-to-ACK delay under the current rule.

Candidate rules (A = fixed ACK delay after the request, D = response gap after the ACK release):
  R  ACK released at request + A, independent of the response; response at ACK release + D.
     Late ACK: the relay's ACK arrives after A (ack > A). Late response: rt > A + D.
  F  Current response-ready ACK with a floor: ACK at max(request + A, response ready); response at ACK + D.
     Late: rt > A (the ACK then leaves at response readiness, as today).
  N  Relay's ACK forwarded unheld; response at relay ACK + D. Late: clrt > D.
The thresholds ignore the switch's own processing between Vision and T (microseconds; not measured here).

For a rule whose on-time exchanges all show the same (request-to-ACK, CLRT) value, and whose release noise does not
depend on the relay, the total-variation distance between the relays' single-exchange observations is at most
max(late_751, late_787), so one exchange gives balanced accuracy at most (1 + max late) / 2.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / 'results/hardware/native/clrt_two_relays_20261104_01/rows'
CAMPAIGN = 'b13_two_relay_read_20261105_02'
RELAYS = ('SEL-751', 'SEL-787')
A_GRID_MS = (3, 4, 5, 6, 8, 10, 12, 15, 20, 25, 30)
D_GRID_MS = (5, 10, 15, 20)
QUANTILES = (0.5, 0.75, 0.9, 0.95, 0.99, 0.999)
INPUTS = []


def sha(path):
    INPUTS.append((str(path.relative_to(ROOT)), hashlib.sha256(path.read_bytes()).hexdigest()))


def native():
    """{relay: list of dicts(ack, rt, clrt, first)} from the native collection, ms."""
    out = {}
    for relay in RELAYS:
        path = NATIVE / ('rows_%s.csv' % relay)
        sha(path)
        rows = []
        with path.open() as f:
            for r in csv.DictReader(f):
                if r['piggyback'] != '0':
                    continue
                rows.append(dict(ack=float(r['ack_ms']), rt=float(r['rt_ms']), clrt=float(r['clrt_ms']),
                                 first=int(r['seq']) == 0))
        out[relay] = rows
    return out


def campaign(timed):
    """{(relay, arm, D ms): list of dicts(ack, rt, clrt, first)} for arms with T == timed, ms."""
    out = {}
    for cfg_path in sorted((ROOT / 'results/hardware/campaigns' / CAMPAIGN / 'configs').glob('*.json')):
        sha(cfg_path)
        cfg = json.loads(cfg_path.read_text())
        d_ms = cfg['timing_params_ns']['gap'] / 1e6
        relay = 'SEL-787' if '0030a7232fea' in (cfg.get('device') or {}).get('file', '') else 'SEL-751'
        arms = {a['name']: a for a in cfg['arms']}
        root = ROOT / 'results/hardware/blocks' / ('%s_%s' % (CAMPAIGN, cfg_path.stem))
        for wire in sorted(root.glob('physical_relay/*/*_t*/relay_wire.json')):
            arm = wire.parent.parent.name
            if bool(arms[arm]['T']) != timed:
                continue
            sha(wire)
            rows = out.setdefault((relay, arm, d_ms), [])
            for i, e in enumerate(json.loads(wire.read_text())['exchanges']):
                if e.get('piggyback') or e.get('complete_clrt_us') is None or e.get('ack_timestamp_ns') is None:
                    continue
                req = e['request']['first_timestamp_ns']
                rows.append(dict(ack=(e['ack_timestamp_ns'] - req) / 1e6,
                                 rt=(e['response']['complete_timestamp_ns'] - req) / 1e6,
                                 clrt=e['complete_clrt_us'] / 1e3, first=i == 0))
    return out


def quantiles(x):
    x = np.asarray(x)
    return {('p%g' % (100 * q)): round(float(np.quantile(x, q)), 3) for q in QUANTILES} | {
        'max': round(float(x.max()), 3), 'n': int(len(x))}


def late(rows):
    """Late fractions of rules R, F, N on one population."""
    ack = np.array([r['ack'] for r in rows])
    rt = np.array([r['rt'] for r in rows])
    clrt = np.array([r['clrt'] for r in rows])
    out = {'n': int(len(rows)),
           'R_ack_late': {a: float((ack > a).mean()) for a in A_GRID_MS},
           'R_any_late': {'A%g_D%g' % (a, d): float(((ack > a) | (rt > a + d)).mean())
                          for a in A_GRID_MS for d in D_GRID_MS},
           'F_late': {a: float((rt > a).mean()) for a in A_GRID_MS},
           'N_late': {d: float((clrt > d).mean()) for d in D_GRID_MS}}
    return out


def tv(x, y, width=0.5, top=200.0):
    """Total-variation distance of two samples binned at `width` ms (values above `top` share one bin)."""
    bins = np.append(np.arange(0, top + width, width), np.inf)
    p = np.histogram(np.clip(x, 0, None), bins)[0] / len(x)
    q = np.histogram(np.clip(y, 0, None), bins)[0] / len(y)
    return round(float(np.abs(p - q).sum() / 2), 3)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--json', help='write the full result here')
    a = ap.parse_args(argv)
    nat = native()
    off = campaign(timed=False)
    on = campaign(timed=True)
    result = {'command': 'scripts/analysis/ack_delay_design_estimate.py', 'inputs': INPUTS,
              'native': {}, 'campaign_untimed': {}, 'campaign_timed_ack': {}, 'tv_native': {}}

    print('== native collection (ms): quantiles of request->ACK, request->response, CLRT; first exchange of '
          'each connection separately')
    for relay, rows in nat.items():
        rest = [r for r in rows if not r['first']]
        first = [r for r in rows if r['first']]
        entry = {k: quantiles([r[k] for r in rows]) for k in ('ack', 'rt', 'clrt')}
        entry['first_exchange'] = {k: quantiles([r[k] for r in first]) for k in ('ack', 'rt')}
        entry['late_all'], entry['late_not_first'], entry['late_first'] = late(rows), late(rest), late(first)
        result['native'][relay] = entry
        for k in ('ack', 'rt', 'clrt'):
            print('  %s %-4s %s' % (relay, k, entry[k]))
        print('  %s first-exchange ack %s rt %s' % (relay, entry['first_exchange']['ack'], entry['first_exchange']['rt']))

    print('\n== campaign %s untimed arms (ms)' % CAMPAIGN)
    for (relay, arm, d_ms), rows in sorted(off.items()):
        entry = {k: quantiles([r[k] for r in rows]) for k in ('ack', 'rt', 'clrt')}
        entry['late_all'] = late(rows)
        result['campaign_untimed']['%s/%s/D%g' % (relay, arm, d_ms)] = entry
        for k in ('ack', 'rt', 'clrt'):
            print('  %s %-9s %-4s %s' % (relay, arm, k, entry[k]))

    print('\n== campaign %s timed arms: request->ACK under the current response-ready rule (ms)' % CAMPAIGN)
    for (relay, arm, d_ms), rows in sorted(on.items()):
        entry = quantiles([r['ack'] for r in rows])
        result['campaign_timed_ack']['%s/%s/D%g' % (relay, arm, d_ms)] = entry
        print('  %s %-11s D %4.0f  ack %s' % (relay, arm, d_ms, entry))

    print('\n== late fractions, native collection (all exchanges | excluding first of connection)')
    for relay in RELAYS:
        la, ln = result['native'][relay]['late_all'], result['native'][relay]['late_not_first']
        print('  %s rule R, ACK late P(ack > A):' % relay)
        print('    ' + '  '.join('A%g %.4f|%.4f' % (x, la['R_ack_late'][x], ln['R_ack_late'][x]) for x in A_GRID_MS))
        print('  %s rule R, any late P(ack > A or rt > A + D):' % relay)
        for d in D_GRID_MS:
            print('    D%-3g' % d + '  '.join('A%g %.4f|%.4f' % (x, la['R_any_late']['A%g_D%g' % (x, d)],
                                                         ln['R_any_late']['A%g_D%g' % (x, d)]) for x in A_GRID_MS))
        print('  %s rule F, late P(rt > A):' % relay)
        print('    ' + '  '.join('A%g %.4f|%.4f' % (x, la['F_late'][x], ln['F_late'][x]) for x in A_GRID_MS))
        print('  %s rule N, late P(clrt > D):' % relay)
        print('    ' + '  '.join('D%g %.4f|%.4f' % (d, la['N_late'][d], ln['N_late'][d]) for d in D_GRID_MS))

    print('\n== binned (0.5 ms) total-variation distance between the relays, native; split-half floor = same relay, '
          'odd vs even connections')
    for k, label in (('ack', 'request->ACK (seen under rule N)'), ('rt', 'request->response (seen as request->ACK '
                                                                         'under the current rule)')):
        x = np.array([r[k] for r in nat['SEL-751']])
        y = np.array([r[k] for r in nat['SEL-787']])
        floors = []
        for relay in RELAYS:
            rows = nat[relay]
            idx = np.cumsum([r['first'] for r in rows])   # connection number, 1-based
            v = np.array([r[k] for r in rows])
            floors.append(tv(v[idx % 2 == 0], v[idx % 2 == 1]))
        result['tv_native'][k] = {'between_relays': tv(x, y), 'split_half_751': floors[0], 'split_half_787': floors[1]}
        print('  %-62s between relays %.3f   split-half 751 %.3f 787 %.3f' % (label, tv(x, y), *floors))

    if a.json:
        Path(a.json).write_text(json.dumps(result, indent=1, sort_keys=True, default=str))
        print('\nwrote', a.json)


if __name__ == '__main__':
    main()
