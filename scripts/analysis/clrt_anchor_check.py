#!/usr/bin/env python3
"""Where does the timing arms' CLRT spread come from? Two falsifiable checks on a campaign's captures (read-only).

  $RESEARCH_PYTHON scripts/analysis/clrt_anchor_check.py CAMPAIGN_ID [CAMPAIGN_ID ...]

CLRT is the on-path view, the request's first ACK to the complete response (scripts/checks/relay_check.py:584-587).
1. Anchor: if the release were timed from the request, CLRT would track the relay's ACK delay (corr near -1) and the
   request-to-response time would be tight. Prints per relay, timed or not, and D: the ACK delay, request-to-response
   minus D, CLRT minus D (median / SD, us) and corr(CLRT, ACK delay).
2. Shape: a release quantized by a periodic tick spreads CLRT - D uniformly (excess kurtosis -1.2, 0.50 of values
   within 0.866 SD); a normal spread gives 0 and 0.61. Prints both, and a 500 us histogram, per relay over the READs of
   the timing_only and combined arms.
Piggybacked exchanges are excluded.
"""
import json
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[2]


def exchanges(campaign):
    """(relay, timed, D us, arm, exchange) for every non-piggybacked exchange with a CLRT."""
    for cfg_path in sorted((ROOT / 'results/hardware/campaigns' / campaign / 'configs').glob('*.json')):
        cfg = json.loads(cfg_path.read_text())
        d_us = cfg['timing_params_ns']['gap'] / 1e3
        arms = {a['name']: a for a in cfg['arms']}
        relay = (cfg.get('device') or {}).get('file', 'devices/schweitzer_0030a7024ca2.json')
        relay = 'SEL-787' if '0030a7232fea' in relay else 'SEL-751'
        root = ROOT / 'results/hardware/blocks' / ('%s_%s' % (campaign, cfg_path.stem))
        for wire in sorted(root.glob('*/*/*_t*/relay_wire.json')):
            arm = wire.parent.parent.name
            for e in json.loads(wire.read_text())['exchanges']:
                if not e.get('piggyback') and e.get('complete_clrt_us') is not None:
                    yield relay, bool(arms.get(arm, {}).get('T')), d_us, arm, e


def anchor(campaign):
    groups = {}
    for relay, timed, d_us, _arm, e in exchanges(campaign):
        req, resp = e['request']['first_timestamp_ns'], e['response']['complete_timestamp_ns']
        groups.setdefault((relay, timed, d_us), []).append(
            ((e['ack_timestamp_ns'] - req) / 1e3, (resp - req) / 1e3 - d_us, e['complete_clrt_us'] - d_us))
    print('%s  anchor: relay timed D n | ACK delay med/sd | req->resp - D med/sd | CLRT - D med/sd | corr(CLRT, ACK delay)'
          % campaign)
    for (relay, timed, d_us), rows in sorted(groups.items()):
        a = np.array(rows)
        if len(a) < 30:
            continue
        print('  %-8s %-5s %6.0f %4d | %6.0f / %-6.0f | %6.0f / %-6.0f | %6.0f / %-6.0f | %+.3f' % (
            relay, timed, d_us, len(a), np.median(a[:, 0]), a[:, 0].std(), np.median(a[:, 1]), a[:, 1].std(),
            np.median(a[:, 2]), a[:, 2].std(), np.corrcoef(a[:, 2], a[:, 0])[0, 1]))


def shape(campaign):
    spread = {}
    for relay, timed, d_us, arm, e in exchanges(campaign):
        if timed and arm in ('timing_only', 'combined') and e.get('operation') == 'READ':
            spread.setdefault(relay, []).append(e['complete_clrt_us'] - d_us)
    for relay, values in sorted(spread.items()):
        x = np.array(values)
        z = (x - x.mean()) / x.std()
        print('%s  shape: %-8s n %3d sd %4.0f min %6.0f max %6.0f excess kurtosis %+.2f within 0.866 SD %.2f' % (
            campaign, relay, len(x), x.std(), x.min(), x.max(), (z ** 4).mean() - 3,
            (np.abs(x - x.mean()) < 0.866 * x.std()).mean()))
        print('    500 us bins from -2500:', np.histogram(x, bins=np.arange(-2500, 2751, 500))[0].tolist())


if __name__ == '__main__':
    for name in sys.argv[1:]:
        anchor(name)
        shape(name)
