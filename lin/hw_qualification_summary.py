#!/usr/bin/env python3
"""Summarize a SEL-751 qualification matrix per block and arm from the trials' own evidence (read-only).

usage: hw_qualification_summary.py REPO CAMPAIGN_ID [--compare REPO2 CAMPAIGN_ID2] --out OUT.json

REPO holds results/hardware/campaigns/<ID>/configs/*.json (arm padding/timing, the build's images and padding objects)
and results/hardware/blocks/<ID>_<block>/physical_relay/<arm>/*_t<k>/[c<n>/] (master.json, relay_wire.json,
standards_verdict.json; persistence and reconnect trials keep one c<n> directory per connection, and a reconnect
block's c2 is the native connection, as campaign_base.relay_verdict treats it). Per block and arm: trials and trial verdicts; per class the exchanges, master outcomes, wire
response lengths, the READ link-frame split, the padding object checked against the build's (dnp3_codec, pinned on
padded arms), TCP retransmitted segments, and CLRT (complete_clrt_us, piggybacked exchanges excluded) median and p95.
No precision criterion is applied to CLRT.
"""
import argparse
import json
from pathlib import Path
import sys

LANE = Path(__file__).resolve().parent.parent


def percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return None
    pos = (len(ordered) - 1) * p
    lo = int(pos)
    return round(ordered[lo] + (ordered[min(lo + 1, len(ordered) - 1)] - ordered[lo]) * (pos - lo), 1)


def summarize(repo, campaign):
    repo = Path(repo)
    sys.path[:0] = [str(repo / 'scripts/model'), str(repo / 'scripts/hardware/active_harness')]
    import dnp3_codec as codec
    import dnp3_std as std
    import read_policy_expect as rp
    out = {}
    for cfg_path in sorted((repo / 'results/hardware/campaigns' / campaign / 'configs').glob('*.json')):
        block = cfg_path.stem
        cfg = json.loads(cfg_path.read_text())
        schemas = None
        if cfg.get('device'):       # a block naming a device: its READ contracts, as the campaign's checker uses
            sys.path.insert(0, str(repo / 'scripts/devices'))
            import registry
            schemas = registry.read_schemas(registry.load(repo / cfg['device']['file']))
        build = cfg['builds']['current']
        arms = {a['name']: a for a in cfg['arms']}
        objects = build.get('read_padding_objects')
        root = repo / 'results/hardware/blocks' / ('%s_%s' % (campaign, block))
        rows = {}
        wires = sorted(root.glob('*/*/*_t*/relay_wire.json')) + sorted(root.glob('*/*/*_t*/c*/relay_wire.json'))
        counted = set()
        for wire_path in wires:
            conn_dir = wire_path.parent
            trial_dir = conn_dir if conn_dir.name.rsplit('_', 1)[-1].startswith('t') else conn_dir.parent
            arm_name = trial_dir.parent.name
            arm = arms.get(arm_name, {})
            padded = bool(arm.get('padding')) and not ('reconnect' in block and conn_dir.name == 'c2')
            row = rows.setdefault(arm_name, dict(padding=arm.get('padding'), timing=arm.get('T'), trials=0,
                                                 trials_ok=0, standards_ok=0, connections=0, classes={}))
            row['connections'] += 1
            if trial_dir not in counted:
                counted.add(trial_dir)
                row['trials'] += 1
                trial = json.loads((trial_dir / 'trial.json').read_text()) if (trial_dir / 'trial.json').exists() else {}
                row['trials_ok'] += bool(trial.get('ok'))
                verdicts = [trial_dir / 'standards_verdict.json'] + sorted(trial_dir.glob('c*/standards_verdict.json'))
                found = [json.loads(v.read_text()).get('ok') for v in verdicts if v.exists()]
                row['standards_ok'] += bool(found) and all(found)
            wire = json.loads(wire_path.read_text())
            records = json.loads((conn_dir / 'master.json').read_text()).get('records', [])
            for record, exchange in zip(records, wire.get('exchanges', [])):
                op = record['operation']
                cls = 'READ_' + record.get('workload', '?') if op == 'READ' else op
                cls = cls if padded or not arm.get('padding') else cls + '_native_connection'
                c = row['classes'].setdefault(cls, dict(n=0, ok=0, lengths={}, frames={}, padding_problems=0,
                                                        retx_segments=0, clrt=[]))
                c['n'] += 1
                c['ok'] += record.get('outcome') == 'OK'
                payload = bytes.fromhex(record.get('response_wire_hex') or '')
                c['lengths'][len(payload)] = c['lengths'].get(len(payload), 0) + 1
                response = exchange.get('response') or {}
                c['retx_segments'] += response.get('retransmitted_segments') or 0
                if not exchange.get('piggyback') and exchange.get('complete_clrt_us') is not None:
                    c['clrt'].append(exchange['complete_clrt_us'])
                if op == 'READ' and payload:
                    frames = rp.split_frames(payload)
                    key = '+'.join(str(len(f)) for f in frames)
                    c['frames'][key] = c['frames'].get(key, 0) + 1
                    fragments, _ = std.reassemble(frames)
                    app = fragments[0][0]
                    pinned = objects.get(record['workload']) if (objects and padded) else None
                    c['padding_problems'] += bool(codec.validate_response(
                        codec.parse_application_response(app), expect_seq=app[0] & 15, expect_function=1,
                        expect_read_workload=record['workload'], expect_padding=pinned, read_schemas=schemas))
        for row in rows.values():
            for c in row['classes'].values():
                values = c.pop('clrt')
                c.update(clrt_n=len(values), clrt_median_us=percentile(values, .5), clrt_p95_us=percentile(values, .95),
                         clrt_p5_us=percentile(values, .05))
        out[block] = dict(read_images=build.get('read_images'), padding_objects=objects, arms=rows,
                          device=(cfg.get('device') or {}).get('file'))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo')
    parser.add_argument('campaign')
    parser.add_argument('--compare', nargs=2, metavar=('REPO', 'CAMPAIGN'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    report = dict(schema='lin-hw-qualification-summary-v1', campaign=args.campaign,
                  blocks=summarize(args.repo, args.campaign))
    if args.compare:
        report['compare'] = dict(campaign=args.compare[1], blocks=summarize(*args.compare))
    args.out.write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    for block, b in report['blocks'].items():
        for arm, row in sorted(b['arms'].items()):
            reads = {k: (v['lengths'], v['frames'], v['padding_problems']) for k, v in row['classes'].items()
                     if k.startswith('READ')}
            print('%-28s %-12s trials %d ok %d std %d %s' % (block, arm, row['trials'], row['trials_ok'],
                                                            row['standards_ok'], reads))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
