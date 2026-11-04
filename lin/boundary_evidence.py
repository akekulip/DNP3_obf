#!/usr/bin/env python3
"""Write the boundary-padding evidence (usage: boundary_evidence.py [OUT_DIR], default evidence/boundary_01).

For each relay READ native in two_read_templates_relay.json: Dr. Lin's procedure (planner.target_policy for the
target, planner.plan_padding with the switch prefix placement), then an independent decode of every image with
scripts/model/dnp3_std.py: one application fragment, the expected link frames, every native point kept in order,
and only declared synthetic points added. Exit 1 if any check fails.
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / 'lin'), str(ROOT / 'scripts/model')]
import dnp3_std as std
import padding_planner as planner


def decode(image):
    frames = planner.split_frames(image)
    fragments, events = std.reassemble(frames)
    if events or len(fragments) != 1:
        raise AssertionError('not one complete fragment: %s' % events)
    app = fragments[0][0]
    _, points = std.check_read_response(std.fragment_user(app))
    return [len(f) for f in frames], app, points


def check(native, result):
    native_frames, native_app, native_points = decode(native)
    frames, app, points = decode(bytes.fromhex(result['output_hex']))
    synthetic = {(i['group'], i['variation'], n) for i in result['insertions']
                 for n in range(i['first_index'], i['last_index'] + 1)}
    kept = [p for p in points if p[:3] not in synthetic]
    return dict(frames=frames, native_frames=native_frames, total=sum(frames),
                one_fragment=True, application_header_kept=app[:4] == native_app[:4],
                native_points_kept_in_order=kept == native_points,
                synthetic_points=len(points) - len(kept),
                only_declared_points_added=len(points) - len(kept) == len(synthetic),
                above_one_link_frame=sum(frames) > 292)


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'evidence/boundary_01'
    out.mkdir(parents=True, exist_ok=True)
    templates = json.loads((ROOT / 'tests/fixtures/vectors/two_read_templates_relay.json').read_text())
    report, ok = dict(planner_sha256=hashlib.sha256((ROOT / 'lin/padding_planner.py').read_bytes()).hexdigest(),
                      procedure=['inventory existing objects', 'target_policy: smallest switch-buildable image above '
                                 'one maximal link frame (292)', 'existing group types first (knapsack)',
                                 'catalogue types only if needed'], shapes={}), True
    for vname, variant in templates['variants'].items():
        for cname, item in variant['classes'].items():
            native = bytes.fromhex(item['native'])
            policy = planner.target_policy(native)
            result = planner.plan_padding(native, policy['supported_target'], placement='prefix')
            checks = check(native, result)
            ok &= result['status'] == 'valid' and all(v for k, v in checks.items() if isinstance(v, bool))
            key = '%s/%s' % (vname, cname)
            report['shapes'][key] = dict(native_total=len(native), target=policy['supported_target'],
                                         insertions=result['insertions'], switch=result['switch'], checks=checks)
            if vname == next(iter(templates['variants'])):
                (out / ('manifest_%s.json' % cname)).write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
                (out / ('policy_%s.json' % cname)).write_text(json.dumps(policy, indent=2, sort_keys=True) + '\n')
    report['status'] = 'PASS' if ok else 'FAIL'
    (out / 'decode_check.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    for key, shape in report['shapes'].items():
        print('%-28s %d -> %d frames %s %s' % (key, shape['native_total'], shape['target'], shape['checks']['frames'],
                                              'ok' if all(v for v in shape['checks'].values() if isinstance(v, bool)) else 'FAIL'))
    print(report['status'])
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
