#!/usr/bin/env python3
"""Canonical-framing target sweep (results/devices/README.md; Philip's decision 1: hide framing too).

  python3 scripts/devices/canonical_sweep.py devices/schweitzer_0030a7024ca2.json devices/schweitzer_0030a7232fea.json \
      --output results/devices/canonical_target_sweep_<date>.json

For each READ class and every common target from the larger native + 1 to 420, lin/padding_planner.py's canonical
placement (it re-frames the whole fragment) is run on each device's native response. A target valid on both devices
is recorded with each device's layout, from the planner's inventory of the output bytes: user octets per link frame
(link LEN - 5) and object headers [group, variation, qualifier, start, stop]; `identical` when the layouts match.
The canonical serializer fills frames to the maximum; a target it refuses is a property of that rule, not of DNP3.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'lin')]
import padding_planner as planner  # noqa: E402

LAST_TARGET = 420
PADDING_OCTET = 0x00


def layout(wire):
    inv = planner.inventory(wire)
    return dict(frames=[f['user_octets'] for f in inv['frames']],
                objects=[[o['group'], o['variation'], '0x%02x' % o['qualifier'], o['first_index'], o['last_index']]
                         for o in inv['objects']])


def sweep(devices):
    """{class: [record]} over the common targets valid on every device."""
    out = {}
    for cls in ('integrity', 'mixed'):
        natives = {d['identity']['ip']: bytes.fromhex(d['identity']['natives'][cls]['native_hex']) for d in devices}
        records = []
        for target in range(max(map(len, natives.values())) + 1, LAST_TARGET + 1):
            plans = {ip: planner.plan_padding(native, target, placement='canonical', padding_octet=PADDING_OCTET)
                     for ip, native in natives.items()}
            if any(p['status'] != 'valid' for p in plans.values()):
                continue
            layouts = {ip: layout(bytes.fromhex(p['output_hex'])) for ip, p in plans.items()}
            records.append(dict(target=target, identical=len({json.dumps(v) for v in layouts.values()}) == 1,
                                layouts=layouts))
        out[cls] = records
    return out


def main(argv=None):
    argv = sys.argv if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('devices', nargs='+', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv[1:])
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    result = dict(command=' '.join(argv), script_sha256=sha(__file__), planner_sha256=sha(planner.__file__),
                  inputs={str(p): sha(p) for p in args.devices},
                  classes=sweep([json.loads(p.read_text()) for p in args.devices]))
    args.output.write_text(json.dumps(result, indent=1) + '\n')
    for cls, records in result['classes'].items():
        split = sum(len({json.dumps(l['frames']) for l in r['layouts'].values()}) == 1 for r in records)
        print('%-9s valid on all %d, identical frame split %d, identical frames and objects %d'
              % (cls, len(records), split, sum(r['identical'] for r in records)))


if __name__ == '__main__':
    main()
