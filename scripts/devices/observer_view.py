#!/usr/bin/env python3
"""What a passive observer reads from each relay, side by side (docs/DEFENDED_TWO_RELAY_STEP2_PLAN.md, T0b).

  python3 scripts/devices/observer_view.py devices/schweitzer_0030a7024ca2.json devices/schweitzer_0030a7232fea.json \
      --output results/devices/observer_view_<date>.json

Per READ class, the native response and the padded image the switch sends today (the device file's prefix plan,
rebuilt with lin/padding_planner.py exactly as profile_devices builds it, and refused unless it equals the file's own
plan): wire octets, link-frame sizes and every object header, from the planner's inventory of the bytes. Then the
TCP/IP header fields from the device's tcp_profile. A feature `differs` when the devices disagree on it.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / 'lin')]
import padding_planner as planner  # noqa: E402
from profile_devices import PADDING_OCTET, TARGETS  # noqa: E402


def response(wire):
    inv = planner.inventory(wire)
    return dict(wire_octets=len(wire), frames=[f['wire_octets'] for f in inv['frames']],
                objects=[[o['group'], o['variation'], o['qualifier'], o['first_index'], o['last_index']]
                         for o in inv['objects']])


def features(device):
    out, ident = {}, device['identity']
    for cls, target in TARGETS.items():
        native = bytes.fromhex(ident['natives'][cls]['native_hex'])
        plan = planner.plan_padding(native, target, placement='prefix', padding_octet=PADDING_OCTET)
        if plan['status'] != 'valid' or plan['switch'] != device['images'][cls]['switch']:
            raise ValueError('%s %s: the rebuilt prefix image is not the device file\'s own plan' % (ident['ip'], cls))
        for form, wire in (('native', native), ('padded', bytes.fromhex(plan['output_hex']))):
            for key, value in response(wire).items():
                out['%s.%s.%s' % (cls, form, key)] = value
    tcp = ident['tcp_profile']
    syn_ack = tcp['syn_ack']
    out['tcp.syn_ack_options'] = [o[0] if o[0] == 'ts' else o for o in syn_ack['options']]   # TS values vary
    out['tcp.window'], out['tcp.ttl'] = syn_ack['window'], syn_ack['ttl']
    out['tcp.data_headers'] = sorted(tcp['data_headers'])
    out['tcp.df'] = 'set' if not tcp['df']['clear'] else 'clear' if not tcp['df']['set'] else 'mixed'
    out['tcp.tsval_at_syn_ack'] = next(o[1] for o in syn_ack['options'] if o[0] == 'ts')
    return out


def view(paths, argv=None):
    devices = [json.loads(Path(p).read_text()) for p in paths]
    per = {d['identity']['ip']: features(d) for d in devices}
    names = list(next(iter(per.values())))
    table = {}
    for name in names:
        values = {ip: f[name] for ip, f in per.items()}
        table[name] = dict(values=values, differs=len({json.dumps(v) for v in values.values()}) > 1)
    files = [Path(p).resolve() for p in paths] + [Path(__file__).resolve(), Path(planner.__file__).resolve()]
    return dict(schema='observer-view-v1', features=table,
                provenance=dict(command=' '.join(argv) if argv else None,
                                sha256={str(f.relative_to(ROOT)) if ROOT in f.parents else str(f):
                                        hashlib.sha256(f.read_bytes()).hexdigest() for f in files}))


def markdown(result):
    ips = list(next(iter(result['features'].values()))['values'])
    lines = ['| Feature | %s | Differs |' % ' | '.join(ips), '|---|%s---|' % ('---|' * len(ips))]
    for name, row in result['features'].items():
        lines.append('| %s | %s | %s |' % (name, ' | '.join('`%s`' % json.dumps(row['values'][ip]) for ip in ips),
                                           'yes' if row['differs'] else 'no'))
    return '\n'.join(lines) + '\n'


def main(argv=None):
    argv = sys.argv if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('devices', nargs=2, type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv[1:])
    result = view(args.devices, argv)
    args.output.write_text(json.dumps(result, indent=1) + '\n')
    args.output.with_suffix('.md').write_text(markdown(result))
    print(markdown(result))


if __name__ == '__main__':
    main()
