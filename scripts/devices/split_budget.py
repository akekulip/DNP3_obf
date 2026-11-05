#!/usr/bin/env python3
"""Parser-byte budget and CRC dependencies of a common integrity frame split, per relay (b13 plan, Philip 4 Nov).

  python3 scripts/devices/split_budget.py devices/schweitzer_0030a7024ca2.json devices/schweitzer_0030a7232fea.json \
      --output results/devices/split_budget_<date>.json

For each relay and split, the planner's image (lin/padding_planner.py, placement='split' or 'prefix') is mapped
byte by byte to its source: a constant (padding object, function code), a per-response session byte (transport
octet, application control, IIN; all in native block 0), or native object byte j at its offset in the relay's DNP3
frame. Each output CRC block is then:
- constant: precomputable from the device file;
- session: needs only native block 0;
- verbatim: an unchanged native block on an aligned boundary, part of a contiguous native suffix that stays
  unparsed, so its CRC is reused;
- native: native bytes at a shifted position, so x must parse them and compute a new CRC.
x's parse depth = egress intrinsic 27 B + TEV 16 B + network 66 B (51 B with the split_x compact carrier) + the
DNP3 octets through the CRC of the deepest native block a non-verbatim block needs (lin/split_x_notes.md:17, 45, 85-89). The limit is 160 B (compile
logs, e.g. results/builds/lin_split_x_00/compile.log:103).
Every 2-frame split of the target is also enumerated; deeper analysis is in results/devices/README.md.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'lin'), str(ROOT / 'scripts/model')]
import padding_planner as planner  # noqa: E402

EGRESS_INTRINSIC, TEV, NETWORK, NETWORK_COMPACT, LIMIT = 27, 16, 66, 51, 160


def dnp3_offset(user_index):
    """Octet offset in a single DNP3 link frame of user octet i: 10-octet header, then 16-octet blocks + 2-octet CRC."""
    return 10 + user_index + 2 * (user_index // 16)


def through_crc(user_index, native_user):
    """DNP3 octets a parser must consume to replace the block holding native user octet i: through that block's CRC
    (its old CRC must not be emitted)."""
    last = min(16 * (user_index // 16) + 15, native_user - 1)
    return dnp3_offset(last) + 3


def provenance(native, plan):
    """Per output frame, per user octet: ('tp'|'session'|'const'|'native', native user index or None)."""
    decoded = planner._decode(native)
    objects = len(decoded['app']) - 4
    padding = plan['output_application_octets'] - 4 - objects
    out, app_index = [], 0
    prefix = plan['construction'] == 'prefix-switch'
    for f, frame in enumerate(planner.split_frames(bytes.fromhex(plan['output_hex']))):
        user = planner.std.deframe(frame)[1]
        sources = [('tp', 0)]                                   # transport octet: native tp, sequence rebased
        for _ in range(len(user) - 1):
            a = app_index
            app_index += 1
            if prefix and f == 0 and a >= 4:
                sources.append(('const', None))                 # prefix frame: padding octets
            elif a < 4:
                sources.append(('session', 1 + a))              # application header: native user 1..4
            elif a < 4 + padding:
                sources.append(('const', None))
            else:
                sources.append(('native', 5 + (a - 4 - padding)))   # native object octet at native user index
        out.append(sources)
    return out


def blocks(frames, native_user):
    """Each output CRC block's kind and the deepest native DNP3 octet it needs (None if none)."""
    rows = []
    for f, sources in enumerate(frames):
        for start in range(0, len(sources), 16):
            part = sources[start:start + 16]
            natives = [i for kind, i in part if kind == 'native']
            kinds = {kind for kind, _ in part}
            verbatim = (kinds == {'native'} and natives[0] % 16 == 0 and start % 16 == 0 and
                        natives == list(range(natives[0], natives[0] + len(part))) and
                        (len(part) == 16 or natives[-1] == native_user - 1))
            if kinds <= {'const'}:
                kind, deepest = 'constant', None
            elif verbatim:
                kind, deepest = 'verbatim', None
            elif 'native' not in kinds:
                kind, deepest = 'session', max(i for k, i in part if i is not None)
            else:
                kind, deepest = 'native', max(natives)
            rows.append(dict(frame=f, block=start // 16, user=[start, start + len(part)], kind=kind,
                             deepest_native_user=deepest))
    # a verbatim block needs no parsing only inside the contiguous native suffix that ends the packet
    tail = True
    for row in reversed(rows):
        tail = tail and row['kind'] == 'verbatim'
        if row['kind'] == 'verbatim' and not tail:
            row['kind'] = 'native'                                    # aligned, but a parsed byte follows it
    return rows


def budget(native, plan):
    native_user = len(planner._decode(native)['app']) + 1
    rows = blocks(provenance(native, plan), native_user)
    needed = [r['deepest_native_user'] for r in rows if r['kind'] in ('native', 'session')]
    dnp3 = through_crc(max(needed), native_user) if needed else 0
    return dict(frames=[len(f) for f in planner.split_frames(bytes.fromhex(plan['output_hex']))],
                native_octets=len(native), native_user_octets=native_user, dnp3_octets_to_parse=dnp3,
                parse_depth=EGRESS_INTRINSIC + TEV + NETWORK + dnp3,
                parse_depth_compact=EGRESS_INTRINSIC + TEV + NETWORK_COMPACT + dnp3,
                counts={k: sum(r['kind'] == k for r in rows) for k in ('constant', 'session', 'verbatim', 'native')},
                blocks=rows)


def two_frame_splits(target):
    sizes = sorted({planner.std.frame_length(u) for u in range(2, 251)})
    return [(a, target - a) for a in sizes if target - a in sizes]


def survey(devices, target=294):
    """Every 2-frame common split: per relay, valid or not and its parse depth; the minimum worst-case depth."""
    rows = []
    for split in two_frame_splits(target):
        entry = dict(frames=list(split), relays={})
        for d in devices:
            native = bytes.fromhex(d['identity']['natives']['integrity']['native_hex'])
            plan = planner.plan_padding(native, target, placement='split', frames=split)
            entry['relays'][d['identity']['ip']] = (dict(status='valid', **{k: v for k, v in budget(native, plan).items()
                                                                            if k != 'blocks'})
                                                    if plan['status'] == 'valid' else dict(status=plan['status']))
        if all(r['status'] == 'valid' for r in entry['relays'].values()):
            entry['worst_parse_depth_compact'] = max(r['parse_depth_compact'] for r in entry['relays'].values())
        rows.append(entry)
    valid = [r for r in rows if 'worst_parse_depth_compact' in r]
    return dict(splits=rows, valid_splits=len(valid),
                best=min(valid, key=lambda r: r['worst_parse_depth_compact']) if valid else None)


def main(argv=None):
    argv = sys.argv if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('devices', nargs='+', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv[1:])
    devices = [json.loads(p.read_text()) for p in args.devices]
    result = dict(command=' '.join(argv),
                  sha256={str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in list(args.devices) + [Path(__file__), Path(planner.__file__)]},
                  model=dict(egress_intrinsic=EGRESS_INTRINSIC, tev=TEV, network=NETWORK,
                             network_compact=NETWORK_COMPACT, limit=LIMIT), relays={})
    for d in devices:
        native = bytes.fromhex(d['identity']['natives']['integrity']['native_hex'])
        result['relays'][d['identity']['ip']] = {
            'prefix_294': budget(native, planner.plan_padding(native, 294, placement='prefix')),
            'split_147_147': budget(native, planner.plan_padding(native, 294, placement='split', frames=(147, 147)))}
    result['two_frame_survey'] = survey(devices)
    args.output.write_text(json.dumps(result, indent=1) + '\n')
    for ip, plans in result['relays'].items():
        for name, b in plans.items():
            print('%-13s %-13s frames %-11s parse %3d B (compact %3d B) of %d; blocks %s'
                  % (ip, name, b['frames'], b['parse_depth'], b['parse_depth_compact'], LIMIT, b['counts']))
    best = result['two_frame_survey']['best']
    print('2-frame splits valid for every relay: %d; best worst-case compact depth %s at %s'
          % (result['two_frame_survey']['valid_splits'], best and best['worst_parse_depth_compact'],
             best and best['frames']))


if __name__ == '__main__':
    main()
