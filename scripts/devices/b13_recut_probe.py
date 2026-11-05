#!/usr/bin/env python3
"""Ingress re-cut probe for b13's common integrity split (docs/B13_PLAN.md; Philip 4 Nov: assess ingress-assisted
preparation when x alone cannot fit).

  python3 scripts/devices/b13_recut_probe.py [--compile]

The ingress pass rebuilds frame 2 of the 147 + 147 image from the relay's native frame. Frame 1 (the padding head)
is assumed to be prepended as x prepends today's prefix frame. The cut of each relay's native frame is derived here
from the device file:
- the transport octet becomes FIN with the next sequence number;
- the 4-octet application header is dropped (frame 1 carries it);
- the native object bytes are cut at every native CRC (dropped) and every new 16-octet block boundary;
- a constant padding tail is inserted and every new block gets a new CRC.
model() applies exactly those cuts to the relay's real bytes and must reproduce the planner's frame 2 octet for
octet. With --compile, the generated standalone TNA program (both relays' layouts, chosen by the native link LEN) is
compiled by the local SDE 9.13.2 bf-p4c into results/builds/b13_probe_ig_recut/. It measures stages, hash units
and PHV; IP/TCP length and checksum updates are outside the probe.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / 'lin'), str(ROOT / 'scripts/model')]
import padding_planner as planner  # noqa: E402

std = planner.std
DEVICES = {'sel751': 'devices/schweitzer_0030a7024ca2.json', 'sel787': 'devices/schweitzer_0030a7232fea.json'}
FRAMES = (147, 147)


def layout(native):
    """(frame-2 header, pad tail octets, segments): segments in native wire order after the link header, each
    ('tp'|'app'|'crc'|'obj', native user start, length, output block or None)."""
    plan = planner.plan_padding(native, sum(FRAMES), placement='split', frames=FRAMES)
    f2 = planner.split_frames(bytes.fromhex(plan['output_hex']))[1]
    user2 = std.deframe(f2)[1]
    native_user = std.deframe(native)[1]
    objects = len(native_user) - 5
    pad = len(user2) - 1 - objects
    shift = 1 + pad - 5                                       # output user index = native user index + shift
    segments = [('tp', 0, 1, 0), ('app', 1, 4, None)]
    i = 5
    while i < len(native_user):
        end = min(16 * (i // 16 + 1), len(native_user))      # native block end
        k = i + shift
        end = min(end, 16 * (k // 16 + 1) - shift)            # next output block boundary
        segments.append(('obj', i, end - i, (i + shift) // 16))
        i = end
        if i % 16 == 0 or i == len(native_user):
            segments.append(('crc', i, 2, None))              # the native block's CRC follows it on the wire
    return dict(header=f2[:10], pad=user2[1:1 + pad], segments=segments, shift=shift, planner_frame2=f2)


def model(native, lay):
    """Frame 2 from the native bytes by the probe's cuts: tp', pad tail, object segments, new CRC per block."""
    user = std.deframe(native)[1]
    tp = 0x80 | (((user[0] & 63) + 1) & 63)
    out = bytes([tp]) + lay['pad'] + b''.join(user[s:s + n] for kind, s, n, _ in lay['segments'] if kind == 'obj')
    return lay['header'][:8] + std.crc(lay['header'][:8]).to_bytes(2, 'little') + b''.join(
        out[b:b + 16] + std.crc(out[b:b + 16]).to_bytes(2, 'little') for b in range(0, len(out), 16))


def program(layouts):
    hdr_types, fields, parse, actions, apply_ = set(), [], [], [], []
    for name, lay in layouts.items():
        fields.append('    pad_%s_h pad_%s;' % (name, name))
        hdr_types.add('header pad_%s_h { bit<%d> d; }' % (name, 8 * len(lay['pad'])))
        states, blocks = [], {}
        for j, (kind, start, n, block) in enumerate(lay['segments'][2:]):
            if kind == 'obj':
                hdr_types.add('header b%d_h { bit<%d> d; }' % (n, 8 * n))
                fields.append('    b%d_h %s_s%d;' % (n, name, j))
                states.append('pkt.extract(hdr.%s_s%d);' % (name, j))
                blocks.setdefault(block, []).append('hdr.%s_s%d.d' % (name, j))
            else:
                fields.append('    crc_h %s_c%d;' % (name, j))
                states.append('pkt.extract(hdr.%s_c%d);' % (name, j))
        parse.append('    state l_%s { pkt.extract(hdr.ntp); pkt.extract(hdr.napp); %s transition accept; }'
                     % (name, ' '.join(states)))
        for block, members in sorted(blocks.items()):
            inputs = (['hdr.ntp.d', 'hdr.pad_%s.d' % name] if block == 0 else []) + members
            fields.append('    crc_h %s_o%d;' % (name, block))
            actions.append('    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_%s_%d;\n'
                           '    action a_%s_%d() { hdr.%s_o%d.setValid(); hdr.%s_o%d.v = h_%s_%d.get({%s}); }\n'
                           '    table t_%s_%d { actions = { a_%s_%d; } size = 1; const default_action = a_%s_%d(); }'
                           % (name, block, name, block, name, block, name, block, name, block, ', '.join(inputs),
                              name, block, name, block, name, block))
            apply_.append((name, block))
    # emission order (struct order): frame-2 header, tp', then per layout its pad tail and blocks with new CRCs
    order = []
    for name, lay in layouts.items():
        order.append('pad_%s' % name)
        by_block = {}
        for j, s in enumerate(lay['segments'][2:]):
            if s[0] == 'obj':
                by_block.setdefault(s[3], []).append('%s_s%d' % (name, j))
        for block in sorted(by_block):
            order += by_block[block] + ['%s_o%d' % (name, block)]
        order += ['%s_c%d' % (name, j) for j, s in enumerate(lay['segments'][2:]) if s[0] == 'crc']   # invalid
    declared = {line.split()[1].rstrip(';'): line for line in fields}
    struct = '\n'.join(declared[n] for n in order)
    pads = {name: int.from_bytes(lay['pad'], 'big') for name, lay in layouts.items()}
    branch = ' else '.join(
        'if (hdr.l_%s_tag.isValid()) { set_%s(); %s }' % (name, name,
                                                          ' '.join('t_%s_%d.apply();' % (n, b) for n, b in apply_ if n == name))
        for name in layouts)
    return '''#include <core.p4>
#include <tna.p4>
header blob_h { bit<128> d; }
header blob3_h { bit<24> d; }
header eth_h { bit<112> d; }
header ip_h { bit<160> d; }
header tcp_h { bit<256> d; }
header dl_h { bit<16> start; bit<8> len; bit<8> ctrl; bit<16> dst; bit<16> src; bit<16> crc; }
header tp_h { bit<8> d; }
header app_h { bit<32> d; }
header crc_h { bit<16> v; }
header tag_h { }
%s
struct h_t {
    eth_h eth; ip_h ip; tcp_h tcp;
    blob_h f0; blob_h f1; blob_h f2; blob_h f3; blob_h f4; blob_h f5; blob_h f6; blob_h f7; blob_h f8; blob3_h f9;
    dl_h dl; tp_h ntp; app_h napp;
    tag_h l_sel751_tag; tag_h l_sel787_tag;
%s
}
struct meta_t { }
parser IgP(packet_in pkt, out h_t hdr, out meta_t m, out ingress_intrinsic_metadata_t ig_intr_md) {
    state start { pkt.extract(ig_intr_md); pkt.advance(PORT_METADATA_SIZE); transition net; }
    state net { pkt.extract(hdr.eth); pkt.extract(hdr.ip); pkt.extract(hdr.tcp); transition frame1; }
    state frame1 { pkt.extract(hdr.f0); pkt.extract(hdr.f1); pkt.extract(hdr.f2); pkt.extract(hdr.f3);
                   pkt.extract(hdr.f4); pkt.extract(hdr.f5); pkt.extract(hdr.f6); pkt.extract(hdr.f7);
                   pkt.extract(hdr.f8); pkt.extract(hdr.f9); transition native; }
    state native { pkt.extract(hdr.dl); transition select(hdr.dl.len) { 8w0x73: t751; 8w0x77: t787; default: accept; } }
    state t751 { hdr.l_sel751_tag.setValid(); transition l_sel751; }
    state t787 { hdr.l_sel787_tag.setValid(); transition l_sel787; }
%s
}
control Ig(inout h_t hdr, inout meta_t m, in ingress_intrinsic_metadata_t ig_intr_md,
           in ingress_intrinsic_metadata_from_parser_t prsr, inout ingress_intrinsic_metadata_for_deparser_t dprsr,
           inout ingress_intrinsic_metadata_for_tm_t tm) {
    CRCPolynomial<bit<16>>(16w0x3D65, true, false, false, 16w0, 16w0xFFFF) poly;
    action set_sel751() { hdr.napp.setInvalid();
        hdr.dl.len = 8w0x7e; hdr.dl.crc = 16w0x%s; hdr.pad_sel751.setValid(); hdr.pad_sel751.d = %d; %s }
    action set_sel787() { hdr.napp.setInvalid();
        hdr.dl.len = 8w0x7e; hdr.dl.crc = 16w0x%s; hdr.pad_sel787.setValid(); hdr.pad_sel787.d = %d; %s }
%s
    action set_tp(bit<8> v) { hdr.ntp.d = v; }
    table tp_t { key = { hdr.ntp.d: exact; } actions = { set_tp; NoAction; } size = 64;
        const entries = { %s } default_action = NoAction(); }
    apply { tm.ucast_egress_port = 9w1; tp_t.apply(); %s }
}
control IgD(packet_out pkt, inout h_t hdr, in meta_t m, in ingress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
parser EgP(packet_in pkt, out h_t hdr, out meta_t m, out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); transition accept; }
}
control Eg(inout h_t hdr, inout meta_t m, in egress_intrinsic_metadata_t eg,
           in egress_intrinsic_metadata_from_parser_t prsr, inout egress_intrinsic_metadata_for_deparser_t dprsr,
           inout egress_intrinsic_metadata_for_output_port_t oport) { apply { } }
control EgD(packet_out pkt, inout h_t hdr, in meta_t m, in egress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
Pipeline(IgP(), Ig(), IgD(), EgP(), Eg(), EgD()) pipe;
Switch(pipe) main;
''' % ('\n'.join(sorted(hdr_types)), struct, '\n'.join(parse),
       layouts['sel751']['header'][8:10][::-1].hex(), pads['sel751'],
       ' '.join('hdr.sel751_c%d.setInvalid();' % j for j, s in enumerate(layouts['sel751']['segments'][2:]) if s[0] == 'crc'),
       layouts['sel787']['header'][8:10][::-1].hex(), pads['sel787'],
       ' '.join('hdr.sel787_c%d.setInvalid();' % j for j, s in enumerate(layouts['sel787']['segments'][2:]) if s[0] == 'crc'),
       '\n'.join(actions), ' '.join('8w0x%02x: set_tp(8w0x%02x);' % (0xc0 | q, 0x80 | ((q + 1) & 63)) for q in range(64)),
       branch)


def main(argv):
    layouts, checks = {}, {}
    for name, rel in DEVICES.items():
        device = json.loads((ROOT / rel).read_text())
        native = bytes.fromhex(device['identity']['natives']['integrity']['native_hex'])
        lay = layouts[name] = layout(native)
        checks[name] = model(native, lay) == lay['planner_frame2']
        print('%s: shift %d, pad tail %d, %d object segments, model == planner frame 2: %s'
              % (name, lay['shift'], len(lay['pad']), sum(s[0] == 'obj' for s in lay['segments']), checks[name]))
    if not all(checks.values()):
        raise SystemExit('the cuts do not reproduce the planner frame 2; nothing compiled')
    if '--compile' not in argv:
        return
    root = ROOT / 'results/builds/b13_probe_ig_recut'
    (root / 'source').mkdir(parents=True, exist_ok=False)
    source = root / 'source/b13_probe_ig_recut.p4'
    source.write_text(program(layouts))
    compiler = '/home/philip/bf-sde-9.13.2/install/bin/bf-p4c'
    command = [compiler, '--target', 'tofino', '--arch', 'tna', '-g', '-o', str(root / 'out'), str(source)]
    start = time.monotonic()
    done = subprocess.run(command, capture_output=True, text=True, timeout=3600)
    (root / 'compile.log').write_text(done.stdout + done.stderr)
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    (root / 'manifest.json').write_text(json.dumps(dict(
        command=command, exit_code=done.returncode, elapsed_seconds=round(time.monotonic() - start, 3),
        compiler_sha256=sha(compiler), source_sha256=sha(source), generator_sha256=sha(__file__),
        devices={rel: sha(ROOT / rel) for rel in DEVICES.values()}, model_matches_planner=checks), indent=1) + '\n')
    print('compile exit %d; log %s' % (done.returncode, root / 'compile.log'))


if __name__ == '__main__':
    main(sys.argv[1:])
