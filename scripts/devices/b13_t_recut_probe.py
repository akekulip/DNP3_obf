#!/usr/bin/env python3
"""Integration probe (A) for b13's common split: b12 with the ingress re-cut in T's own pass (docs/B13_PLAN.md).

  python3 scripts/devices/b13_t_recut_probe.py

A copy of p4/response_only_b12.p4 is patched and compiled by the local SDE 9.13.2 bf-p4c into
results/builds/b13_probe_t_recut/; the production sources are not edited. The patch:
- T's parser: a kind-11 response child (stage 0) whose IPv4 length is that of frame 1 (147 octets, prepended by x)
  plus a relay's native integrity frame (333 = SEL-751, 339 = SEL-787) is parsed through Ethernet, IPv4, TCP,
  frame 1 and the native frame, cut by scripts/devices/b13_recut_probe.layout. Every other packet keeps b12's
  opaque_ethernet path.
- t_Ingress: before b12's logic, the transport table, the frame-2 header and pad tail, and one CRC table per new
  block, for the layout parsed.
- t_header_t: the re-cut headers after eth, in output order; the native CRCs and application header invalid.
It measures whether pipe-1 ingress holds the re-cut beside T: stages, hash units, PHV and tagalong. IPv4/TCP length
and checksum updates and x's frame-1 construction are not part of the probe.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE)]
import b13_recut_probe as recut  # noqa: E402

B12 = ROOT / 'p4/response_only_b12.p4'
NATIVE_ONLY = '--native-only' in sys.argv          # option (B): the re-cut lap carries no frame 1
OUT = ROOT / ('results/builds/b13_probe_t_recut' + ('_native' if NATIVE_ONLY else ''))
COMPILER = '/home/philip/bf-sde-9.13.2/install/bin/bf-p4c'
FRAME1 = 0 if NATIVE_ONLY else 147
IP_LEN = {'sel751': 20 + 32 + FRAME1 + 134, 'sel787': 20 + 32 + FRAME1 + 140}


def fragments(layouts):
    types = {'header rc_blob_h { bit<128> d; }', 'header rc_blob3_h { bit<24> d; }',
             'header rc_ip_h { bit<16> pre; bit<16> len; bit<128> rest; }', 'header rc_tcp_h { bit<256> d; }',
             'header rc_dl_h { bit<16> start; bit<8> len; bit<8> ctrl; bit<16> dst; bit<16> src; bit<16> crc; }',
             'header rc_tp_h { bit<8> d; }', 'header rc_app_h { bit<32> d; }', 'header rc_crc_h { bit<16> v; }',
             'header rc_tag_h { }'}
    fields = ['    rc_ip_h rc_ip;', '    rc_tcp_h rc_tcp;'] + (['    rc_blob_h rc_f%d;' % i for i in range(9)] + ['    rc_blob3_h rc_f9;'] if FRAME1 else []) + \
        ['    rc_dl_h rc_dl;', '    rc_tp_h rc_ntp;', '    rc_app_h rc_napp;',
         '    rc_tag_h rc_tag_sel751;', '    rc_tag_h rc_tag_sel787;']
    states, actions, applies = [], [], []
    for name, lay in layouts.items():
        types.add('header rc_pad_%s_h { bit<%d> d; }' % (name, 8 * len(lay['pad'])))
        fields.append('    rc_pad_%s_h rc_pad_%s;' % (name, name))
        extracts, blocks, crcs = [], {}, []
        for j, (kind, _start, n, block) in enumerate(lay['segments'][2:]):
            if kind == 'obj':
                types.add('header rc_b%d_h { bit<%d> d; }' % (n, 8 * n))
                blocks.setdefault(block, []).append('rc_%s_s%d' % (name, j))
                extracts.append('pkt.extract(hdr.rc_%s_s%d);' % (name, j))
            else:
                crcs.append('rc_%s_c%d' % (name, j))
                extracts.append('pkt.extract(hdr.rc_%s_c%d);' % (name, j))
        for block in sorted(blocks):
            fields += ['    rc_b%d_h %s;' % (recut_size(lay, s), s) for s in blocks[block]]
            fields.append('    rc_crc_h rc_%s_o%d;' % (name, block))
            inputs = (['hdr.rc_ntp.d', 'hdr.rc_pad_%s.d' % name] if block == 0 else []) + \
                ['hdr.%s.d' % s for s in blocks[block]]
            actions.append('    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, rc_poly) rc_h_%s_%d;\n'
                           '    action rc_a_%s_%d() { hdr.rc_%s_o%d.setValid(); hdr.rc_%s_o%d.v = rc_h_%s_%d.get({%s}); }\n'
                           '    table rc_t_%s_%d { actions = { rc_a_%s_%d; } size = 1; const default_action = rc_a_%s_%d(); }'
                           % ((name, block) * 5 + (', '.join(inputs),) + (name, block) * 3))
            applies.append((name, block))
        fields += ['    rc_crc_h %s;' % c for c in crcs]
        states.append('    state rc_%s { pkt.extract(hdr.rc_ntp); pkt.extract(hdr.rc_napp); %s transition accept; }'
                      % (name, ' '.join(extracts)))
        actions.append('    action rc_set_%s() { hdr.rc_napp.setInvalid(); hdr.rc_dl.len = 8w0x7e; '
                       'hdr.rc_dl.crc = 16w0x%s; hdr.rc_pad_%s.setValid(); hdr.rc_pad_%s.d = %d; %s }'
                       % (name, lay['header'][8:10][::-1].hex(), name, name, int.from_bytes(lay['pad'], 'big'),
                          ' '.join('hdr.%s.setInvalid();' % c for c in crcs)))
    actions.append('    action rc_set_tp(bit<8> v) { hdr.rc_ntp.d = v; }\n'
                   '    table rc_tp_t { key = { hdr.rc_ntp.d: exact; } actions = { rc_set_tp; NoAction; } size = 64;\n'
                   '        const entries = { %s } default_action = NoAction(); }'
                   % ' '.join('8w0x%02x: rc_set_tp(8w0x%02x);' % (0xc0 | q, 0x80 | ((q + 1) & 63)) for q in range(64)))
    actions.append('    CRCPolynomial<bit<16>>(16w0x3D65, true, false, false, 16w0, 16w0xFFFF) rc_poly;')
    # the shared transport table is applied once (a table applied in two branches breaks next-table propagation)
    apply = 'if (hdr.rc_ntp.isValid()) { rc_tp_t.apply(); } ' + ' else '.join(
        'if (hdr.rc_tag_%s.isValid()) { rc_set_%s(); %s }'
        % (name, name, ' '.join('rc_t_%s_%d.apply();' % (n, b) for n, b in applies if n == name)) for name in layouts)
    parse = ['    state rc_net {',
             '        pkt.extract(hdr.eth); pkt.extract(hdr.rc_ip); pkt.extract(hdr.rc_tcp);',
             '        transition select(hdr.rc_ip.len) { %s default: accept; }'
             % ' '.join('16w%d: rc_f1_%s;' % (IP_LEN[n], n) for n in layouts),
             '    }'] + \
        ['    state rc_f1_%s { %s pkt.extract(hdr.rc_dl); hdr.rc_tag_%s.setValid(); transition rc_%s; }'
         % (n, ' '.join('pkt.extract(hdr.rc_f%d);' % i for i in range(10 if FRAME1 else 0)), n, n) for n in layouts] + states
    return sorted(types), fields, parse, actions[::-1], apply


def recut_size(lay, segment_name):
    j = int(segment_name.rsplit('_s', 1)[1])
    return lay['segments'][2:][j][2]


def patch(text, layouts):
    types, fields, parse, actions, apply = fragments(layouts)
    def once(a, b):
        nonlocal text
        assert text.count(a) == 1, a[:60]
        text = text.replace(a, b)
    once('struct t_header_t {\n', '\n'.join(types) + '\nstruct t_header_t {\n')
    once('    t_ethernet_t eth;\n}\n', '    t_ethernet_t eth;\n' + '\n'.join(fields) + '\n}\n')
    once('    state single_response_child { transition select(hdr.tev.stage) { 0: opaque_ethernet; default: reject; } }',
         '    state single_response_child { transition select(hdr.tev.stage) { 0: rc_net; default: reject; } }\n'
         + '\n'.join(parse))
    # t_Ingress's apply block is the first 'apply {' after its declaration
    head = text.index('control t_Ingress(')
    at = text.index('    apply {', head)
    text = text[:at] + '\n'.join(actions) + '\n' + text[at:]
    at = text.index('    apply {', head) + len('    apply {')
    return text[:at] + '\n        ' + apply + '\n' + text[at:]


def main():
    layouts = {}
    for name, rel in recut.DEVICES.items():
        native = bytes.fromhex(json.loads((ROOT / rel).read_text())['identity']['natives']['integrity']['native_hex'])
        layouts[name] = recut.layout(native)
        assert recut.model(native, layouts[name]) == layouts[name]['planner_frame2']
    (OUT / 'source').mkdir(parents=True, exist_ok=False)
    source = OUT / 'source/response_only.p4'
    source.write_text(patch(B12.read_text(), layouts))
    command = [COMPILER, '--target', 'tofino', '--arch', 'tna', '-g', '-o', str(OUT / 'out'), str(source)]
    start = time.monotonic()
    done = subprocess.run(command, capture_output=True, text=True, timeout=7200)
    (OUT / 'compile.log').write_text(done.stdout + done.stderr)
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    (OUT / 'manifest.json').write_text(json.dumps(dict(
        command=command, exit_code=done.returncode, elapsed_seconds=round(time.monotonic() - start, 3),
        compiler_sha256=sha(COMPILER), b12_source_sha256=sha(B12), source_sha256=sha(source),
        generator_sha256=sha(__file__), recut_generator_sha256=sha(recut.__file__)), indent=1) + '\n')
    print('compile exit %d in %.0f s; log %s' % (done.returncode, time.monotonic() - start, OUT / 'compile.log'))


if __name__ == '__main__':
    main()
