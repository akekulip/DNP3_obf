#!/usr/bin/env python3
"""Offline bf-p4c probes for the b13 common-framing question (docs/B13_PLAN.md): parse depth and CRC placement.

  python3 scripts/devices/b13_parse_probe.py [VARIANT ...]     # default: every variant; one directory each

Each variant is a standalone TNA program, generated here with exact byte counts, compiled by the local SDE 9.13.2
bf-p4c into results/builds/b13_probe_<variant>/ (source/, out/, compile.log, manifest.json with the command,
compiler and source sha256, exit code and the compiler's parse-depth line). No hardware is contacted. Byte layouts
follow b12's x input (p4/response_only_b12.p4:4735-4793): TEV 16, Ethernet 14, IPv4 20, TCP 32, then DNP3 octets;
'compact' is lin/split_x_notes.md's 51-octet network carrier. The CRC is b12's CRC-16/DNP declaration
(p4/response_only_b12.p4:4799).
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
COMPILER = Path('/home/philip/bf-sde-9.13.2/install/bin/bf-p4c')
TEV, NET, NET_COMPACT = [16], [14, 20, 32], [51]
# name: (gress, extracted octet chunks after the intrinsic metadata, CRC hashes in egress)
VARIANTS = {
    'eg_prefix_b12': ('egress', TEV + NET + [28], 0),              # b12's READ path: link header + block 0 + CRC
    'eg_boundary_160': ('egress', TEV + NET + [51], 0),
    'eg_boundary_161': ('egress', TEV + NET + [52], 0),
    'eg_split_sel751': ('egress', TEV + NET + [134], 0),          # whole native integrity frame
    'eg_split_sel787': ('egress', TEV + NET + [140], 0),
    'eg_split_sel751_compact': ('egress', TEV + NET_COMPACT + [134], 0),
    'ig_split_sel787': ('ingress', NET + [140], 0),               # N sees the relay frame on arrival
    'ig_split_sel751': ('ingress', NET + [134], 0),
    'eg_crc8': ('egress', [16] * 8, 8),                            # 8 CRCs over 16-octet blocks, nothing else
    'ig_depth_256': ('ingress', [256], 0),                         # the ingress limit (none recorded in the repo)
    'ig_depth_384': ('ingress', [384], 0),
    'ig_depth_512': ('ingress', [512], 0),
}


def chunks(octets):
    """Split each extracted item into <=16-octet header fields (wide fields are not the question here)."""
    out = []
    for n in octets:
        out += [16] * (n // 16) + ([n % 16] if n % 16 else [])
    return out


def program(gress, octets, crcs):
    sizes = chunks(octets)
    types = '\n'.join('header b%d_h { bit<%d> d; }' % (n, 8 * n) for n in sorted(set(sizes) - {14}))
    fields = '\n'.join('    b%d_h h%d;' % (n, i) for i, n in enumerate(sizes))
    extract = ' '.join('pkt.extract(hdr.h%d);' % i for i in range(len(sizes)))
    minimal = '    b14_h h0;'
    crc_decl = ''.join('    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash%d;\n'
                       '    action crc%d() { hdr.h%d.d[15:0] = hash%d.get({hdr.h%d.d}); }\n'
                       '    table crc%d_t { actions = { crc%d; } size = 1; const default_action = crc%d(); }\n'
                       % ((k,) * 8) for k in range(crcs))
    crc_apply = ' '.join('crc%d_t.apply();' % k for k in range(crcs))
    ig_hdr, eg_hdr = (fields, minimal) if gress == 'ingress' else (minimal, fields)
    ig_ext, eg_ext = (extract, 'pkt.extract(hdr.h0);') if gress == 'ingress' else ('pkt.extract(hdr.h0);', extract)
    return '''#include <core.p4>
#include <tna.p4>
header b14_h { bit<112> d; }
%s
struct ig_h {
%s
}
struct eg_h {
%s
}
struct meta_t { }
parser IgP(packet_in pkt, out ig_h hdr, out meta_t m, out ingress_intrinsic_metadata_t ig_intr_md) {
    state start { pkt.extract(ig_intr_md); pkt.advance(PORT_METADATA_SIZE); transition body; }
    state body { %s transition accept; }
}
control Ig(inout ig_h hdr, inout meta_t m, in ingress_intrinsic_metadata_t ig_intr_md,
           in ingress_intrinsic_metadata_from_parser_t prsr, inout ingress_intrinsic_metadata_for_deparser_t dprsr,
           inout ingress_intrinsic_metadata_for_tm_t tm) {
    apply { tm.ucast_egress_port = 9w1; }
}
control IgD(packet_out pkt, inout ig_h hdr, in meta_t m, in ingress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
parser EgP(packet_in pkt, out eg_h hdr, out meta_t m, out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); transition body; }
    state body { %s transition accept; }
}
control Eg(inout eg_h hdr, inout meta_t m, in egress_intrinsic_metadata_t eg,
           in egress_intrinsic_metadata_from_parser_t prsr, inout egress_intrinsic_metadata_for_deparser_t dprsr,
           inout egress_intrinsic_metadata_for_output_port_t oport) {
    CRCPolynomial<bit<16>>(16w0x3D65, true, false, false, 16w0, 16w0xFFFF) poly;
%s    apply { %s }
}
control EgD(packet_out pkt, inout eg_h hdr, in meta_t m, in egress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
Pipeline(IgP(), Ig(), IgD(), EgP(), Eg(), EgD()) pipe;
Switch(pipe) main;
''' % (types, ig_hdr, eg_hdr, ig_ext, eg_ext, crc_decl, crc_apply)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(name):
    gress, octets, crcs = VARIANTS[name]
    root = ROOT / 'results/builds' / ('b13_probe_' + name)
    (root / 'source').mkdir(parents=True, exist_ok=False)
    source = root / 'source' / ('b13_probe_%s.p4' % name)
    source.write_text(program(gress, octets, crcs))
    command = [str(COMPILER), '--target', 'tofino', '--arch', 'tna', '-g', '-o', str(root / 'out'), str(source)]
    start = time.monotonic()
    done = subprocess.run(command, capture_output=True, text=True, timeout=1800)
    (root / 'compile.log').write_text(done.stdout + done.stderr)
    depth = re.findall(r'.*maximum parse depth.*', done.stdout + done.stderr)
    manifest = dict(variant=name, gress=gress, extracted_octets=octets, crc_hashes=crcs, command=command,
                    compiler_sha256=sha(COMPILER), source_sha256=sha(source), generator_sha256=sha(__file__),
                    exit_code=done.returncode, elapsed_seconds=round(time.monotonic() - start, 3),
                    parse_depth_messages=depth, compile_log_sha256=sha(root / 'compile.log'))
    (root / 'manifest.json').write_text(json.dumps(manifest, indent=1) + '\n')
    print('%-26s %-7s octets %-28s exit %d %s' % (name, gress, octets, done.returncode, depth[0] if depth else ''))
    return manifest


if __name__ == '__main__':
    for name in sys.argv[1:] or list(VARIANTS):
        run(name)
