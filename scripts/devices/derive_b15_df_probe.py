#!/usr/bin/env python3
"""Compile probe for F2's DF residual (docs/HW_RESULTS_b13_eval_20261105.md): b13 plus one rule in E (p0 egress) that
sets IPv4 DF on every relay-to-master packet (m.dir == 1: rev_conn sets 2 for master-to-relay, and classify_fwd,
which commits the padded image, runs on dir 1), and the deparser's full IP checksum recompute runs on those packets.
Tofino takes a one-bit deparser condition; every m.pad packet is a dir-1 packet, so m.df_set covers it. The SEL-751 sends DF 0 and the SEL-787 DF 1 on every arm; after this rule both would send DF 1.

  python3 scripts/devices/derive_b15_df_probe.py OUT.p4

Probe only: no model gate, no hardware. The model expectations (scripts/model) would also need DF on those packets
before a gate could pass; that change re-identifies the c72 and b13 gates (docs/B13_PLAN.md R2), so it waits for Philip.
"""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'results/builds/b13/response_only.p4'
EDITS = (
    ('struct r_meta_t { bit<32> life_bad;', 'struct r_meta_t { bit<1> df_set; bit<32> life_bad;'),
    ('        m.result = 0; m.changed = 0; m.pad = 0;', '        m.df_set = 0; m.result = 0; m.changed = 0; m.pad = 0;'),
    ('        /* stage 0 */\n        conn.apply();\n',
     '        /* stage 0 */\n        conn.apply();\n'
     '        if ((bit<8>)m.dir == 1 && hdr.ip.isValid()) { hdr.ip.flags = hdr.ip.flags | 3w2; m.df_set = 1; }\n'),
    ('Checksum() ip_new; Checksum() tcp_plain; Checksum() tcp_read;\n    apply {\n        if (m.pad == 1w1) {',
     'Checksum() ip_new; Checksum() tcp_plain; Checksum() tcp_read;\n    apply {\n        if (m.df_set == 1w1) {'),
)


def main(argv):
    text = SOURCE.read_text()
    for old, new in EDITS:
        if text.count(old) != 1:
            raise SystemExit('edit anchor not unique in b13 source: %r' % old[:60])
        text = text.replace(old, new)
    Path(argv[1]).write_text(text)
    print('wrote %s (b13 %s -> %s)' % (argv[1], hashlib.sha256(SOURCE.read_bytes()).hexdigest()[:12],
                                      hashlib.sha256(text.encode()).hexdigest()[:12]))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
