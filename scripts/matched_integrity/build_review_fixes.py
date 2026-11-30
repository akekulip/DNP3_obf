"""Apply the 29 Nov review fixes to the hardware-qualified matched-integrity source, one named fix at a time.

Input is the sealed source (p4/matched_integrity/response_only.p4, f3a16d8a...); output is an unqualified candidate.
Each fix is a list of exact (before, after) edits; an edit whose anchor is not found exactly once stops the build.

D1 generation_wrap: t_Ingress gen_admit and gen_bump stopped at 0xffff and REQUEST/OPERATE were then dropped
   (drop_exhausted), so admission ended after about 65.5k requests per install. The counter now wraps inside
   1..0xfffe, which keeps 0 (the reset value of ack_done_reg) and 0xffff/0xffffffff (the never-committed values of
   ack_commit_gen_reg and child_seen0_reg) out of the live range. Every use of md.cur_gen is an XOR-equality test,
   so no comparison depends on the counter growing.

D4 every_sequence: x_Egress matched_slots and t_Ingress matched_admit listed only reply application-control bytes
   0xC0-0xC4 (sequence 0-4); replies at sequence 5-15 left both tables unmatched and were forwarded at native size.
   Both tables now match FIR|FIN (0xC0 &&& 0xF0) with one row per relay. The decision register keeps a pair
   {app-control byte, choice} per relay slot: a reply with the same application-control byte as the previous rewritten
   reply on that slot (a retransmission) reuses the choice; any other byte takes the fresh draw. Two different READs
   alias only when exactly 16 requests separate them; they then share one valid choice.

D2 tail_crc_check: t_Ingress recomputed the CRC of the block that carries the genuine tail bytes (tail14 on the
   SEL-751A, tail2 on the SEL-787) without checking the CRC the relay sent (old_crc), so a corrupted tail reached the
   master with a valid CRC. Every other genuine block keeps its received CRC (or an XOR delta of it), so this one check
   covers all re-signed genuine bytes. On a mismatch the reply takes the existing unmatched-layout path (layout_ok = 0):
   it is forwarded unrewritten and the master rejects the bad CRC.

Usage: python -I scripts/matched_integrity/build_review_fixes.py SEALED.p4 OUT.p4 [--fix NAME ...]
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_matched_integrity import replace_one  # noqa: E402

FIXES = {
    "generation_wrap": [
        ("""    RegisterAction<bit<32>, bit<1>, bit<32>>(gen_alloc_reg) gen_bump = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            if (value < 32w0xffff) {
                value = value + 1;
            }
            out_value = value;
        }
    };""",
         """    RegisterAction<bit<32>, bit<1>, bit<32>>(gen_alloc_reg) gen_bump = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            if (value < 32w0xfffe) { value = value + 1; }
            else { value = 32w1; }
            out_value = value;
        }
    };"""),
        ("""            if (value < 32w0xfffe) { value = value + 1; }
            else { value = 32w0xffff; }""",
         """            if (value < 32w0xfffe) { value = value + 1; }
            else { value = 32w1; }"""),
        ("    action drop_exhausted() { ig_dprsr_md.drop_ctl = 1; }\n", ""),
        ("            drop_exhausted;\n", ""),
        ("            (t_KIND_REQUEST, _, 0, _, _, _, _, _, 32w0xffff) : drop_exhausted();\n"
         "            (t_KIND_OPERATE, _, 0, _, _, _, _, _, 32w0xffff) : drop_exhausted();\n", ""),
    ],
    "tail_crc_check": [
        ("    bit<16> live_block_crc; bit<16> live_cont_crc;",
         "    bit<16> live_block_crc; bit<16> live_cont_crc;\n    bit<16> tail_crc; bit<16> tail_crc_wire;"),
        ("    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,live_poly) live_hash_cont;\n",
         "    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,live_poly) live_hash_cont;\n"
         "    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,live_poly) tail_hash_751;\n"
         "    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,live_poly) tail_hash_787;\n"
         "    action tail_calc_751() { md.tail_crc = tail_hash_751.get({hdr.tail14.data}); }\n"
         "    action tail_calc_787() { md.tail_crc = tail_hash_787.get({hdr.tail2.data}); }\n"
         "    action tail_to_wire() { md.tail_crc_wire = md.tail_crc[7:0] ++ md.tail_crc[15:8]; }\n"
         "    action tail_bad() { md.layout_ok = 0; }\n"),
        ("            matched_admit.apply();\n            live_layout.apply();\n        }\n",
         "            matched_admit.apply();\n            live_layout.apply();\n"
         "            if (hdr.dl.len == 8w115) { tail_calc_751(); }\n            else { tail_calc_787(); }\n"
         "            tail_to_wire();\n"
         "            if (hdr.old_crc.crc != md.tail_crc_wire) { tail_bad(); }\n        }\n"),
    ],
    "every_sequence": [
        ("struct x_meta_t { bit<1> conn_ok; bit<4> slot; bit<1> admitted; bit<8> draw; bit<8> candidate; bit<8> saved; }",
         "struct x_meta_t { bit<1> conn_ok; bit<4> slot; bit<1> admitted; bit<8> draw; bit<8> candidate; bit<8> saved; }\n"
         "struct x_decision_t { bit<8> app; bit<8> choice; }"),
        (""" Register<bit<8>, bit<4>>(16,0) matched_decisions;
 RegisterAction<bit<8>, bit<4>, bit<8>>(matched_decisions) remember = {
   void apply(inout bit<8> value, out bit<8> result) {
     if (value == 0) { value = m.candidate; }
     result = value;
   }
 };""",
         """ Register<x_decision_t, bit<4>>(16, {0, 0}) matched_decisions;
 RegisterAction<x_decision_t, bit<4>, bit<8>>(matched_decisions) remember = {
   void apply(inout x_decision_t value, out bit<8> result) {
     if (value.app != hdr.seqs.data[7:0]) { value.app = hdr.seqs.data[7:0]; value.choice = m.candidate; }
     result = value.choice;
   }
 };"""),
        ("hdr.seqs.data[15:14]: exact; hdr.seqs.data[7:0]: exact; }\n    actions = { matched_slot; NoAction; }\n    size = 10;",
         "hdr.seqs.data[15:14]: exact; hdr.seqs.data[7:0]: ternary; }\n    actions = { matched_slot; NoAction; }\n    size = 2;"),
    ] + [(f"      (32w0xc0a80a0{ip},32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w{ln},16w{iplen},2w3,8w{192 + k}): matched_slot(4w{base + k});\n",
          (f"      (32w0xc0a80a0{ip},32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w{ln},16w{iplen},2w3,8w0xc0 &&& 8w0xf0): "
           f"matched_slot(4w{base});\n") if k == 0 else "")
         for ip, ln, iplen, base in ((7, 115, 186, 0), (8, 119, 192, 8)) for k in range(5)] + [
        ("hdr.keep[0].data[127:126]: exact; hdr.keep[0].data[119:112]: exact; }\n    actions = { admit_matched; NoAction; }\n    size = 10;",
         "hdr.keep[0].data[127:126]: exact; hdr.keep[0].data[119:112]: ternary; }\n    actions = { admit_matched; NoAction; }\n    size = 2;"),
    ] + [(f"      (32w0xc0a80a0{ip},8w{ln},16w{iplen},16w{crc},2w3,8w{192 + k}): admit_matched(1w{prof});\n",
          f"      (32w0xc0a80a0{ip},8w{ln},16w{iplen},16w{crc},2w3,8w0xc0 &&& 8w0xf0): admit_matched(1w{prof});\n" if k == 0 else "")
         for ip, ln, iplen, crc, prof in ((7, 115, 186, "0x1a59", 0), (8, 119, 192, "0x7414", 1)) for k in range(5)],
}


def apply(source, names):
    for name in names:
        for before, after in FIXES[name]:
            source = replace_one(source, before, after)
    return source


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sealed", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--fix", action="append", choices=sorted(FIXES), help="default: every fix, in order")
    args = parser.parse_args(argv)
    source = apply(args.sealed.read_text(encoding="utf-8"), args.fix or list(FIXES))
    args.out.write_text(source, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
