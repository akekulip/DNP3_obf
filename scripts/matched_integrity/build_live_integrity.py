"""Replace the matched-READ capture template with layout-based live rewriting."""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_matched_integrity import p4, exact_table, action, replace_one
from wire_builders import _crc_le, build_frame


def layout(profile, split):
    """Partition padding at the next 16-byte FT3 boundary."""
    additions = ((1, 2, 3 if split else 2, b"\x01"),
                 (10, 2, 3 if split else 2, b"\x01"),
                 (30, 4, 0 if split else 2, b"\x00\x00"))
    if profile:
        additions = tuple((g, v, int(n > 0), data) for g, v, n, data in additions)
    pad = b"".join(bytes((g, v, 1)) + b"\x00\x04" + bytes((n - 1, 4)) + data * n
                   for g, v, n, data in additions if n)
    retained = (110, 114)[profile] - 2 * split
    first, rest = pad[:(-retained % 16)], pad[(-retained % 16):]
    assert len(rest) == (16 if split else 11 if profile else 27)
    return first, rest


def xor_crc(value, offset):
    """Return the CRC delta for one changed byte in an otherwise unchanged block."""
    change = bytearray(16)
    change[offset] = value
    return p4(bytes(a ^ b for a, b in zip(_crc_le(change), _crc_le(bytes(16)))))


def recipe_actions():
    declarations, rows = [], []
    for profile in (0, 1):
        for split in (0, 1):
            code = profile * 2 + split
            bridge, rest = layout(profile, split)
            first_link = build_frame(bytes(128 if split else 139), 1, 0, 0x44)
            lines = [
                "md.matched_ok = 1;",
                f"md.matched_tcp_len = 16w{206 if split else 199};",
                f"hdr.ip.len = 16w{226 if split else 219};",
                f"hdr.dl.len = {p4(first_link[2:3])};",
                f"hdr.link_crc.crc = {p4(first_link[8:10])};",
                "hdr.live_full.setValid();",
            ]
            # The SEL-751A's last native block is short. Extend it with padding.
            if not profile:
                tail = len(bridge) * 8
                source = "[111:16]" if split else ""
                lines += ["hdr.keep[6].setValid();",
                          f"hdr.keep[6].data[127:{tail}] = hdr.tail14.data{source};",
                          f"hdr.keep[6].data[{tail - 1}:0] = {p4(bridge)};"]
            # In the SEL-787 ADD form, the last native analog shares a new block.
            if profile and not split:
                lines += ["hdr.live_full.data[127:112] = hdr.tail2.data;",
                          f"hdr.live_full.data[111:0] = {p4(bridge)};"]
            else:
                lines += [f"hdr.live_full.data = {p4(rest[:16])};",
                          f"hdr.live_full.crc = {p4(_crc_le(rest[:16]))};"]
            # Retain the original point bytes in the continuation.
            if split:
                stop = (20, 22)[profile]
                last = "hdr.tail2.data" if profile else "hdr.tail14.data[15:0]"
                cont_link = build_frame(bytes(8), 1, 0, 0x44)
                lines += [
                    "hdr.keep[0].data[127:127] = 1w0;",
                    f"hdr.keep[0].crc = hdr.keep[0].crc ^ {xor_crc(0x80, 0)};",
                    f"hdr.keep[4].data[103:96] = 8w{stop - 1};",
                    f"hdr.keep[4].crc = hdr.keep[4].crc ^ {xor_crc(stop ^ (stop - 1), 3)};",
                    "hdr.live_link.setValid();",
                    f"hdr.live_link.data = {p4(cont_link[:10])};",
                    "hdr.live_cont.setValid();",
                    f"hdr.live_cont.data[55:16] = 40w0x1e0400{stop:02x}{stop:02x};",
                    f"hdr.live_cont.data[15:0] = {last};",
                ]
            else:
                short = rest if profile else rest[16:]
                lines += ["hdr.live_short.setValid();",
                          f"hdr.live_short.data = {p4(short)};",
                          f"hdr.live_short.crc = {p4(_crc_le(short))};"]
            lines += ["hdr.old_crc.setInvalid();", "hdr.tail2.setInvalid();", "hdr.tail14.setInvalid();"]
            name = f"live_shape_{code}"
            declarations.append(action(name, lines))
            rows.append((f"(1w{profile},1w{split})", name, ()))
    declarations.append(exact_table("live_shape", "md.native_profile: exact; md.choice: exact;", rows))
    return "".join(declarations)


def build(source):
    source = replace_one(source, "8w13,16w134,16w226):read_shape();",
                         "8w15,16w134,16w226):read_shape();")
    start = source.index("header matched_bytes_136_h")
    end = source.index("struct t_header_t", start)
    source = source[:start] + """header live_short_h { bit<88> data; bit<16> crc; }
header live_link_h { bit<80> data; }
header live_cont_h { bit<8> tp; bit<56> data; bit<16> crc; }
""" + source[end:]
    start = source.index(" matched_bytes_136_h matched_bytes_136;")
    end = source.index("    // 1 when the parser", start)
    source = source[:start] + """ x_ft3_h live_full;
 live_short_h live_short;
 live_link_h live_link;
 live_cont_h live_cont;
}

struct t_metadata_t {
    bit<1> matched_ok; bit<1> native_profile; bit<1> choice; bit<1> allowed; bit<1> layout_ok;
    bit<16> matched_tcp_len;
    bit<6> next_tp;
    bit<16> live_block_crc; bit<16> live_cont_crc;
""" + source[end:]
    source = replace_one(source, "md.allowed=0; md.match0=0; md.match1=0; md.match2=0; md.match3=0; md.match4=0;",
                         "md.allowed=0; md.layout_ok=0;")
    start = source.index(" action matched_check_0_0_ok()")
    end = source.index("        if ((!hdr.ladder.isValid()", start)
    layout_keys = (
        "hdr.keep[0].data[111:104]: exact; hdr.keep[0].data[87:48]: exact; "
        "hdr.keep[1].data[47:8]: exact; hdr.keep[3].data[7:0]: exact; "
        "hdr.keep[4].data[127:96]: exact; md.native_profile: exact;"
    )
    layouts = [(f"(8w0x81,40w0x010200000f,40w0x0a0200001f,8w0x1e,32w0x040000{stop:02x},1w{p})",
                "live_layout_ok", ()) for p, stop in enumerate((20, 22))]
    source = source[:start] + action("live_layout_ok", ["md.layout_ok = 1;"]) + exact_table("live_layout", layout_keys, layouts) + recipe_actions() + """
    CRCPolynomial<bit<16>>(16w0x3D65,true,false,false,16w0,16w0xFFFF) live_poly;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,live_poly) live_hash_751;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,live_poly) live_hash_787;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,live_poly) live_hash_cont;

    action live_cont_sequence() { hdr.live_cont.tp = 2w2 ++ md.next_tp; }
    action live_next_sequence() { md.next_tp = hdr.keep[0].data[125:120] + 6w1; }
    action live_calc_751() { md.live_block_crc = live_hash_751.get({hdr.keep[6].data}); }
    action live_calc_787() { md.live_block_crc = live_hash_787.get({hdr.live_full.data}); }
    action live_calc_cont() { md.live_cont_crc = live_hash_cont.get({hdr.live_cont.tp,hdr.live_cont.data}); }
    action live_write_751() { hdr.keep[6].crc = md.live_block_crc[7:0] ++ md.live_block_crc[15:8]; }
    action live_write_787() { hdr.live_full.crc = md.live_block_crc[7:0] ++ md.live_block_crc[15:8]; }
    action live_write_cont() { hdr.live_cont.crc = md.live_cont_crc[7:0] ++ md.live_cont_crc[15:8]; }
    table live_crc_calc {
        key = { md.native_profile: exact; md.choice: exact; }
        actions = { live_calc_751; live_calc_787; NoAction; }
        const entries = { (0, 0): live_calc_751(); (0, 1): live_calc_751(); (1, 0): live_calc_787(); }
        size = 3; const default_action = NoAction();
    }
    table live_crc_write {
        key = { md.native_profile: exact; md.choice: exact; }
        actions = { live_write_751; live_write_787; NoAction; }
        const entries = { (0, 0): live_write_751(); (0, 1): live_write_751(); (1, 0): live_write_787(); }
        size = 3; const default_action = NoAction();
    }
    apply {
        if (hdr.old_crc.isValid()) {
            read_matched_choice();
            if (hdr.dl.len == 8w115) { matched_native_751(); }
            else { matched_native_787(); }
            matched_admit.apply();
            live_layout.apply();
        }
        if (md.allowed==1 && md.layout_ok==1) {
            live_next_sequence();
            live_shape.apply();
        }
        if (md.matched_ok==1) {
            live_crc_calc.apply();
            live_crc_write.apply();
            if (md.choice==1) {
                live_cont_sequence();
                live_calc_cont();
                live_write_cont();
            }
        }
""" + source[end:]
    start = source.index(" Checksum() tcp_new;", source.index("control t_IngressDeparser("))
    end = source.index("        if (ig_dprsr_md.mirror_type", start)
    original = source[start:end]
    prefix = original[original.index("   hdr.ip.checksum"):original.index("     hdr.tcp.checksum")]
    tcp = original[original.index("       hdr.ip.src"):original.index(",md.payload_sum")]
    tcp += ",\n       hdr.dl.start,hdr.dl.len,hdr.dl.ctrl,hdr.dl_addrs.dst,hdr.dl_addrs.src,hdr.link_crc.crc,\n       "
    tcp += ",\n       ".join(f"hdr.keep[{i}].data,hdr.keep[{i}].crc" for i in range(7))
    tcp += ",\n       hdr.live_full.data,hdr.live_full.crc,"
    source = source[:start] + """ Checksum() live_tcp_single;
 Checksum() live_tcp_split;
    apply {
  if (md.matched_ok==1) {
""" + prefix + f"""  }}
  if (hdr.live_short.isValid()) {{
     hdr.tcp.checksum=live_tcp_single.update({{
{tcp}hdr.live_short.data,hdr.live_short.crc,8w0}});
  }}
  if (hdr.live_cont.isValid()) {{
     hdr.tcp.checksum=live_tcp_split.update({{
{tcp}hdr.live_link.data,hdr.live_cont.tp,hdr.live_cont.data,hdr.live_cont.crc}});
  }}

""" + source[end:]
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    args.out.write_text(build(args.base.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
