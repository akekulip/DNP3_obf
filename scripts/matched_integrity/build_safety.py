"""Derive the matched-integrity image with ingress TCP validation and hold expiry."""

import argparse
from hashlib import sha256
from pathlib import Path
import sys

import build_review_fixes as review

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent / "bench"))
import ingress_witness

SEALED = ROOT / "p4/matched_integrity/response_only.p4"
HOLD_NS = 100_000_000
HOLD_TICKS = HOLD_NS // 256
EXPIRED = "32w0 &&& 32w0x80000000"


def replace(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"Expected one source anchor: {old[:90]!r}")
    return source.replace(old, new, 1)


def validate_tcp(source):
    # After the link header and first FT3 block, 106 or 112 bytes remain.
    # Share the first 96 bytes. All reads are even-length and the parser
    # re-emits the exact extracted bytes with the original FT3 boundaries.
    source = replace(source, "struct n_headers_t{", """header n_tcp_body_h { bit<32> a; bit<32> b; bit<32> c; bit<32> d; }
header n_tcp_body_end_h { bit<32> a; bit<32> b; bit<16> c; }
struct n_headers_t{""")
    source = replace(source, "    n_block_h first;\n    n_tail_h tail;",
                     "    n_block_h first;\n    n_tcp_body_h rb0; n_tcp_body_h rb1; n_tcp_body_h rb2; n_tcp_body_h rb3; n_tcp_body_h rb4; n_tcp_body_h rb5; n_tcp_body_h rb6;\n"
                     "    n_tcp_body_end_h read_body_end;\n    n_tail_h tail;")

    states = []
    for i in range(6):
        target = f"transition read_response_body_{i + 1};" if i < 5 else """transition select(hdr.ip.len) {
         16w186: read_response_end_751;
         16w192: read_response_end_787;
         default: reject;
     }"""
        states.append(f""" state read_response_body_{i} {{
     pkt.extract(hdr.rb{i});
     tc.subtract(hdr.rb{i});
     {target}
 }}""")
    source = replace(source, """     m.packet_kind=8w11;
     transition finish_shallow;
 }
 state finish_shallow{m.parsed=(bit<1>)(8w1);m.shape_valid=(bit<1>)(8w1);transition accept;}""",
                     """     m.packet_kind=8w11;
     transition read_response_body_0;
 }
""" + "\n".join(states) + """
 state read_response_end_751 {
     pkt.extract(hdr.read_body_end);
     tc.subtract(hdr.read_body_end);
     transition finish;
 }
 state read_response_end_787 {
     pkt.extract(hdr.rb6);
     tc.subtract(hdr.rb6);
     transition finish;
 }""")
    start = source.index("/* the shallow READ-response parse does not sum")
    end = source.index("@stage(1) table crc_t", start)
    source = source[:start] + source[end:]
    source = replace(source, "        crc_head_first_shallow;\n", "")
    return replace(source, "8w11:crc_head_first_shallow();", "8w11:crc_head_first();")


def add_hold_expiry(source):
    source = replace(source, "header t_ladder_t { bit<8> role; bit<8> child; bit<16> generation; bit<32> budget; }",
                     """// Private recirculation header. The deadline uses the same 256 ns clock as the ACK gap.
header t_ladder_t {
    bit<8> role; bit<8> child; bit<16> generation; bit<32> budget; bit<32> hold_until;
}""")
    source = replace(source, "    bit<32> now_m_gap; bit<32> gap_delta;",
                     "    bit<32> now_m_gap; bit<32> gap_delta; bit<32> hold_delta;")
    admission = "        hdr.ladder.setValid();"
    if source.count(admission) != 4:
        raise ValueError("Unexpected number of hold or blocker admission actions")
    source = source.replace(admission, admission + f"\n        hdr.ladder.hold_until = md.now + 32w{HOLD_TICKS};")
    source = replace(source, "action held_offsets() { md.now_m_gap=md.now-md.gap; }", """action held_offsets() {
        md.now_m_gap = md.now - md.gap;
        // Modular subtraction is valid while the age is below half the clock range.
        md.hold_delta = md.now - hdr.ladder.hold_until;
    }""")
    source = replace(source, "md.seen0_diff:ternary;}\n        actions={read_ack_completion;",
                     "md.seen0_diff:ternary;md.hold_delta:ternary;}\n        actions={read_ack_completion;")
    source = replace(source, """        const entries={(0,t_HELD_RETURN,t_ROLE_ACK_HELD,0,0):commit_ack_completion();}
        default_action=read_ack_completion();size=1;""",
                     f"""        const entries={{
            (0,t_HELD_RETURN,t_ROLE_ACK_HELD,0,0,_):commit_ack_completion();
            (0,t_HELD_RETURN,t_ROLE_ACK_HELD,0,_,{EXPIRED}):commit_ack_completion();
        }}
        default_action=read_ack_completion();size=2;""")
    start = source.index("    table response_completion_access {")
    end = source.index("    // Release only;", start)
    block = source[start:end]
    block = replace(block, "            hdr.ladder.role : ternary;", "            hdr.ladder.role : ternary;\n            md.hold_delta : ternary;")
    block = block.replace(") : response_done_", ", _) : response_done_")
    wait = "            (t_HELD_RETURN, _, _, _, _, _, t_ROLE_RESP_HELD, _) : response_done_wait();"
    block = replace(block, wait,
                    f"            (t_HELD_RETURN, _, 0, 0, _, _, t_ROLE_RESP_HELD, {EXPIRED}) : response_done_commit();\n" + wait)
    block = replace(block, "size = 7;", "size = 8;")
    source = source[:start] + block + source[end:]

    start = source.index("    table held_verdict {")
    end = source.index("action read_matched_choice()", start)
    block = source[start:end]
    block = replace(block, "            md.seen0_diff : ternary;", "            md.seen0_diff : ternary;\n            md.hold_delta : ternary;")
    for line in block.splitlines():
        if line.lstrip().startswith("(0, "):
            block = replace(block, line, line.replace(") : ", ", _) : ", 1))
    for role, qid in (("ACK", 7), ("RESP", 5)):
        keep = f"            (0, t_ROLE_{role}_BLK, 0, _, _, _, _, _, _, _) : keep_blocking(t_HELD_RETURN,{qid});"
        block = replace(block, keep,
                        f"            (0, t_ROLE_{role}_BLK, 0, _, _, _, _, _, _, {EXPIRED}) : stop_blocking_tmo();\n" + keep)
    source = source[:start] + replace(block, "size = 18;", "size = 20;") + source[end:]
    source = replace(source, "packet sets ack_go to 0. The current contract has no request-age/readiness fallback.",
                     "packet sets ack_go to 0. An expired current held ACK may also commit.")
    return replace(source, "Nonmatching rows wait; there is no request-age/readiness fallback.",
                   "A current held response may also commit on expiry; other nonmatching rows wait.")


def derive(sealed):
    matched = review.apply(sealed, list(review.FIXES))
    witness, _ = ingress_witness.derive(matched)
    return add_hold_expiry(validate_tcp(witness))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = derive(SEALED.read_text(encoding="utf-8")).encode()
    with args.output.open("xb") as output:
        output.write(source)
    print(sha256(source).hexdigest())


if __name__ == "__main__":
    main()

