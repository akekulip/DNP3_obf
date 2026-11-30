"""Derive the ingress-only capture witness for the single-Tofino matched integrity image."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

BASE_SHA256 = "519a6d580daecded9f74227de0888a820c73115c7b5ffe6ee6f4df433b3782bf"
RELAY_PORT = 64
COPY_PORT = 10
SESSION_RX = 101
MAX_PKT_LEN = 16384

# The canonical diagnostic mirror used both directions. These six insertions
# instrument ingress only. The original forwarding and timing paths still run.
DEPARSER = (
    "control n_IgDeparser(packet_out pkt,inout n_headers_t hdr,in n_meta_t m,"
    "in ingress_intrinsic_metadata_for_deparser_t md){\n"
)
HUNKS = (
    ("n_constants", "const PortId_t n_READ_HANDOFF_PORT=9w180; /* N-to-T handoff at dev180; matches t_T_IN. */\n",
     "const MirrorType_t n_WITNESS_TYPE=1;\n"
     f"const PortId_t n_WITNESS_RELAY_PORT=9w{RELAY_PORT};\n"
     f"const MirrorId_t n_WITNESS_SESSION=10w{SESSION_RX};\n"
     "const MirrorId_t n_WITNESS_NO_SESSION=10w0;\n", True),
    ("n_meta_field", "    bit<32> owner_diff;\n    bit<2> retry;\n", "    MirrorId_t diag_ses;\n", True),
    ("n_pragmas", "control n_Ingress(",
     '@pa_no_overlay("ingress", "ig_intr_md_for_dprsr.mirror_type")\n'
     '@pa_no_overlay("ingress", "m.diag_ses")\n', False),
    ("n_ingress_select", "  m.return_abort=(bit<1>)(8w0);\n  m.work_op=8w0;",
     "  md.mirror_type=n_WITNESS_TYPE;\n"
     "  m.diag_ses=n_WITNESS_NO_SESSION;\n"
     "  if(ig.ingress_port==n_WITNESS_RELAY_PORT){m.diag_ses=n_WITNESS_SESSION;}\n", False),
    ("n_deparser_mirror", DEPARSER, "    Mirror() n_ingress_witness;\n", True),
    ("n_deparser_emit", "    apply{\n        pkt.emit(hdr);\n    }\n}\n\n/* Generated isolated E",
     "        if(md.mirror_type==n_WITNESS_TYPE){n_ingress_witness.emit(m.diag_ses);}\n", False),
)


def derive(canonical):
    """Return the extended source and (name, canonical offset, insertion) records."""
    if sha256(canonical.encode()).hexdigest() != BASE_SHA256:
        raise ValueError("The ingress witness requires the exact matched-layout source")
    points = []
    for name, anchor, insertion, after in HUNKS:
        if canonical.count(anchor) != 1:
            raise ValueError(f"Witness anchor {name} occurs {canonical.count(anchor)} times")
        offset = canonical.index(anchor)
        if name == "n_deparser_emit":
            offset += len("    apply{\n")
        elif after:
            offset += len(anchor)
        points.append((name, offset, insertion))
    points.sort(key=lambda row: row[1])
    if len({offset for _, offset, _ in points}) != len(points):
        raise ValueError("Two witness insertions share a source offset")
    result = canonical
    for _, offset, insertion in reversed(points):
        result = result[:offset] + insertion + result[offset:]
    return result, points


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    here = Path(__file__).resolve()
    sys.path.insert(0, str(here.parents[1]))
    import build_review_fixes as review

    sealed = here.parents[3] / "p4/matched_integrity/response_only.p4"
    canonical = review.apply(sealed.read_text(encoding="utf-8"), list(review.FIXES))
    result, _ = derive(canonical)
    with args.out.open("xb") as target:
        target.write(result.encode())
    print(sha256(result.encode()).hexdigest())


if __name__ == "__main__":
    main()

