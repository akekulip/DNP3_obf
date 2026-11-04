/* Standalone SDE legality probe. The 292-byte admission policy keeps the
 * ingress packet-length method live. Its runtime units/FCS convention are
 * deliberately unqualified until the compiler and model establish them. */
#include <core.p4>
#include <tna.p4>

header unused_h { bit<8> value; }
struct headers_t { unused_h unused; }
struct metadata_t { bit<32> observed_length; }

parser length_IgParser(packet_in pkt, out headers_t hdr, out metadata_t m,
                       out ingress_intrinsic_metadata_t ig) {
    state start {
        pkt.extract(ig);
        pkt.advance(PORT_METADATA_SIZE);
        m.observed_length = pkt.length();
        transition accept;
    }
}

control length_Ingress(inout headers_t hdr, inout metadata_t m,
                       in ingress_intrinsic_metadata_t ig,
                       in ingress_intrinsic_metadata_from_parser_t prs,
                       inout ingress_intrinsic_metadata_for_deparser_t md,
                       inout ingress_intrinsic_metadata_for_tm_t tm) {
    apply {
        if (m.observed_length != 32w292) { md.drop_ctl = 3w1; }
        tm.ucast_egress_port = 9w9;
        tm.bypass_egress = 1w1;
    }
}

control length_IgDeparser(packet_out pkt, inout headers_t hdr,
                         in metadata_t m,
                         in ingress_intrinsic_metadata_for_deparser_t md) {
    apply { }
}

parser empty_EgParser(packet_in pkt, out headers_t hdr, out metadata_t m,
                      out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); transition accept; }
}
control empty_Egress(inout headers_t hdr, inout metadata_t m,
                     in egress_intrinsic_metadata_t eg,
                     in egress_intrinsic_metadata_from_parser_t prs,
                     inout egress_intrinsic_metadata_for_deparser_t md,
                     inout egress_intrinsic_metadata_for_output_port_t port) {
    apply { }
}
control empty_EgDeparser(packet_out pkt, inout headers_t hdr,
                         in metadata_t m,
                         in egress_intrinsic_metadata_for_deparser_t md) {
    apply { }
}

Pipeline(length_IgParser(), length_Ingress(), length_IgDeparser(),
         empty_EgParser(), empty_Egress(), empty_EgDeparser()) p0;
Switch(p0) main;
