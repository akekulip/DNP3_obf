/* Measurement only: compare zero and four bytes of ingress growth.
 * Every supplied byte remains opaque; no length admission is implemented. */
#include <core.p4>
#include <tna.p4>

header prefix_h { bit<32> value; }
header observation_h { bit<16> value; }
struct headers_t { prefix_h prefix; observation_h observation; }
struct metadata_t { bit<1> unused; }

parser growth_IgParser(packet_in pkt, out headers_t hdr, out metadata_t m,
                       out ingress_intrinsic_metadata_t ig) {
    state start { pkt.extract(ig); pkt.advance(PORT_METADATA_SIZE); transition accept; }
}
control growth_Ingress(inout headers_t hdr, inout metadata_t m,
                       in ingress_intrinsic_metadata_t ig,
                       in ingress_intrinsic_metadata_from_parser_t prs,
                       inout ingress_intrinsic_metadata_for_deparser_t md,
                       inout ingress_intrinsic_metadata_for_tm_t tm) {
    apply {
        if (ig.ingress_port == 9w48) {
            hdr.prefix.setValid();
            hdr.prefix.value = 32w0x4c504734;
        }
        tm.ucast_egress_port = 9w9;
        tm.bypass_egress = 1w0;
    }
}
control growth_IgDeparser(packet_out pkt, inout headers_t hdr,
                         in metadata_t m,
                         in ingress_intrinsic_metadata_for_deparser_t md) {
    apply { pkt.emit(hdr.prefix); }
}
parser growth_EgParser(packet_in pkt, out headers_t hdr, out metadata_t m,
                       out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); transition accept; }
}
control growth_Egress(inout headers_t hdr, inout metadata_t m,
                      in egress_intrinsic_metadata_t eg,
                      in egress_intrinsic_metadata_from_parser_t prs,
                      inout egress_intrinsic_metadata_for_deparser_t md,
                      inout egress_intrinsic_metadata_for_output_port_t port) {
    apply {
        hdr.observation.setValid();
        hdr.observation.value = eg.pkt_length;
    }
}
control growth_EgDeparser(packet_out pkt, inout headers_t hdr,
                         in metadata_t m,
                         in egress_intrinsic_metadata_for_deparser_t md) {
    apply { pkt.emit(hdr.observation); }
}

Pipeline(growth_IgParser(), growth_Ingress(), growth_IgDeparser(),
         growth_EgParser(), growth_Egress(), growth_EgDeparser()) p0;
Switch(p0) main;
