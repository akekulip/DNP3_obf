/* Measurement only. All inputs are forwarded. The observation reports the
 * egress intrinsic length without assuming its relation to ingress growth. */
#include <core.p4>
#include <tna.p4>

header word_h { bit<16> value; }
struct headers_t { word_h prefix; word_h observation; }
struct metadata_t { bit<1> unused; }

parser length_IgParser(packet_in pkt, out headers_t hdr, out metadata_t m,
                       out ingress_intrinsic_metadata_t ig) {
    state start { pkt.extract(ig); pkt.advance(PORT_METADATA_SIZE); transition accept; }
}
control length_Ingress(inout headers_t hdr, inout metadata_t m,
                       in ingress_intrinsic_metadata_t ig,
                       in ingress_intrinsic_metadata_from_parser_t prs,
                       inout ingress_intrinsic_metadata_for_deparser_t md,
                       inout ingress_intrinsic_metadata_for_tm_t tm) {
    apply {
        hdr.prefix.setValid();
        hdr.prefix.value = 16w0x4c50;
        tm.ucast_egress_port = 9w9;
        tm.bypass_egress = 1w0;
    }
}
control length_IgDeparser(packet_out pkt, inout headers_t hdr,
                         in metadata_t m,
                         in ingress_intrinsic_metadata_for_deparser_t md) {
    apply { pkt.emit(hdr.prefix); }
}
parser length_EgParser(packet_in pkt, out headers_t hdr, out metadata_t m,
                       out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); pkt.extract(hdr.prefix); transition accept; }
}
control length_Egress(inout headers_t hdr, inout metadata_t m,
                      in egress_intrinsic_metadata_t eg,
                      in egress_intrinsic_metadata_from_parser_t prs,
                      inout egress_intrinsic_metadata_for_deparser_t md,
                      inout egress_intrinsic_metadata_for_output_port_t port) {
    apply {
        hdr.observation.setValid();
        hdr.observation.value = eg.pkt_length;
    }
}
control length_EgDeparser(packet_out pkt, inout headers_t hdr,
                         in metadata_t m,
                         in egress_intrinsic_metadata_for_deparser_t md) {
    apply { pkt.emit(hdr.observation); pkt.emit(hdr.prefix); }
}

Pipeline(length_IgParser(), length_Ingress(), length_IgDeparser(),
         length_EgParser(), length_Egress(), length_EgDeparser()) p0;
Switch(p0) main;
