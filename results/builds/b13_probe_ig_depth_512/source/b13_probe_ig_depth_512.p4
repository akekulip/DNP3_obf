#include <core.p4>
#include <tna.p4>
header b14_h { bit<112> d; }
header b16_h { bit<128> d; }
struct ig_h {
    b16_h h0;
    b16_h h1;
    b16_h h2;
    b16_h h3;
    b16_h h4;
    b16_h h5;
    b16_h h6;
    b16_h h7;
    b16_h h8;
    b16_h h9;
    b16_h h10;
    b16_h h11;
    b16_h h12;
    b16_h h13;
    b16_h h14;
    b16_h h15;
    b16_h h16;
    b16_h h17;
    b16_h h18;
    b16_h h19;
    b16_h h20;
    b16_h h21;
    b16_h h22;
    b16_h h23;
    b16_h h24;
    b16_h h25;
    b16_h h26;
    b16_h h27;
    b16_h h28;
    b16_h h29;
    b16_h h30;
    b16_h h31;
}
struct eg_h {
    b14_h h0;
}
struct meta_t { }
parser IgP(packet_in pkt, out ig_h hdr, out meta_t m, out ingress_intrinsic_metadata_t ig_intr_md) {
    state start { pkt.extract(ig_intr_md); pkt.advance(PORT_METADATA_SIZE); transition body; }
    state body { pkt.extract(hdr.h0); pkt.extract(hdr.h1); pkt.extract(hdr.h2); pkt.extract(hdr.h3); pkt.extract(hdr.h4); pkt.extract(hdr.h5); pkt.extract(hdr.h6); pkt.extract(hdr.h7); pkt.extract(hdr.h8); pkt.extract(hdr.h9); pkt.extract(hdr.h10); pkt.extract(hdr.h11); pkt.extract(hdr.h12); pkt.extract(hdr.h13); pkt.extract(hdr.h14); pkt.extract(hdr.h15); pkt.extract(hdr.h16); pkt.extract(hdr.h17); pkt.extract(hdr.h18); pkt.extract(hdr.h19); pkt.extract(hdr.h20); pkt.extract(hdr.h21); pkt.extract(hdr.h22); pkt.extract(hdr.h23); pkt.extract(hdr.h24); pkt.extract(hdr.h25); pkt.extract(hdr.h26); pkt.extract(hdr.h27); pkt.extract(hdr.h28); pkt.extract(hdr.h29); pkt.extract(hdr.h30); pkt.extract(hdr.h31); transition accept; }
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
    state body { pkt.extract(hdr.h0); transition accept; }
}
control Eg(inout eg_h hdr, inout meta_t m, in egress_intrinsic_metadata_t eg,
           in egress_intrinsic_metadata_from_parser_t prsr, inout egress_intrinsic_metadata_for_deparser_t dprsr,
           inout egress_intrinsic_metadata_for_output_port_t oport) {
    CRCPolynomial<bit<16>>(16w0x3D65, true, false, false, 16w0, 16w0xFFFF) poly;
    apply {  }
}
control EgD(packet_out pkt, inout eg_h hdr, in meta_t m, in egress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
Pipeline(IgP(), Ig(), IgD(), EgP(), Eg(), EgD()) pipe;
Switch(pipe) main;
