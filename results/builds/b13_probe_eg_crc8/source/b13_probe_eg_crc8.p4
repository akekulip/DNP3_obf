#include <core.p4>
#include <tna.p4>
header b14_h { bit<112> d; }
header b16_h { bit<128> d; }
struct ig_h {
    b14_h h0;
}
struct eg_h {
    b16_h h0;
    b16_h h1;
    b16_h h2;
    b16_h h3;
    b16_h h4;
    b16_h h5;
    b16_h h6;
    b16_h h7;
}
struct meta_t { }
parser IgP(packet_in pkt, out ig_h hdr, out meta_t m, out ingress_intrinsic_metadata_t ig_intr_md) {
    state start { pkt.extract(ig_intr_md); pkt.advance(PORT_METADATA_SIZE); transition body; }
    state body { pkt.extract(hdr.h0); transition accept; }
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
    state body { pkt.extract(hdr.h0); pkt.extract(hdr.h1); pkt.extract(hdr.h2); pkt.extract(hdr.h3); pkt.extract(hdr.h4); pkt.extract(hdr.h5); pkt.extract(hdr.h6); pkt.extract(hdr.h7); transition accept; }
}
control Eg(inout eg_h hdr, inout meta_t m, in egress_intrinsic_metadata_t eg,
           in egress_intrinsic_metadata_from_parser_t prsr, inout egress_intrinsic_metadata_for_deparser_t dprsr,
           inout egress_intrinsic_metadata_for_output_port_t oport) {
    CRCPolynomial<bit<16>>(16w0x3D65, true, false, false, 16w0, 16w0xFFFF) poly;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash0;
    action crc0() { hdr.h0.d[15:0] = hash0.get({hdr.h0.d}); }
    table crc0_t { actions = { crc0; } size = 1; const default_action = crc0(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash1;
    action crc1() { hdr.h1.d[15:0] = hash1.get({hdr.h1.d}); }
    table crc1_t { actions = { crc1; } size = 1; const default_action = crc1(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash2;
    action crc2() { hdr.h2.d[15:0] = hash2.get({hdr.h2.d}); }
    table crc2_t { actions = { crc2; } size = 1; const default_action = crc2(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash3;
    action crc3() { hdr.h3.d[15:0] = hash3.get({hdr.h3.d}); }
    table crc3_t { actions = { crc3; } size = 1; const default_action = crc3(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash4;
    action crc4() { hdr.h4.d[15:0] = hash4.get({hdr.h4.d}); }
    table crc4_t { actions = { crc4; } size = 1; const default_action = crc4(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash5;
    action crc5() { hdr.h5.d[15:0] = hash5.get({hdr.h5.d}); }
    table crc5_t { actions = { crc5; } size = 1; const default_action = crc5(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash6;
    action crc6() { hdr.h6.d[15:0] = hash6.get({hdr.h6.d}); }
    table crc6_t { actions = { crc6; } size = 1; const default_action = crc6(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash7;
    action crc7() { hdr.h7.d[15:0] = hash7.get({hdr.h7.d}); }
    table crc7_t { actions = { crc7; } size = 1; const default_action = crc7(); }
    apply { crc0_t.apply(); crc1_t.apply(); crc2_t.apply(); crc3_t.apply(); crc4_t.apply(); crc5_t.apply(); crc6_t.apply(); crc7_t.apply(); }
}
control EgD(packet_out pkt, inout eg_h hdr, in meta_t m, in egress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
Pipeline(IgP(), Ig(), IgD(), EgP(), Eg(), EgD()) pipe;
Switch(pipe) main;
