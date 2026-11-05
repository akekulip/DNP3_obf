#include <core.p4>
#include <tna.p4>
header blob_h { bit<128> d; }
header blob3_h { bit<24> d; }
header eth_h { bit<112> d; }
header ip_h { bit<160> d; }
header tcp_h { bit<256> d; }
header dl_h { bit<16> start; bit<8> len; bit<8> ctrl; bit<16> dst; bit<16> src; bit<16> crc; }
header tp_h { bit<8> d; }
header app_h { bit<32> d; }
header crc_h { bit<16> v; }
header tag_h { }
header b11_h { bit<88> d; }
header b2_h { bit<16> d; }
header b4_h { bit<32> d; }
header b5_h { bit<40> d; }
header b7_h { bit<56> d; }
header b9_h { bit<72> d; }
header pad_sel751_h { bit<120> d; }
header pad_sel787_h { bit<88> d; }
struct h_t {
    eth_h eth; ip_h ip; tcp_h tcp;
    blob_h f0; blob_h f1; blob_h f2; blob_h f3; blob_h f4; blob_h f5; blob_h f6; blob_h f7; blob_h f8; blob3_h f9;
    dl_h dl; tp_h ntp; app_h napp;
    tag_h l_sel751_tag; tag_h l_sel787_tag;
    pad_sel751_h pad_sel751;
    b11_h sel751_s0;
    b5_h sel751_s2;
    crc_h sel751_o1;
    b11_h sel751_s3;
    b5_h sel751_s5;
    crc_h sel751_o2;
    b11_h sel751_s6;
    b5_h sel751_s8;
    crc_h sel751_o3;
    b11_h sel751_s9;
    b5_h sel751_s11;
    crc_h sel751_o4;
    b11_h sel751_s12;
    b5_h sel751_s14;
    crc_h sel751_o5;
    b11_h sel751_s15;
    b5_h sel751_s17;
    crc_h sel751_o6;
    b9_h sel751_s18;
    crc_h sel751_o7;
    crc_h sel751_c1;
    crc_h sel751_c4;
    crc_h sel751_c7;
    crc_h sel751_c10;
    crc_h sel751_c13;
    crc_h sel751_c16;
    crc_h sel751_c19;
    pad_sel787_h pad_sel787;
    b4_h sel787_s0;
    crc_h sel787_o0;
    b7_h sel787_s1;
    b9_h sel787_s3;
    crc_h sel787_o1;
    b7_h sel787_s4;
    b9_h sel787_s6;
    crc_h sel787_o2;
    b7_h sel787_s7;
    b9_h sel787_s9;
    crc_h sel787_o3;
    b7_h sel787_s10;
    b9_h sel787_s12;
    crc_h sel787_o4;
    b7_h sel787_s13;
    b9_h sel787_s15;
    crc_h sel787_o5;
    b7_h sel787_s16;
    b9_h sel787_s18;
    crc_h sel787_o6;
    b7_h sel787_s19;
    b2_h sel787_s21;
    crc_h sel787_o7;
    crc_h sel787_c2;
    crc_h sel787_c5;
    crc_h sel787_c8;
    crc_h sel787_c11;
    crc_h sel787_c14;
    crc_h sel787_c17;
    crc_h sel787_c20;
    crc_h sel787_c22;
}
struct meta_t { }
parser IgP(packet_in pkt, out h_t hdr, out meta_t m, out ingress_intrinsic_metadata_t ig_intr_md) {
    state start { pkt.extract(ig_intr_md); pkt.advance(PORT_METADATA_SIZE); transition net; }
    state net { pkt.extract(hdr.eth); pkt.extract(hdr.ip); pkt.extract(hdr.tcp); transition frame1; }
    state frame1 { pkt.extract(hdr.f0); pkt.extract(hdr.f1); pkt.extract(hdr.f2); pkt.extract(hdr.f3);
                   pkt.extract(hdr.f4); pkt.extract(hdr.f5); pkt.extract(hdr.f6); pkt.extract(hdr.f7);
                   pkt.extract(hdr.f8); pkt.extract(hdr.f9); transition native; }
    state native { pkt.extract(hdr.dl); transition select(hdr.dl.len) { 8w0x73: t751; 8w0x77: t787; default: accept; } }
    state t751 { hdr.l_sel751_tag.setValid(); transition l_sel751; }
    state t787 { hdr.l_sel787_tag.setValid(); transition l_sel787; }
    state l_sel751 { pkt.extract(hdr.ntp); pkt.extract(hdr.napp); pkt.extract(hdr.sel751_s0); pkt.extract(hdr.sel751_c1); pkt.extract(hdr.sel751_s2); pkt.extract(hdr.sel751_s3); pkt.extract(hdr.sel751_c4); pkt.extract(hdr.sel751_s5); pkt.extract(hdr.sel751_s6); pkt.extract(hdr.sel751_c7); pkt.extract(hdr.sel751_s8); pkt.extract(hdr.sel751_s9); pkt.extract(hdr.sel751_c10); pkt.extract(hdr.sel751_s11); pkt.extract(hdr.sel751_s12); pkt.extract(hdr.sel751_c13); pkt.extract(hdr.sel751_s14); pkt.extract(hdr.sel751_s15); pkt.extract(hdr.sel751_c16); pkt.extract(hdr.sel751_s17); pkt.extract(hdr.sel751_s18); pkt.extract(hdr.sel751_c19); transition accept; }
    state l_sel787 { pkt.extract(hdr.ntp); pkt.extract(hdr.napp); pkt.extract(hdr.sel787_s0); pkt.extract(hdr.sel787_s1); pkt.extract(hdr.sel787_c2); pkt.extract(hdr.sel787_s3); pkt.extract(hdr.sel787_s4); pkt.extract(hdr.sel787_c5); pkt.extract(hdr.sel787_s6); pkt.extract(hdr.sel787_s7); pkt.extract(hdr.sel787_c8); pkt.extract(hdr.sel787_s9); pkt.extract(hdr.sel787_s10); pkt.extract(hdr.sel787_c11); pkt.extract(hdr.sel787_s12); pkt.extract(hdr.sel787_s13); pkt.extract(hdr.sel787_c14); pkt.extract(hdr.sel787_s15); pkt.extract(hdr.sel787_s16); pkt.extract(hdr.sel787_c17); pkt.extract(hdr.sel787_s18); pkt.extract(hdr.sel787_s19); pkt.extract(hdr.sel787_c20); pkt.extract(hdr.sel787_s21); pkt.extract(hdr.sel787_c22); transition accept; }
}
control Ig(inout h_t hdr, inout meta_t m, in ingress_intrinsic_metadata_t ig_intr_md,
           in ingress_intrinsic_metadata_from_parser_t prsr, inout ingress_intrinsic_metadata_for_deparser_t dprsr,
           inout ingress_intrinsic_metadata_for_tm_t tm) {
    CRCPolynomial<bit<16>>(16w0x3D65, true, false, false, 16w0, 16w0xFFFF) poly;
    action set_sel751() { hdr.napp.setInvalid();
        hdr.dl.len = 8w0x7e; hdr.dl.crc = 16w0x3b4f; hdr.pad_sel751.setValid(); hdr.pad_sel751.d = 0; hdr.sel751_c1.setInvalid(); hdr.sel751_c4.setInvalid(); hdr.sel751_c7.setInvalid(); hdr.sel751_c10.setInvalid(); hdr.sel751_c13.setInvalid(); hdr.sel751_c16.setInvalid(); hdr.sel751_c19.setInvalid(); }
    action set_sel787() { hdr.napp.setInvalid();
        hdr.dl.len = 8w0x7e; hdr.dl.crc = 16w0x3b4f; hdr.pad_sel787.setValid(); hdr.pad_sel787.d = 0; hdr.sel787_c2.setInvalid(); hdr.sel787_c5.setInvalid(); hdr.sel787_c8.setInvalid(); hdr.sel787_c11.setInvalid(); hdr.sel787_c14.setInvalid(); hdr.sel787_c17.setInvalid(); hdr.sel787_c20.setInvalid(); hdr.sel787_c22.setInvalid(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel751_1;
    action a_sel751_1() { hdr.sel751_o1.setValid(); hdr.sel751_o1.v = h_sel751_1.get({hdr.sel751_s0.d, hdr.sel751_s2.d}); }
    table t_sel751_1 { actions = { a_sel751_1; } size = 1; const default_action = a_sel751_1(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel751_2;
    action a_sel751_2() { hdr.sel751_o2.setValid(); hdr.sel751_o2.v = h_sel751_2.get({hdr.sel751_s3.d, hdr.sel751_s5.d}); }
    table t_sel751_2 { actions = { a_sel751_2; } size = 1; const default_action = a_sel751_2(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel751_3;
    action a_sel751_3() { hdr.sel751_o3.setValid(); hdr.sel751_o3.v = h_sel751_3.get({hdr.sel751_s6.d, hdr.sel751_s8.d}); }
    table t_sel751_3 { actions = { a_sel751_3; } size = 1; const default_action = a_sel751_3(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel751_4;
    action a_sel751_4() { hdr.sel751_o4.setValid(); hdr.sel751_o4.v = h_sel751_4.get({hdr.sel751_s9.d, hdr.sel751_s11.d}); }
    table t_sel751_4 { actions = { a_sel751_4; } size = 1; const default_action = a_sel751_4(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel751_5;
    action a_sel751_5() { hdr.sel751_o5.setValid(); hdr.sel751_o5.v = h_sel751_5.get({hdr.sel751_s12.d, hdr.sel751_s14.d}); }
    table t_sel751_5 { actions = { a_sel751_5; } size = 1; const default_action = a_sel751_5(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel751_6;
    action a_sel751_6() { hdr.sel751_o6.setValid(); hdr.sel751_o6.v = h_sel751_6.get({hdr.sel751_s15.d, hdr.sel751_s17.d}); }
    table t_sel751_6 { actions = { a_sel751_6; } size = 1; const default_action = a_sel751_6(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel751_7;
    action a_sel751_7() { hdr.sel751_o7.setValid(); hdr.sel751_o7.v = h_sel751_7.get({hdr.sel751_s18.d}); }
    table t_sel751_7 { actions = { a_sel751_7; } size = 1; const default_action = a_sel751_7(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_0;
    action a_sel787_0() { hdr.sel787_o0.setValid(); hdr.sel787_o0.v = h_sel787_0.get({hdr.ntp.d, hdr.pad_sel787.d, hdr.sel787_s0.d}); }
    table t_sel787_0 { actions = { a_sel787_0; } size = 1; const default_action = a_sel787_0(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_1;
    action a_sel787_1() { hdr.sel787_o1.setValid(); hdr.sel787_o1.v = h_sel787_1.get({hdr.sel787_s1.d, hdr.sel787_s3.d}); }
    table t_sel787_1 { actions = { a_sel787_1; } size = 1; const default_action = a_sel787_1(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_2;
    action a_sel787_2() { hdr.sel787_o2.setValid(); hdr.sel787_o2.v = h_sel787_2.get({hdr.sel787_s4.d, hdr.sel787_s6.d}); }
    table t_sel787_2 { actions = { a_sel787_2; } size = 1; const default_action = a_sel787_2(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_3;
    action a_sel787_3() { hdr.sel787_o3.setValid(); hdr.sel787_o3.v = h_sel787_3.get({hdr.sel787_s7.d, hdr.sel787_s9.d}); }
    table t_sel787_3 { actions = { a_sel787_3; } size = 1; const default_action = a_sel787_3(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_4;
    action a_sel787_4() { hdr.sel787_o4.setValid(); hdr.sel787_o4.v = h_sel787_4.get({hdr.sel787_s10.d, hdr.sel787_s12.d}); }
    table t_sel787_4 { actions = { a_sel787_4; } size = 1; const default_action = a_sel787_4(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_5;
    action a_sel787_5() { hdr.sel787_o5.setValid(); hdr.sel787_o5.v = h_sel787_5.get({hdr.sel787_s13.d, hdr.sel787_s15.d}); }
    table t_sel787_5 { actions = { a_sel787_5; } size = 1; const default_action = a_sel787_5(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_6;
    action a_sel787_6() { hdr.sel787_o6.setValid(); hdr.sel787_o6.v = h_sel787_6.get({hdr.sel787_s16.d, hdr.sel787_s18.d}); }
    table t_sel787_6 { actions = { a_sel787_6; } size = 1; const default_action = a_sel787_6(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) h_sel787_7;
    action a_sel787_7() { hdr.sel787_o7.setValid(); hdr.sel787_o7.v = h_sel787_7.get({hdr.sel787_s19.d, hdr.sel787_s21.d}); }
    table t_sel787_7 { actions = { a_sel787_7; } size = 1; const default_action = a_sel787_7(); }
    action set_tp(bit<8> v) { hdr.ntp.d = v; }
    table tp_t { key = { hdr.ntp.d: exact; } actions = { set_tp; NoAction; } size = 64;
        const entries = { 8w0xc0: set_tp(8w0x81); 8w0xc1: set_tp(8w0x82); 8w0xc2: set_tp(8w0x83); 8w0xc3: set_tp(8w0x84); 8w0xc4: set_tp(8w0x85); 8w0xc5: set_tp(8w0x86); 8w0xc6: set_tp(8w0x87); 8w0xc7: set_tp(8w0x88); 8w0xc8: set_tp(8w0x89); 8w0xc9: set_tp(8w0x8a); 8w0xca: set_tp(8w0x8b); 8w0xcb: set_tp(8w0x8c); 8w0xcc: set_tp(8w0x8d); 8w0xcd: set_tp(8w0x8e); 8w0xce: set_tp(8w0x8f); 8w0xcf: set_tp(8w0x90); 8w0xd0: set_tp(8w0x91); 8w0xd1: set_tp(8w0x92); 8w0xd2: set_tp(8w0x93); 8w0xd3: set_tp(8w0x94); 8w0xd4: set_tp(8w0x95); 8w0xd5: set_tp(8w0x96); 8w0xd6: set_tp(8w0x97); 8w0xd7: set_tp(8w0x98); 8w0xd8: set_tp(8w0x99); 8w0xd9: set_tp(8w0x9a); 8w0xda: set_tp(8w0x9b); 8w0xdb: set_tp(8w0x9c); 8w0xdc: set_tp(8w0x9d); 8w0xdd: set_tp(8w0x9e); 8w0xde: set_tp(8w0x9f); 8w0xdf: set_tp(8w0xa0); 8w0xe0: set_tp(8w0xa1); 8w0xe1: set_tp(8w0xa2); 8w0xe2: set_tp(8w0xa3); 8w0xe3: set_tp(8w0xa4); 8w0xe4: set_tp(8w0xa5); 8w0xe5: set_tp(8w0xa6); 8w0xe6: set_tp(8w0xa7); 8w0xe7: set_tp(8w0xa8); 8w0xe8: set_tp(8w0xa9); 8w0xe9: set_tp(8w0xaa); 8w0xea: set_tp(8w0xab); 8w0xeb: set_tp(8w0xac); 8w0xec: set_tp(8w0xad); 8w0xed: set_tp(8w0xae); 8w0xee: set_tp(8w0xaf); 8w0xef: set_tp(8w0xb0); 8w0xf0: set_tp(8w0xb1); 8w0xf1: set_tp(8w0xb2); 8w0xf2: set_tp(8w0xb3); 8w0xf3: set_tp(8w0xb4); 8w0xf4: set_tp(8w0xb5); 8w0xf5: set_tp(8w0xb6); 8w0xf6: set_tp(8w0xb7); 8w0xf7: set_tp(8w0xb8); 8w0xf8: set_tp(8w0xb9); 8w0xf9: set_tp(8w0xba); 8w0xfa: set_tp(8w0xbb); 8w0xfb: set_tp(8w0xbc); 8w0xfc: set_tp(8w0xbd); 8w0xfd: set_tp(8w0xbe); 8w0xfe: set_tp(8w0xbf); 8w0xff: set_tp(8w0x80); } default_action = NoAction(); }
    apply { tm.ucast_egress_port = 9w1; tp_t.apply(); if (hdr.l_sel751_tag.isValid()) { set_sel751(); t_sel751_1.apply(); t_sel751_2.apply(); t_sel751_3.apply(); t_sel751_4.apply(); t_sel751_5.apply(); t_sel751_6.apply(); t_sel751_7.apply(); } else if (hdr.l_sel787_tag.isValid()) { set_sel787(); t_sel787_0.apply(); t_sel787_1.apply(); t_sel787_2.apply(); t_sel787_3.apply(); t_sel787_4.apply(); t_sel787_5.apply(); t_sel787_6.apply(); t_sel787_7.apply(); } }
}
control IgD(packet_out pkt, inout h_t hdr, in meta_t m, in ingress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
parser EgP(packet_in pkt, out h_t hdr, out meta_t m, out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); transition accept; }
}
control Eg(inout h_t hdr, inout meta_t m, in egress_intrinsic_metadata_t eg,
           in egress_intrinsic_metadata_from_parser_t prsr, inout egress_intrinsic_metadata_for_deparser_t dprsr,
           inout egress_intrinsic_metadata_for_output_port_t oport) { apply { } }
control EgD(packet_out pkt, inout h_t hdr, in meta_t m, in egress_intrinsic_metadata_for_deparser_t d) {
    apply { pkt.emit(hdr); }
}
Pipeline(IgP(), Ig(), IgD(), EgP(), Eg(), EgD()) pipe;
Switch(pipe) main;
