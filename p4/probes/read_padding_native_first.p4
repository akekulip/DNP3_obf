/* Isolated x diagnostic. Production x text is pinned by lin/model_read_padding.py.
 * This stub creates no N/T/E admission, ownership, timing or TCP translation. */
#include <core.p4>
#include <tna.p4>
header t_tev_t { bit<32> epoch; bit<32> wgen; bit<32> t0q; bit<8> kind; bit<8> stage; bit<16> reserved; }
header t_ethernet_t { bit<48> dst; bit<48> src; bit<16> type; }
struct diag_headers_t { t_tev_t tev; }
struct diag_meta_t { bit<1> unused; }
parser diag_IgParser(packet_in pkt, out diag_headers_t hdr, out diag_meta_t m,
                     out ingress_intrinsic_metadata_t ig) {
    state start { pkt.extract(ig); pkt.advance(PORT_METADATA_SIZE); m.unused=0; transition tev; }
    state tev { pkt.extract(hdr.tev); transition accept; }
}
control diag_Ingress(inout diag_headers_t hdr, inout diag_meta_t m,
                     in ingress_intrinsic_metadata_t ig,
                     in ingress_intrinsic_metadata_from_parser_t prs,
                     inout ingress_intrinsic_metadata_for_deparser_t md,
                     inout ingress_intrinsic_metadata_for_tm_t tm) {
    apply { if (ig.ingress_port == 9w9) { tm.ucast_egress_port=9w180; }
            else { md.drop_ctl=1; } }
}
control diag_IgDeparser(packet_out pkt, inout diag_headers_t hdr,
                        in diag_meta_t m, in ingress_intrinsic_metadata_for_deparser_t md) {
    apply { pkt.emit(hdr.tev); }
}
parser diag_EmptyEgParser(packet_in pkt, out diag_headers_t hdr, out diag_meta_t m,
                          out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); m.unused=0; transition accept; }
}
control diag_EmptyEgress(inout diag_headers_t hdr, inout diag_meta_t m,
                        in egress_intrinsic_metadata_t eg,
                        in egress_intrinsic_metadata_from_parser_t prs,
                        inout egress_intrinsic_metadata_for_deparser_t md,
                        inout egress_intrinsic_metadata_for_output_port_t port) { apply {} }
control diag_EmptyEgDeparser(packet_out pkt, inout diag_headers_t hdr,
                            in diag_meta_t m, in egress_intrinsic_metadata_for_deparser_t md) { apply {} }
/* ==== pipe-1 egress: current two-READ prefix construction and checksums ==== */
/* Offline x-only split carrier contract: lin/split_x_notes.md. N/T/E are unchanged. */
const bit<16> x_SPLIT_MAGIC = 16w0x4c53;
const bit<8> x_SPLIT_RAW_FIRST = 8w0x30;
const bit<8> x_SPLIT_RAW_TAIL = 8w0x23;
const bit<8> x_SPLIT_PREPARED_FIRST = 8w0x80;
const bit<8> x_SPLIT_PREPARED_TAIL = 8w0x81;
const bit<56> x_SPLIT_PREFIX_OBJECT = 56w0x01020100040304;
const bit<56> x_SPLIT_TAIL_OBJECT = 56w0x01020104040404;
const bit<40> x_SPLIT_EXISTING_G10_OBJECT = 40w0x0a02000016;
const bit<16> x_SPLIT_TCP_SOURCE = 16w20000;
#ifndef LIN_SPLIT_MASTER_PORT
const bit<16> x_SPLIT_TCP_DEST = 16w54321;
#else
const bit<16> x_SPLIT_TCP_DEST = LIN_SPLIT_MASTER_PORT;
#endif
const bit<16> x_SPLIT_PREFIX_CRC_XOR = 16w0x79bf;
const bit<64> x_SPLIT_TAIL_HEADER = 64w0x05644e4401000000;
const bit<16> x_SPLIT_TAIL_HEADER_CRC = 16w0x0cb2;
const bit<64> x_SPLIT_NATIVE_TAIL_HEADER = 64w0x0564464401000000;
const bit<16> x_SPLIT_NATIVE_TAIL_HEADER_CRC = 16w0xd028;
#ifndef LIN_SPLIT_PADDING_ONLINE
#define LIN_SPLIT_PADDING_ONLINE 0
#endif
#if LIN_SPLIT_PADDING_ONLINE
const bit<8> x_SPLIT_POINT = 8w1;
const bit<32> x_SPLIT_POINTS4 = 32w0x01010101;
#else
const bit<8> x_SPLIT_POINT = 8w0;
const bit<32> x_SPLIT_POINTS4 = 32w0;
#endif
header x_ip_h { bit<4> version; bit<4> ihl; bit<8> tos; bit<16> len; bit<16> id; bit<3> flags;
              bit<13> frag; bit<8> ttl; bit<8> proto; bit<16> checksum; bit<32> src; bit<32> dst; }
header x_tcp_h { bit<16> sport; bit<16> dport; bit<32> seq; bit<32> ack; bit<4> offset; bit<4> reserved;
               bit<8> flags; bit<16> window; bit<16> checksum; bit<16> urgent; }
header x_dl_h { bit<16> start; bit<8> len; bit<8> ctrl; bit<16> dst; bit<16> src; bit<16> crc; }
header x_rh_h { bit<8> tpctrl; bit<8> appctrl; bit<8> func; bit<16> iin; }
header x_robj_h { bit<8> g_group; bit<8> g_var; bit<8> g_qual; bit<8> g_start; bit<8> g_stop; }
header x_d32_h { bit<32> d; }
header x_d16_h { bit<16> d; }
header x_crc_h { bit<16> crc; }
header x_pl_u_h { bit<8> tp; bit<32> app; bit<56> padobj; bit<32> padobj2; }   // mixed prefix block 0 (16 B)
header x_pl_u2_h { bit<8> tp; bit<32> app; bit<56> padobj; }                   // full prefix block 0 (12 B)
header x_pl_z_h { bit<64> w0;bit<64> w1;bit<48> w2; }                                                  // mixed prefix blocks 1-2 (22 B)
header x_ts12_h{bit<32> a;bit<32> b;bit<32> c;}
header x_split_b0_h { bit<8> tp; bit<120> data; }
header x_split_data_h { bit<128> data; }
header x_split_b2_compact_h { bit<40> before; bit<48> after; }
header x_split_b3_h { bit<128> data; bit<16> crc; }
header x_split_tail_h { bit<8> data; bit<16> crc; }
header x_split_last_h { bit<8> original; bit<56> object_header; bit<8> point; bit<16> crc; }
header x_split_eth_h { bit<48> dst; bit<48> src; }
header x_split_ip_h { bit<8> tos; bit<16> len; bit<16> id; bit<3> flags; bit<13> frag;
    bit<8> ttl; bit<16> checksum; bit<32> src; bit<32> dst; }
header x_split_tcp_h { bit<32> seq; bit<32> ack; bit<8> flags; bit<16> window; bit<16> checksum; bit<8> ts_first; }
header x_split_ts_h { bit<24> value; bit<32> echo; }
struct x_headers_t { t_tev_t tev; t_ethernet_t eth; x_ip_h ip; x_tcp_h tcp; x_ts12_h tso; x_dl_h pll; x_pl_u_h plu; x_pl_u2_h plu2;
                     x_crc_h pluc; x_pl_z_h plz; x_dl_h dl; x_rh_h rh; x_robj_h robj; x_d32_h p03; x_d16_h p45; x_crc_h c0;
                     x_split_b0_h sb0; x_crc_h sc0; x_split_data_h sb1; x_crc_h sc1; x_split_data_h sb2; x_crc_h sc2;
                     x_split_b3_h sb3; x_split_tail_h stail; x_split_last_h slast;
                     x_split_eth_h seth; x_split_ip_h sip; x_split_tcp_h stcp; x_split_ts_h sts;
                     x_split_b2_compact_h sb2c; }
struct x_meta_t { bit<16> residual; bit<16> len_delta; bit<8> pl_tp; bit<8> co_tp; bit<16> pl_uc; bit<16> pl_uc2;
                  bit<16> co_c0; bit<16> in_rb0; bit<1> pad; bit<1> full; bit<1> conn_ok; bit<2> p1_res; bit<1> mx; bit<1> fl;
                  bit<8> split; bit<1> split_prepared; bit<1> split_first_ready; bit<8> split_tail_ready;
                  bit<1> split_tail_checksum; bit<1> split_tail_native_checksum;
                  bit<16> s_co; bit<16> s_crc0; bit<16> s_crc1; bit<16> s_crc2; bit<16> s_crcl; }
parser x_EgParser(packet_in pkt, out x_headers_t hdr, out x_meta_t m, out egress_intrinsic_metadata_t eg) {
    Checksum() tcp_old;
    state start { pkt.extract(eg); m.pad = 0; m.full = 0; m.len_delta = 0; m.conn_ok = 0; m.mx = 0; m.fl = 0; m.p1_res = 2w2;
        m.split = 0; m.split_prepared = 0; m.split_first_ready = 0; m.split_tail_ready = 0;
        m.split_tail_checksum = 0; m.split_tail_native_checksum = 0;
        transition select(eg.egress_port) { 9w180: tev; default: accept; } }
    state tev { pkt.extract(hdr.tev); transition select(hdr.tev.kind, hdr.tev.stage, hdr.tev.reserved) {
        (8w11, x_SPLIT_RAW_FIRST, x_SPLIT_MAGIC): split_first_mark;
        (8w11, x_SPLIT_RAW_TAIL, x_SPLIT_MAGIC): split_tail_mark;
        (8w11, 8w0x22, x_SPLIT_MAGIC): split_reject;
        (8w11, 8w0x20, x_SPLIT_MAGIC): split_reject;
        (8w11, 8w0x21, x_SPLIT_MAGIC): split_reject;
        (8w11, 8w0, _): eth; default: accept; } }
    state split_reject { m.split = 8w255; transition accept; }
    state split_first_mark { m.split = 8w1; transition native_first_eth; }
    /* Only raw48 carries the validated native network/payload. Tail35 remains compact. */
    state native_first_eth { pkt.extract(hdr.eth); transition select(hdr.eth.type) {
        16w0x0800: native_first_ip; default: split_reject; } }
    state native_first_ip { pkt.extract(hdr.ip);
        transition select(hdr.ip.version, hdr.ip.ihl, hdr.ip.proto, hdr.ip.len) {
            (4w4, 4w5, 8w6, 16w344): native_first_frag; default: split_reject; } }
    state native_first_frag { transition select(hdr.ip.frag, hdr.ip.flags) {
        (13w0, 3w0): native_first_tcp; (13w0, 3w2): native_first_tcp; default: split_reject; } }
    state native_first_tcp { pkt.extract(hdr.tcp);
        tcp_old.subtract({hdr.tcp.checksum});
        tcp_old.subtract_all_and_deposit(m.residual);
        transition select(hdr.tcp.sport, hdr.tcp.dport) {
            (x_SPLIT_TCP_SOURCE, x_SPLIT_TCP_DEST): native_first_tcp_shape; default: split_reject; } }
    @dontmerge("egress")
    state native_first_tcp_shape { transition select(hdr.tcp.offset, hdr.tcp.reserved, hdr.tcp.urgent) {
        (4w8, 4w0, 16w0): native_first_ts; default: split_reject; } }
    state native_first_ts { pkt.extract(hdr.tso); transition select(hdr.tso.a) {
        32w0x0101080a: split_dl; default: split_reject; } }
    state split_tail_mark { m.split = 8w2; transition split_eth; }
    state split_eth {
        pkt.extract(hdr.seth); hdr.eth.setValid(); hdr.eth.dst = hdr.seth.dst; hdr.eth.src = hdr.seth.src;
        hdr.eth.type = 16w0x0800; hdr.seth.setInvalid(); transition split_ip;
    }
    state split_ip {
        pkt.extract(hdr.sip); hdr.ip.setValid();
        hdr.ip.tos = hdr.sip.tos; hdr.ip.len = hdr.sip.len; hdr.ip.id = hdr.sip.id;
        hdr.ip.flags = hdr.sip.flags; hdr.ip.frag = hdr.sip.frag; hdr.ip.ttl = hdr.sip.ttl;
        hdr.ip.checksum = hdr.sip.checksum; hdr.ip.src = hdr.sip.src; hdr.ip.dst = hdr.sip.dst;
        hdr.sip.setInvalid(); transition split_ip_shape;
    }
    state split_ip_shape { transition select(hdr.ip.len, hdr.tev.stage) {
        (16w116, x_SPLIT_RAW_TAIL): split_ip_frag; default: split_reject; } }
    state split_ip_frag { transition select(hdr.ip.frag, hdr.ip.flags) {
        (13w0, 3w0): split_tcp; (13w0, 3w2): split_tcp; default: split_reject; } }
    state split_tcp {
        pkt.extract(hdr.stcp); hdr.tcp.setValid(); hdr.tcp.sport = x_SPLIT_TCP_SOURCE; hdr.tcp.dport = x_SPLIT_TCP_DEST;
        hdr.tcp.seq = hdr.stcp.seq; hdr.tcp.ack = hdr.stcp.ack;
        hdr.tcp.flags = hdr.stcp.flags; hdr.tcp.window = hdr.stcp.window; hdr.tcp.checksum = hdr.stcp.checksum; hdr.tcp.urgent = 16w0;
        tcp_old.subtract({hdr.stcp.checksum, hdr.stcp.ts_first});
        /* The virtual TS marker stays in the residual; split deparsers add only carried TS bytes. */
        tcp_old.subtract_all_and_deposit(m.residual);
        transition split_ts;
    }
    state split_ts {
        pkt.extract(hdr.sts); hdr.tso.setValid(); hdr.tso.a = 32w0x0101080a; hdr.tso.c = hdr.sts.echo;
        transition split_b0;
    }
    state split_dl { pkt.extract(hdr.dl); transition select(hdr.dl.len) { 8w0xff: dl_start; default: split_reject; } }
    state eth { pkt.extract(hdr.eth); transition select(hdr.eth.type) { 16w0x0800: ip; default: accept; } }
    state ip { pkt.extract(hdr.ip);
        transition select(hdr.ip.version, hdr.ip.ihl, hdr.ip.proto) { (4w4, 4w5, 8w6): ip_len; default: accept; } }
    state ip_len { transition select(hdr.ip.len) { 16w143: ip_frag; 16w186: ip_frag; default: accept; } }
    state ip_frag { transition select(hdr.ip.frag, hdr.ip.flags) { (13w0, 3w0): tcp; (13w0, 3w2): tcp; default: accept; } }
    state tcp { pkt.extract(hdr.tcp);
        tcp_old.subtract({hdr.tcp.checksum});
        tcp_old.subtract_all_and_deposit(m.residual);
        transition select(hdr.tcp.offset) { 4w8: ts12; default: accept; } }
    state ts12 { pkt.extract(hdr.tso); transition select(hdr.tso.a) { 32w0x0101080a: dl; default: accept; } }
    state dl { pkt.extract(hdr.dl); transition select(hdr.dl.len) { 8w0x4c: dl_start; 8w0x73: dl_start; default: accept; } }
    state dl_start { transition select(hdr.dl.start) { 16w0x0564: b0; default: accept; } }
    state b0 { pkt.extract(hdr.rh); pkt.extract(hdr.robj); pkt.extract(hdr.p03); pkt.extract(hdr.p45); pkt.extract(hdr.c0); transition accept; }
    state split_b0 { pkt.extract(hdr.sb0); transition split_b1; }
    state split_b1 { pkt.extract(hdr.sb1); transition split_b2; }
    state split_b2 { pkt.extract(hdr.sb2c); transition split_b3; }
    state split_b3 { pkt.extract(hdr.sb3); transition split_tail; }
    state split_tail { pkt.extract(hdr.stail); m.split_tail_ready = 8w1; transition accept; }
}
@pa_solitary("egress","m.in_rb0")
@pa_no_pack("p1","egress","hdr.ip.checksum.$deparse_original_csum","hdr.ip.checksum.$deparse_updated_csum_0","hdr.tcp.checksum.$deparse_original_csum","hdr.tcp.checksum.$deparse_updated_csum_0","hdr.tcp.checksum.$deparse_updated_csum_1","hdr.tcp.checksum.$deparse_updated_csum_2","hdr.tcp.checksum.$deparse_updated_csum_3","hdr.tcp.checksum.$deparse_updated_csum_4","eg_intr_md_for_dprsr.drop_ctl")
@pa_no_overlay("p1","egress","hdr.sb2c.before")
control x_Egress(inout x_headers_t hdr, inout x_meta_t m, in egress_intrinsic_metadata_t eg,
                 in egress_intrinsic_metadata_from_parser_t eg_prsr_md,
                 inout egress_intrinsic_metadata_for_deparser_t eg_dprsr_md,
                 inout egress_intrinsic_metadata_for_output_port_t eg_oport_md) {
    CRCPolynomial<bit<16>>(16w0x3D65, true, false, false, 16w0, 16w0xFFFF) poly;
    action restore_split_headers() { hdr.ip.version = 4w4; hdr.ip.ihl = 4w5; hdr.ip.proto = 8w6;
        hdr.tcp.offset = 4w8; hdr.tcp.reserved = 4w0;
        hdr.tso.b = hdr.stcp.ts_first ++ hdr.sts.value;
        hdr.stcp.setInvalid(); hdr.sts.setInvalid(); }
    table restore_split_headers_t { actions = { restore_split_headers; } size = 1;
        const default_action = restore_split_headers(); }
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_in_rb0;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_pl_uc;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_pl_uc2;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_co_c0;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_split_co;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_split_b0;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_split_b1;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_split_b2;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_split_last;
    action crc_split_co() { m.s_co = hash_split_co.get({m.co_tp, x_SPLIT_POINTS4,
        hdr.robj.g_group, hdr.robj.g_var, hdr.robj.g_qual, hdr.robj.g_start, hdr.robj.g_stop, hdr.p03.d, hdr.p45.d}); }
    table crc_split_co_t { actions = { crc_split_co; } size = 1; const default_action = crc_split_co(); }
    action crc_split_b0() { m.s_crc0 = hash_split_b0.get({hdr.sb0.tp, hdr.sb0.data}); }
    table crc_split_b0_t { actions = { crc_split_b0; } size = 1; const default_action = crc_split_b0(); }
    action crc_split_b1() { m.s_crc1 = hash_split_b1.get({hdr.sb1.data}); }
    table crc_split_b1_t { actions = { crc_split_b1; } size = 1; const default_action = crc_split_b1(); }
    action crc_split_b2() { m.s_crc2 = hash_split_b2.get({hdr.sb2.data}); }
    table crc_split_b2_t { actions = { crc_split_b2; } size = 1; const default_action = crc_split_b2(); }
    action crc_split_last() { m.s_crcl = hash_split_last.get({hdr.slast.original, x_SPLIT_TAIL_OBJECT, x_SPLIT_POINT}); }
    table crc_split_last_t { actions = { crc_split_last; } size = 1; const default_action = crc_split_last(); }
    action set_split_tp(bit<8> a, bit<8> b) { m.pl_tp = a; m.co_tp = b; }
    table split_tp_t { key = { hdr.rh.tpctrl : exact; } actions = { set_split_tp; NoAction; }
        size = 64; const default_action = NoAction();
        const entries = { (8w0x40): set_split_tp(8w0x40, 8w0x01);(8w0x41): set_split_tp(8w0x41, 8w0x02);(8w0x42): set_split_tp(8w0x42, 8w0x03);(8w0x43): set_split_tp(8w0x43, 8w0x04);(8w0x44): set_split_tp(8w0x44, 8w0x05);(8w0x45): set_split_tp(8w0x45, 8w0x06);(8w0x46): set_split_tp(8w0x46, 8w0x07);(8w0x47): set_split_tp(8w0x47, 8w0x08);(8w0x48): set_split_tp(8w0x48, 8w0x09);(8w0x49): set_split_tp(8w0x49, 8w0x0a);(8w0x4a): set_split_tp(8w0x4a, 8w0x0b);(8w0x4b): set_split_tp(8w0x4b, 8w0x0c);(8w0x4c): set_split_tp(8w0x4c, 8w0x0d);(8w0x4d): set_split_tp(8w0x4d, 8w0x0e);(8w0x4e): set_split_tp(8w0x4e, 8w0x0f);(8w0x4f): set_split_tp(8w0x4f, 8w0x10);(8w0x50): set_split_tp(8w0x50, 8w0x11);(8w0x51): set_split_tp(8w0x51, 8w0x12);(8w0x52): set_split_tp(8w0x52, 8w0x13);(8w0x53): set_split_tp(8w0x53, 8w0x14);(8w0x54): set_split_tp(8w0x54, 8w0x15);(8w0x55): set_split_tp(8w0x55, 8w0x16);(8w0x56): set_split_tp(8w0x56, 8w0x17);(8w0x57): set_split_tp(8w0x57, 8w0x18);(8w0x58): set_split_tp(8w0x58, 8w0x19);(8w0x59): set_split_tp(8w0x59, 8w0x1a);(8w0x5a): set_split_tp(8w0x5a, 8w0x1b);(8w0x5b): set_split_tp(8w0x5b, 8w0x1c);(8w0x5c): set_split_tp(8w0x5c, 8w0x1d);(8w0x5d): set_split_tp(8w0x5d, 8w0x1e);(8w0x5e): set_split_tp(8w0x5e, 8w0x1f);(8w0x5f): set_split_tp(8w0x5f, 8w0x20);(8w0x60): set_split_tp(8w0x60, 8w0x21);(8w0x61): set_split_tp(8w0x61, 8w0x22);(8w0x62): set_split_tp(8w0x62, 8w0x23);(8w0x63): set_split_tp(8w0x63, 8w0x24);(8w0x64): set_split_tp(8w0x64, 8w0x25);(8w0x65): set_split_tp(8w0x65, 8w0x26);(8w0x66): set_split_tp(8w0x66, 8w0x27);(8w0x67): set_split_tp(8w0x67, 8w0x28);(8w0x68): set_split_tp(8w0x68, 8w0x29);(8w0x69): set_split_tp(8w0x69, 8w0x2a);(8w0x6a): set_split_tp(8w0x6a, 8w0x2b);(8w0x6b): set_split_tp(8w0x6b, 8w0x2c);(8w0x6c): set_split_tp(8w0x6c, 8w0x2d);(8w0x6d): set_split_tp(8w0x6d, 8w0x2e);(8w0x6e): set_split_tp(8w0x6e, 8w0x2f);(8w0x6f): set_split_tp(8w0x6f, 8w0x30);(8w0x70): set_split_tp(8w0x70, 8w0x31);(8w0x71): set_split_tp(8w0x71, 8w0x32);(8w0x72): set_split_tp(8w0x72, 8w0x33);(8w0x73): set_split_tp(8w0x73, 8w0x34);(8w0x74): set_split_tp(8w0x74, 8w0x35);(8w0x75): set_split_tp(8w0x75, 8w0x36);(8w0x76): set_split_tp(8w0x76, 8w0x37);(8w0x77): set_split_tp(8w0x77, 8w0x38);(8w0x78): set_split_tp(8w0x78, 8w0x39);(8w0x79): set_split_tp(8w0x79, 8w0x3a);(8w0x7a): set_split_tp(8w0x7a, 8w0x3b);(8w0x7b): set_split_tp(8w0x7b, 8w0x3c);(8w0x7c): set_split_tp(8w0x7c, 8w0x3d);(8w0x7d): set_split_tp(8w0x7d, 8w0x3e);(8w0x7e): set_split_tp(8w0x7e, 8w0x3f);(8w0x7f): set_split_tp(8w0x7f, 8w0x00); } }
    action set_split_tail_tp(bit<8> a) {
        hdr.sb0.tp = a; hdr.sb2.setValid();
        hdr.sb2.data = hdr.sb2c.before ++ x_SPLIT_EXISTING_G10_OBJECT ++ hdr.sb2c.after; hdr.sb2c.setInvalid();
        hdr.slast.original = hdr.stail.data; hdr.stail.setInvalid();
        m.split_tail_checksum = 1; m.split_prepared = 1;
    }
    action restore_split_tail_tp() {
        hdr.sb2.setValid(); hdr.sb2.data = hdr.sb2c.before ++ x_SPLIT_EXISTING_G10_OBJECT ++ hdr.sb2c.after;
        hdr.sb2c.setInvalid();
        m.split_tail_native_checksum = 1; m.split_prepared = 1;
    }
    table split_tail_tp_t { key = { hdr.sb0.tp : ternary; m.conn_ok : exact; }
        actions = { set_split_tail_tp; restore_split_tail_tp; NoAction; }
        size = 65; const default_action = NoAction();
        const entries = {
        (8w0x80, 1w1): set_split_tail_tp(8w0x81);(8w0x81, 1w1): set_split_tail_tp(8w0x82);(8w0x82, 1w1): set_split_tail_tp(8w0x83);(8w0x83, 1w1): set_split_tail_tp(8w0x84);
        (8w0x84, 1w1): set_split_tail_tp(8w0x85);(8w0x85, 1w1): set_split_tail_tp(8w0x86);(8w0x86, 1w1): set_split_tail_tp(8w0x87);(8w0x87, 1w1): set_split_tail_tp(8w0x88);
        (8w0x88, 1w1): set_split_tail_tp(8w0x89);(8w0x89, 1w1): set_split_tail_tp(8w0x8a);(8w0x8a, 1w1): set_split_tail_tp(8w0x8b);(8w0x8b, 1w1): set_split_tail_tp(8w0x8c);
        (8w0x8c, 1w1): set_split_tail_tp(8w0x8d);(8w0x8d, 1w1): set_split_tail_tp(8w0x8e);(8w0x8e, 1w1): set_split_tail_tp(8w0x8f);(8w0x8f, 1w1): set_split_tail_tp(8w0x90);
        (8w0x90, 1w1): set_split_tail_tp(8w0x91);(8w0x91, 1w1): set_split_tail_tp(8w0x92);(8w0x92, 1w1): set_split_tail_tp(8w0x93);(8w0x93, 1w1): set_split_tail_tp(8w0x94);
        (8w0x94, 1w1): set_split_tail_tp(8w0x95);(8w0x95, 1w1): set_split_tail_tp(8w0x96);(8w0x96, 1w1): set_split_tail_tp(8w0x97);(8w0x97, 1w1): set_split_tail_tp(8w0x98);
        (8w0x98, 1w1): set_split_tail_tp(8w0x99);(8w0x99, 1w1): set_split_tail_tp(8w0x9a);(8w0x9a, 1w1): set_split_tail_tp(8w0x9b);(8w0x9b, 1w1): set_split_tail_tp(8w0x9c);
        (8w0x9c, 1w1): set_split_tail_tp(8w0x9d);(8w0x9d, 1w1): set_split_tail_tp(8w0x9e);(8w0x9e, 1w1): set_split_tail_tp(8w0x9f);(8w0x9f, 1w1): set_split_tail_tp(8w0xa0);
        (8w0xa0, 1w1): set_split_tail_tp(8w0xa1);(8w0xa1, 1w1): set_split_tail_tp(8w0xa2);(8w0xa2, 1w1): set_split_tail_tp(8w0xa3);(8w0xa3, 1w1): set_split_tail_tp(8w0xa4);
        (8w0xa4, 1w1): set_split_tail_tp(8w0xa5);(8w0xa5, 1w1): set_split_tail_tp(8w0xa6);(8w0xa6, 1w1): set_split_tail_tp(8w0xa7);(8w0xa7, 1w1): set_split_tail_tp(8w0xa8);
        (8w0xa8, 1w1): set_split_tail_tp(8w0xa9);(8w0xa9, 1w1): set_split_tail_tp(8w0xaa);(8w0xaa, 1w1): set_split_tail_tp(8w0xab);(8w0xab, 1w1): set_split_tail_tp(8w0xac);
        (8w0xac, 1w1): set_split_tail_tp(8w0xad);(8w0xad, 1w1): set_split_tail_tp(8w0xae);(8w0xae, 1w1): set_split_tail_tp(8w0xaf);(8w0xaf, 1w1): set_split_tail_tp(8w0xb0);
        (8w0xb0, 1w1): set_split_tail_tp(8w0xb1);(8w0xb1, 1w1): set_split_tail_tp(8w0xb2);(8w0xb2, 1w1): set_split_tail_tp(8w0xb3);(8w0xb3, 1w1): set_split_tail_tp(8w0xb4);
        (8w0xb4, 1w1): set_split_tail_tp(8w0xb5);(8w0xb5, 1w1): set_split_tail_tp(8w0xb6);(8w0xb6, 1w1): set_split_tail_tp(8w0xb7);(8w0xb7, 1w1): set_split_tail_tp(8w0xb8);
        (8w0xb8, 1w1): set_split_tail_tp(8w0xb9);(8w0xb9, 1w1): set_split_tail_tp(8w0xba);(8w0xba, 1w1): set_split_tail_tp(8w0xbb);(8w0xbb, 1w1): set_split_tail_tp(8w0xbc);
        (8w0xbc, 1w1): set_split_tail_tp(8w0xbd);(8w0xbd, 1w1): set_split_tail_tp(8w0xbe);(8w0xbe, 1w1): set_split_tail_tp(8w0xbf);(8w0xbf, 1w1): set_split_tail_tp(8w0x80);
        (8w0x80 &&& 8w0xc0, 1w0): restore_split_tail_tp();
    } }
    action pad_split_first() { m.pad = 1; m.p1_res = 2w1; m.split_prepared = 1; m.split_first_ready = m.conn_ok; }
    table split_first_profile {
        key = { hdr.ip.len : exact; hdr.dl.len : exact; hdr.dl.ctrl : exact; hdr.dl.dst : exact; hdr.dl.src : exact;
            hdr.rh.tpctrl : ternary; hdr.rh.appctrl : ternary; hdr.rh.func : exact;
            hdr.robj.g_group : exact; hdr.robj.g_var : exact; hdr.robj.g_qual : exact;
            hdr.robj.g_start : exact; hdr.robj.g_stop : exact;
            hdr.tcp.flags : ternary; hdr.tcp.reserved : exact; hdr.tcp.urgent : exact; }
        actions = { pad_split_first; NoAction; } size = 1; const default_action = NoAction();
        const entries = { (16w344, 8w0xff, 8w0x44, 16w0x0100, 16w0,
            8w0x40 &&& 8w0xc0, 8w0xc0 &&& 8w0xf0, 8w0x81, 8w1, 8w2, 8w0, 8w0, 8w15,
            8w0x10 &&& 8w0xf7, 4w0, 16w0): pad_split_first(); }
    }
    action pad_split_tail() { m.pad = 1; m.p1_res = 2w1; }
    table split_tail_profile {
        key = { hdr.sb0.tp : ternary; hdr.tcp.flags : ternary; hdr.tcp.reserved : exact; hdr.tcp.urgent : exact; }
        actions = { pad_split_tail; NoAction; } size = 1; const default_action = NoAction();
        const entries = { (8w0x80 &&& 8w0xc0, 8w0x10 &&& 8w0xf7, 4w0, 16w0): pad_split_tail(); }
    }
    action prefix_split_first() {
        hdr.pll.setValid(); hdr.pll.start = 16w0x0564; hdr.pll.len = 8w17; hdr.pll.ctrl = hdr.dl.ctrl;
        hdr.pll.dst = hdr.dl.dst; hdr.pll.src = hdr.dl.src; hdr.pll.crc = hdr.dl.crc ^ x_SPLIT_PREFIX_CRC_XOR;
        hdr.plu2.setValid(); hdr.plu2.tp = m.pl_tp; hdr.plu2.app = hdr.rh.appctrl ++ hdr.rh.func ++ hdr.rh.iin;
        hdr.plu2.padobj = x_SPLIT_PREFIX_OBJECT; hdr.pluc.setValid(); hdr.pluc.crc = m.pl_uc2[7:0] ++ m.pl_uc2[15:8];
        hdr.rh.tpctrl = m.co_tp; hdr.rh.appctrl = x_SPLIT_POINT; hdr.rh.func = x_SPLIT_POINT;
        hdr.rh.iin = x_SPLIT_POINTS4[15:0]; hdr.c0.crc = m.s_co[7:0] ++ m.s_co[15:8];
        hdr.ip.len = 16w368; m.len_delta = 16w24;
        hdr.tev.stage = x_SPLIT_PREPARED_FIRST;
    }
    table prefix_split_first_t { actions = { prefix_split_first; } size = 1; const default_action = prefix_split_first(); }
    action prepare_split_first_native() {
        m.pad = 0; hdr.tev.stage = x_SPLIT_PREPARED_FIRST;
    }
    table prepare_split_first_native_t { actions = { prepare_split_first_native; } size = 1;
        const default_action = prepare_split_first_native(); }
    action prepare_split_tail() {
        hdr.dl.setValid(); hdr.dl.start = x_SPLIT_TAIL_HEADER[63:48]; hdr.dl.len = x_SPLIT_TAIL_HEADER[47:40];
        hdr.dl.ctrl = x_SPLIT_TAIL_HEADER[39:32]; hdr.dl.dst = x_SPLIT_TAIL_HEADER[31:16];
        hdr.dl.src = x_SPLIT_TAIL_HEADER[15:0]; hdr.dl.crc = x_SPLIT_TAIL_HEADER_CRC;
        hdr.sc0.setValid(); hdr.sc0.crc = m.s_crc0[7:0] ++ m.s_crc0[15:8];
        hdr.sc1.setValid(); hdr.sc1.crc = m.s_crc1[7:0] ++ m.s_crc1[15:8];
        hdr.sc2.setValid(); hdr.sc2.crc = m.s_crc2[7:0] ++ m.s_crc2[15:8];
        hdr.slast.setValid(); hdr.slast.object_header = x_SPLIT_TAIL_OBJECT;
        hdr.slast.point = x_SPLIT_POINT; hdr.slast.crc = m.s_crcl[7:0] ++ m.s_crcl[15:8];
        hdr.ip.len = 16w145; m.len_delta = 16w29; m.split_tail_ready = 8w2;
        hdr.tev.stage = x_SPLIT_PREPARED_TAIL;
    }
    action prepare_split_tail_native() {
        hdr.dl.setValid(); hdr.dl.start = x_SPLIT_NATIVE_TAIL_HEADER[63:48]; hdr.dl.len = x_SPLIT_NATIVE_TAIL_HEADER[47:40];
        hdr.dl.ctrl = x_SPLIT_NATIVE_TAIL_HEADER[39:32]; hdr.dl.dst = x_SPLIT_NATIVE_TAIL_HEADER[31:16];
        hdr.dl.src = x_SPLIT_NATIVE_TAIL_HEADER[15:0]; hdr.dl.crc = x_SPLIT_NATIVE_TAIL_HEADER_CRC;
        hdr.sc0.setValid(); hdr.sc0.crc = m.s_crc0[7:0] ++ m.s_crc0[15:8];
        hdr.sc1.setValid(); hdr.sc1.crc = m.s_crc1[7:0] ++ m.s_crc1[15:8];
        hdr.sc2.setValid(); hdr.sc2.crc = m.s_crc2[7:0] ++ m.s_crc2[15:8];
        hdr.ip.len = 16w137; m.len_delta = 16w21; m.split_tail_ready = 8w2;
        hdr.tev.stage = x_SPLIT_PREPARED_TAIL;
    }
    table prepare_split_tail_t { key = { m.conn_ok : exact; }
        actions = { prepare_split_tail; prepare_split_tail_native; } size = 2;
        const entries = { (1w1): prepare_split_tail(); (1w0): prepare_split_tail_native(); }
        const default_action = prepare_split_tail_native(); }
    action in_rb0() { m.in_rb0 = hash_in_rb0.get({hdr.rh.tpctrl, hdr.rh.appctrl, hdr.rh.func, hdr.rh.iin, hdr.robj.g_group,
        hdr.robj.g_var, hdr.robj.g_qual, hdr.robj.g_start, hdr.robj.g_stop, hdr.p03.d, hdr.p45.d, hdr.c0.crc}); }
    table in_rb0_t { actions = { in_rb0; } size = 1; const default_action = in_rb0(); }
    action set_tp(bit<8> a, bit<8> b) { m.pl_tp = a; m.co_tp = b; }
    table set_tp_t { key = { hdr.rh.tpctrl : exact; } actions = { set_tp; NoAction; } size = 64; const default_action = NoAction();
        const entries = { (8w0xc0):set_tp(8w0x40,8w0x81);(8w0xc1):set_tp(8w0x41,8w0x82);(8w0xc2):set_tp(8w0x42,8w0x83);(8w0xc3):set_tp(8w0x43,8w0x84);(8w0xc4):set_tp(8w0x44,8w0x85);(8w0xc5):set_tp(8w0x45,8w0x86);(8w0xc6):set_tp(8w0x46,8w0x87);(8w0xc7):set_tp(8w0x47,8w0x88);(8w0xc8):set_tp(8w0x48,8w0x89);(8w0xc9):set_tp(8w0x49,8w0x8a);(8w0xca):set_tp(8w0x4a,8w0x8b);(8w0xcb):set_tp(8w0x4b,8w0x8c);(8w0xcc):set_tp(8w0x4c,8w0x8d);(8w0xcd):set_tp(8w0x4d,8w0x8e);(8w0xce):set_tp(8w0x4e,8w0x8f);(8w0xcf):set_tp(8w0x4f,8w0x90);(8w0xd0):set_tp(8w0x50,8w0x91);(8w0xd1):set_tp(8w0x51,8w0x92);(8w0xd2):set_tp(8w0x52,8w0x93);(8w0xd3):set_tp(8w0x53,8w0x94);(8w0xd4):set_tp(8w0x54,8w0x95);(8w0xd5):set_tp(8w0x55,8w0x96);(8w0xd6):set_tp(8w0x56,8w0x97);(8w0xd7):set_tp(8w0x57,8w0x98);(8w0xd8):set_tp(8w0x58,8w0x99);(8w0xd9):set_tp(8w0x59,8w0x9a);(8w0xda):set_tp(8w0x5a,8w0x9b);(8w0xdb):set_tp(8w0x5b,8w0x9c);(8w0xdc):set_tp(8w0x5c,8w0x9d);(8w0xdd):set_tp(8w0x5d,8w0x9e);(8w0xde):set_tp(8w0x5e,8w0x9f);(8w0xdf):set_tp(8w0x5f,8w0xa0);(8w0xe0):set_tp(8w0x60,8w0xa1);(8w0xe1):set_tp(8w0x61,8w0xa2);(8w0xe2):set_tp(8w0x62,8w0xa3);(8w0xe3):set_tp(8w0x63,8w0xa4);(8w0xe4):set_tp(8w0x64,8w0xa5);(8w0xe5):set_tp(8w0x65,8w0xa6);(8w0xe6):set_tp(8w0x66,8w0xa7);(8w0xe7):set_tp(8w0x67,8w0xa8);(8w0xe8):set_tp(8w0x68,8w0xa9);(8w0xe9):set_tp(8w0x69,8w0xaa);(8w0xea):set_tp(8w0x6a,8w0xab);(8w0xeb):set_tp(8w0x6b,8w0xac);(8w0xec):set_tp(8w0x6c,8w0xad);(8w0xed):set_tp(8w0x6d,8w0xae);(8w0xee):set_tp(8w0x6e,8w0xaf);(8w0xef):set_tp(8w0x6f,8w0xb0);(8w0xf0):set_tp(8w0x70,8w0xb1);(8w0xf1):set_tp(8w0x71,8w0xb2);(8w0xf2):set_tp(8w0x72,8w0xb3);(8w0xf3):set_tp(8w0x73,8w0xb4);(8w0xf4):set_tp(8w0x74,8w0xb5);(8w0xf5):set_tp(8w0x75,8w0xb6);(8w0xf6):set_tp(8w0x76,8w0xb7);(8w0xf7):set_tp(8w0x77,8w0xb8);(8w0xf8):set_tp(8w0x78,8w0xb9);(8w0xf9):set_tp(8w0x79,8w0xba);(8w0xfa):set_tp(8w0x7a,8w0xbb);(8w0xfb):set_tp(8w0x7b,8w0xbc);(8w0xfc):set_tp(8w0x7c,8w0xbd);(8w0xfd):set_tp(8w0x7d,8w0xbe);(8w0xfe):set_tp(8w0x7e,8w0xbf);(8w0xff):set_tp(8w0x7f,8w0x80); } }
    action crc_pl_uc() { m.pl_uc = hash_pl_uc.get({m.pl_tp, hdr.rh.appctrl, hdr.rh.func, hdr.rh.iin, 56w283678295202052, 32w0}); }
    table crc_pl_uc_t { actions = { crc_pl_uc; } size = 1; const default_action = crc_pl_uc(); }
    action crc_pl_uc2() { m.pl_uc2 = hash_pl_uc2.get({m.pl_tp, hdr.rh.appctrl, hdr.rh.func, hdr.rh.iin, 56w283678295196420}); }
    table crc_pl_uc2_t { actions = { crc_pl_uc2; } size = 1; const default_action = crc_pl_uc2(); }
    action crc_co_c0() { m.co_c0 = hash_co_c0.get({m.co_tp, 32w0, hdr.robj.g_group, hdr.robj.g_var, hdr.robj.g_qual,
        hdr.robj.g_start, hdr.robj.g_stop, hdr.p03.d, hdr.p45.d}); }
    table crc_co_c0_t { actions = { crc_co_c0; } size = 1; const default_action = crc_co_c0(); }
    action pad_mx() { m.pad = 1; m.full = 0; m.mx = 1; m.p1_res = 2w1; }
    action pad_full() { m.pad = 1; m.full = 1; m.fl = 1; m.p1_res = 2w1; }
    /* Size enable per connection, installed by the control plane exactly when E's fwd_conn row enables padding
       for the same outstation->master 4-tuple (cp.p1_pad_rows). No row = no padding: a size-off arm or a native
       connection stays native end to end. */
    action p1_pad_ok() { m.conn_ok = 1; m.p1_res = 2w3; }
    table p1_conn { key = { hdr.ip.src : exact; hdr.ip.dst : exact; hdr.tcp.sport : exact; hdr.tcp.dport : exact; }
        actions = { p1_pad_ok; NoAction; } size = 16; const default_action = NoAction(); }
    /* the shape is the exact (IP length, link LEN) PAIR, as N's parser dispatches it (review of m12p_c23: keying LEN
       alone would let an IP-287 frame with LEN 0x4c be padded as mixed) */
    table read_profile { key = { hdr.ip.len : exact; hdr.dl.len : exact; hdr.rh.tpctrl : ternary; hdr.rh.appctrl : ternary; hdr.rh.func : exact;
            hdr.robj.g_group : exact; hdr.robj.g_var : exact; hdr.robj.g_qual : exact; hdr.robj.g_start : exact; hdr.robj.g_stop : exact; }
        actions = { pad_mx; pad_full; NoAction; } size = 2; const default_action = NoAction();
        const entries = { (16w143, 8w0x4c, 8w0xC0 &&& 8w0xC0, 8w0xC0 &&& 8w0xF0, 8w0x81, 8w0x01, 8w0x02, 8w0x00, 8w0x00, 8w0x0f): pad_mx();
                          (16w186, 8w0x73, 8w0xC0 &&& 8w0xC0, 8w0xC0 &&& 8w0xF0, 8w0x81, 8w0x01, 8w0x02, 8w0x00, 8w0x00, 8w0x0f): pad_full(); } }
    action prefix_mx() {
        hdr.pll.setValid(); hdr.pll.start = 16w0x0564; hdr.pll.len = 8w39; hdr.pll.ctrl = hdr.dl.ctrl;
        hdr.pll.dst = hdr.dl.dst; hdr.pll.src = hdr.dl.src; hdr.pll.crc = hdr.dl.crc ^ 16w29526;
        hdr.plu.setValid(); hdr.plu.tp = m.pl_tp; hdr.plu.app = hdr.rh.appctrl ++ hdr.rh.func ++ hdr.rh.iin;
        hdr.plu.padobj = 56w283678295202052; hdr.plu.padobj2 = 32w0;
        hdr.pluc.setValid(); hdr.pluc.crc = m.pl_uc[7:0] ++ m.pl_uc[15:8];
        hdr.plz.setValid(); hdr.plz.w0=64w0x0000000000000000;hdr.plz.w1=64w0x0000000000000000;hdr.plz.w2=48w0xffff0000ffff;
        hdr.rh.tpctrl = m.co_tp; hdr.rh.appctrl = 8w0; hdr.rh.func = 8w0; hdr.rh.iin = 16w0;
        hdr.c0.crc = m.co_c0[7:0] ++ m.co_c0[15:8];
        hdr.ip.len = 16w193; m.len_delta = 16w50;
    }
    table prefix_mx_t { actions = { prefix_mx; } size = 1; const default_action = prefix_mx(); }
    action prefix_full() {
        hdr.pll.setValid(); hdr.pll.start = 16w0x0564; hdr.pll.len = 8w17; hdr.pll.ctrl = hdr.dl.ctrl;
        hdr.pll.dst = hdr.dl.dst; hdr.pll.src = hdr.dl.src; hdr.pll.crc = hdr.dl.crc ^ 16w18553;
        hdr.plu2.setValid(); hdr.plu2.tp = m.pl_tp; hdr.plu2.app = hdr.rh.appctrl ++ hdr.rh.func ++ hdr.rh.iin;
        hdr.plu2.padobj = 56w283678295196420;
        hdr.pluc.setValid(); hdr.pluc.crc = m.pl_uc2[7:0] ++ m.pl_uc2[15:8];
        hdr.rh.tpctrl = m.co_tp; hdr.rh.appctrl = 8w0; hdr.rh.func = 8w0; hdr.rh.iin = 16w0;
        hdr.c0.crc = m.co_c0[7:0] ++ m.co_c0[15:8];
        hdr.ip.len = 16w210; m.len_delta = 16w24;
    }
    table prefix_full_t { actions = { prefix_full; } size = 1; const default_action = prefix_full(); }
    apply {
        if (m.split == 8w255) { eg_dprsr_md.drop_ctl = 1; }
        else if (eg_prsr_md.parser_err != 16w0) { eg_dprsr_md.drop_ctl = 1; }
        else if (m.split == 8w1 && eg.pkt_length != 16w378) { eg_dprsr_md.drop_ctl = 1; }
        else if (m.split == 8w2 && eg.pkt_length != 16w135) { eg_dprsr_md.drop_ctl = 1; }
        else if (m.split != 0 && hdr.tev.epoch == 32w0) { eg_dprsr_md.drop_ctl = 1; }
        else if (m.split != 0 && hdr.tev.wgen == 32w0) { eg_dprsr_md.drop_ctl = 1; }
        else {
            if (m.split == 8w2) { restore_split_headers_t.apply(); }
            if (hdr.c0.isValid() || (m.split == 8w2 && m.split_tail_ready == 8w1)) { p1_conn.apply(); }
            if (hdr.c0.isValid()) {
                in_rb0_t.apply();
                if (m.split == 8w1) { split_tp_t.apply(); }
                else { set_tp_t.apply(); crc_pl_uc_t.apply(); }
                crc_pl_uc2_t.apply();
                if (m.split == 8w1) { crc_split_co_t.apply(); }
                else { crc_co_c0_t.apply(); }
                if (m.in_rb0 == 16w0x993a) {
                    if (m.split == 8w1) { split_first_profile.apply(); }
                    else if (m.conn_ok == 1w1) { read_profile.apply(); }   // CRC residue: block CRC correct
                }
                if (m.pad == 1w1) {
                    if (m.split == 8w1) {
                        if (m.conn_ok == 1w1) { prefix_split_first_t.apply(); }
                        else { prepare_split_first_native_t.apply(); }
                    }
                    else if (m.full == 1w0) { prefix_mx_t.apply(); }
                    else { prefix_full_t.apply(); }
                }
            } else if (m.split == 8w2 && m.split_tail_ready == 8w1) {
                split_tail_profile.apply();
                if (m.pad == 1w1) {
                    split_tail_tp_t.apply();
                    if (m.split_prepared == 1w1) {
                        crc_split_b0_t.apply(); crc_split_b1_t.apply(); crc_split_b2_t.apply();
                        if (m.conn_ok == 1w1) { crc_split_last_t.apply(); }
                        prepare_split_tail_t.apply();
                    }
                }
            }
            if (m.split != 0 && m.split_prepared == 0) { eg_dprsr_md.drop_ctl = 1; }
        }
    }
}
control x_EgDeparser(packet_out pkt, inout x_headers_t hdr, in x_meta_t m, in egress_intrinsic_metadata_for_deparser_t md) {
    Checksum() ip_new; Checksum() tcp_mx; Checksum() tcp_full; Checksum() tcp_split_first; Checksum() tcp_split_tail;
    Checksum() tcp_split_tail_native;
    apply {
        if (m.pad == 1w1) {
            hdr.ip.checksum = ip_new.update({hdr.ip.version, hdr.ip.ihl, hdr.ip.tos, hdr.ip.len, hdr.ip.id, hdr.ip.flags,
                                             hdr.ip.frag, hdr.ip.ttl, hdr.ip.proto, hdr.ip.src, hdr.ip.dst});
        }
        if (m.mx == 1w1) {   // mixed: 50-B prefix (the 22-B constant remainder is folded into m.len_delta)
            hdr.tcp.checksum = tcp_mx.update({m.len_delta, hdr.tso.a, hdr.tso.b, hdr.tso.c,
                hdr.pll.start, hdr.pll.len, hdr.pll.ctrl, hdr.pll.dst, hdr.pll.src, hdr.pll.crc,
                hdr.plu.tp, hdr.plu.app, hdr.plu.padobj, hdr.plu.padobj2, hdr.pluc.crc,
                hdr.dl.start, hdr.dl.len, hdr.dl.ctrl, hdr.dl.dst, hdr.dl.src, hdr.dl.crc,
                hdr.rh.tpctrl, hdr.rh.appctrl, hdr.rh.func, hdr.rh.iin, hdr.robj.g_group, hdr.robj.g_var, hdr.robj.g_qual,
                hdr.robj.g_start, hdr.robj.g_stop, hdr.p03.d, hdr.p45.d, hdr.c0.crc,
                m.residual});
        }
        if (m.fl == 1w1) {  // full: 24-B prefix
            hdr.tcp.checksum = tcp_full.update({m.len_delta, hdr.tso.a, hdr.tso.b, hdr.tso.c,
                hdr.pll.start, hdr.pll.len, hdr.pll.ctrl, hdr.pll.dst, hdr.pll.src, hdr.pll.crc,
                hdr.plu2.tp, hdr.plu2.app, hdr.plu2.padobj, hdr.pluc.crc,
                hdr.dl.start, hdr.dl.len, hdr.dl.ctrl, hdr.dl.dst, hdr.dl.src, hdr.dl.crc,
                hdr.rh.tpctrl, hdr.rh.appctrl, hdr.rh.func, hdr.rh.iin, hdr.robj.g_group, hdr.robj.g_var, hdr.robj.g_qual,
                hdr.robj.g_start, hdr.robj.g_stop, hdr.p03.d, hdr.p45.d, hdr.c0.crc,
                m.residual});
        }
        if (m.split_first_ready == 1w1) {
            hdr.tcp.checksum = tcp_split_first.update({m.len_delta, hdr.tso.a, hdr.tso.b, hdr.tso.c,
                hdr.pll.start, hdr.pll.len, hdr.pll.ctrl, hdr.pll.dst, hdr.pll.src, hdr.pll.crc,
                hdr.plu2.tp, hdr.plu2.app, hdr.plu2.padobj, hdr.pluc.crc,
                hdr.dl.start, hdr.dl.len, hdr.dl.ctrl, hdr.dl.dst, hdr.dl.src, hdr.dl.crc,
                hdr.rh.tpctrl, hdr.rh.appctrl, hdr.rh.func, hdr.rh.iin, hdr.robj.g_group, hdr.robj.g_var, hdr.robj.g_qual,
                hdr.robj.g_start, hdr.robj.g_stop, hdr.p03.d, hdr.p45.d, hdr.c0.crc,
                m.residual});
        }
        if (m.split_tail_checksum == 1w1) {
            hdr.tcp.checksum = tcp_split_tail.update({m.len_delta, hdr.tso.b, hdr.tso.c,
                hdr.dl.start, hdr.dl.len, hdr.dl.ctrl, hdr.dl.dst, hdr.dl.src, hdr.dl.crc,
                hdr.sb0.tp, hdr.sb0.data, hdr.sc0.crc, hdr.sb1.data, hdr.sc1.crc,
                hdr.sb2.data, hdr.sc2.crc, hdr.sb3.data, hdr.sb3.crc,
                hdr.slast.original, hdr.slast.object_header, hdr.slast.point, hdr.slast.crc,
                8w0, m.residual});
        }
        if (m.split_tail_native_checksum == 1w1) {
            hdr.tcp.checksum = tcp_split_tail_native.update({m.len_delta, hdr.tso.b, hdr.tso.c,
                hdr.dl.start, hdr.dl.len, hdr.dl.ctrl, hdr.dl.dst, hdr.dl.src, hdr.dl.crc,
                hdr.sb0.tp, hdr.sb0.data, hdr.sc0.crc, hdr.sb1.data, hdr.sc1.crc,
                hdr.sb2.data, hdr.sc2.crc, hdr.sb3.data, hdr.sb3.crc, hdr.stail.data, hdr.stail.crc,
                8w0, m.residual});
        }
        pkt.emit(hdr.tev); pkt.emit(hdr.eth); pkt.emit(hdr.ip); pkt.emit(hdr.tcp); pkt.emit(hdr.tso);
        pkt.emit(hdr.pll); pkt.emit(hdr.plu); pkt.emit(hdr.plu2); pkt.emit(hdr.pluc); pkt.emit(hdr.plz);
        pkt.emit(hdr.dl); pkt.emit(hdr.rh); pkt.emit(hdr.robj); pkt.emit(hdr.p03); pkt.emit(hdr.p45); pkt.emit(hdr.c0);
        pkt.emit(hdr.sb0); pkt.emit(hdr.sc0); pkt.emit(hdr.sb1); pkt.emit(hdr.sc1);
        pkt.emit(hdr.sb2); pkt.emit(hdr.sc2); pkt.emit(hdr.sb3); pkt.emit(hdr.stail); pkt.emit(hdr.slast);
    }
}
Pipeline(diag_IgParser(), diag_Ingress(), diag_IgDeparser(), diag_EmptyEgParser(), diag_EmptyEgress(), diag_EmptyEgDeparser()) p0;
Pipeline(diag_IgParser(), diag_Ingress(), diag_IgDeparser(), x_EgParser(), x_Egress(), x_EgDeparser()) p1;
Switch(p0, p1) main;
