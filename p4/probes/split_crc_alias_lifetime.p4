/* Lifetime-alias experiment, derived from compiled c901 shared-CRC probe.
 * Output: raw checksum16 | late value32 | optional private phase8 | native292.
 * The one explicit alias is a hypothesis requiring SDK byte qualification.
 * No full N, TCP mapping, timing, state or hardware qualification. */
#include <core.p4>
#include <tna.p4>
header phase_h{bit<8> value;}
header diagnostic_h{bit<16> raw_sum;bit<32> late_start;}
header link_h{bit<80> bytes;}
header block_h{bit<32> w0;bit<32> w1;bit<32> w2;bit<32> w3;bit<16> crc;}
header tail_h{bit<80> data;bit<16> crc;}
struct headers_t{phase_h phase;diagnostic_h diagnostic;link_h dl;block_h first;block_h[14] raw;tail_h tail;block_h split_crc_view0;block_h view1;block_h view2;block_h view3;}
struct metadata_t{bit<32> split_probe_start;bit<2> stage;bit<16> raw_sum;bit<16> crc0;bit<16> crc1;bit<16> crc2;bit<16> crc3;}
parser probe_IgParser(packet_in pkt,out headers_t hdr,out metadata_t m,out ingress_intrinsic_metadata_t ig){
 Checksum() tc;
 state start{pkt.extract(ig);pkt.advance(PORT_METADATA_SIZE);m.stage=2w0;transition select(ig.ingress_port){9w48:private_phase;default:public_native;}}
 state public_native{transition p0_dl;}
 state private_phase{pkt.extract(hdr.phase);m.stage=(bit<2>)hdr.phase.value;transition select(hdr.phase.value){8w0:p0_dl;8w1:p1_dl;8w2:p2_dl;8w3:p3_dl;default:reject;}}
 state p0_dl{pkt.extract(hdr.dl);tc.subtract(hdr.dl);transition p0_first;}
 state p0_first{pkt.extract(hdr.first);tc.subtract(hdr.first);transition p0_block0;}
 state p0_block0{hdr.split_crc_view0=pkt.lookahead<block_h>();pkt.extract(hdr.raw[0]);tc.subtract(hdr.raw[0]);transition p0_block1;}
 state p0_block1{hdr.view1=pkt.lookahead<block_h>();pkt.extract(hdr.raw[1]);tc.subtract(hdr.raw[1]);transition p0_block2;}
 state p0_block2{hdr.view2=pkt.lookahead<block_h>();pkt.extract(hdr.raw[2]);tc.subtract(hdr.raw[2]);transition p0_block3;}
 state p0_block3{hdr.view3=pkt.lookahead<block_h>();pkt.extract(hdr.raw[3]);tc.subtract(hdr.raw[3]);transition p0_block4;}
 state p0_block4{pkt.extract(hdr.raw[4]);tc.subtract(hdr.raw[4]);transition p0_block5;}
 state p0_block5{pkt.extract(hdr.raw[5]);tc.subtract(hdr.raw[5]);transition p0_block6;}
 state p0_block6{pkt.extract(hdr.raw[6]);tc.subtract(hdr.raw[6]);transition p0_block7;}
 state p0_block7{pkt.extract(hdr.raw[7]);tc.subtract(hdr.raw[7]);transition p0_block8;}
 state p0_block8{pkt.extract(hdr.raw[8]);tc.subtract(hdr.raw[8]);transition p0_block9;}
 state p0_block9{pkt.extract(hdr.raw[9]);tc.subtract(hdr.raw[9]);transition p0_block10;}
 state p0_block10{pkt.extract(hdr.raw[10]);tc.subtract(hdr.raw[10]);transition p0_block11;}
 state p0_block11{pkt.extract(hdr.raw[11]);tc.subtract(hdr.raw[11]);transition p0_block12;}
 state p0_block12{pkt.extract(hdr.raw[12]);tc.subtract(hdr.raw[12]);transition p0_block13;}
 state p0_block13{pkt.extract(hdr.raw[13]);tc.subtract(hdr.raw[13]);transition p0_tail;}
 state p0_tail{pkt.extract(hdr.tail);tc.subtract(hdr.tail);transition finish;}
 state p1_dl{pkt.extract(hdr.dl);tc.subtract(hdr.dl);transition p1_first;}
 state p1_first{pkt.extract(hdr.first);tc.subtract(hdr.first);transition p1_block0;}
 state p1_block0{pkt.extract(hdr.raw[0]);tc.subtract(hdr.raw[0]);transition p1_block1;}
 state p1_block1{pkt.extract(hdr.raw[1]);tc.subtract(hdr.raw[1]);transition p1_block2;}
 state p1_block2{pkt.extract(hdr.raw[2]);tc.subtract(hdr.raw[2]);transition p1_block3;}
 state p1_block3{pkt.extract(hdr.raw[3]);tc.subtract(hdr.raw[3]);transition p1_block4;}
 state p1_block4{hdr.split_crc_view0=pkt.lookahead<block_h>();pkt.extract(hdr.raw[4]);tc.subtract(hdr.raw[4]);transition p1_block5;}
 state p1_block5{hdr.view1=pkt.lookahead<block_h>();pkt.extract(hdr.raw[5]);tc.subtract(hdr.raw[5]);transition p1_block6;}
 state p1_block6{hdr.view2=pkt.lookahead<block_h>();pkt.extract(hdr.raw[6]);tc.subtract(hdr.raw[6]);transition p1_block7;}
 state p1_block7{hdr.view3=pkt.lookahead<block_h>();pkt.extract(hdr.raw[7]);tc.subtract(hdr.raw[7]);transition p1_block8;}
 state p1_block8{pkt.extract(hdr.raw[8]);tc.subtract(hdr.raw[8]);transition p1_block9;}
 state p1_block9{pkt.extract(hdr.raw[9]);tc.subtract(hdr.raw[9]);transition p1_block10;}
 state p1_block10{pkt.extract(hdr.raw[10]);tc.subtract(hdr.raw[10]);transition p1_block11;}
 state p1_block11{pkt.extract(hdr.raw[11]);tc.subtract(hdr.raw[11]);transition p1_block12;}
 state p1_block12{pkt.extract(hdr.raw[12]);tc.subtract(hdr.raw[12]);transition p1_block13;}
 state p1_block13{pkt.extract(hdr.raw[13]);tc.subtract(hdr.raw[13]);transition p1_tail;}
 state p1_tail{pkt.extract(hdr.tail);tc.subtract(hdr.tail);transition finish;}
 state p2_dl{pkt.extract(hdr.dl);tc.subtract(hdr.dl);transition p2_first;}
 state p2_first{pkt.extract(hdr.first);tc.subtract(hdr.first);transition p2_block0;}
 state p2_block0{pkt.extract(hdr.raw[0]);tc.subtract(hdr.raw[0]);transition p2_block1;}
 state p2_block1{pkt.extract(hdr.raw[1]);tc.subtract(hdr.raw[1]);transition p2_block2;}
 state p2_block2{pkt.extract(hdr.raw[2]);tc.subtract(hdr.raw[2]);transition p2_block3;}
 state p2_block3{pkt.extract(hdr.raw[3]);tc.subtract(hdr.raw[3]);transition p2_block4;}
 state p2_block4{pkt.extract(hdr.raw[4]);tc.subtract(hdr.raw[4]);transition p2_block5;}
 state p2_block5{pkt.extract(hdr.raw[5]);tc.subtract(hdr.raw[5]);transition p2_block6;}
 state p2_block6{pkt.extract(hdr.raw[6]);tc.subtract(hdr.raw[6]);transition p2_block7;}
 state p2_block7{pkt.extract(hdr.raw[7]);tc.subtract(hdr.raw[7]);transition p2_block8;}
 state p2_block8{hdr.split_crc_view0=pkt.lookahead<block_h>();pkt.extract(hdr.raw[8]);tc.subtract(hdr.raw[8]);transition p2_block9;}
 state p2_block9{hdr.view1=pkt.lookahead<block_h>();pkt.extract(hdr.raw[9]);tc.subtract(hdr.raw[9]);transition p2_block10;}
 state p2_block10{hdr.view2=pkt.lookahead<block_h>();pkt.extract(hdr.raw[10]);tc.subtract(hdr.raw[10]);transition p2_block11;}
 state p2_block11{hdr.view3=pkt.lookahead<block_h>();pkt.extract(hdr.raw[11]);tc.subtract(hdr.raw[11]);transition p2_block12;}
 state p2_block12{pkt.extract(hdr.raw[12]);tc.subtract(hdr.raw[12]);transition p2_block13;}
 state p2_block13{pkt.extract(hdr.raw[13]);tc.subtract(hdr.raw[13]);transition p2_tail;}
 state p2_tail{pkt.extract(hdr.tail);tc.subtract(hdr.tail);transition finish;}
 state p3_dl{pkt.extract(hdr.dl);tc.subtract(hdr.dl);transition p3_first;}
 state p3_first{pkt.extract(hdr.first);tc.subtract(hdr.first);transition p3_block0;}
 state p3_block0{pkt.extract(hdr.raw[0]);tc.subtract(hdr.raw[0]);transition p3_block1;}
 state p3_block1{pkt.extract(hdr.raw[1]);tc.subtract(hdr.raw[1]);transition p3_block2;}
 state p3_block2{pkt.extract(hdr.raw[2]);tc.subtract(hdr.raw[2]);transition p3_block3;}
 state p3_block3{pkt.extract(hdr.raw[3]);tc.subtract(hdr.raw[3]);transition p3_block4;}
 state p3_block4{pkt.extract(hdr.raw[4]);tc.subtract(hdr.raw[4]);transition p3_block5;}
 state p3_block5{pkt.extract(hdr.raw[5]);tc.subtract(hdr.raw[5]);transition p3_block6;}
 state p3_block6{pkt.extract(hdr.raw[6]);tc.subtract(hdr.raw[6]);transition p3_block7;}
 state p3_block7{pkt.extract(hdr.raw[7]);tc.subtract(hdr.raw[7]);transition p3_block8;}
 state p3_block8{pkt.extract(hdr.raw[8]);tc.subtract(hdr.raw[8]);transition p3_block9;}
 state p3_block9{pkt.extract(hdr.raw[9]);tc.subtract(hdr.raw[9]);transition p3_block10;}
 state p3_block10{pkt.extract(hdr.raw[10]);tc.subtract(hdr.raw[10]);transition p3_block11;}
 state p3_block11{pkt.extract(hdr.raw[11]);tc.subtract(hdr.raw[11]);transition p3_block12;}
 state p3_block12{hdr.split_crc_view0=pkt.lookahead<block_h>();pkt.extract(hdr.raw[12]);tc.subtract(hdr.raw[12]);transition p3_block13;}
 state p3_block13{hdr.view1=pkt.lookahead<block_h>();pkt.extract(hdr.raw[13]);tc.subtract(hdr.raw[13]);transition p3_tail;}
 state p3_tail{pkt.extract(hdr.tail);tc.subtract(hdr.tail);transition finish;}
 state finish{m.raw_sum=tc.get();transition accept;}
}
@pa_alias("ingress", "hdr.split_crc_view0.w0", "m.split_probe_start")
control probe_Ingress(inout headers_t hdr,inout metadata_t m,in ingress_intrinsic_metadata_t ig,in ingress_intrinsic_metadata_from_parser_t prs,inout ingress_intrinsic_metadata_for_deparser_t md,inout ingress_intrinsic_metadata_for_tm_t tm){
 CRCPolynomial<bit<16>>(16w0x3D65,true,false,false,16w0,16w0xFFFF) poly;
 Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash0;
 Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash1;
 Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash2;
 Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash3;
 Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) tail_hash;
 action crc0_view(){m.crc0=hash0.get({hdr.split_crc_view0.w0,hdr.split_crc_view0.w1,hdr.split_crc_view0.w2,hdr.split_crc_view0.w3,hdr.split_crc_view0.crc});}
 table crc0_stage{key={m.stage:exact;}actions={crc0_view;NoAction;}size=4;const entries={2w0:crc0_view();2w1:crc0_view();2w2:crc0_view();2w3:crc0_view();}const default_action=NoAction();}
 action crc1_view(){m.crc1=hash1.get({hdr.view1.w0,hdr.view1.w1,hdr.view1.w2,hdr.view1.w3,hdr.view1.crc});}
 table crc1_stage{key={m.stage:exact;}actions={crc1_view;NoAction;}size=4;const entries={2w0:crc1_view();2w1:crc1_view();2w2:crc1_view();2w3:crc1_view();}const default_action=NoAction();}
 action crc2_view(){m.crc2=hash2.get({hdr.view2.w0,hdr.view2.w1,hdr.view2.w2,hdr.view2.w3,hdr.view2.crc});}
 action crc2_tail(){m.crc2=tail_hash.get({hdr.tail.data,hdr.tail.crc});}
 table crc2_stage{key={m.stage:exact;}actions={crc2_view;crc2_tail;NoAction;}size=4;const entries={2w0:crc2_view();2w1:crc2_view();2w2:crc2_view();2w3:crc2_tail();}const default_action=NoAction();}
 action crc3_view(){m.crc3=hash3.get({hdr.view3.w0,hdr.view3.w1,hdr.view3.w2,hdr.view3.w3,hdr.view3.crc});}
 action crc3_pad(){m.crc3=16w0x993a;}
 table crc3_stage{key={m.stage:exact;}actions={crc3_view;crc3_pad;NoAction;}size=4;const entries={2w0:crc3_view();2w1:crc3_view();2w2:crc3_view();2w3:crc3_pad();}const default_action=NoAction();}
 action reject_packet(){md.drop_ctl=3w1;}
 table raw_guard{key={m.crc0:exact;m.crc1:exact;m.crc2:exact;m.crc3:exact;hdr.raw[0].w2[15:0]:exact;hdr.raw[0].w3[31:8]:exact;hdr.tail.data[71:32]:exact;}
 actions={reject_packet;NoAction;}size=1;const entries={(16w0x993a,16w0x993a,16w0x993a,16w0x993a,16w0x1e01,24w0x000029,40w0x1401000007):NoAction();}const default_action=reject_packet();}
 action late_probe(bit<32> value){m.split_probe_start=value;}
 table late_probe_stage{key={m.stage:exact;m.crc0:exact;m.crc1:exact;m.crc2:exact;m.crc3:exact;}
 actions={late_probe;NoAction;}size=4;const entries={(2w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a):late_probe(32w0x5a36c9e1);(2w1,16w0x993a,16w0x993a,16w0x993a,16w0x993a):late_probe(32w0xa5c9361e);(2w2,16w0x993a,16w0x993a,16w0x993a,16w0x993a):late_probe(32w0x17e84bd2);(2w3,16w0x993a,16w0x993a,16w0x993a,16w0x993a):late_probe(32w0xe817b42d);}const default_action=NoAction();}
 apply{crc0_stage.apply();crc1_stage.apply();crc2_stage.apply();crc3_stage.apply();raw_guard.apply();late_probe_stage.apply();if(prs.parser_err!=16w0){md.drop_ctl=3w1;}hdr.diagnostic.setValid();hdr.diagnostic.raw_sum=m.raw_sum;hdr.diagnostic.late_start=m.split_probe_start;tm.ucast_egress_port=9w9;tm.bypass_egress=1w1;}
}
control probe_IgDeparser(packet_out pkt,inout headers_t hdr,in metadata_t m,in ingress_intrinsic_metadata_for_deparser_t md){apply{pkt.emit(hdr.diagnostic);pkt.emit(hdr.phase);pkt.emit(hdr.dl);pkt.emit(hdr.first);pkt.emit(hdr.raw);pkt.emit(hdr.tail);}}
parser empty_EgParser(packet_in pkt,out headers_t hdr,out metadata_t m,out egress_intrinsic_metadata_t eg){state start{pkt.extract(eg);transition accept;}}
control empty_Egress(inout headers_t hdr,inout metadata_t m,in egress_intrinsic_metadata_t eg,in egress_intrinsic_metadata_from_parser_t prs,inout egress_intrinsic_metadata_for_deparser_t md,inout egress_intrinsic_metadata_for_output_port_t port){apply{}}
control empty_EgDeparser(packet_out pkt,inout headers_t hdr,in metadata_t m,in egress_intrinsic_metadata_for_deparser_t md){apply{}}
Pipeline(probe_IgParser(),probe_Ingress(),probe_IgDeparser(),empty_EgParser(),empty_Egress(),empty_EgDeparser()) p0;
Switch(p0) main;
