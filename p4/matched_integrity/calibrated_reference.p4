// Runtime prefix family: compact129258
/* Isolated protected same-tuple reconnect candidate. */
#include <core.p4>
#include <tna.p4>
/* Generated isolated N protected reconnect candidate. */
/* Canonical N source in p4/response_only.p4.
   scripts/profile.py copies this source; N does not pad request payloads. */
/* N implements ACK normalization and the request/connection lifecycle.
 * n_ExpectedWorkRecord compares expected generation/phase atomically.
 * first_event and terminal_t select lifecycle and private return operations.
 * Epoch/client/server banks and owner state are defined below.
 * Supported endpoint and encoding data are in p4/profile_template.json.
 */
//
//
//
//
#ifndef CASE4_EXPECTED_WORK_RECORD_P4
#define CASE4_EXPECTED_WORK_RECORD_P4
struct n_expected_work_cell_t { bit<32> generation; bit<32> phase; }
// A genuine producer emits expected phase1/2/3 in its private return packet.
// Full generation and full expected phase are compared in one atomic SALU.
// The caller must quarantine lifecycle ownership separately on raw close;
// operation3 inspects the full qualified pin without accelerating terminal.
// Free4 is published only by an actual expected-phase3 return. Global full32
// generations must not wrap; epoch and final dirty-write lifetime are caller
// authority. No shared bank write may follow a terminal that permits reuse.
control n_ExpectedWorkRecord(in bit<8> operation, in bit<32> generation,
                           in bit<32> expected_phase,
                           inout bit<32> observed_phase) {
    Register<n_expected_work_cell_t, bit<1>>(1, {0, 4}) work;
    RegisterAction<n_expected_work_cell_t, bit<1>, bit<32>>(work) claim = {
        void apply(inout n_expected_work_cell_t value, out bit<32> old_phase) {
            old_phase = value.phase;
            if (value.phase == 4) { value.generation = generation; value.phase = 1; }
        }
    };
    RegisterAction<n_expected_work_cell_t, bit<1>, bit<32>>(work) advance = {
        void apply(inout n_expected_work_cell_t value, out bit<32> old_phase) {
            old_phase = 0;
            if (value.generation == generation && value.phase == expected_phase) {
                old_phase = value.phase; value.phase = value.phase + 1;
            }
        }
    };
    RegisterAction<n_expected_work_cell_t, bit<1>, bit<32>>(work) inspect = {
        void apply(inout n_expected_work_cell_t value, out bit<32> old_phase) {
            old_phase = 0;
            if (value.generation == generation && value.phase == expected_phase) { old_phase = value.phase; }
        }
    };
    RegisterAction<n_expected_work_cell_t, bit<1>, bit<32>>(work) read = {
        void apply(inout n_expected_work_cell_t value, out bit<32> old_phase) { old_phase = value.phase; }
    };
    action claim_work() { observed_phase = claim.execute(0); }
    action return_work() { observed_phase = advance.execute(0); }
    action read_work() { observed_phase = read.execute(0); }
    action inspect_work() { observed_phase = inspect.execute(0); }
    action unavailable_work() { observed_phase = 0; }
    table dispatch {
        key = { operation : exact; expected_phase : ternary; }
        actions = { claim_work; return_work; read_work; inspect_work; unavailable_work; }
        const entries = {
            (1, _) : claim_work();
            (2, 1) : return_work();
            (2, 2) : return_work();
            (2, 3) : return_work();
            (2, _) : unavailable_work();
            (3, 1) : inspect_work();
            (3, 2) : inspect_work();
            (3, 3) : inspect_work();
            (3, _) : unavailable_work();
        }
        const default_action = read_work(); size = 9;
    }
    apply { if (operation == 1 && generation == 0) { unavailable_work(); } else { dispatch.apply(); } }
}
#endif

const PortId_t n_RETURN_PORT=9w68;
const PortId_t n_N_ACK_RETURN=9w48;
/* dev48, pipe0 local48: front-panel ACK-normalization return, configured for MAC loopback. */
const bit<32> n_RETRY_BUDGET=32;
const PortId_t n_READ_HANDOFF_PORT=9w180; /* N-to-T handoff at dev180; matches t_T_IN. */
header n_dl_h{bit<16> magic;bit<8> len;bit<8> ctrl;bit<16> dst;bit<16> src;bit<16> crc;}
header n_block_h{bit<2> tp_ff;bit<6> tp_seq;bit<4> app_ff;bit<4> app_seq;bit<8> func;bit<8> grp;bit<8> b4;bit<8> b5;bit<8> b6;bit<8> b7;bit<32> w2;bit<32> w3;bit<16> crc;}
header n_tail_h{
    bit<16> off;
    bit<8> status;
    bit<8> index2;
    bit<8> code2;
    bit<8> count2;
    bit<32> on2;
    bit<32> off2;
    bit<8> status2;
    bit<16> crc;
}
header n_rtail_h{
    bit<32> off;
    bit<8> status;
    bit<8> index2;
    bit<8> code2;
    bit<8> count2;
    bit<32> on2;
    bit<32> off2;
    bit<16> crc;
}
header n_cstatus_h{bit<8> status;bit<16> crc;}
struct n_object_pair_t{bit<32> first;bit<32> second;}
header n_read_req_full_h{
    bit<8> tp;
    bit<4> app_ff;
    bit<4> app_seq;
    bit<8> func;
    bit<24> o1;
    bit<24> o2;
    bit<24> o3;
    bit<24> o4;
    bit<16> crc;
}
header n_read_req_mx_h{bit<8> tp;bit<8> app;bit<8> func;bit<40> o1;bit<40> o2;bit<16> crc;}
header n_ack_origin_h{bit<32> wire_ack;bit<32> normalized_epoch;}
header n_t0_h{bit<32> t0q;}
header n_eth_h{bit<48> dst;bit<48> src;bit<16> type;}
header n_ip_h{
    bit<4> version;
    bit<4> ihl;
    bit<8> tos;
    bit<16> len;
    bit<16> id;
    bit<3> flags;
    bit<13> frag;
    bit<8> ttl;
    bit<8> proto;
    bit<16> checksum;
    bit<32> src;
    bit<32> dst;
}
header n_tcp_h{
    bit<16> sport;
    bit<16> dport;
    bit<32> seq;
    bit<32> ack;
    bit<4> offset;
    bit<4> reserved;
    bit<8> flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgent;
}
header n_mss_h{bit<8> kind;bit<8> len;bit<16> value;}
header n_opt12_h{bit<32> a;bit<32> b;bit<32> c;}
header n_opt4_h{bit<32> v;}
header n_ts_word_h{bit<16> v;}
header n_ts_body_h{bit<32> value;bit<32> echo;}
header n_envelope_h{bit<32> epoch;}
header n_work_generation_h{bit<32> generation;}
header n_expected_cell_h{bit<32> expected_cell;}
header n_event_h{bit<8> phase;bit<8> code;bit<16> reserved;}
struct n_headers_t{
    n_envelope_h envelope;
    n_work_generation_h work_generation;
    n_expected_cell_h expected_cell;
    n_event_h event;
    n_t0_h t0;
    n_ack_origin_h origin;
    n_eth_h eth;
    n_ip_h ip;
    n_tcp_h tcp;
    n_mss_h mss;
    n_opt12_h tso;
    n_opt4_h hs0;
    n_opt4_h hs1;
    n_opt4_h hs2;
    n_opt4_h oa;
    n_opt4_h ob;
    n_ts_word_h rts0;
    n_ts_word_h rts1;
    n_ts_body_h rts;
    n_dl_h dl;
    n_block_h first;
    n_tail_h tail;
    n_rtail_h rtail;
    n_cstatus_h cstatus;
    n_read_req_full_h rd_req_full;
    n_read_req_mx_h rd_req_mx;
}
struct n_meta_t{
    bit<32> wire_ack;
    bit<32> normalized_epoch;
    bit<1> same_syn;
    bit<1> lap;
    bit<1> committed;
    bit<16> next_owner_gen;
    bit<8> cache_mode;
    bit<1> response;
    bit<1> matched;
    bit<16> crc1;
    bit<1> bad1;
    bit<32> compare_real_links;
    bit<8> diff_real_links;
    bit<32> compare_real_tcp_dst;
    bit<8> diff_real_tcp_dst;
    bit<32> compare_real_tcp_ports;
    bit<32> compare_native_start;
    bit<32> compare_native_end;
    bit<8> diff_native_end;
    bit<32> compare_server_start;
    bit<32> compare_application;
    bit<16> diff_application;
    bit<1> enabled;
    bit<8> profile;
    bit<1> changed;
    bit<16> decoy_index;
    bit<8> decoy_code;
    bit<8> decoy_repeat;
    bit<32> decoy_on;
    bit<32> decoy_off;
    bit<16> hcrc;
    bit<16> bcrc;
    bit<16> tcrc;
    bit<1> badh;
    bit<1> badb;
    bit<1> badt;
    bit<1> return_abort;
    bit<1> data_valid;
    bit<32> expected_work_phase;
    bit<1> go;
    bit<16> link_dst;
    bit<16> link_src;
    bit<32> compare_read_app;
    bit<1> parsed;
    bit<1> port_valid;
    bit<2> direction;
    bit<1> network_valid;
    bit<1> shape_valid;
    bit<8> packet_kind;
    bit<2> stage;
    bit<8> kind;
    bit<8> work_op;
    bit<1> owner_op;
    bit<1> epoch_valid;
    bit<1> emit_loop;
    PortId_t output_port;
    bool ip_error;
    bit<16> tcp_sum;
    bit<32> generation;
    bit<32> work_phase;
    bit<32> epoch;
    bit<32> client;
    bit<32> server;
    bit<32> new_seq;
    bit<32> client_diff;
    bit<32> server_diff;
    bit<8> epoch_diff;
    bit<32> desired;
    bit<32> observed;
    bit<32> owner_diff;
    bit<2> retry;
}
parser n_IgParser(packet_in pkt,out n_headers_t hdr,out n_meta_t m,out ingress_intrinsic_metadata_t ig){
 Checksum() ic;Checksum() tc;
 state start{
     pkt.extract(ig);
     pkt.advance(PORT_METADATA_SIZE);
     m.retry=2w0;
     m.wire_ack=32w0;
     m.normalized_epoch=32w0;
     m.same_syn=(bit<1>)(8w0);
     m.lap=(bit<1>)(8w0);
     m.committed=(bit<1>)(8w0);
     m.parsed=(bit<1>)(8w0);
     m.enabled=(bit<1>)(8w0);
     m.profile=8w0;
     m.response=(bit<1>)(8w0);
     m.matched=(bit<1>)(8w0);
     m.data_valid=(bit<1>)(8w0);
     m.cache_mode=8w0;
     m.badh=(bit<1>)(8w0);
     m.badb=(bit<1>)(8w0);
     m.bad1=(bit<1>)(8w0);
     m.badt=(bit<1>)(8w0);
     m.stage=(bit<2>)(8w0);
     m.kind=8w0;
     m.port_valid=(bit<1>)(8w0);
     m.direction=(bit<2>)(8w0);
     m.network_valid=(bit<1>)(8w0);
     m.shape_valid=(bit<1>)(8w0);
     m.epoch_valid=(bit<1>)(8w0);
     m.emit_loop=(bit<1>)(8w0);
     transition select(ig.ingress_port){
         n_RETURN_PORT:envelope;
         n_N_ACK_RETURN:normalized;
         default:native_prefix;
     }
 }
 state normalized{
     pkt.extract(hdr.envelope);
     pkt.extract(hdr.work_generation);
     pkt.extract(hdr.expected_cell);
     pkt.extract(hdr.event);
     transition select(hdr.event.phase,hdr.event.reserved){
         (8w0xe1,16w0):normalized_input;
         (8w0xe6,16w0):committed_input;
         default:reject;
     }
 }
 state normalized_input{
     m.wire_ack=hdr.work_generation.generation;
     m.normalized_epoch=hdr.envelope.epoch;
     m.same_syn=(bit<1>)((bit<8>)hdr.expected_cell.expected_cell);
     m.lap=(bit<1>)(8w1);
     transition eth;
 }
 state committed_input{m.committed=(bit<1>)(8w1);transition eth;}
 state origin{
     pkt.extract(hdr.origin);
     m.wire_ack=hdr.origin.wire_ack;
     m.normalized_epoch=hdr.origin.normalized_epoch;
     transition eth;
 }
 state native_prefix{
     hdr.envelope.setValid();
     hdr.envelope.epoch=32w0;
     hdr.work_generation.setValid();
     hdr.work_generation.generation=32w0;
     hdr.expected_cell.setValid();
     hdr.expected_cell.expected_cell=32w0;
     hdr.event.setValid();
     hdr.event.phase=8w226;
     hdr.event.code=8w0;
     hdr.event.reserved=16w0;
     transition eth;
 }
 state envelope{
     pkt.extract(hdr.envelope);
     transition select(hdr.envelope.epoch){
         32w0:accept;
         default:envelope_generation;
     }
 }
 state envelope_generation{
     pkt.extract(hdr.work_generation);
     transition select(hdr.work_generation.generation){
         32w0:accept;
         default:envelope_expected;
     }
 }
 state envelope_expected{
     pkt.extract(hdr.expected_cell);
     pkt.extract(hdr.event);
     m.stage=(bit<2>)(hdr.event.phase);
     m.kind=hdr.event.code;
     transition envelope_reserved;
 }
 state envelope_reserved{
     transition select(hdr.event.reserved){
         16w0&&&16w0xffc0:envelope_event;
         default:accept;
     }
 }
 state envelope_event{
     transition select((hdr.event.phase++hdr.event.code)){
         16w0x0101:origin;
         16w0x0102:origin;
         16w0x0103:origin;
         16w0x0104:origin;
         16w0x0204:origin;
         16w0x01ff:origin;
         16w0x0201:origin;
         16w0x0202:origin;
         16w0x0203:origin;
         16w0x02ff:origin;
         16w0x0301:origin;
         16w0x0302:origin;
         16w0x0303:origin;
         16w0x03ff:origin;
         16w0x0105:origin;
         16w0x0106:origin;
         16w0x0107:read_t0;
         16w0x0108:origin;
         16w0x0119:origin;
         16w0x0219:origin;
         16w0x0319:origin;
         16w0x0118:read_t0;
         16w0x0205:origin;
         16w0x0206:origin;
         16w0x0207:read_t0;
         16w0x0208:origin;
         16w0x0218:read_t0;
         16w0x0305:origin;
         16w0x0306:origin;
         16w0x0307:read_t0;
         16w0x0308:origin;
         16w0x0318:read_t0;
         16w0x0109:read_t0;
         16w0x010a:read_t0;
         16w0x010b:read_t0;
         16w0x0209:read_t0;
         16w0x020a:read_t0;
         16w0x020b:read_t0;
         16w0x0309:read_t0;
         16w0x030a:read_t0;
         16w0x030b:read_t0;
         16w0x0110:origin;
         16w0x010c:origin;
         16w0x0210:origin;
         16w0x020c:origin;
         16w0x0310:origin;
         16w0x0111:origin;
         16w0x0211:origin;
         16w0x0311:origin;
         16w0x030c:origin;
         16w0x0400:response_retry_reserved;
         16w0x0800:retry_rst_input;
         default:accept;
     }
 }
 state response_retry_reserved{transition select(hdr.event.reserved){16w0:retry_input;default:reject;}}
 state retry_input{m.retry=2w1;transition eth;}
 state retry_rst_input{m.retry=2w1;transition origin;}
 state eth{pkt.extract(hdr.eth);transition select(hdr.eth.type){16w0x0800:ip;default:accept;}}
 state ip{
     pkt.extract(hdr.ip);
     ic.add(hdr.ip);
     m.ip_error=ic.verify();
     tc.subtract({hdr.ip.src,hdr.ip.dst,8w0,hdr.ip.proto,hdr.ip.len});
     transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.len){
         
         (4w4,4w5,8w6,16w60):read_ip_flags;
         (4w4,4w5,8w6,16w79):rx_ip_flags;
         (4w4,4w5,8w6,16w186):rx_response_ip_flags;
         (4w4,4w5,8w6,16w192):rx_response_ip_flags;
         (4w4,4w5,8w6,16w41):replay_ip_flags;
         (4w4,4w5,8w6,16w52):ts_ip_flags;
         (4w4,4w5,8w6,16w64):ts_synack_ip_flags;
         
         default:accept;
     }
 }
 state ts_syn_profile{
     pkt.extract(hdr.hs0);
     tc.subtract(hdr.hs0);
     transition select(hdr.hs0.v){
         32w0x0402080a:ts_syn_value;
         default:accept;
     }
 }
 state ts_syn_echo{
     pkt.extract(hdr.hs2);
     tc.subtract(hdr.hs2);
     transition select(hdr.hs2.v){
         32w0:ts_syn_ws;
         default:accept;
     }
 }
 state ts_syn_ws{
     pkt.extract(hdr.oa);
     tc.subtract(hdr.oa);
     m.tcp_sum=tc.get();
     transition select(hdr.oa.v){
         32w0x01030307:finish_handshake;
         default:accept;
     }
 }
 state ts_synack_profile{
     pkt.extract(hdr.hs0);
     tc.subtract(hdr.hs0);
     transition select(hdr.hs0.v){
         32w0x01030300:ts_synack_sack;
         default:accept;
     }
 }
 state ts_synack_sack{
     pkt.extract(hdr.hs1);
     tc.subtract(hdr.hs1);
     transition select(hdr.hs1.v){
         32w0x01010402:ts_synack_ts;
         default:accept;
     }
 }
 state ts_synack_ts{
     pkt.extract(hdr.hs2);
     tc.subtract(hdr.hs2);
     transition select(hdr.hs2.v){
         32w0x0101080a:ts_synack_values;
         default:accept;
     }
 }
 state ts_syn_mss{
     transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.value){
         (8w2,8w4,16w1460):ts_syn_profile;
         default:accept;
     }
 }
 state ts_synack_mss{
     transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.value){
         (8w2,8w4,16w1460):ts_synack_profile;
         default:accept;
     }
 }
 state ack{m.packet_kind=8w3;transition finish;}
 state close{m.packet_kind=8w4;transition finish;}
 state native_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):native_tcp;
         (13w0,3w2):native_tcp;
         default:accept;
     }
 }
 state native_tcp{
     pkt.extract(hdr.tcp);
     tc.subtract(hdr.tcp);
     transition select(hdr.tcp.offset,hdr.tcp.reserved,hdr.tcp.urgent,hdr.tcp.flags){
         (4w8,4w0,16w0,8w16):native_tcp_ts;
         (4w8,4w0,16w0,8w24):native_tcp_ts;
         (4w8,4w0,16w0,8w0x01&&&8w0x01):native_command_reject;
         (4w8,4w0,16w0,8w0x04&&&8w0x04):native_command_reject;
         default:accept;
     }
 }
 state native_tcp_ts{
     pkt.extract(hdr.tso);
     tc.subtract(hdr.tso);
     transition select(hdr.tso.a){
         32w0x0101080a:native_dl;
         default:accept;
     }
 }
 state native_command_reject{m.packet_kind=8w13;transition finish;}
 state native_dl{pkt.extract(hdr.dl);tc.subtract(hdr.dl);transition native_block;}
 state read_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):read_tcp;
         (13w0,3w2):read_tcp;
         default:accept;
     }
 }
 state read_tcp{pkt.extract(hdr.tcp);tc.subtract(hdr.tcp);transition select(hdr.tcp.offset,hdr.tcp.reserved,hdr.tcp.urgent,hdr.tcp.flags){(4w10,4w0,16w0,8w2):ts_syn;(4w10,4w0,16w0,8w18):linux_synack_mss;default:accept;}}
 state linux_synack_mss{pkt.extract(hdr.mss);tc.subtract(hdr.mss);transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.value){(8w2,8w4,16w1460):linux_synack_word;default:accept;}}
 state linux_synack_word{pkt.extract(hdr.hs0);tc.subtract(hdr.hs0);transition select(hdr.hs0.v){32w0x0402080a:linux_synack_values;default:accept;}}
 state linux_synack_values{pkt.extract(hdr.hs1);tc.subtract(hdr.hs1);pkt.extract(hdr.hs2);tc.subtract(hdr.hs2);transition linux_synack_ws;}
 state linux_synack_ws{pkt.extract(hdr.oa);tc.subtract(hdr.oa);transition select(hdr.oa.v){32w0x01030300:linux_synack_finish;default:accept;}}
 state linux_synack_finish{m.packet_kind=8w2;m.tcp_sum=tc.get();transition finish_handshake;}
 state read_response_dl{
     pkt.extract(hdr.dl);
     tc.subtract(hdr.dl);
     transition select(hdr.dl.ctrl,hdr.dl.len){
         (8w0x44,8w0x26):response_or_read;
         default:accept;
     }
 }
 state response_or_read{
     pkt.extract(hdr.first);
     tc.subtract(hdr.first);
     transition select(hdr.first.b5,hdr.first.b6,hdr.first.b7){
         (8w0x0c,8w0x01,8w0x17):rtail37;
         default:accept;
     }
 }
 state replay_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):replay_tcp;
         (13w0,3w2):replay_tcp;
         default:accept;
     }
 }
 state replay_tcp{
     pkt.extract(hdr.tcp);
     tc.subtract(hdr.tcp);
     transition select(hdr.tcp.offset,hdr.tcp.reserved,hdr.tcp.urgent,hdr.tcp.flags){
         default:accept;
     }
 }
 state rx_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):rx_tcp;
         (13w0,3w2):rx_tcp;
         default:accept;
     }
 }
 state rx_tcp{
     pkt.extract(hdr.tcp);
     tc.subtract(hdr.tcp);
     transition select(hdr.tcp.offset,hdr.tcp.flags){
         (4w8,8w16):rx_tcp_ts;
         (4w8,8w24):rx_tcp_ts;
         default:accept;
     }
 }
 state rx_tcp_ts{
     pkt.extract(hdr.rts0);
     tc.subtract(hdr.rts0);
     transition select(hdr.rts0.v){
         16w0x0101:rx_tcp_ts_kind;
         default:accept;
     }
 }
 state rx_tcp_ts_kind{
     pkt.extract(hdr.rts1);
     tc.subtract(hdr.rts1);
     transition select(hdr.rts1.v){
         16w0x080a:rx_tcp_ts_body;
         default:accept;
     }
 }
 state rx_tcp_ts_body{pkt.extract(hdr.rts);tc.subtract(hdr.rts);transition rx_dl;}
 state rx_dl{
     pkt.extract(hdr.dl);
     tc.subtract(hdr.dl);
     transition select(hdr.dl.len,hdr.ip.len){
         (8w0x14,16w79):read_request_full;
         default:accept;
     }
 }
 state read_request_full{
     pkt.extract(hdr.rd_req_full);
     tc.subtract({hdr.rd_req_full,8w0});
     m.packet_kind=8w9;
     transition finish;
 }
 state rx_response_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):rx_response_tcp;
         (13w0,3w2):rx_response_tcp;
         default:accept;
     }
 }
 state rx_response_tcp{
     pkt.extract(hdr.tcp);
     tc.subtract(hdr.tcp);
     transition select(hdr.tcp.offset,hdr.tcp.flags){
         (4w8,8w16):rx_response_tcp_ts;
         (4w8,8w24):rx_response_tcp_ts;
         default:accept;
     }
 }
 state rx_response_tcp_ts{
     pkt.extract(hdr.rts0);
     tc.subtract(hdr.rts0);
     transition select(hdr.rts0.v){
         16w0x0101:rx_response_tcp_ts_kind;
         default:accept;
     }
 }
 state rx_response_tcp_ts_kind{
     pkt.extract(hdr.rts1);
     tc.subtract(hdr.rts1);
     transition select(hdr.rts1.v){
         16w0x080a:rx_response_tcp_ts_body;
         default:accept;
     }
 }
 state rx_response_tcp_ts_body{pkt.extract(hdr.rts);tc.subtract(hdr.rts);transition rx_response_dl;}
 state rx_response_dl{
     pkt.extract(hdr.dl);
     tc.subtract(hdr.dl);
     transition select(hdr.dl.len,hdr.ip.len){
         (8w0x73,16w186):read_response_fb;
         (8w0x77,16w192):read_response_fb;
         default:accept;
     }
 }
 state read_response_fb{
     pkt.extract(hdr.first);
     tc.subtract(hdr.first);
     m.packet_kind=8w11;
     transition finish_shallow;
 }
 state finish_shallow{m.parsed=(bit<1>)(8w1);m.shape_valid=(bit<1>)(8w1);transition accept;}
 state read_t0{pkt.extract(hdr.t0);transition origin;}
 state native_block{pkt.extract(hdr.first);tc.subtract(hdr.first);transition native_tail;}
 state native_tail{
     pkt.extract(hdr.tail);
     tc.subtract(hdr.tail);
     transition select(hdr.first.func){
         8w3:select_finish;
         8w4:operate_finish;
         default:accept;
     }
 }
 state select_finish{m.packet_kind=8w5;transition finish;}
 state operate_finish{m.packet_kind=8w7;transition finish;}
 state rtail37{
     pkt.extract(hdr.rtail);
     tc.subtract(hdr.rtail);
     pkt.extract(hdr.cstatus);
     tc.subtract(hdr.cstatus);
     m.response=(bit<1>)(8w1);
     m.packet_kind=8w6;
     transition finish;
 }
 state ts_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):ts_tcp;
         (13w0,3w2):ts_tcp;
         default:accept;
     }
 }
 state ts_tcp{
     pkt.extract(hdr.tcp);
     tc.subtract(hdr.tcp);
     transition select(hdr.tcp.offset,hdr.tcp.flags){
         (4w8,8w16):ts_ack;
         (4w8,8w17):ts_close;
         (4w8,8w25):ts_close;
         (4w8,8w20):ts_close;
         (4w8,8w4):ts_close;
         default:accept;
     }
 }
 state ts_ack{
     pkt.extract(hdr.tso);
     tc.subtract(hdr.tso);
     transition select(hdr.tso.a){
         32w0x0101080a:ack;
         default:accept;
     }
 }
 state ts_close{
     pkt.extract(hdr.tso);
     tc.subtract(hdr.tso);
     transition select(hdr.tso.a){
         32w0x0101080a:close;
         default:accept;
     }
 }
 state ts_syn{pkt.extract(hdr.mss);tc.subtract(hdr.mss);m.packet_kind=8w1;transition ts_syn_mss;}
 state ts_synack_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):ts_synack_tcp;
         (13w0,3w2):ts_synack_tcp;
         default:accept;
     }
 }
 state ts_synack_tcp{
     pkt.extract(hdr.tcp);
     tc.subtract(hdr.tcp);
     transition select(hdr.tcp.offset,hdr.tcp.flags){
         (4w11,8w18):ts_synack;
         default:accept;
     }
 }
 state ts_synack{pkt.extract(hdr.mss);tc.subtract(hdr.mss);m.packet_kind=8w2;transition ts_synack_mss;}
 state ts_read_response_ip_flags{
     transition select(hdr.ip.frag,hdr.ip.flags){
         (13w0,3w0):ts_read_response_tcp;
         (13w0,3w2):ts_read_response_tcp;
         default:accept;
     }
 }
 state ts_read_response_tcp{
     pkt.extract(hdr.tcp);
     tc.subtract(hdr.tcp);
     transition select(hdr.tcp.offset,hdr.tcp.reserved,hdr.tcp.urgent,hdr.tcp.flags){
         (4w8,4w0,16w0,8w16):ts_read_response_opt;
         (4w8,4w0,16w0,8w24):ts_read_response_opt;
         default:accept;
     }
 }
 state ts_read_response_opt{
     pkt.extract(hdr.tso);
     tc.subtract(hdr.tso);
     transition select(hdr.tso.a){
         32w0x0101080a:read_response_dl;
         default:accept;
     }
 }
 state ts_syn_value{pkt.extract(hdr.hs1);tc.subtract(hdr.hs1);transition ts_syn_echo;}
 state ts_synack_values{
     pkt.extract(hdr.oa);
     tc.subtract(hdr.oa);
     pkt.extract(hdr.ob);
     tc.subtract(hdr.ob);
     m.tcp_sum=tc.get();
     transition finish_handshake;
 }
 state finish_handshake{m.parsed=(bit<1>)(8w1);m.shape_valid=(bit<1>)(8w1);transition accept;}
 state finish{m.tcp_sum=tc.get();m.parsed=(bit<1>)(8w1);m.shape_valid=(bit<1>)(8w1);transition accept;}

}
@pa_container_size("p0", "ingress", "m.work_phase", 16)
@pa_container_size("p0", "ingress", "m.epoch_diff", 32)
@pa_solitary("ingress", "m.epoch_diff")
@pa_container_size("p0", "ingress", "hdr.rtail.off", 16)
@pa_container_size("p0", "ingress", "hdr.eth.$valid", 16)
@pa_mutually_exclusive("ingress", "hdr.rd_req_full", "hdr.rd_req_mx")
@pa_container_size("ingress", "m.expected_work_phase", 32)
@pa_solitary("ingress", "m.expected_work_phase")
@pa_solitary("ingress", "hdr.event.phase")
@pa_solitary("ingress", "hdr.event.code")
@pa_container_size("ingress", "hdr.event.phase", 8)
@pa_container_size("ingress", "hdr.event.code", 8)
@pa_solitary("ingress","m.diff_real_links")
@pa_solitary("ingress", "m.diff_real_tcp_dst")
@pa_solitary("ingress", "m.diff_native_end")
control n_Ingress(inout n_headers_t hdr,inout n_meta_t m,in ingress_intrinsic_metadata_t ig,in ingress_intrinsic_metadata_from_parser_t p,inout ingress_intrinsic_metadata_for_deparser_t md,inout ingress_intrinsic_metadata_for_tm_t tm){
 n_ExpectedWorkRecord() work;
 Register<bit<32>,bit<1>>(1,0) counter;
 RegisterAction<bit<32>,bit<1>,bit<32>>(counter) allocate={
     void apply(inout bit<32> v,out bit<32> r){
         r=32w0;
         if(v<32w0x7ffffffe){
             v=v+32w1;
             r=v;
         }
     }
 };
 Register<bit<32>,bit<1>>(1,0) owner;
 RegisterAction<bit<32>,bit<1>,bit<32>>(owner) check_owner={
     void apply(inout bit<32> v,out bit<32> r){
         r=v-hdr.expected_cell.expected_cell;
     }
 };
 RegisterAction<bit<32>,bit<1>,bit<32>>(owner) read_owner={void apply(inout bit<32> v,out bit<32> r){r=v;}};
 RegisterAction<bit<32>,bit<1>,bit<32>>(owner) compare_owner={
     void apply(inout bit<32> v,out bit<32> r){
         r=v-hdr.expected_cell.expected_cell;
         if(v==hdr.expected_cell.expected_cell){
             v=m.desired;
         }
     }
 };
  action deny(){md.drop_ctl=3w1;}
 action committed_to_t(bit<16> event){
     hdr.event.phase=event[15:8];
     hdr.event.code=event[7:0];
     tm.ucast_egress_port=n_READ_HANDOFF_PORT;
     tm.bypass_egress=1w0;
 }
 table committed_t{
     key={
         hdr.event.phase:exact;
         hdr.event.code:exact;
     }
     actions={
         committed_to_t;
         deny;
     }
     size=3;
     const entries={
         (8w230,8w9):committed_to_t(16w0x0900);
         (8w230,8w12):committed_to_t(16w0x0c00);
         (8w230,8w15):committed_to_t(16w0x0f00);
     }
     const default_action=deny();
 }
 /* response-only: no bypass_egress here; final departures to 9/64 cross pipe 0 egress (B' mapper) */
action route(PortId_t port){m.port_valid=(bit<1>)(8w1);tm.ucast_egress_port=port;}
 /* every master-side IPv4 TCP packet -> one reverse-map lap through pipe 0 egress; (bit<8>)m.port_valid stays 0 */
action normalize_ack(){
    hdr.event.phase=8w224;
    hdr.event.code=8w0;
    tm.ucast_egress_port=n_N_ACK_RETURN;
    tm.bypass_egress=1w0;
}
table ports{
    key={
        ig.ingress_port:exact;
        hdr.ip.isValid():ternary;
        hdr.ip.proto:ternary;
        hdr.ip.src:ternary;
    }
    actions={
        route;
        normalize_ack;
        deny;
    }
    size=8;
    default_action=deny();
}
 action forward_flow(PortId_t port){m.direction=(bit<2>)(8w1);m.output_port=port;}
 action reverse_flow(PortId_t port){m.direction=(bit<2>)(8w2);m.output_port=port;}
 table connection{
     key={
         hdr.ip.src:exact;
         hdr.ip.dst:exact;
         hdr.tcp.sport:exact;
         hdr.tcp.dport:exact;
         ig.ingress_port:exact;
     }
     actions={
         forward_flow;
         reverse_flow;
         NoAction;
     }
     size=4;
     default_action=NoAction();
 }
 action network_accept(){m.network_valid=(bit<1>)(8w1);}
 table network{
     key={
         m.parsed:exact;
         m.kind:exact;
         hdr.tcp.flags:ternary;
         m.ip_error:exact;
         m.tcp_sum:exact;
         hdr.ip.ttl:range;
         hdr.tcp.reserved:exact;
         hdr.tcp.urgent:exact;
     }
     actions={
         network_accept;
         NoAction;
     }
     size=32;
     const default_action=NoAction();
     const entries={
         (1w1,8w0,_,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w1,8w2,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w2,8w18,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w3,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w4,8w17&&&8w0xf7,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w4,8w20,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w4,8w4,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w255,_,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w5,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w5,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w6,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w6,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w7,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w7,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w24,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w24,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w8,8w2,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w8,8w18,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w8,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w8,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w25,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w25,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w9,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w9,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w10,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w11,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w11,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w16,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w16,8w24,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w17,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
         (1w1,8w12,8w16,false,16w0xffeb,8w1..8w255,4w0,16w0):network_accept();
     }
 }
 action configure(bit<16> index,bit<8> code,bit<8> repeat,bit<32> on,bit<32> off){
     m.enabled=(bit<1>)(8w1);
     m.decoy_index=index;
     m.decoy_code=code;
     m.decoy_repeat=repeat;
     m.decoy_on=on;
     m.decoy_off=off;
 }
 table data_connection{
     key={
         hdr.ip.src:exact;
         hdr.ip.dst:exact;
         hdr.tcp.sport:exact;
         hdr.tcp.dport:exact;
     }
     actions={
         configure;
         NoAction;
     }
     size=2;
     default_action=NoAction();
 }
 action eligible(){m.profile=8w1;}
 table profile{
     key={
         hdr.dl.magic:exact;
         hdr.dl.len:exact;
         hdr.dl.ctrl:exact;
         hdr.first.tp_ff:exact;
         hdr.first.app_ff:exact;
         hdr.first.func:exact;
         hdr.first.grp:exact;
         hdr.first.b4:exact;
         hdr.first.b5:exact;
         hdr.first.b6:exact;
         hdr.first.b7:exact;
         hdr.first.w2:exact;
         hdr.first.w3:exact;
         hdr.tail.off:exact;
         hdr.tail.status:exact;
         hdr.tail.index2:exact;
         hdr.tail.code2:exact;
         hdr.tail.count2:exact;
         hdr.tail.on2:exact;
         hdr.tail.off2:exact;
         hdr.tail.status2:exact;
     }
     actions={
         eligible;
         NoAction;
     }
     size=2;
     const default_action=NoAction();
 }
 CRCPolynomial<bit<16>>(16w0x3D65,true,false,false,16w0,16w0xFFFF) poly;
Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_head;
action input_tail(){m.tcrc=16w0x993a;}
action tail_crc_bad(){m.tcrc=16w0;}
@stage(2) table input_tail_t{
    key={
        hdr.tail.crc:exact;
    }
    actions={
        input_tail;
        tail_crc_bad;
    }
    size=1;
    const default_action=tail_crc_bad();
    const entries={
        16w0x15ee:input_tail();
    }
}
table response_profile{
    key={
        hdr.dl.magic:exact;
        hdr.dl.len:exact;
        hdr.dl.ctrl:exact;
        hdr.first.tp_ff:exact;
        hdr.first.app_ff:exact;
        hdr.first.func:exact;
        hdr.first.b5:exact;
        hdr.first.b6:exact;
        hdr.first.b7:exact;
        hdr.first.w2:exact;
        hdr.first.w3:exact;
        hdr.rtail.off:exact;
        hdr.rtail.index2:exact;
        hdr.rtail.code2:exact;
        hdr.rtail.count2:exact;
        hdr.rtail.on2:exact;
        hdr.rtail.off2:exact;
    }
    actions={
        eligible;
        NoAction;
    }
    size=1;
    const default_action=NoAction();
}
Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_first;
/* SELECT/OPERATE response tail blocks: CRC residue 0x993a iff the block is intact. response_profile pins every rtail
   field but status, and guard reads crc1/tcrc only with profile == 1. */
Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_rtail;
action response_crct(){
    m.tcrc=hash_rtail.get({hdr.rtail.off,hdr.rtail.status,hdr.rtail.index2,hdr.rtail.code2,hdr.rtail.count2,
                           hdr.rtail.on2,hdr.rtail.off2,hdr.rtail.crc});
}
@stage(1) table response_crct_t{actions={response_crct;}size=1;const default_action=response_crct();}
Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_status;
action response_status_crc(){m.crc1=hash_status.get({hdr.cstatus.status,hdr.cstatus.crc});}
table response_status_crc_t{actions={response_status_crc;}size=1;const default_action=response_status_crc();}
/* response-only: one table computes the link-header n_CRC (every DNP3 kind) and the first-block n_CRC (every
   kind that carries hdr.first). It replaces input_head_t, rd_head_t, input_body_t, response_crc0_t and
   rd_first_crc_t, which computed the same two CRCs over the same bits (input_body's byte slices
   concatenate to {w0,w1,w2,w3}). Fewer hash tables and crossbar bytes in N's stage 1, which pipe 0's
   egress response path also needs (evidence/route_ab_01/response_only_04). */
action crc_head(){
    m.hcrc=hash_head.get({hdr.dl.magic,hdr.dl.len,hdr.dl.ctrl,hdr.dl.dst,hdr.dl.src,hdr.dl.crc});
}
action crc_head_first(){
    crc_head();
    m.bcrc=hash_first.get({hdr.first.tp_ff,hdr.first.tp_seq,hdr.first.app_ff,hdr.first.app_seq,hdr.first.func,hdr.first.grp,hdr.first.b4,hdr.first.b5,hdr.first.b6,hdr.first.b7,hdr.first.w2,hdr.first.w3,hdr.first.crc});
}
/* the shallow READ-response parse does not sum the TCP segment; the constant marks it as checked. Set here, not in
   parser state finish_shallow: Tofino parsers have no clear-on-write, and read_response_fb also writes m.tcp_sum. */
action crc_head_first_shallow(){
    crc_head_first();
    m.tcp_sum=16w0xffeb;
}
@stage(1) table crc_t{
    key={
        m.packet_kind:exact;
    }
    actions={
        crc_head;
        crc_head_first;
        crc_head_first_shallow;
        NoAction;
    }
    size=8;
    const default_action=NoAction();
    const entries={
        8w5:crc_head_first();
        8w6:crc_head_first();
        8w7:crc_head_first();
        8w9:crc_head();
        8w11:crc_head_first_shallow();
    }
}
 Register<bit<32>,bit<1>>(1,0) epoch;
 RegisterAction<bit<32>,bit<1>,bit<32>>(epoch) read_epoch={void apply(inout bit<32> v,out bit<32> r){r=v;}};
 RegisterAction<bit<32>,bit<1>,bit<8>>(epoch) read_epoch_diff={
     void apply(inout bit<32> v,out bit<8> r){
         if(v==hdr.envelope.epoch){
             r=8w0;
         }else{
             r=8w1;
         }
     }
 };
 RegisterAction<bit<32>,bit<1>,bit<8>>(epoch) write_epoch={
     void apply(inout bit<32> v,out bit<8> r){
         if(v==hdr.origin.normalized_epoch){
             v=hdr.envelope.epoch;
             r=8w0;
         }else{
             r=8w1;
         }
     }
 };
 action load_epoch(){m.epoch=read_epoch.execute(1w0);}
 action diff_epoch(){m.epoch_diff=read_epoch_diff.execute(1w0);}
 action store_epoch(){m.epoch_diff=write_epoch.execute(1w0);}
 Register<bit<32>,bit<1>>(1,0) retry_epoch;
 RegisterAction<bit<32>,bit<1>,bit<2>>(retry_epoch) check_retry_epoch={
     void apply(inout bit<32> v,out bit<2> r){
         if(v==hdr.envelope.epoch){
             r=2w1;
         }else{
             r=2w2;
         }
     }
 };
 RegisterAction<bit<32>,bit<1>,bit<2>>(retry_epoch) note_retry_epoch={
     void apply(inout bit<32> v,out bit<2> r){
         v=hdr.envelope.epoch;
         r=2w0;
     }
 };
 RegisterAction<bit<32>,bit<1>,bit<2>>(retry_epoch) clear_retry_epoch={
     void apply(inout bit<32> v,out bit<2> r){
         if(v==hdr.envelope.epoch){
             v=32w0;
         }
         r=2w0;
     }
 };
 action retry_epoch_check(){m.retry=check_retry_epoch.execute(1w0);}
 action retry_epoch_note(){note_retry_epoch.execute(1w0);}
 action retry_epoch_clear(){clear_retry_epoch.execute(1w0);}
 table retry_epoch_t{
     key={
         m.stage:exact;
         m.kind:exact;
         m.retry:exact;
         hdr.origin.normalized_epoch[15:0]:ternary;
     }
     actions={
         retry_epoch_check;
         retry_epoch_note;
         retry_epoch_clear;
         NoAction;
     }
     size=5;
     const default_action=NoAction();
     const entries={
         (2w0,8w0,2w1,_):retry_epoch_check();
         (2w2,8w1,2w0,_):retry_epoch_note();
         (2w2,8w4,2w0,16w0x200):retry_epoch_clear();
         (2w2,8w4,2w0,16w0x10f):retry_epoch_clear();
         (2w2,8w17,2w0,16w0x10f):retry_epoch_clear();
     }
 }
 action retry_mark_stale(){m.retry=2w2;}
 table retry_valid_t{
     key={
         m.retry:exact;
         m.direction:ternary;
         hdr.expected_cell.expected_cell:ternary;
     }
     actions={
         retry_mark_stale;
         NoAction;
     }
     size=7;
     const default_action=retry_mark_stale();
 const entries={
     (2w0,_,_):NoAction();
     (2w2,_,_):NoAction();
     (2w1,_,32w0):retry_mark_stale();
     (2w1,2w2,32w0&&&32w0xffffffe0):NoAction();
     (2w1,2w2,32w32):NoAction();
     (2w1,2w1,32w0&&&32w0xffffffe0):NoAction();
     (2w1,2w1,32w32):NoAction();
 }
 }
 table epoch_t{
     key={
         m.stage:ternary;
         m.kind:ternary;
         m.work_phase:ternary;
         m.work_op:ternary;
     }
     actions={
         load_epoch;
         diff_epoch;
         store_epoch;
     }
     size=3;
 const entries={(2w1,8w1,32w1,8w2):store_epoch();(2w0,_,_,_):load_epoch();}const default_action=diff_epoch();}
 Register<bit<32>,bit<1>>(1,0) client;
 RegisterAction<bit<32>,bit<1>,bit<32>>(client) read_client={void apply(inout bit<32> v,out bit<32> r){r=v;}};
 RegisterAction<bit<32>,bit<1>,bit<32>>(client) write_client={
     void apply(inout bit<32> v,out bit<32> r){
         r=v;
         v=m.new_seq;
     }
 };
 action load_client(){m.client=read_client.execute(1w0);}
 action store_client(){m.client=write_client.execute(1w0);}
 table client_t{
     key={
         m.stage:exact;
         m.kind:exact;
         m.work_phase:exact;
         m.work_op:exact;
         m.epoch_diff:exact;
     }
     actions={
         load_client;
         store_client;
     }
     size=4;
 const entries={
     (2w1,8w1,32w1,8w2,8w0):store_client();
     (2w1,8w5,32w1,8w2,8w0):store_client();
     (2w1,8w7,32w1,8w2,8w0):store_client();
     (2w1,8w9,32w1,8w2,8w0):store_client();
 }
 const default_action=load_client();
 }
 Register<bit<32>,bit<1>>(1,0) server;
 RegisterAction<bit<32>,bit<1>,bit<32>>(server) read_server={void apply(inout bit<32> v,out bit<32> r){r=v;}};
 RegisterAction<bit<32>,bit<1>,bit<32>>(server) write_server={
     void apply(inout bit<32> v,out bit<32> r){
         r=v;
         v=m.new_seq;
     }
 };
 action load_server(){m.server=read_server.execute(1w0);}
 action store_server(){m.server=write_server.execute(1w0);}
 table server_t{
     key={
         m.stage:exact;
         m.kind:exact;
         m.work_phase:exact;
         m.work_op:exact;
         m.epoch_diff:exact;
     }
     actions={
         load_server;
         store_server;
     }
     size=4;
 const entries={
     (2w1,8w2,32w1,8w2,8w0):store_server();
     (2w1,8w6,32w1,8w2,8w0):store_server();
     (2w1,8w11,32w1,8w2,8w0):store_server();
     (2w1,8w16,32w1,8w2,8w0):store_server();
 }
 const default_action=load_server();
 }
 action next_seq(){m.new_seq=hdr.tcp.seq+32w1;m.next_owner_gen=hdr.expected_cell.expected_cell[15:0]+16w1;}
 action next_control(){m.new_seq=hdr.tcp.seq+32w45;}
 action next_response(){m.new_seq=hdr.tcp.seq+32w49;}
 action next_read_len(bit<32> n){m.new_seq=hdr.tcp.seq+n;}
 table next_seq_t{
     key={
         m.packet_kind:exact;
         hdr.dl.len:ternary;
     }
     actions={
         next_seq;
         next_control;
         next_response;
         next_read_len;
     }
     size=10;
     const entries={
         (8w5,_):next_control();
         (8w7,_):next_control();
         (8w6,_):next_response();
         (8w9,8w0x14):next_read_len(27);
         (8w9,8w0x12):next_read_len(25);
         (8w11,8w0x4c):next_read_len(91);
         (8w11,8w0x73):next_read_len(134);
         (8w11,8w0x77):next_read_len(140);
     }
     const default_action=next_seq();
 }
 action diff_syn(){m.client_diff=hdr.tcp.ack;m.server_diff=m.new_seq-m.client;}
 action diff_synack(){m.client_diff=hdr.tcp.ack-m.client;m.server_diff=m.new_seq-m.server;}
 action diff_forward(){m.client_diff=hdr.tcp.seq-m.client;m.server_diff=hdr.tcp.ack-m.server;}
 action diff_reverse(){m.client_diff=hdr.tcp.seq-m.server;m.server_diff=hdr.tcp.ack-m.client;}
 action diff_reset_forward(){m.client_diff=hdr.tcp.seq-m.client;m.server_diff=32w0;}
 action diff_reset_reverse(){m.client_diff=hdr.tcp.seq-m.server;m.server_diff=32w0;}
 action diff_response(){m.client_diff=hdr.tcp.ack-m.client;m.server_diff=hdr.tcp.seq-m.server;}
 action diff_read_response(){m.client_diff=hdr.tcp.ack-m.client;m.server_diff=hdr.tcp.seq-m.server;}
 table sequence_diff{key={m.packet_kind:ternary;m.direction:ternary;hdr.tcp.flags:ternary;}
 actions={
     diff_syn;
     diff_synack;
     diff_forward;
     diff_reverse;
     diff_reset_forward;
     diff_reset_reverse;
     diff_response;
     diff_read_response;
     NoAction;
 }
 size=20;
 const default_action=NoAction();
 const entries={
     (8w5,_,_):diff_forward();
     (8w6,_,_):diff_response();
     (8w7,_,_):diff_forward();
     (8w9,_,_):diff_forward();
     (8w11,_,_):diff_read_response();
     (_,2w1,8w2):diff_syn();
     (_,2w2,8w18):diff_synack();
     (_,2w1,8w16):diff_forward();
     (_,2w1,8w17&&&8w0xf7):diff_forward();
     (_,2w2,8w17&&&8w0xf7):diff_reverse();
     (_,2w1,8w20):diff_forward();
     (_,2w2,8w20):diff_reverse();
     (_,2w1,8w4):diff_reset_forward();
     (_,2w2,8w4):diff_reset_reverse();
     (8w3,2w2,8w16):diff_reverse();
 }
 }
 
 
 
 
 
 
   /* a FIN's sequence byte, phase 7 only */
 
 action claim_syn(){
     
     m.desired=16w1++m.next_owner_gen[15:0];
     m.owner_op=(bit<1>)(8w1);
 }
 action owner_next(){m.desired=hdr.expected_cell.expected_cell+32w0x10000;m.owner_op=1w1;}
 
 
 
 action publish_ack(){
     
     m.desired=hdr.expected_cell.expected_cell;
     m.owner_op=(bit<1>)(8w1);
 }
 action close_owner(){
     
     m.desired=hdr.origin.normalized_epoch[15:0]++hdr.expected_cell.expected_cell[15:0];
     m.owner_op=(bit<1>)(8w1);
 }
 action owner_phase(bit<16> phase){m.desired=phase++hdr.expected_cell.expected_cell[15:0];m.owner_op=1w1;}
 














 table owner_command{
     key={
         m.stage:exact;
         m.kind:exact;
         m.work_phase:ternary;
         m.epoch_diff:exact;
         m.return_abort:ternary;
         hdr.rtail.status:ternary;
         hdr.cstatus.status:ternary;
         hdr.first.b4:ternary;
     }
 actions={close_owner;claim_syn;owner_next;publish_ack;owner_phase;NoAction;}
 size=23;
 const default_action=NoAction();
 const entries={
     (2w1,8w4,32w4,8w0,1w0,_,_,_):close_owner();
     (2w1,8w17,32w1,8w0,1w0,_,_,_):close_owner();
     (2w1,8w1,32w1,8w0,_,_,_,_):claim_syn();
     (2w1,8w2,32w1,8w0,_,_,_,_):owner_next();
     (2w1,8w3,32w1,8w0,_,_,_,_):owner_next();
     (2w2,8w1,32w2,8w0,_,_,_,_):owner_next();
     (2w2,8w2,32w2,8w0,_,_,_,_):owner_next();
     (2w2,8w3,32w2,8w0,_,_,_,_):publish_ack();
     (2w1,8w5,32w1,8w0,_,_,_,_):owner_phase(16w8);
     (2w2,8w5,32w2,8w0,_,_,_,_):owner_phase(16w9);
     (2w1,8w6,32w1,8w0,_,_,_,_):owner_phase(16w10);
     (2w2,8w6,32w2,8w0,_,8w0,8w0,8w0):owner_phase(16w10);
     (2w2,8w6,32w2,8w0,_,_,_,_):owner_phase(16w5);
     (2w1,8w7,32w1,8w0,_,_,_,_):owner_phase(16w11);
     (2w2,8w7,32w2,8w0,_,_,_,_):owner_phase(16w12);
     (2w1,8w9,32w1,8w0,_,_,_,_):owner_phase(16w13);
     (2w2,8w9,32w2,8w0,_,_,_,_):owner_phase(16w14);
     (2w1,8w11,32w1,8w0,_,_,_,_):owner_phase(16w15);
     (2w2,8w11,32w2,8w0,_,_,_,_):owner_phase(16w5);
     (2w1,8w16,32w1,8w0,_,_,_,_):owner_phase(16w16);
     (2w2,8w16,32w2,8w0,_,_,_,_):owner_phase(16w5);
     (2w2,8w255,32w2,8w0,1w1,_,_,_):owner_phase(16w6);
     (2w3,8w255,32w3,8w0,1w1,_,_,_):owner_phase(16w6);
 }
 }
 action owner_read(){m.observed=read_owner.execute(1w0);}
 action owner_cas(){m.owner_diff=compare_owner.execute(1w0);}
 action owner_check(){m.owner_diff=check_owner.execute(1w0);}
 table owner_t{
     key={
         m.stage:ternary;
         m.owner_op:exact;
     }
     actions={
         owner_read;
         owner_cas;
         owner_check;
     }
     size=2;
     const entries={
         (_,1w1):owner_cas();
         (2w0,1w0):owner_read();
     }
     const default_action=owner_check();
 }
 action snapshot(){
     hdr.envelope.setValid();
     hdr.work_generation.setValid();
     hdr.expected_cell.setValid();
     hdr.event.setValid();
     hdr.work_generation.generation=m.generation;
     hdr.envelope.epoch=m.epoch;
     hdr.event.phase=8w1;
     hdr.event.code=8w255;
     hdr.event.reserved=16w0;
     hdr.origin.setValid();
     hdr.origin.wire_ack=m.wire_ack;
     hdr.origin.normalized_epoch=m.normalized_epoch;
     m.emit_loop=(bit<1>)(8w1);
     tm.ucast_egress_port=n_RETURN_PORT;
     tm.bypass_egress=1w1;
 }
 action snapshot_retry(){
     hdr.envelope.setValid();
     hdr.work_generation.setValid();
     hdr.expected_cell.setValid();
     hdr.event.setValid();
     hdr.work_generation.generation=m.generation;
     hdr.envelope.epoch=m.epoch;
     hdr.event.phase=8w1;
     hdr.event.code=8w255;
     hdr.origin.setValid();
     hdr.origin.wire_ack=m.wire_ack;
     hdr.origin.normalized_epoch=m.normalized_epoch;
     m.emit_loop=(bit<1>)(8w1);
     tm.ucast_egress_port=n_RETURN_PORT;
     tm.bypass_egress=1w1;
 }
 action snapshot_lap_retry(){snapshot_retry();hdr.envelope.epoch=m.normalized_epoch;}
 action snapshot_lap(){snapshot();hdr.envelope.epoch=m.normalized_epoch;}
 action snapshot_epoch_zero(){
     hdr.envelope.setValid();
     hdr.work_generation.setValid();
     hdr.expected_cell.setValid();
     hdr.event.setValid();
     hdr.work_generation.generation=m.generation;
     hdr.envelope.epoch=32w0xffffffff;
     hdr.event.phase=8w1;
     hdr.event.code=8w255;
     hdr.event.reserved=16w0;
     hdr.origin.setValid();
     hdr.origin.wire_ack=m.wire_ack;
     hdr.origin.normalized_epoch=m.normalized_epoch;
     m.emit_loop=(bit<1>)(8w1);
     tm.ucast_egress_port=n_RETURN_PORT;
     tm.bypass_egress=1w1;
 }
 table snapshot_t{
     key={
         m.lap:ternary;
         m.epoch:ternary;
         m.retry:ternary;
         m.direction:ternary;
     }
     actions={
         snapshot;
         snapshot_lap;
         snapshot_epoch_zero;
         snapshot_retry;
         snapshot_lap_retry;
     }
     size=4;
     const entries={
         (1w1,_,_,_):snapshot_lap();
         (_,32w0,_,_):snapshot_epoch_zero();
         (_,_,2w1,2w1):snapshot_lap_retry();
         (_,_,2w1,_):snapshot_retry();
     }
     const default_action=snapshot();
 }
 action first_syn(){hdr.envelope.epoch=m.generation;hdr.event.phase=8w1;hdr.event.code=8w1;}
 action first_event_code(bit<8> code){hdr.event.phase=8w1;hdr.event.code=code;}
 action first_ack(){hdr.event.phase=8w1;hdr.event.code=8w3;}
 action first_close_ack(){hdr.origin.normalized_epoch=m.desired;hdr.event.phase=8w1;hdr.event.code=8w17;}
 action first_close_ack_qualified(bit<16> phase){
     hdr.origin.normalized_epoch=(bit<32>)phase;
     hdr.event.phase=8w1;
     hdr.event.code=8w17;
 }


 action first_close(){
     hdr.origin.normalized_epoch=m.desired;
     hdr.event.phase=8w1;
     hdr.event.code=8w4;
     hdr.work_generation.generation=hdr.envelope.epoch;
 }
 action first_close_qualified(bit<16> phase){
     hdr.origin.normalized_epoch=(bit<32>)phase;
     hdr.event.phase=8w1;
     hdr.event.code=8w4;
     hdr.work_generation.generation=hdr.envelope.epoch;
 }
action first_select(){hdr.event.phase=8w1;hdr.event.code=8w5;}

action first_operate(){hdr.event.phase=8w1;hdr.event.code=8w7;hdr.t0.setValid();hdr.t0.t0q=32w0;}
 action forward_original(){hdr.event.phase=8w1;hdr.event.code=8w8;}
 action forward_retry_duplicate(){hdr.event.phase=8w1;hdr.event.code=8w255;hdr.t0.setInvalid();}
 
 
action first_request_dup(){hdr.event.phase=8w1;hdr.event.code=8w24;hdr.t0.setValid();hdr.t0.t0q=32w0;}
 
 
 action count_refused(){}
 action count_resent(){}
 action count_replay_refused(){}
 action first_read_request(){hdr.event.phase=8w1;hdr.event.code=8w9;hdr.t0.setValid();hdr.t0.t0q=32w0;}
 action first_event_code_t0(bit<8> code){hdr.event.phase=8w1;hdr.event.code=code;hdr.t0.setValid();hdr.t0.t0q=32w0;}
 
 action close_forward(){
     hdr.envelope.setInvalid();
     hdr.work_generation.setInvalid();
     hdr.expected_cell.setInvalid();
     hdr.event.setInvalid();
     m.emit_loop=(bit<1>)(8w0);
     tm.ucast_egress_port=m.output_port;
     tm.bypass_egress=1w0;
 }
 @stage(9) table first_event{
     key={
         m.kind:ternary;
         m.matched:ternary;
         m.observed:ternary;
         m.client_diff:ternary;
         m.server_diff:ternary;
         m.direction:ternary;
         hdr.tcp.flags:ternary;
         m.new_seq:ternary;
         m.same_syn:ternary;
         m.retry:ternary;
         hdr.dl.len:ternary;
         m.response:ternary;
     }
 actions={first_close_qualified;first_close_ack_qualified;first_close_ack;first_syn;first_event_code;first_ack;first_close;first_select;first_operate;first_read_request;first_event_code_t0;count_refused;count_resent;count_replay_refused;forward_original;forward_retry_duplicate;first_request_dup;close_forward;NoAction;}
 size=346;
 const default_action=NoAction();
 const entries={
     (8w9,1w1,32w0xe0000&&&32w0xffff0000,32w0xffffffe7,32w0x00000000,2w1,8w24,_,_,_,8w0x12,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe7,32w0x00000000,2w1,8w24,_,_,_,8w0x12,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe7,32w0xffffffa5,2w1,8w24,_,_,_,8w0x12,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe7,32w0xffffff7a,2w1,8w24,_,_,_,8w0x12,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe7,32w0xffffff74,2w1,8w24,_,_,_,8w0x12,_):first_request_dup();
     (8w9,1w1,32w0xe0000&&&32w0xffff0000,32w0xffffffe5,32w0x00000000,2w1,8w24,_,_,_,8w0x14,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe5,32w0x00000000,2w1,8w24,_,_,_,8w0x14,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe5,32w0xffffffa5,2w1,8w24,_,_,_,8w0x14,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe5,32w0xffffff7a,2w1,8w24,_,_,_,8w0x14,_):first_request_dup();
     (8w9,1w1,32w0x50000&&&32w0xffff0000,32w0xffffffe5,32w0xffffff74,2w1,8w24,_,_,_,8w0x14,_):first_request_dup();
     (8w10,_,32w0x50000&&&32w0xffff0000,32w0xffffffcf&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w2,8w16,_,_,_,_,_):first_event_code_t0(8w10);
     (8w10,_,32w0x50000&&&32w0xffff0000,32w0xffffffa5&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w2,8w16,_,_,_,_,_):first_event_code_t0(8w10);
     (8w10,_,32w0x50000&&&32w0xffff0000,32w0xffffff7a&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w2,8w16,_,_,_,_,_):first_event_code_t0(8w10);
     (8w10,_,32w0x50000&&&32w0xffff0000,32w0xffffff74&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w2,8w16,_,_,_,_,_):first_event_code_t0(8w10);
     (8w10,_,32w0xa0000&&&32w0xffff0000,32w0xffffffcf&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w2,8w16,_,_,_,_,_):first_event_code_t0(8w10);
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffffcf&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffffcf&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffff7a&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffff74&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffff7a&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffff74&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffffa5&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffffa5&&&32w0xffffffff,_,_,_,_,2w1,_,_):forward_retry_duplicate();
     (8w1,_,32w17760256&&&32w0xffff0000,_,_,_,_,_,1w1,_,_,_):NoAction();
     (8w1,_,32w33554432&&&32w0xffff0000,_,_,_,_,_,1w1,_,_,_):NoAction();
     (8w4,1w0,32w0x20000&&&32w0xffff0000,_,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x14&&&8w0xff,32w1,_,_,_,_):first_close_qualified(16w0x200);
     (8w1,_,32w0xffff&&&32w0xffff,_,_,_,_,_,_,_,_,_):NoAction();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2&&&32w0x80000002,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4&&&32w0x80000006,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8&&&32w0x8000000e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10&&&32w0x8000001e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20&&&32w0x8000003e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40&&&32w0x8000007e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x80&&&32w0x800000fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x100&&&32w0x800001fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x200&&&32w0x800003fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x400&&&32w0x800007fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x800&&&32w0x80000ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x1000&&&32w0x80001ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2000&&&32w0x80003ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4000&&&32w0x80007ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8000&&&32w0x8000fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10000&&&32w0x8001fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20000&&&32w0x8003fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40000&&&32w0x8007fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x80000&&&32w0x800ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x100000&&&32w0x801ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x200000&&&32w0x803ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x400000&&&32w0x807ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x800000&&&32w0x80fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x1000000&&&32w0x81fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2000000&&&32w0x83fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4000000&&&32w0x87fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8000000&&&32w0x8ffffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10000000&&&32w0x9ffffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20000000&&&32w0xbffffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w17760256&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40000000&&&32w0xfffffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2&&&32w0x80000002,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4&&&32w0x80000006,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8&&&32w0x8000000e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10&&&32w0x8000001e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20&&&32w0x8000003e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40&&&32w0x8000007e,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x80&&&32w0x800000fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x100&&&32w0x800001fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x200&&&32w0x800003fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x400&&&32w0x800007fe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x800&&&32w0x80000ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x1000&&&32w0x80001ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2000&&&32w0x80003ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4000&&&32w0x80007ffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8000&&&32w0x8000fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10000&&&32w0x8001fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20000&&&32w0x8003fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40000&&&32w0x8007fffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x80000&&&32w0x800ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x100000&&&32w0x801ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x200000&&&32w0x803ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x400000&&&32w0x807ffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x800000&&&32w0x80fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x1000000&&&32w0x81fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2000000&&&32w0x83fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4000000&&&32w0x87fffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8000000&&&32w0x8ffffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10000000&&&32w0x9ffffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20000000&&&32w0xbffffffe,_,_,_,_,_,_,_):first_syn();
     (8w1,1w0,32w33554432&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40000000&&&32w0xfffffffe,_,_,_,_,_,_,_):first_syn();
     (8w3,_,32w0x1010000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w257);
     (8w4,_,32w0x1010000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w257);
     (8w10,_,32w0x1010000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w257);
     (8w4,_,32w0x1010000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w259);
     (8w10,_,32w0x1010000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w265);
     (8w4,_,32w0x1010000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w3,_,32w0x1020000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w258);
     (8w4,_,32w0x1020000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w259);
     (8w3,_,32w0x1020000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w262);
     (8w4,_,32w0x1020000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w10,_,32w0x1020000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w258);
     (8w4,_,32w0x1020000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w258);
     (8w3,_,32w0x1030000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w259);
     (8w4,_,32w0x1030000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w259);
     (8w3,_,32w0x1030000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w263);
     (8w4,_,32w0x1030000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w10,_,32w0x1030000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w259);
     (8w4,_,32w0x1030000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w259);
     (8w10,_,32w0x1030000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w267);
     (8w4,_,32w0x1030000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w3,_,32w0x1040000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w260);
     (8w4,_,32w0x1040000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w261);
     (8w10,_,32w0x1040000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w260);
     (8w4,_,32w0x1040000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w262);
     (8w3,_,32w0x1050000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w261);
     (8w4,_,32w0x1050000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w261);
     (8w10,_,32w0x1050000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w261);
     (8w4,_,32w0x1050000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w10,_,32w0x1050000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w269);
     (8w4,_,32w0x1050000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w3,_,32w0x1060000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w262);
     (8w4,_,32w0x1060000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w3,_,32w0x1060000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w262);
     (8w4,_,32w0x1060000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w10,_,32w0x1060000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w262);
     (8w4,_,32w0x1060000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w262);
     (8w3,_,32w0x1070000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w263);
     (8w4,_,32w0x1070000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w3,_,32w0x1070000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w263);
     (8w4,_,32w0x1070000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w10,_,32w0x1070000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w263);
     (8w4,_,32w0x1070000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w263);
     (8w10,_,32w0x1070000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w271);
     (8w4,_,32w0x1070000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w3,_,32w0x1080000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w264);
     (8w4,_,32w0x1080000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w265);
     (8w10,_,32w0x1080000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w264);
     (8w4,_,32w0x1080000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w266);
     (8w3,_,32w0x1090000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w265);
     (8w4,_,32w0x1090000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w265);
     (8w10,_,32w0x1090000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w265);
     (8w4,_,32w0x1090000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w10,_,32w0x1090000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w265);
     (8w4,_,32w0x1090000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w3,_,32w0x10a0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w266);
     (8w4,_,32w0x10a0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w3,_,32w0x10a0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w270);
     (8w4,_,32w0x10a0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w10,_,32w0x10a0000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w266);
     (8w4,_,32w0x10a0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w266);
     (8w3,_,32w0x10b0000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w267);
     (8w4,_,32w0x10b0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w3,_,32w0x10b0000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w271);
     (8w4,_,32w0x10b0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w10,_,32w0x10b0000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w267);
     (8w4,_,32w0x10b0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w10,_,32w0x10b0000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w267);
     (8w4,_,32w0x10b0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w267);
     (8w3,_,32w0x10c0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w268);
     (8w4,_,32w0x10c0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w269);
     (8w10,_,32w0x10c0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w268);
     (8w4,_,32w0x10c0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w270);
     (8w3,_,32w0x10d0000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w269);
     (8w4,_,32w0x10d0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w269);
     (8w10,_,32w0x10d0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w269);
     (8w4,_,32w0x10d0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w10,_,32w0x10d0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w269);
     (8w4,_,32w0x10d0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w3,_,32w0x10e0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w270);
     (8w4,_,32w0x10e0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w3,_,32w0x10e0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w270);
     (8w4,_,32w0x10e0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w10,_,32w0x10e0000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w270);
     (8w4,_,32w0x10e0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w270);
     (8w3,_,32w0x10f0000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w271);
     (8w4,_,32w0x10f0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w3,_,32w0x10f0000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w271);
     (8w4,_,32w0x10f0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w10,_,32w0x10f0000&&&32w0xffff0000,32w1,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w271);
     (8w4,_,32w0x10f0000&&&32w0xffff0000,32w0,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w10,_,32w0x10f0000&&&32w0xffff0000,32w1,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x10&&&8w0xff,_,_,_,_,_):first_close_ack_qualified(16w271);
     (8w4,_,32w0x10f0000&&&32w0xffff0000,32w0,32w0x1&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w271);
     (8w1,1w0,32w0,32w0,_,_,_,_,_,_,_,_):first_syn();
     (8w2,1w0,32w0x20001,32w0,_,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2&&&32w0x80000002,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4&&&32w0x80000006,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8&&&32w0x8000000e,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10&&&32w0x8000001e,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20&&&32w0x8000003e,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40&&&32w0x8000007e,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x80&&&32w0x800000fe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x100&&&32w0x800001fe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x200&&&32w0x800003fe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x400&&&32w0x800007fe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x800&&&32w0x80000ffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x1000&&&32w0x80001ffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2000&&&32w0x80003ffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4000&&&32w0x80007ffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8000&&&32w0x8000fffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10000&&&32w0x8001fffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20000&&&32w0x8003fffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40000&&&32w0x8007fffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x80000&&&32w0x800ffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x100000&&&32w0x801ffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x200000&&&32w0x803ffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x400000&&&32w0x807ffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x800000&&&32w0x80fffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x1000000&&&32w0x81fffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x2000000&&&32w0x83fffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x4000000&&&32w0x87fffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x8000000&&&32w0x8ffffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x10000000&&&32w0x9ffffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x20000000&&&32w0xbffffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w2,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x40000000&&&32w0xfffffffe,_,_,_,_,_,_,_):first_event_code(8w2);
     (8w3,1w0,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_ack();
     (8w4,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0x30000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x30000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x30000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0x30000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0x30000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0xffffffcf&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0xffffff7a&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0xffffff74&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0xffffffa5&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0xffffffcf&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w9,_,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_read_request();
     (8w4,1w0,32w0x80000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x80000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x80000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0x80000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0x80000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0x90000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x90000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0x90000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0x90000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0x90000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0xb0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xb0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xb0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0xb0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0xb0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0xc0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xc0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xc0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0xc0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0xc0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0xd0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xd0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xd0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0xd0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0xd0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w4,1w0,32w0xf0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xf0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,1w0,32w0xf0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x1&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x101);
     (8w4,1w0,32w0xf0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,2w0x2&&&2w0x3,8w0x11&&&8w0xf7,_,_,_,_,_):first_close_qualified(16w0x102);
     (8w4,1w0,32w0xf0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_close();
     (8w1,1w0,32w0x20000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w1,1w0,32w0x30000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w2,1w0,32w0x30000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w2,1w0,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w2,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w3,1w0,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w3,1w0,32w0x80000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w3,1w0,32w0x90000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w3,1w0,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w3,1w0,32w0xb0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w3,1w0,32w0xc0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_read_request();
     (8w9,_,32w0x40000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_read_request();
     (8w11,1w1,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code_t0(8w11);
     (8w10,1w0,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code_t0(8w10);
     (8w10,_,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w10,_,32w0x90000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code_t0(8w10);
     (8w10,_,32w0xa0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w10,_,32w0xc0000&&&32w0xffff0000,32w0x0&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code_t0(8w10);
     (8w12,1w0,32w0x90000&&&32w0xffff0000,32w0xffffffff&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w12);
     (8w12,1w0,32w0xc0000&&&32w0xffff0000,32w0xffffffff&&&32w0xffffffff,32w0x0&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w12);
     (8w12,_,_,_,_,_,_,_,_,_,_,_):count_replay_refused();
     (8w9,_,32w0xe0000&&&32w0xffff0000,32w0xffffffec&&&32w0xffffffff,32w0x0&&&32w0x7fffffff,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0xe0000&&&32w0xffff0000,32w0xffffffec&&&32w0xffffffff,32w0x80000000&&&32w0x80000000,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0xe0000&&&32w0xffff0000,32w0xffffffe5&&&32w0xffffffff,32w0x0&&&32w0x7fffffff,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0xe0000&&&32w0xffff0000,32w0xffffffe5&&&32w0xffffffff,32w0x80000000&&&32w0x80000000,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0xe0000&&&32w0xffff0000,32w0xffffffe7&&&32w0xffffffff,32w0x0&&&32w0x7fffffff,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0xe0000&&&32w0xffff0000,32w0xffffffe7&&&32w0xffffffff,32w0x80000000&&&32w0x80000000,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0x50000&&&32w0xffff0000,32w0xffffffec&&&32w0xffffffff,32w0x0&&&32w0x7fffffff,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0x50000&&&32w0xffff0000,32w0xffffffec&&&32w0xffffffff,32w0x80000000&&&32w0x80000000,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0x50000&&&32w0xffff0000,32w0xffffffe5&&&32w0xffffffff,32w0x0&&&32w0x7fffffff,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0x50000&&&32w0xffff0000,32w0xffffffe5&&&32w0xffffffff,32w0x80000000&&&32w0x80000000,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0x50000&&&32w0xffff0000,32w0xffffffe7&&&32w0xffffffff,32w0x0&&&32w0x7fffffff,_,_,_,_,_,_,_):forward_original();
     (8w9,_,32w0x50000&&&32w0xffff0000,32w0xffffffe7&&&32w0xffffffff,32w0x80000000&&&32w0x80000000,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffffcf&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffffcf&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffff7a&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffff74&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffff7a&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffff74&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffffa5&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0xe0000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffffa5&&&32w0xffffffff,_,_,_,_,_,_,_):forward_original();
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffffcf&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffffcf&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffff7a&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffff74&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffff7a&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffff74&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x0&&&32w0x7fffffff,32w0xffffffa5&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w11,_,32w0x50000&&&32w0xffff0000,32w0x80000000&&&32w0x80000000,32w0xffffffa5&&&32w0xffffffff,_,_,_,_,_,_,_):first_event_code(8w25);
     (8w9,_,_,_,_,_,_,_,_,_,_,_):count_refused();
     (8w11,_,_,_,_,_,_,_,_,_,_,_):count_refused();
     (8w4,_,32w0x1010000&&&32w0xfff10000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1010000&&&32w0xfff10000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1010000&&&32w0xfff10000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1010000&&&32w0xfff10000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1020000&&&32w0xfff30000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1020000&&&32w0xfff30000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1020000&&&32w0xfff30000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1020000&&&32w0xfff30000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1040000&&&32w0xfff70000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1040000&&&32w0xfff70000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1040000&&&32w0xfff70000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1040000&&&32w0xfff70000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1080000&&&32w0xffff0000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1080000&&&32w0xffff0000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x1&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1080000&&&32w0xffff0000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x4&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
     (8w4,_,32w0x1080000&&&32w0xffff0000,32w0x0&&&32w0xfffffffe,32w0x0&&&32w0xfffffffe,2w0x2&&&2w0x3,8w0x14&&&8w0xff,_,_,_,_,_):first_close_qualified(16w0x200);
 }
 }
 action next_stage(){
     hdr.event.phase=hdr.event.phase+8w1;
     m.emit_loop=(bit<1>)(8w1);
     tm.ucast_egress_port=n_RETURN_PORT;
     tm.bypass_egress=1w1;
 }
 
 action carry_current(){next_stage();hdr.expected_cell.expected_cell=m.desired;}
 
 action abort_work(){next_stage();hdr.event.code=8w255;hdr.t0.setInvalid();}
 
 
Register<n_object_pair_t,bit<1>>(1,{0,0}) pair_real_links_native_start;
RegisterAction<n_object_pair_t,bit<1>,bit<32>>(pair_real_links_native_start) write_real_links={
    void apply(inout n_object_pair_t v,out bit<32> r){
        v.first=m.compare_real_links;
        v.second=m.compare_native_start;
        r=32w0;
    }
};
RegisterAction<n_object_pair_t,bit<1>,bit<8>>(pair_real_links_native_start) read_real_links={
    void apply(inout n_object_pair_t v,out bit<8> r){
        if(v.first!=m.compare_real_links||v.second!=m.compare_native_start){
            r=8w1;
        }else{
            r=8w0;
        }
    }
};
action store_real_links(){write_real_links.execute(1w0);}
RegisterAction<n_object_pair_t,bit<1>,bit<32>>(pair_real_links_native_start) write_native_start={
    void apply(inout n_object_pair_t v,out bit<32> r){
        v.second=m.compare_native_start;
        r=32w0;
    }
};
action store_native_start(){write_native_start.execute(1w0);}
action compare_real_links(){m.diff_real_links=read_real_links.execute(1w0);}
table real_links_t{
    key={
        m.stage:ternary;
        m.kind:ternary;
        m.work_phase:ternary;
        m.epoch_diff:ternary;
    }
    actions={
        store_native_start;
        store_real_links;
        compare_real_links;
        NoAction;
    }
    size=4;
    const entries={
        (2w1,8w7,32w1,8w0):store_native_start();
        (2w1,8w5,32w1,8w0):store_real_links();
        (2w0,8w7,32w4,_):compare_real_links();
        (2w0,8w6,32w4,_):compare_real_links();
    }
    const default_action=NoAction();
}
Register<n_object_pair_t,bit<1>>(1,{0,0}) pair_real_tcp_dst_real_tcp_ports;
RegisterAction<n_object_pair_t,bit<1>,bit<32>>(pair_real_tcp_dst_real_tcp_ports) write_real_tcp_dst={
    void apply(inout n_object_pair_t v,out bit<32> r){
        v.first=m.compare_real_tcp_dst;
        v.second=m.compare_real_tcp_ports;
        r=32w0;
    }
};
RegisterAction<n_object_pair_t,bit<1>,bit<8>>(pair_real_tcp_dst_real_tcp_ports) read_real_tcp_dst={
    void apply(inout n_object_pair_t v,out bit<8> r){
        if(v.first!=m.compare_real_tcp_dst||v.second!=m.compare_real_tcp_ports){
            r=8w1;
        }else{
            r=8w0;
        }
    }
};
action store_real_tcp_dst(){write_real_tcp_dst.execute(1w0);}
action compare_real_tcp_dst(){m.diff_real_tcp_dst=read_real_tcp_dst.execute(1w0);}
table real_tcp_dst_t{
    key={
        m.stage:ternary;
        m.kind:ternary;
        m.work_phase:ternary;
        m.epoch_diff:ternary;
    }
    actions={
        store_real_tcp_dst;
        compare_real_tcp_dst;
        NoAction;
    }
    size=3;
    const entries={
        (2w1,8w5,32w1,8w0):store_real_tcp_dst();
        (2w0,8w7,32w4,_):compare_real_tcp_dst();
        (2w0,8w6,32w4,_):compare_real_tcp_dst();
    }
    const default_action=NoAction();
}

Register<n_object_pair_t,bit<1>>(1,{0,0}) pair_native_end_server_start;
RegisterAction<n_object_pair_t,bit<1>,bit<32>>(pair_native_end_server_start) write_native_end={
    void apply(inout n_object_pair_t v,out bit<32> r){
        v.first=m.compare_native_end;
        v.second=m.compare_server_start;
        r=32w0;
    }
};
RegisterAction<n_object_pair_t,bit<1>,bit<8>>(pair_native_end_server_start) read_native_end={
    void apply(inout n_object_pair_t v,out bit<8> r){
        if(v.first!=m.compare_native_end||v.second!=m.compare_server_start){
            r=8w1;
        }else{
            r=8w0;
        }
    }
};
action store_native_end(){write_native_end.execute(1w0);}
action compare_native_end(){m.diff_native_end=read_native_end.execute(1w0);}
table native_end_t{
    key={
        m.stage:ternary;
        m.kind:ternary;
        m.work_phase:ternary;
        m.epoch_diff:ternary;
    }
    actions={
        store_native_end;
        compare_native_end;
        NoAction;
    }
    size=4;
    const entries={
        (2w1,8w5,32w1,8w0):store_native_end();
        (2w1,8w7,32w1,8w0):store_native_end();
        (2w0,8w7,32w4,_):compare_native_end();
        (2w0,8w6,32w4,_):compare_native_end();
    }
    const default_action=NoAction();
}
action compare_response_inputs(){
    m.compare_real_links=(bit<32>)(hdr.dl.src++hdr.dl.dst);
    m.compare_real_tcp_dst=(bit<32>)(hdr.ip.src);
    m.compare_real_tcp_ports=(bit<32>)(hdr.tcp.dport++hdr.tcp.sport);
    m.compare_native_start=(bit<32>)(hdr.tcp.ack-32w45);
    m.compare_native_end=(bit<32>)(hdr.tcp.ack);
    m.compare_server_start=(bit<32>)(hdr.tcp.seq);
    m.compare_application=(bit<32>)(hdr.first.app_ff++hdr.first.app_seq);
}
table compare_response_inputs_t{
    actions={
        compare_response_inputs;
    }
    size=1;
    const default_action=compare_response_inputs();
}
action compare_operate_inputs(){
    m.compare_real_links=(bit<32>)(hdr.dl.dst++hdr.dl.src);
    m.compare_real_tcp_dst=(bit<32>)(hdr.ip.dst);
    m.compare_real_tcp_ports=(bit<32>)(hdr.tcp.sport++hdr.tcp.dport);
    m.compare_native_start=(bit<32>)(hdr.tcp.seq-32w45);
    m.compare_native_end=(bit<32>)(hdr.tcp.seq);
    m.compare_server_start=(bit<32>)(hdr.tcp.ack-32w49);
    m.compare_application=(bit<32>)(hdr.first.func++hdr.first.app_ff++hdr.first.app_seq);
}
action compare_operate_store_inputs(){
    m.compare_real_links=(bit<32>)(hdr.dl.dst++hdr.dl.src);
    m.compare_real_tcp_dst=(bit<32>)(hdr.ip.dst);
    m.compare_real_tcp_ports=(bit<32>)(hdr.tcp.sport++hdr.tcp.dport);
    m.compare_native_start=(bit<32>)(hdr.tcp.seq);
    m.compare_native_end=(bit<32>)(hdr.tcp.seq+32w45);
    m.compare_server_start=(bit<32>)(hdr.tcp.ack);
    m.compare_application=(bit<32>)(hdr.first.func++hdr.first.app_ff++hdr.first.app_seq);
}
table compare_operate_inputs_t{
    key={
        m.stage:exact;
    }
    actions={
        compare_operate_inputs;
        compare_operate_store_inputs;
    }
    size=2;
    const entries={
        2w1:compare_operate_store_inputs();
    }
    const default_action=compare_operate_inputs();
}
action compare_select_inputs(){
    m.compare_real_links=(bit<32>)(hdr.dl.dst++hdr.dl.src);
    m.compare_real_tcp_dst=(bit<32>)(hdr.ip.dst);
    m.compare_real_tcp_ports=(bit<32>)(hdr.tcp.sport++hdr.tcp.dport);
    m.compare_native_start=(bit<32>)(hdr.tcp.seq);
    m.compare_native_end=hdr.tcp.seq+32w45;
    m.compare_server_start=(bit<32>)(hdr.tcp.ack);
    m.compare_application=(bit<32>)(hdr.first.func++hdr.first.app_ff++hdr.first.app_seq);
}
table compare_select_inputs_t{
    actions={
        compare_select_inputs;
    }
    size=1;
    const default_action=compare_select_inputs();
}


action read_configure(bit<16> dst,bit<16> src){m.enabled=(bit<1>)(8w1);m.link_dst=dst;m.link_src=src;}
table read_connection{
    key={
        hdr.ip.src:exact;
        hdr.ip.dst:exact;
        hdr.tcp.sport:exact;
        hdr.tcp.dport:exact;
    }
    actions={
        read_configure;
        NoAction;
    }
    size=2;
    default_action=NoAction();
}
action admit_integrity_request(){
    m.profile=8w1;
    m.compare_read_app=32w0x100 | (bit<32>)hdr.rd_req_full.app_seq;
}
table read_request_full_profile{
    key={
        hdr.dl.magic:exact;
        hdr.dl.len:exact;
        hdr.dl.ctrl:exact;
        hdr.rd_req_full.tp[7:6]:exact;
        hdr.rd_req_full.app_ff:exact;
        hdr.rd_req_full.func:exact;
        hdr.rd_req_full.o1:exact;
        hdr.rd_req_full.o2:exact;
        hdr.rd_req_full.o3:exact;
        hdr.rd_req_full.o4:exact;
    }
    actions={admit_integrity_request;NoAction;}
    size=1;
    const entries={
        (16w0x0564,8w0x14,8w0xc4,2w3,4w12,8w1,24w0x3c0206,24w0x3c0306,24w0x3c0406,24w0x3c0106):admit_integrity_request();
    }
    const default_action=NoAction();
}
action admit_integrity_response(){
    m.profile=8w1;
    m.compare_read_app=32w0x100 | (bit<32>)hdr.first.app_seq;
}
table read_response_profile{
    key={
        hdr.dl.magic:exact;
        hdr.dl.len:exact;
        hdr.dl.ctrl:exact;
        hdr.first.tp_ff:ternary;
        hdr.first.app_ff:ternary;
        hdr.first.func:exact;
        hdr.first.b5:exact;
        hdr.first.b6:exact;
        hdr.first.b7:exact;
        hdr.first.w2[31:24]:exact;
        hdr.first.w2[23:16]:exact;
    }
    actions={admit_integrity_response;NoAction;}
    size=2;
    const entries={
        (16w0x0564,8w0x73,8w0x44,2w3,4w12,8w0x81,8w1,8w2,8w0,8w0,8w15):admit_integrity_response();
        (16w0x0564,8w0x77,8w0x44,2w3,4w12,8w0x81,8w1,8w2,8w0,8w0,8w15):admit_integrity_response();
    }
    const default_action=NoAction();
}
Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_rd_request_full;
action rd_request_full_crc(){
    m.bcrc=hash_rd_request_full.get({hdr.rd_req_full.tp,hdr.rd_req_full.app_ff,hdr.rd_req_full.app_seq,
        hdr.rd_req_full.func,hdr.rd_req_full.o1,hdr.rd_req_full.o2,hdr.rd_req_full.o3,hdr.rd_req_full.o4,hdr.rd_req_full.crc});
}
@stage(2) table rd_request_two_crc_t{
    actions={rd_request_full_crc;}
    size=1;
    const default_action=rd_request_full_crc();
}
action read_shallow_admit(){m.crc1=m.bcrc;m.tcrc=m.bcrc;}
table read_shallow_admit_t{actions={read_shallow_admit;}size=1;const default_action=read_shallow_admit();}
Register<bit<32>,bit<1>>(1,0) application_state;
RegisterAction<bit<32>,bit<1>,bit<8>>(application_state) write_read_state={
    void apply(inout bit<32> value) {
        value=m.compare_read_app;
    }
};
RegisterAction<bit<32>,bit<1>,bit<8>>(application_state) check_read_state={
    void apply(inout bit<32> value,out bit<8> result) {
        result=8w0;
        if(value==m.compare_read_app) {
            result=8w1;
        }
    }
};
action store_read_state(){write_read_state.execute(1w0);}
action compare_read_state(){m.matched=(bit<1>)(check_read_state.execute(1w0));}
table application_state_t{
    key={
        m.stage:ternary;
        m.kind:ternary;
        m.work_phase:ternary;
        m.epoch_diff:ternary;
    }
    actions={
        store_read_state;
        compare_read_state;
        NoAction;
    }
    size=3;
    const entries={
(2w1,8w9,32w1,8w0):store_read_state();
(2w0,8w9,32w4,_):compare_read_state();
(2w0,8w11,32w4,_):compare_read_state();
}const default_action=NoAction();}

action emit_tev(bit<16> event){
    hdr.expected_cell.expected_cell=hdr.t0.t0q;
    hdr.event.phase=event[15:8];
    hdr.event.code=event[7:0];
    hdr.work_generation.generation=hdr.origin.wire_ack;
    hdr.origin.setInvalid();
    hdr.t0.setInvalid();
    tm.ucast_egress_port=n_READ_HANDOFF_PORT;
    m.emit_loop=(bit<1>)(8w0);
}
action commit_before_t(bit<8> kind){
    hdr.expected_cell.expected_cell=hdr.t0.t0q;
    hdr.event.phase=8w0xe5;
    hdr.event.code=kind;
    hdr.work_generation.generation=hdr.origin.wire_ack;
    hdr.origin.setInvalid();
    hdr.t0.setInvalid();
    tm.ucast_egress_port=n_N_ACK_RETURN;
    m.emit_loop=(bit<1>)(8w0);
}
action terminal_strip(){
    tm.ucast_egress_port=m.output_port;
    hdr.work_generation.generation=hdr.origin.wire_ack;
    hdr.expected_cell.expected_cell=32w0;
    hdr.event.phase=8w227;
    hdr.event.code=8w0;
    hdr.origin.setInvalid();
}
action terminal_ack(){terminal_strip();hdr.event.phase=8w228;hdr.event.code=8w0;}
action terminal_synack(){terminal_strip();hdr.event.phase=8w231;hdr.event.code=8w0;}
action terminal_open(){
    hdr.work_generation.generation=32w0;
    hdr.expected_cell.expected_cell=32w0;
    hdr.event.phase=8w14;
    hdr.event.code=8w0;
    hdr.origin.setInvalid();
    tm.ucast_egress_port=n_READ_HANDOFF_PORT;
    m.emit_loop=(bit<1>)(8w0);
}
action terminal_abort(){
    hdr.envelope.setInvalid();
    hdr.work_generation.setInvalid();
    hdr.expected_cell.setInvalid();
    hdr.event.setInvalid();
    md.drop_ctl=3w1;
}
action emit_reset(){
    hdr.work_generation.generation=hdr.origin.wire_ack;
    hdr.origin.setInvalid();
    hdr.event.phase=8w13;
    hdr.event.code=(bit<8>)m.direction;
    hdr.expected_cell.expected_cell=32w0;
    tm.ucast_egress_port=n_READ_HANDOFF_PORT;
    m.emit_loop=(bit<1>)(8w0);
}
action reset_continue(){
    hdr.expected_cell.expected_cell=m.desired;
    hdr.event.phase=hdr.event.phase+8w1;
    hdr.event.reserved=16w0;
    m.emit_loop=(bit<1>)(8w1);
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
action reset_wait(){
    hdr.event.reserved=hdr.event.reserved+16w1;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
action reset_restart_master(){
    hdr.work_generation.generation=32w1;
    hdr.event.phase=8w8;
    hdr.event.code=8w0;
    hdr.event.reserved=hdr.event.reserved+16w1;
    hdr.origin.normalized_epoch=hdr.envelope.epoch;
    hdr.expected_cell.expected_cell=n_RETRY_BUDGET;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
action reset_restart_out(){
    hdr.work_generation.generation=32w1;
    hdr.event.phase=8w8;
    hdr.event.code=8w0;
    hdr.event.reserved=hdr.event.reserved+16w1;
    hdr.origin.normalized_epoch=32w0;
    hdr.expected_cell.expected_cell=n_RETRY_BUDGET;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
table reset_boundary{
    key={
        m.stage:exact;
        m.owner_op:ternary;
        m.owner_diff:ternary;
        m.epoch_diff:exact;
        hdr.event.reserved:ternary;
        m.direction:ternary;
        hdr.tcp.flags:ternary;
    }
    actions={
        reset_continue;
        emit_reset;
        reset_wait;
        reset_restart_master;
        reset_restart_out;
        terminal_abort;
    }
    size=10;
    const entries={
        (2w1,1w1,32w0,8w0,_,_,_):reset_continue();
        (2w2,1w0,32w0,8w0,_,_,_):emit_reset();
        (2w1,1w0,32w0,8w0,16w32,_,_):terminal_abort();
        (2w1,1w0,32w0,8w0,_,_,_):reset_wait();
        (2w1,_,32w0&&&32w0xffff,8w0,16w32,_,8w17&&&8w0xf7):terminal_abort();
        (2w1,_,32w0&&&32w0xffff,8w0,_,2w1,8w17&&&8w0xf7):reset_restart_master();
        (2w1,_,32w0&&&32w0xffff,8w0,_,2w2,8w17&&&8w0xf7):reset_restart_out();
        (2w1,_,32w0&&&32w0xffff,8w0,16w32,_,8w0x04&&&8w0x04):terminal_abort();
        (2w1,_,32w0&&&32w0xffff,8w0,_,2w1,8w0x04&&&8w0x04):reset_restart_master();
        (2w1,_,32w0&&&32w0xffff,8w0,_,2w2,8w0x04&&&8w0x04):reset_restart_out();
    }
    const default_action=terminal_abort();
}
@stage(9) table continuation_t{
    key={
        m.work_phase:ternary;
        m.epoch_diff:ternary;
        m.kind:ternary;
        m.stage:ternary;
        m.owner_op:ternary;
        m.owner_diff:ternary;
        m.direction:ternary;
        m.packet_kind:ternary;
    }
    actions={
        next_stage;
        carry_current;
        abort_work;
        emit_tev;
        terminal_open;
        terminal_synack;
        commit_before_t;
        terminal_abort;
        terminal_ack;
        terminal_strip;
        deny;
    }
    size=33;
    const entries={
        (32w1,8w0,8w8,_,_,32w0,_,_):next_stage();
        (32w1,8w0,8w25,_,_,32w0,_,_):next_stage();
        (32w1,8w0,8w24,_,_,32w0,_,_):next_stage();
        (32w1,8w0,8w10,_,_,32w0,_,_):next_stage();
        (32w1,8w0,8w12,_,_,32w0,_,_):next_stage();
        (32w1,8w0,8w17,2w2,_,32w0,_,_):next_stage();
        (32w1,8w0,_,_,1w1,32w0,_,_):carry_current();
        (32w1,_,_,_,_,_,_,_):abort_work();
        (32w2,8w0,8w8,_,_,32w0,_,_):next_stage();
        (32w2,8w0,8w25,_,_,32w0,_,_):next_stage();
        (32w2,8w0,8w24,_,_,32w0,_,_):next_stage();
        (32w2,8w0,8w10,_,_,32w0,_,_):next_stage();
        (32w2,8w0,8w12,_,_,32w0,_,_):next_stage();
        (32w2,8w0,8w17,2w2,_,32w0,_,_):next_stage();
        (32w2,8w0,_,_,1w1,32w0,_,_):carry_current();
        (32w2,_,_,_,_,_,_,_):abort_work();
        (32w3,8w0,8w24,_,_,32w0,2w1,8w5):emit_tev(16w0x1000);
        (32w3,8w0,8w24,_,_,32w0,2w1,8w9):emit_tev(16w0x1000);
        (32w3,8w0,8w1,_,_,32w0,_,_):terminal_open();
        (32w3,8w0,8w2,_,_,32w0,_,_):terminal_synack();
        (32w3,8w0,8w7,_,_,32w0,_,_):commit_before_t(8w12);
        (32w3,8w0,8w24,_,_,32w0,_,_):commit_before_t(8w15);
        (32w3,8w0,8w9,_,_,32w0,_,_):commit_before_t(8w9);
        (32w3,8w0,8w10,_,_,32w0,_,_):emit_tev(16w0x0a00);
        (32w3,8w0,8w11,_,_,32w0,_,_):emit_tev(16w0x0b00);
        (32w3,8w0,8w5,_,_,32w0,_,_):commit_before_t(8w9);
        (32w3,8w0,8w6,_,_,32w0,_,_):emit_tev(16w0x0b00);
        (32w3,8w0,8w16,_,_,32w0,_,_):emit_tev(16w0x0b00);
        (32w3,8w0,8w25,_,_,32w0,_,_):emit_tev(16w0x0b00);
        (32w3,8w0,8w255,_,_,32w0,_,_):terminal_abort();
        (32w3,8w0,_,_,_,32w0,2w1,_):terminal_ack();
        (32w3,8w0,_,_,_,32w0,_,_):terminal_strip();
        (32w3,_,_,_,_,_,_,_):terminal_abort();
    }
    const default_action=deny();
}
action busy_drop(){md.drop_ctl=3w1;}
action busy_pass(){}
action busy_retry(){
    hdr.envelope.epoch=m.epoch;
    hdr.work_generation.generation=m.generation;
    hdr.event.phase=8w4;
    hdr.event.code=8w0;
    hdr.event.reserved=16w0;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
    hdr.expected_cell.expected_cell=n_RETRY_BUDGET;
}
action busy_retry_next(){
    hdr.expected_cell.expected_cell=hdr.expected_cell.expected_cell-32w1;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
action busy_retry_rst(){
    hdr.envelope.epoch=m.epoch;
    hdr.work_generation.generation=32w1;
    hdr.event.phase=8w8;
    hdr.event.code=8w0;
    hdr.event.reserved=16w0;
    hdr.origin.setValid();
    hdr.origin.wire_ack=m.wire_ack;
    hdr.origin.normalized_epoch=m.normalized_epoch;
    hdr.expected_cell.expected_cell=n_RETRY_BUDGET;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
action busy_retry_rst_next(){
    hdr.expected_cell.expected_cell=hdr.expected_cell.expected_cell-32w1;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
action busy_retry_ack(){
    hdr.envelope.epoch=m.epoch;
    hdr.work_generation.generation=m.generation;
    hdr.event.phase=8w8;
    hdr.event.code=8w0;
    hdr.event.reserved=16w0;
    hdr.origin.setValid();
    hdr.origin.wire_ack=m.wire_ack;
    hdr.origin.normalized_epoch=m.normalized_epoch;
    hdr.expected_cell.expected_cell=n_RETRY_BUDGET;
    tm.ucast_egress_port=n_RETURN_PORT;
    tm.bypass_egress=1w1;
}
action busy_exhausted(){md.drop_ctl=3w1;}
action retry_stale(){md.drop_ctl=3w1;}
table busy_t{
    key={
        m.kind:ternary;
        m.retry:ternary;
        hdr.expected_cell.expected_cell[5:0]:ternary;
    }
    actions={
        busy_drop;
        busy_pass;
        busy_retry;
        busy_retry_next;
        busy_retry_rst;
        busy_retry_rst_next;
        busy_retry_ack;
        busy_exhausted;
        retry_stale;
    }
    size=22;
    const entries={
        (_,2w2,_):retry_stale();
        (8w3,2w0,_):busy_retry_ack();
        (8w3,2w1,6w1):busy_exhausted();
        (8w3,2w1,_):busy_retry_rst_next();
        (8w10,2w0,_):busy_retry_ack();
        (8w10,2w1,6w1):busy_exhausted();
        (8w10,2w1,_):busy_retry_rst_next();
        (8w6,2w0,_):busy_retry();
        (8w11,2w0,_):busy_retry();
        (8w6,2w1,6w1):busy_exhausted();
        (8w11,2w1,6w1):busy_exhausted();
        (8w6,2w1,_):busy_retry_next();
        (8w11,2w1,_):busy_retry_next();
        (8w4,2w0,_):busy_retry_rst();
        (8w4,2w1,6w1):busy_exhausted();
        (8w4,2w1,_):busy_retry_rst_next();
        (8w1,_,_):busy_drop();
        (8w2,_,_):busy_drop();
        (8w5,_,_):busy_drop();
        (8w7,_,_):busy_drop();
        (8w9,_,_):busy_drop();
        (8w12,_,_):busy_drop();
    }
    const default_action=busy_pass();
}
action go_new(bit<8> k){m.go=(bit<1>)(8w1);m.kind=k;m.generation=allocate.execute(1w0);m.work_op=8w1;}
action go_keep(bit<8> k){m.go=(bit<1>)(8w1);m.kind=k;}
action go_ret_work(){m.go=(bit<1>)(8w1);m.generation=hdr.work_generation.generation;m.work_op=8w2;}
action go_ret_nowork(){m.go=(bit<1>)(8w1);m.generation=hdr.work_generation.generation;}
action go_ret_abort(){
    m.go=(bit<1>)(8w1);
    m.kind=8w255;
    m.return_abort=(bit<1>)(8w1);
    m.generation=hdr.work_generation.generation;
    m.work_op=8w2;
    hdr.event.code=8w255;
    hdr.t0.setInvalid();
}
action go_retry(bit<8> k){
    m.go=(bit<1>)(8w1);
    m.kind=k;
    m.generation=hdr.work_generation.generation;
    m.work_op=8w1;
}
action go_stale(){m.go=(bit<1>)(8w1);m.kind=8w0;m.work_op=8w0;m.retry=2w2;}
action refuse_n_ack_return(){md.drop_ctl=3w1;}
table guard{
    key={
        m.stage:ternary;
        m.packet_kind:ternary;
        m.kind:ternary;
        m.direction:ternary;
        m.shape_valid:ternary;
        m.enabled:ternary;
        m.profile:ternary;
        m.badh:ternary;
        m.hcrc:ternary;
        m.bcrc:ternary;
        m.crc1:ternary;
        m.tcrc:ternary;
        m.output_port:ternary;
        m.retry:ternary;
    }
actions={
    go_new;
    go_keep;
    go_ret_work;
    go_ret_nowork;
    go_ret_abort;
    go_retry;
    go_stale;
    refuse_n_ack_return;
    NoAction;
}
size=54;
const default_action=NoAction();
const entries={
    (_,8w5,8w24,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_ret_work();
    (_,8w9,8w24,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,_,_,_):go_ret_work();
    (2w0,8w6,8w0,2w2,1w1,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,2w1):go_retry(8w6);
    (2w0,8w11,8w0,2w2,1w1,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,2w1):go_retry(8w11);
    (2w0,8w4,8w0,2w1,1w1,_,_,_,_,_,_,_,_,2w1):go_keep(8w4);
    (2w0,8w4,8w0,2w2,1w1,_,_,_,_,_,_,_,_,2w1):go_keep(8w4);
    (2w0,8w3,8w0,2w1,1w1,_,_,_,_,_,_,_,_,2w1):go_retry(8w3);
    (2w0,8w3,8w0,2w2,1w1,_,_,_,_,_,_,_,_,2w1):go_retry(8w10);
    (_,_,_,_,_,_,_,_,_,_,_,_,_,2w1):go_stale();
    (_,_,_,_,_,_,_,_,_,_,_,_,_,2w2):go_stale();
    (_,_,_,_,_,_,_,_,_,_,_,_,n_N_ACK_RETURN,_):refuse_n_ack_return();
    (_,8w5,8w8,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_ret_work();
    (_,8w6,8w8,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_ret_work();
    (_,8w6,8w25,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_ret_work();
    (_,8w7,8w8,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_ret_work();
    (_,8w7,8w24,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_ret_work();
    (_,8w9,8w8,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,_,_,_):go_ret_work();
    (_,8w11,8w8,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_ret_work();
    (_,8w11,8w25,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_ret_work();
    (2w1,_,_,2w0,_,_,_,_,_,_,_,_,_,_):go_ret_abort();
    (2w2,_,_,2w0,_,_,_,_,_,_,_,_,_,_):go_ret_abort();
    (2w3,_,_,2w0,_,_,_,_,_,_,_,_,_,_):go_ret_abort();
    (2w0,8w1,8w0,2w1,1w1,_,_,_,_,_,_,_,_,_):go_new(8w1);
    (2w0,8w2,8w0,2w2,1w1,_,_,_,_,_,_,_,_,_):go_new(8w2);
    (2w0,8w3,8w0,2w1,1w1,_,_,_,_,_,_,_,_,_):go_new(8w3);
    (2w0,8w4,8w0,2w1,1w1,_,_,_,_,_,_,_,_,_):go_keep(8w4);
    (2w0,8w4,8w0,2w2,1w1,_,_,_,_,_,_,_,_,_):go_keep(8w4);
    (2w0,8w5,8w0,2w1,1w1,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_new(8w5);
    (2w0,8w6,8w0,2w2,1w1,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_new(8w6);
    (2w0,8w7,8w0,2w1,1w1,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_new(8w7);
    (2w0,8w9,8w0,2w1,1w1,1w1,8w1,1w0,16w0x993a,16w0x993a,_,_,_,_):go_new(8w9);
    (2w0,8w11,8w0,2w2,1w1,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_new(8w11);
    (2w0,8w3,8w0,2w2,1w1,_,_,_,_,_,_,_,_,_):go_new(8w10);
    (_,8w1,8w1,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w2,8w2,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w3,8w3,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w4,8w4,_,_,_,_,_,_,_,_,_,_,_):go_ret_nowork();
    (_,8w5,8w5,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_ret_work();
    (_,8w6,8w6,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_ret_work();
    (_,8w7,8w7,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,16w0x993a,_,_):go_ret_work();
    (_,8w1,8w8,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w2,8w8,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w3,8w8,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w3,8w17,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w9,8w9,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,_,_,_,_):go_ret_work();
    (_,8w3,8w10,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (_,8w11,8w11,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_ret_work();
    (_,8w6,8w16,_,_,1w1,8w1,1w0,16w0x993a,16w0x993a,16w0x993a,16w0x993a,_,_):go_ret_work();
    (_,_,8w255,_,_,_,_,_,_,_,_,_,_,_):go_ret_work();
    (2w1,_,_,_,_,_,_,_,_,_,_,_,_,_):go_ret_abort();
    (2w2,_,_,_,_,_,_,_,_,_,_,_,_,_):go_ret_abort();
    (2w3,_,_,_,_,_,_,_,_,_,_,_,_,_):go_ret_abort();
}
}
 apply{
  m.return_abort=(bit<1>)(8w0);
  m.work_op=8w0;
  m.owner_op=(bit<1>)(8w0);
  m.generation=32w0;
  
  m.desired=32w0;
  m.go=(bit<1>)(8w0);
  m.owner_diff=32w1;
  m.expected_work_phase=(bit<32>)(bit<8>)m.stage;
  connection.apply();retry_epoch_t.apply();crc_t.apply();
   if(m.packet_kind==8w9||m.packet_kind==8w11){
    read_connection.apply();
    if(m.packet_kind==8w9){
        read_request_full_profile.apply();
        rd_request_two_crc_t.apply();
    }else{
        read_response_profile.apply();
        read_shallow_admit_t.apply();
    }
    if(hdr.dl.dst!=m.link_dst||hdr.dl.src!=m.link_src){m.badh=(bit<1>)(8w1);}
   }
  ports.apply();network.apply();retry_valid_t.apply();
  if((bit<8>)m.committed==8w1){committed_t.apply();}
  else if(m.packet_kind==8w13){
      deny();
  }
  /* command-bearing FIN/RST: rejected, never bypasses the mechanism */
  else if((ig.ingress_port==n_RETURN_PORT&&(bit<8>)m.stage==8w0&&m.retry==2w0)||((ig.ingress_port==n_N_ACK_RETURN||ig.ingress_port==n_RETURN_PORT)&&tm.ucast_egress_port==n_N_ACK_RETURN)){
      deny();
  }
  else if((bit<8>)m.port_valid==8w1&&(bit<8>)m.network_valid==8w1&&((bit<8>)m.stage==8w0||hdr.event.reserved[15:6]==10w0)){
   guard.apply();
   if((bit<8>)m.go==8w1){
    work.apply(m.work_op,m.generation,m.expected_work_phase,m.work_phase);
    next_seq_t.apply();epoch_t.apply();client_t.apply();server_t.apply();
    sequence_diff.apply();
    owner_command.apply();
    if((bit<8>)m.stage==8w0&&m.work_phase==32w4&&(m.work_op==8w1||(m.kind==8w4&&(bit<8>)m.shape_valid==8w1))){
        snapshot_t.apply();
    }
    owner_t.apply();
    application_state_t.apply();
    if((bit<8>)m.stage==8w0){
     
     if(m.work_phase==32w4&&(m.work_op==8w1||(m.kind==8w4&&(bit<8>)m.shape_valid==8w1))){
      hdr.expected_cell.expected_cell=m.observed;first_event.apply();
      
     }else if(m.work_op==8w1||m.retry==2w2||(m.kind==8w4&&(bit<8>)m.shape_valid==8w1)){
     busy_t.apply();
     }else if(m.kind==8w4){
     deny();
     }
    }else if(m.kind==8w4){reset_boundary.apply();}
    else {continuation_t.apply();}
   }else if((bit<8>)m.stage!=8w0){deny();}
  }else if((bit<8>)m.stage!=8w0||m.retry!=2w0){deny();}
 }
}
control n_IgDeparser(packet_out pkt,inout n_headers_t hdr,in n_meta_t m,in ingress_intrinsic_metadata_for_deparser_t md){
    apply{
        pkt.emit(hdr);
    }
}

/* Generated isolated E protected reconnect candidate. */
/* Canonical E source in p4/response_only.p4.
   scripts/profile.py copies this source. */
/* E combines response eligibility, sequence/ACK mapping and control-image construction.
   Native shape/link-CRC checks and mapping decisions are in r_EgParser/r_Egress.
   Padding follows commit/replay eligibility; len_delta accounts for changed image lengths.
   READ prefix construction is in x_Egress below.

   Incremental TCP checksums combine the parser residual with current header words.
   Explicit 8w0 terms preserve odd-byte alignment; len_delta accounts for TCP length change.
   Padding headers enter checksum branches under their validity conditions, avoiding stale
   PHV contents from absent headers. Keep those guards when changing header allocation.

   The active shape/connection tables and register-access actions are defined here.
 */
//
//
//
//
//
//
//
//
//
//
//
//
//

const bit<8> r_SH_SYNACK_OK = 1; const bit<8> r_SH_SYN = 2; const bit<8> r_SH_ODD = 3;
const bit<8> r_SH_ACK = 4;  const bit<8> r_SH_NOACK = 5;     // 4 and 5 differ only in bit 0

const bit<8> r_OUT_COMMIT = 1;  const bit<8> r_OUT_TRANSLATE = 2; const bit<8> r_OUT_ZERO = 3;
const bit<8> r_OUT_REPLAY = 4;  const bit<8> r_OUT_STALE = 5;     const bit<8> r_OUT_DROP_OVERLAP = 6;
const bit<8> r_OUT_DROP_AHEAD = 7; const bit<8> r_OUT_DROP_ODD = 8;
const bit<8> r_OUT_REV_TRANSLATE = 9;
const bit<8> r_OUT_REV_WITHHOLD = 10;
const bit<8> r_OUT_REV_DROP_STALE = 11;
const bit<8> r_OUT_NATIVE = 12; const bit<8> r_OUT_ARM_MAP = 13; const bit<8> r_OUT_ARM_NAT = 14;
const bit<8> r_OUT_DROP_MERGED = 15;
const bit<8> r_OUT_RESET_FRONT = 16;
// replay with a native suffix: not checksummable in one pass (spec 10)


typedef bit<4> r_slot_t;
struct r_pair32 { bit<32> lo; bit<32> hi; }

header r_provenance_h {
    bit<32> epoch;
    bit<32> wgen;
    bit<32> aux;
    bit<8> kind;
    bit<8> stage;
    bit<16> reserved;
}
header r_eth_h { bit<48> dst; bit<48> src; bit<16> type; }
header r_ip_h { bit<4> version; bit<4> ihl; bit<8> tos; bit<16> len; bit<16> id; bit<3> flags;
              bit<13> frag; bit<8> ttl; bit<8> proto; bit<16> checksum; bit<32> src; bit<32> dst; }
header r_tcp_h { bit<16> sport; bit<16> dport; bit<32> seq; bit<32> ack; bit<4> offset; bit<4> reserved;
               bit<8> flags; bit<16> window; bit<16> checksum; bit<16> urgent; }
header r_mss_h { bit<8> kind; bit<8> len; bit<16> mss; }
/* DNP3 frame layout, verbatim from case4_pad58b_wire.p4 */
header r_dl_h{bit<16> start;bit<8> len;bit<8> ctrl;bit<16> dst;bit<16> src;bit<16> crc;}
/* READ response split at every boundary of the native and re-encoded layouts (read_reencode_01). */
header r_read_h_h{bit<8> tpctrl;bit<8> appctrl;bit<8> func;bit<16> iin;}
header r_read_obj_h{bit<8> g_group;bit<8> g_var;bit<8> g_qual;bit<8> g_start;bit<8> g_stop;}
header r_ts12_h{bit<32> a;bit<32> b;bit<32> c;}
header r_opt4_h{bit<32> v;}
struct r_headers_t {
    r_provenance_h prov;
    r_eth_h eth;
    r_ip_h ip;
    r_tcp_h tcp;
    r_mss_h mss;
    r_ts12_h tso;
    r_opt4_h oa;
    r_opt4_h ob;
    r_opt4_h linux_pre; r_opt4_h linux_post;
    r_dl_h dl;
    r_read_h_h rh;
    r_read_obj_h robj;
}

struct r_meta_t { bit<1> df_set; bit<32> life_bad; bit<32> open_bound; bit<1> normalize; bit<1> first_synack;
    bit<16> r_residual;
    /* No parser r_copies of header r_fields: on the model both m.x32 = (bit<32>)hdr.ip.len and the same-width
       m.x16 = hdr.ip.len loaded the FIRST IPv4 halfword (0x4500) without any compiler message. Widening goes
       through identity hashes instead. len_delta r_is the r_TCP-length growth (9/21) the padder adds. */
    bit<16> len_delta;
    bit<1> ip_odd; bit<1> tcp_odd; bit<1> has_mss;
    bit<2> dir; r_slot_t idx; bit<1> enable; bit<3> shape; bit<2> mode;
    bit<32> leff; bit<32> s_end; bit<32> ina;
    bit<32> front_ret; bit<1> grant;
    /* forward / reverse share these (see case4_transport_mapper.p4 for the table) */
    bit<32> q; bit<32> p; bit<32> z;  bit<32> t; bit<32> qx; bit<32> r;
    bit<8>  result; bit<1> changed; bit<1> pad; bit<1> wide; bit<32> wnd;
    /* prepared-image shapes (x builds both) and the link-header CRC check */
    bit<1> read_shape; bit<1> ctl_shape;
    bit<16> in_dl;
    bit<1> badh;
    bit<1> ts_enabled;
    bit<1> ts_ok;
    bit<8> ts_ready_value;
    bit<1> ts_syn_changed; bit<1> ts_data_changed;
}
/* ------------------------------------------------------------------ egress parser */
parser r_EgParser(packet_in pkt, out r_headers_t hdr, out r_meta_t m, out egress_intrinsic_metadata_t eg) {
    Checksum() tcp_old;
    r_tcp_h linux_guard;
    /* ports whose departures carry N's provenance header: the master's, the outstation's and N's ACK lap. Written
       by the control plane (cp.e_parser_rows), so recabling an endpoint is a table write, not a recompile. */
    value_set<bit<9>>(4) provenance_ports;
    state start { m.ts_enabled=0; m.ts_ok=1; m.ts_ready_value=1; m.ts_syn_changed=0; m.ts_data_changed=0;hdr.linux_pre.v=32w0;hdr.linux_post.v=32w0;
        pkt.extract(eg);
        m.ip_odd = (bit<1>)(0);
        m.tcp_odd = (bit<1>)(0);
        m.has_mss = (bit<1>)(0);
        m.normalize = 0;
        m.first_synack = 0;
        m.dir = (bit<2>)(0);
        m.mode = (bit<2>)(0);
        m.grant = (bit<1>)(0);
        m.df_set = 0; m.result = 0; m.changed = 0; m.pad = 0; m.wide = (bit<1>)(0); m.len_delta = 0;
        m.read_shape = 0; m.ctl_shape = 0;
        m.badh = 0;
        /* response-only target: mapper headers only on final departures and N's normalization pass */
        transition select(eg.egress_port) {
            provenance_ports: provenance;
            default: accept;
        }
    }
    state provenance {
        pkt.extract(hdr.prov);
        transition select(hdr.prov.reserved) {
            16w0: eth;
            16w134: integrity_provenance;
            16w140: integrity_provenance;
            default: reject;
        }
    }
    state integrity_provenance {
        transition select(hdr.prov.kind, eg.egress_port) {
            (8w0xe3, 9w9): eth;
            (8w11, 9w9): eth;
            default: reject;
        }
    }
    state eth { pkt.extract(hdr.eth); transition select(hdr.eth.type) { 16w0x0800: ip; default: accept; } }
    state ip {
        pkt.extract(hdr.ip);
        transition select(hdr.ip.version, hdr.ip.ihl, hdr.ip.proto) {
            (4w4, 4w5, 8w6): ip_frag;
            (4w4, _, 8w6): ip_odd;
            default: accept;
        }
    }
    state ip_frag {
        transition select(hdr.ip.frag, hdr.ip.flags) {
            (13w0, 3w0): tcp_guard;
            (13w0, 3w2): tcp_guard;
            default: ip_odd;
        }
    }
    state ip_odd { m.ip_odd = (bit<1>)(1); transition accept; }
    state tcp {
        pkt.extract(hdr.tcp);
        /* Every header r_extracted after this deposit r_is r_subtracted too; the deparser adds them back, plus
           len_delta for the pseudo-header r_TCP length when the padder grew the segment. */
        tcp_old.subtract({hdr.tcp.seq, hdr.tcp.ack, hdr.tcp.window, hdr.tcp.checksum});
        tcp_old.subtract_all_and_deposit(m.r_residual);
        transition select(hdr.tcp.offset) { 4w8: dl_len; 4w10: syn_ts; 4w11: synack_ts; default: tcp_odd; }
    }
    state ts12 { pkt.extract(hdr.tso); transition select(hdr.tso.a) { 32w0x0101080a: dl; default: tcp_odd; } }
    state ts12_mid {
        pkt.extract(hdr.tso);
        transition select(hdr.tso.a) {
            32w0x0101080a: dl_mid;
            default: tcp_odd;
        }
    }
    state ts12_short {
        pkt.extract(hdr.tso);
        transition select(hdr.tso.a) {
            32w0x0101080a: accept;
            default: tcp_odd;
        }
    }

    state tcp_guard {
        linux_guard=pkt.lookahead<r_tcp_h>();
        transition select(linux_guard.offset,linux_guard.flags) {
            (4w10,8w18): linux_synack_length; default: tcp;
        }
    }
    state linux_synack_length { transition select(hdr.ip.len) {
        16w60: linux_synack_fields; default: linux_tcp_bad;
    } }
    state linux_synack_fields { transition select(linux_guard.reserved,linux_guard.urgent) {
        (4w0,16w0): linux_tcp; default: linux_tcp_bad;
    } }
    @dontmerge("egress")
    state linux_tcp {
        pkt.extract(hdr.tcp);
        /* Every header r_extracted after this deposit r_is r_subtracted too; the deparser adds them back, plus
           len_delta for the pseudo-header r_TCP length when the padder grew the segment. */
        tcp_old.subtract({hdr.tcp.seq, hdr.tcp.ack, hdr.tcp.window, hdr.tcp.checksum});
        tcp_old.subtract_all_and_deposit(m.r_residual);
        transition linux_synack_ts;
    }
    @dontmerge("egress")
    state linux_tcp_bad {
        pkt.extract(hdr.tcp);
        /* Every header r_extracted after this deposit r_is r_subtracted too; the deparser adds them back, plus
           len_delta for the pseudo-header r_TCP length when the padder grew the segment. */
        tcp_old.subtract({hdr.tcp.seq, hdr.tcp.ack, hdr.tcp.window, hdr.tcp.checksum});
        tcp_old.subtract_all_and_deposit(m.r_residual);
        transition tcp_odd;
    }
    state linux_synack_ts {
        pkt.extract(hdr.mss);pkt.extract(hdr.linux_pre);pkt.extract(hdr.oa);
        pkt.extract(hdr.ob);pkt.extract(hdr.linux_post);
        hdr.tso.a=32w0;hdr.tso.b=32w0;hdr.tso.c=32w0;
        m.has_mss=1w1;transition linux_synack_mss;
    }
    state linux_synack_mss { transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.mss) {
        (8w2,8w4,16w1460): linux_synack_word; default: tcp_odd;
    } }
    state linux_synack_word { transition select(hdr.linux_pre.v) {
        32w0x0402080a: linux_synack_ws; default: tcp_odd;
    } }
    state linux_synack_ws { transition select(hdr.linux_post.v) {
        32w0x01030300: accept; default: tcp_odd;
    } }

    state syn_ts {
        pkt.extract(hdr.mss);
        pkt.extract(hdr.tso);
        pkt.extract(hdr.oa);
        m.has_mss=1w1;
        transition syn_profile;
    }
    state syn_profile {
        transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.mss) {
            (8w2,8w4,16w1460): syn_word;
            default: tcp_odd;
        }
    }
    state syn_word { transition select(hdr.tso.a) { 32w0x0402080a: syn_echo; default: tcp_odd; } }
    state syn_echo { transition select(hdr.tso.c) { 32w0: syn_ws; default: tcp_odd; } }
    state syn_ws { transition select(hdr.oa.v) { 32w0x01030307: accept; default: tcp_odd; } }
    state synack_ts {
        pkt.extract(hdr.mss);
        pkt.extract(hdr.tso);
        pkt.extract(hdr.oa);
        pkt.extract(hdr.ob);
        m.has_mss=1w1;
        transition synack_profile;
    }
    state synack_profile {
        transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.mss) {
            (8w2,8w4,16w1460): synack_word0;
            default: tcp_odd;
        }
    }
    state synack_word0 { transition select(hdr.tso.a) { 32w0x01030300: synack_word1; default: tcp_odd; } }
    state synack_word1 { transition select(hdr.tso.b) { 32w0x01010402: synack_word2; default: tcp_odd; } }
    state synack_word2 { transition select(hdr.tso.c) { 32w0x0101080a: accept; default: tcp_odd; } }
    state tcp_odd { m.tcp_odd = (bit<1>)(1); transition accept; }
    /* Parse the leading DNP3 frame whenever the segment r_is long enough for the shorter profile
       (ip.len >= 77): a merged retransmission carries the frame first and native bytes after it, which
       stay unparsed and are re-emitted after the (possibly padded) frame headers. */
    state dl_len {
        transition select(hdr.ip.len) {
            16w77 &&& 16w0xffff: ctl_len;
            16w78 &&& 16w0xfffe: ctl_len;
            16w80 &&& 16w0xfff0: ctl_len;
            16w96 &&& 16w0xffe0: ctl_len;
            16w128 &&& 16w0xff80: ctl_len;
            16w256 &&& 16w0xff00: ctl_len;
            16w512 &&& 16w0xfe00: ctl_len;
            16w1024 &&& 16w0xfc00: ctl_len;
            16w2048 &&& 16w0xf800: ctl_len;
            16w4096 &&& 16w0xf000: ctl_len;
            16w8192 &&& 16w0xe000: ctl_len;
            16w16384 &&& 16w0xc000: ctl_len;
            16w32768 &&& 16w0x8000: ctl_len;
            default: ts12_short;
        }
    }
    state ctl_len {
        transition select(hdr.ip.len) {
            16w77 &&& 16w0xffff:ts12_mid;
            16w78 &&& 16w0xfffe:ts12_mid;
            16w80 &&& 16w0xfff8:ts12_mid;
            16w88 &&& 16w0xffff:ts12_mid;
            default:ts12;
        }
    }
    state dl {
        pkt.extract(hdr.dl);
        transition select(hdr.dl.len) {
            8w0x1d:read_pp;
            8w0x69:read_pp;
            8w0x65:read_pp;
            8w115:read_pp; 8w119:read_pp; 8w133:read_pp; 8w144:read_pp;
            8w0x15:read_pp;   // SELECT/OPERATE first frame, prepared by x
            default:accept;
        }
    }
    state dl_mid {
        pkt.extract(hdr.dl);
        transition select(hdr.dl.len) {
            8w0x1d:read_pp;
            8w0x69:read_pp;
            8w0x65:read_pp;
            8w0x26:accept;
            default:accept;
        }
    }
    state read_pp { pkt.extract(hdr.rh); pkt.extract(hdr.robj); transition accept; }
}

/* ------------------------------------------------------------------ egress */
/* attached to the instantiated egress control: pragmas on r_IgParser (never instantiated) are silently dropped */
@pa_container_size("p0", "egress", "m.life_bad", 16)
@pa_container_size("p0", "egress", "m.open_bound", 16)
@pa_container_size("p0", "egress", "m.front_ret", 16)
@pa_container_size("p0", "egress", "hdr.prov.epoch", 16)
@pa_container_size("p0", "egress", "hdr.ip.src", 16)
@pa_container_size("p0", "egress", "hdr.ip.dst", 16)
@pa_solitary("egress","m.badh")
/* the deparser reads drop_ctl on every packet, also where no action writes it: never share its bits (b5 put
   parser-set m.has_mss on drop_ctl bit 0 and dropped every SYN) */
@pa_no_overlay("egress","eg_intr_md_for_dprsr.drop_ctl")
@pa_solitary("egress","m.read_shape") @pa_solitary("egress","m.ctl_shape")
@pa_no_pack("egress","hdr.ip.checksum.$deparse_original_csum","hdr.tcp.checksum.$deparse_original_csum")
@pa_no_pack("egress","hdr.ip.checksum.$deparse_original_csum","hdr.tcp.checksum.$deparse_updated_csum_0")
@pa_no_pack("egress","hdr.ip.checksum.$deparse_original_csum","hdr.tcp.checksum.$deparse_updated_csum_1")
@pa_no_pack("egress","hdr.ip.checksum.$deparse_updated_csum_0","hdr.tcp.checksum.$deparse_original_csum")
@pa_no_pack("egress","hdr.ip.checksum.$deparse_updated_csum_0","hdr.tcp.checksum.$deparse_updated_csum_0")
@pa_no_pack("egress","hdr.ip.checksum.$deparse_updated_csum_0","hdr.tcp.checksum.$deparse_updated_csum_1")
control r_Egress(inout r_headers_t hdr, inout r_meta_t m, in egress_intrinsic_metadata_t eg,
               in egress_intrinsic_metadata_from_parser_t prs, inout egress_intrinsic_metadata_for_deparser_t md,
               inout egress_intrinsic_metadata_for_output_port_t port) {

    /* ============ stage-0 lookups ============ */
    action fwd_conn(r_slot_t idx, bit<8> enable) {
        m.dir = (bit<2>)(1);
        m.idx = idx;
        m.enable = (bit<1>)(enable);
    }
    action rev_conn(r_slot_t idx) { m.dir = (bit<2>)(2); m.idx = idx; m.enable = (bit<1>)(0); }
    table conn {
        key = {
            hdr.ip.src : exact;
            hdr.ip.dst : exact;
            hdr.tcp.sport : exact;
            hdr.tcp.dport : exact;
            eg.egress_port : exact;
        }
        actions = { fwd_conn; rev_conn; NoAction; } size = 32; default_action = NoAction();
    }
    action odd_conn(r_slot_t idx) { m.dir = (bit<2>)(3); m.idx = idx; }
    table odd_ip_t {
        key = { hdr.ip.src : exact; hdr.ip.dst : exact; }
        actions = { odd_conn; NoAction; } size = 32; default_action = NoAction();
    }
    action set_shape(bit<8> shape) { m.shape = (bit<3>)(shape); }
    table shape_t {
        key = { m.ip_odd : ternary; hdr.tcp.flags : ternary; m.has_mss : ternary; hdr.mss.kind : ternary;
                hdr.mss.len : ternary; m.tcp_odd : ternary; }
        actions = { set_shape; } size = 8; const default_action = set_shape(r_SH_NOACK);
        const entries = {
            (1, _, _, _, _, _): set_shape(r_SH_ODD);
            (0, 8w0x12 &&& 8w0x12, 1, 8w2, 8w4, 0): set_shape(r_SH_SYNACK_OK);
            (0, 8w0x02 &&& 8w0x02, _, _, _, _): set_shape(r_SH_SYN);
            (0, _, _, _, _, 1): set_shape(r_SH_ODD);
            (0, _, 1, _, _, _): set_shape(r_SH_ODD);
            (0, 8w0x10 &&& 8w0x10, _, _, _, _): set_shape(r_SH_ACK);
        }
    }
    Hash<bit<32>>(HashAlgorithm_t.IDENTITY) widen_len;
    action leff_off(bit<32> off) {
        m.leff = widen_len.get({hdr.ip.len}) + off;
    }
    // ip.len - 52 [- prepared growth] [+ FIN]: the native length
    table leff_t {   
        key = {
            hdr.tcp.flags : ternary;
            hdr.dl.isValid() : ternary;
            hdr.dl.len : ternary;
            hdr.robj.isValid() : ternary;
                hdr.robj.g_group : ternary;
                hdr.robj.g_var : ternary;
                hdr.robj.g_qual : ternary;
                hdr.tcp.offset : exact;
                 hdr.prov.reserved : ternary; hdr.ip.len : ternary; }
        actions = { leff_off; NoAction; } size = 18; const default_action = NoAction();
        const entries = {
            (8w0x00 &&& 8w0x07, true, 8w144, _, _, _, _, 4w8, 16w134, 16w219):leff_off(32w0xffffffab);
            (8w0x00 &&& 8w0x07, true, 8w133, _, _, _, _, 4w8, 16w134, 16w226):leff_off(32w0xffffffa4);
            (8w0x00 &&& 8w0x07, true, 8w115, _, _, _, _, 4w8, 16w134, 16w186):leff_off(32w0xffffffcc);
            (8w0x00 &&& 8w0x07, true, 8w144, _, _, _, _, 4w8, 16w140, 16w219):leff_off(32w0xffffffb1);
            (8w0x00 &&& 8w0x07, true, 8w133, _, _, _, _, 4w8, 16w140, 16w226):leff_off(32w0xffffffaa);
            (8w0x00 &&& 8w0x07, true, 8w119, _, _, _, _, 4w8, 16w140, 16w192):leff_off(32w0xffffffcc);


            (_,_,_,_,_,_,_,4w10, 16w0, _) :leff_off(32w0xffffffc4);
            (_,_,_,_,_,_,_,4w11, 16w0, _) :leff_off(32w0xffffffc0);
            (8w0x01 &&& 8w0x01, true, 8w0x1d, true, 8w0x01, 8w0x02, 8w0x01, 4w8, 16w0, _) : leff_off(32w0xffffffa7);
                          (8w0x00 &&& 8w0x01, true, 8w0x1d, true, 8w0x01, 8w0x02, 8w0x01, 4w8, 16w0, _) : leff_off(32w0xffffffa6);
                          (8w0x01 &&& 8w0x01, true, 8w0x69, true, 8w0x1e, 8w0x04, 8w0x01, 4w8, 16w0, _) : leff_off(32w0xffffff51);
                          (8w0x01 &&& 8w0x01, true, 8w0x65, true, 8w0x1e, 8w0x04, 8w0x01, 4w8, 16w0, _) : leff_off(32w0xffffff57);
                          (8w0x00 &&& 8w0x01, true, 8w0x69, true, 8w0x1e, 8w0x04, 8w0x01, 4w8, 16w0, _) : leff_off(32w0xffffff50);
                          (8w0x00 &&& 8w0x01, true, 8w0x65, true, 8w0x1e, 8w0x04, 8w0x01, 4w8, 16w0, _) : leff_off(32w0xffffff56);
                          (8w0x01 &&& 8w0x01, true, 8w0x15, true, 8w0x0c, 8w0x01, 8w0x17, 4w8, 16w0, _) : leff_off(32w0xffffffc2);
                          (8w0x00 &&& 8w0x01, true, 8w0x15, true, 8w0x0c, 8w0x01, 8w0x17, 4w8, 16w0, _) : leff_off(32w0xffffffc1);
                          (8w0x01 &&& 8w0x01, _, _, _, _, _, _, 4w8, 16w0, _) : leff_off(32w0xffffffcd);
                          (8w0x00 &&& 8w0x01, _, _, _, _, _, _, 4w8, 16w0, _) : leff_off(32w0xffffffcc);
                          }
    }
    /* SALU operand staging by header r_bits only: acct reads {ina, leff}; img_wend reads {qx, t}. */
    Hash<bit<32>>(HashAlgorithm_t.IDENTITY) wire_ack_input;
    action qualified_wire_ack() { m.ina = wire_ack_input.get({hdr.prov.wgen}); m.qx = hdr.tcp.ack; }
    action prep_syn() { m.ina = hdr.tcp.seq + 1; m.qx = hdr.tcp.seq + 1; }
    action prep_ack() { m.ina = hdr.tcp.ack; m.qx = hdr.tcp.ack; }
    @placement_priority(90) table prep_t {
        key = { hdr.prov.kind : ternary; hdr.tcp.flags : ternary; }
        actions = { qualified_wire_ack; prep_syn; prep_ack; } size = 5; const default_action = prep_ack();
        const entries = {
            (8w0xe4, _) : qualified_wire_ack();
            (8w0xe5, _) : qualified_wire_ack();
            (8w13, _) : qualified_wire_ack();
            (_, 8w0x02 &&& 8w0x02) : prep_syn();
        }
    }

    /* ============ prepared-image recognition: x built the image before T; E checks its first frame ============ */
    action read_shape(){m.read_shape=1w1;}
    action ctl_shape(){m.ctl_shape=1w1;}
    table read_profile{
        key={
            hdr.dl.start:exact;
            hdr.dl.len:exact;
            hdr.rh.tpctrl:ternary;
            hdr.rh.appctrl:ternary;
            hdr.rh.func:exact;
            hdr.robj.g_group:exact;
            hdr.robj.g_var:exact;
            hdr.robj.g_qual:exact;
            hdr.robj.g_start:exact;
            hdr.robj.g_stop:exact;
         hdr.prov.reserved : exact; hdr.ip.len : ternary; }
     actions={read_shape;ctl_shape;NoAction;}size=10;const default_action=NoAction();
     const entries={
            (16w0x0564,8w144,8w192&&&8w0xc0,8w0xc0&&&8w0xf0,8w0x81,8w1,8w2,8w0,8w0,8w15,16w134,16w219):read_shape();
            (16w0x0564,8w133,8w64&&&8w0xc0,8w0xc0&&&8w0xf0,8w0x81,8w1,8w2,8w0,8w0,8w13,16w134,16w226):read_shape();
            (16w0x0564,8w115,8w192&&&8w0xc0,8w0xc0&&&8w0xf0,8w0x81,8w1,8w2,8w0,8w0,8w15,16w134,16w186):read_shape();
            (16w0x0564,8w144,8w192&&&8w0xc0,8w0xc0&&&8w0xf0,8w0x81,8w1,8w2,8w0,8w0,8w15,16w140,16w219):read_shape();
            (16w0x0564,8w133,8w64&&&8w0xc0,8w0xc0&&&8w0xf0,8w0x81,8w1,8w2,8w0,8w0,8w15,16w140,16w226):read_shape();
            (16w0x0564,8w119,8w192&&&8w0xc0,8w0xc0&&&8w0xf0,8w0x81,8w1,8w2,8w0,8w0,8w15,16w140,16w192):read_shape();

         (16w0x0564,8w0x1d,8w0x40&&&8w0xC0,8w0xC0&&&8w0xF0,8w0x81,8w0x01,8w0x02,8w0x01,8w0x00,8w0x04, 16w0, _) :read_shape();
         (16w0x0564,8w0x69,8w0x40&&&8w0xC0,8w0xC0&&&8w0xF0,8w0x81,8w0x1e,8w0x04,8w0x01,8w0x00,8w0x04, 16w0, _) :read_shape();
         (16w0x0564,8w0x65,8w0x40&&&8w0xC0,8w0xC0&&&8w0xF0,8w0x81,8w0x1e,8w0x04,8w0x01,8w0x00,8w0x04, 16w0, _) :read_shape();
         (16w0x0564,8w0x15,8w0x40&&&8w0xC0,8w0xC0&&&8w0xF0,8w0x81,8w0x0c,8w0x01,8w0x17,8w0x02,8w0x01, 16w0, _) :ctl_shape();
     
}
     }
    CRCPolynomial<bit<16>>(16w0x3D65,true,false,false,16w0,16w0xFFFF) poly;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_in_dl;
    action in_dl(){m.in_dl=hash_in_dl.get({hdr.dl.start,hdr.dl.len,hdr.dl.ctrl,hdr.dl.dst,hdr.dl.src});}
    table in_dl_t{actions={in_dl;}size=1;const default_action=in_dl();}

    Register<bit<32>, r_slot_t>(16, 0) epoch;
    RegisterAction<bit<32>, r_slot_t, bit<32>>(epoch) epoch_normalize = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = v & 32w0x7fffffff; }
    };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(epoch) epoch_check = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = v ^ hdr.prov.epoch; }
    };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(epoch) epoch_open = {
        void apply(inout bit<32> v, out bit<32> rv) {
            // Bounded incoming epochs have MSB zero. The unsigned comparison
            // handles unlatched v; the signed, MSB-set input handles latched v.
            // The irrelevant comparison r_is false in each case, using two CUs.
            if (hdr.prov.epoch > v || (int<32>)m.open_bound > (int<32>)v) { v = hdr.prov.epoch; rv = 0; }
            else { rv = 1; }
        }
    };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(epoch) epoch_first = {
        void apply(inout bit<32> v, out bit<32> rv) {
            rv = v ^ hdr.prov.epoch;
            if (v == hdr.prov.epoch && v != 0) { v = v | 32w0x80000000; }
        }
    };
    action normalize_epoch() {
        hdr.prov.epoch = epoch_normalize.execute(m.idx);
        m.life_bad = 0;
        m.normalize = 1;
    }
    action capture_normalization_ack() { hdr.prov.wgen = hdr.tcp.ack; }
    table normalization_ack_t {
        key = { hdr.prov.kind : exact; }
        actions = { capture_normalization_ack; NoAction; }
        const entries = { 8w0xe0 : capture_normalization_ack(); }
        default_action = NoAction(); size = 1;
    }
    action check_epoch() { m.life_bad = epoch_check.execute(m.idx); }
    action open_epoch() { m.life_bad = epoch_open.execute(m.idx); }
    action first_epoch() { m.life_bad = epoch_first.execute(m.idx); m.first_synack = 1; }
    action reject_lifetime() { m.life_bad = 1; }
    action prepare_open() { m.open_bound = hdr.prov.epoch | 32w0x80000000; }
    table prepare_open_t {
        key = { hdr.prov.kind : exact; }
        actions = { prepare_open; NoAction; }
        const entries = { 8w14 : prepare_open(); }
        default_action = NoAction(); size = 1;
    }
    @placement_priority(100) table lifecycle_access {
        key = {
            hdr.tcp.isValid() : exact;
            m.dir : ternary;
            hdr.prov.kind : ternary;
            hdr.prov.epoch : ternary;
        }
        actions = { normalize_epoch; check_epoch; open_epoch; first_epoch; reject_lifetime; NoAction; }
        const entries = {
            (false, _, _, _): NoAction();
            (true, 0, _, _): NoAction();
            (true, _, _, 32w0x80000000 &&& 32w0x80000000): reject_lifetime();
            (true, _, _, 32w0x7fffffff): reject_lifetime();
            (true, _, 8w0xe7, 0): reject_lifetime();
            (true, _, 8w0xe0, _): normalize_epoch();
            (true, _, 8w14, _): open_epoch();
            (true, _, 8w0xe3, _): check_epoch();
            (true, _, 8w0xe4, _): check_epoch();
            (true, _, 8w0xe5, _): check_epoch();
            (true, _, 8w0xe7, _): first_epoch();
            (true, _, 8w9, _): check_epoch();
            (true, _, 8w10, _): check_epoch();
            (true, _, 8w11, _): check_epoch();
            (true, _, 8w12, _): check_epoch();
            (true, _, 8w13, _): check_epoch();
            (true, _, _, _): reject_lifetime();
        }
        default_action = NoAction(); size = 17;
    }
    Register<bit<32>, r_slot_t>(16, 0) master_isn;
    RegisterAction<bit<32>, r_slot_t, bit<32>>(master_isn) isn_open = {
        void apply(inout bit<32> v, out bit<32> rv) { v = hdr.tcp.seq; rv = v; }
    };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(master_isn) isn_read = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = v ^ hdr.tcp.seq; }
    };
    action open_isn() { isn_open.execute(m.idx); }
    action check_isn() { m.life_bad = isn_read.execute(m.idx); }
    table isn_access {
        key = { hdr.prov.kind : exact; m.life_bad : exact; }
        actions = { open_isn; check_isn; NoAction; }
        const entries = { (14, 0) : open_isn(); (8w0xe0, 0) : check_isn(); }
        default_action = NoAction(); size = 2;
    }
    action normalization_stamp(bit<32> same) {
        hdr.prov.aux = same;
    }
    table normalization_result {
        key = { m.life_bad : exact; }
        actions = { normalization_stamp; }
        const entries = { 32w0 : normalization_stamp(32w1); }
        default_action = normalization_stamp(32w0); size = 1;
    }
    action commit_return() { hdr.prov.kind = 8w0xe6; }
    action unbound_normalization() { hdr.prov.epoch = 0; hdr.prov.aux = 0; hdr.prov.kind = 8w0xe1; }
    action normalization_return() { hdr.prov.kind = 8w0xe1; }
    action strip_provenance() { hdr.prov.setInvalid(); }
    action drop_lifetime() { md.drop_ctl = 3w1; }
    /* packets outside the mapped TCP path: odd IP and non-TCP mapped packets drop, unbound normalization
       returns, everything else leaves without provenance (one table instead of four direct calls) */
    table fallback_t {
        key = { m.ip_odd : ternary; m.dir : ternary; hdr.prov.kind : ternary; }
        actions = { drop_lifetime; unbound_normalization; strip_provenance; }
        size = 6;
        const default_action = strip_provenance();
        const entries = {
            (1, _, _) : drop_lifetime();
            (0, 1, _) : drop_lifetime();
            (0, 2, _) : drop_lifetime();
            (0, 3, _) : drop_lifetime();
            (0, 0, 8w0xe0) : unbound_normalization();
        }
    }
    table envelope_result {
        key = { hdr.prov.kind : exact; }
        actions = { commit_return; strip_provenance; normalization_return; NoAction; }
        const entries = { 8w0xe0 : normalization_return(); 8w0xe1 : NoAction(); 8w0xe5 : commit_return(); }
        default_action = strip_provenance(); size = 3;
    }

    action timestamp_checksum_changed(){m.changed=1;}
    table timestamp_checksum_t{actions={timestamp_checksum_changed;}const default_action=timestamp_checksum_changed();size=1;}
    /* Optional per-connection timestamp origin. Fixed before genuine SYN. */
    action use_timestamp_origin(bit<32> origin,bit<32> neg_origin) { m.ts_enabled=1;m.ts_ready_value=5; hdr.prov.aux=hdr.oa.v+neg_origin; hdr.oa.v=origin; m.ts_syn_changed=1; }
    action timestamp_syn_replay_input(){m.ts_enabled=1;m.ts_ready_value=5;hdr.prov.aux=hdr.oa.v;}
    action timestamp_forward_input(){m.ts_enabled=1;m.ts_ready_value=5;hdr.prov.aux=hdr.tso.b;}
    action timestamp_reverse_input(){m.ts_enabled=1;m.ts_ready_value=5;hdr.prov.aux=hdr.tso.c;}
    table timestamp_policy {
        key = { m.idx: exact; m.dir: exact; hdr.tcp.offset: exact; hdr.prov.kind: ternary; }
        actions = { use_timestamp_origin; timestamp_syn_replay_input; timestamp_forward_input; timestamp_reverse_input; NoAction; }
        size=64; const default_action=NoAction();
    }
    Register<bit<32>,r_slot_t>(16,0) ts_offset;
    RegisterAction<bit<32>,r_slot_t,bit<32>>(ts_offset) ts_latch = {
        void apply(inout bit<32> v,out bit<32> r) {v=hdr.prov.aux;r=v;}
    };
    RegisterAction<bit<32>,r_slot_t,bit<32>>(ts_offset) ts_forward = {
        void apply(inout bit<32> v,out bit<32> r) {r=hdr.prov.aux-v;}
    };
    RegisterAction<bit<32>,r_slot_t,bit<32>>(ts_offset) ts_reverse = {
        void apply(inout bit<32> v,out bit<32> r) {r=hdr.prov.aux+v;}
    };
    action anchor_timestamp(){ts_latch.execute(m.idx);}
    action forward_timestamp(){hdr.tso.b=ts_forward.execute(m.idx);m.ts_data_changed=1;}
    action replay_syn_timestamp(){hdr.oa.v=ts_forward.execute(m.idx);m.ts_syn_changed=1;}
    table ts_syn_replay_t {actions={replay_syn_timestamp;} const default_action=replay_syn_timestamp();size=1;}
    action reverse_timestamp(){hdr.tso.c=ts_reverse.execute(m.idx);m.ts_data_changed=1;}
    table ts_anchor_t {actions={anchor_timestamp;} const default_action=anchor_timestamp();size=1;}
    table ts_forward_t {actions={forward_timestamp;} const default_action=forward_timestamp();size=1;}
    table ts_reverse_t {actions={reverse_timestamp;} const default_action=reverse_timestamp();size=1;}

    /* ============ mapper registers ============ */
    Register<bit<8>, r_slot_t>(16, 0) mode;
    RegisterAction<bit<8>, r_slot_t, bit<8>>(mode) mode_arm_map = {
        void apply(inout bit<8> v, out bit<8> rv) {
            rv = v;
            if (v == 2) {
                v = m.ts_ready_value;
            }
        }
    };
    RegisterAction<bit<8>, r_slot_t, bit<8>>(mode) mode_arm_nat = { void apply(inout bit<8> v) { v = 2; } };
    RegisterAction<bit<8>, r_slot_t, bit<8>>(mode) mode_read = {
        void apply(inout bit<8> v, out bit<8> rv) {
            rv = v;
        }
    };
    action do_mode_arm_map() { m.ts_ready_value=mode_arm_map.execute(m.idx); m.mode=(bit<2>)m.ts_ready_value; }
    action do_mode_arm_nat() { mode_arm_nat.execute(m.idx); }
    action do_mode_read() { m.ts_ready_value=mode_read.execute(m.idx); m.mode=(bit<2>)m.ts_ready_value; }
    table mode_t {
        key = { hdr.prov.kind : ternary; }
        actions = { do_mode_arm_map; do_mode_arm_nat; do_mode_read; NoAction; }
        const entries = { 8w14 : do_mode_arm_nat(); 8w0xe7 : do_mode_arm_map(); _ : do_mode_read(); }
        default_action = NoAction(); size = 3;
    }


    Register<bit<32>, r_slot_t>(16, 0) front;
    RegisterAction<bit<32>, r_slot_t, bit<32>>(front) front_arm = {
        void apply(inout bit<32> v) { v = hdr.tcp.seq + 1; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(front) front_step = {
        void apply(inout bit<32> v, out bit<32> rv) {
            rv = hdr.tcp.seq - v;
            if (v == hdr.tcp.seq) {
                v = v + m.leff;
            }
        }
        };
    action do_front_arm() { front_arm.execute(m.idx); }
    action do_front_step() { m.front_ret = front_step.execute(m.idx); }
    @stage(2)
    table front_t {
        key = { hdr.prov.kind : ternary; m.dir : exact; m.shape : ternary; }
        actions = { do_front_arm; do_front_step; NoAction; } size = 4; const default_action = NoAction();
        const entries = {
            (8w0xe7, 1, (bit<3>)r_SH_SYNACK_OK): do_front_arm();
            (_, 1, 3w4 &&& 3w7): do_front_step();
        }
    }

    /* acct = {lo: W, hi: U = W - A}; a commit adds the whole 58-byte image (L + d = 58 for both
       profiles), any other frontier segment adds Leff. */
    action set_ina(bit<32> v) { m.ina = v; }
    @stage(2)
    table ina_img_t { key = { m.read_shape : exact; m.ctl_shape : exact; hdr.dl.len : ternary; }
        actions = { set_ina; NoAction; } size = 8; const default_action = NoAction();
        const entries = {
            (1, 0, 8w115):set_ina(134);
            (1, 0, 8w119):set_ina(140);
            (1, 0, 8w133):set_ina(174);
            (1, 0, 8w144):set_ina(167);

            (1, 0, 8w0x1d) : set_ina(129);
            (1, 0, 8w0x69) : set_ina(258);
            (1, 0, 8w0x65) : set_ina(258);
            (0, 1, _) : set_ina(60);
        
}
        }
    Register<r_pair32, r_slot_t>(16, {0, 0}) acct;
    RegisterAction<r_pair32, r_slot_t, bit<8>>(acct) acct_arm = {
        void apply(inout r_pair32 v) { v.lo = m.ina; v.hi = 0; } };
    RegisterAction<r_pair32, r_slot_t, bit<8>>(acct) acct_try = {
        void apply(inout r_pair32 v, out bit<8> rv) {
            rv = 0;
            if (v.hi == 0) { v.lo = v.lo + m.ina; v.hi = v.hi + m.ina; rv = 1; }
            else { v.lo = v.lo + m.leff; v.hi = v.hi + m.leff; }
        } };
    RegisterAction<r_pair32, r_slot_t, bit<8>>(acct) acct_grow = {
        void apply(inout r_pair32 v) { v.lo = v.lo + m.leff; v.hi = v.hi + m.leff; } };
    RegisterAction<r_pair32, r_slot_t, bit<8>>(acct) acct_rev = {
        void apply(inout r_pair32 v) { v.hi = v.lo - m.ina; } };
    action do_acct_arm() { acct_arm.execute(m.idx); }
    action do_acct_try() { m.grant = (bit<1>)(acct_try.execute(m.idx)); }
    action do_acct_grow() { acct_grow.execute(m.idx); }
    action do_acct_rev() { acct_rev.execute(m.idx); }
    table acct_t {   
        key = {
            hdr.prov.kind : ternary;
            m.dir : exact;
            m.shape : ternary;
            m.front_ret : ternary;
            m.enable : ternary;
            hdr.tcp.flags : ternary;
                m.leff : ternary; m.read_shape : ternary; m.ctl_shape : ternary; m.badh : ternary;
                }
        actions = { do_acct_arm; do_acct_try; do_acct_grow; do_acct_rev; NoAction; } size = 10;
        const default_action = NoAction();
        const entries = {
            (8w0xe7, 1, (bit<3>)r_SH_SYNACK_OK, _, _, _, _, _, _, _): do_acct_arm();
            (_, 1, 3w4 &&& 3w7, 0, 1, 8w0 &&& 8w0x07, 91, 1, _, 0): do_acct_try();
            (_, 1, 3w4 &&& 3w7, 0, 1, 8w0 &&& 8w0x07, 134, 1, _, 0): do_acct_try();
            (_, 1, 3w4 &&& 3w7, 0, 1, 8w0 &&& 8w0x07, 140, 1, _, 0): do_acct_try();
            (_, 1, 3w4 &&& 3w7, 0, 1, 8w0 &&& 8w0x07, 49, _, 1, 0): do_acct_try();
            (_, 1, 3w4 &&& 3w7, 0, _, _, _, _, _, _): do_acct_grow();
            (8w0xe4, 2, (bit<3>)r_SH_ACK, _, _, _, _, _, _, _): do_acct_rev();
            (8w0xe5, 2, (bit<3>)r_SH_ACK, _, _, _, _, _, _, _): do_acct_rev();
            (8w13, 2, (bit<3>)r_SH_ACK, _, _, _, _, _, _, _): do_acct_rev();
        }
    }

    Register<bit<32>, r_slot_t>(16, 0) img_end;
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_end) end_arm = {
        void apply(inout bit<32> v) { v = hdr.tcp.seq + 1; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_end) end_commit = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = hdr.tcp.seq - v; v = m.s_end; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_end) end_fwd = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = hdr.tcp.seq - v; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_end) end_rev = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = v; } };
    action do_end_arm() { end_arm.execute(m.idx); }
    action do_end_commit() { m.q = end_commit.execute(m.idx); }
    action do_end_fwd() { m.q = end_fwd.execute(m.idx); }
    action do_end_rev() { m.q = end_rev.execute(m.idx); }
    table img_end_t {
        key = { m.first_synack : ternary; m.dir : exact; m.shape : ternary; m.grant : ternary; }
        actions = { do_end_arm; do_end_commit; do_end_fwd; do_end_rev; NoAction; } size = 8;
        const default_action = NoAction();
        
        const entries = {
            (1w1, 1, (bit<3>)r_SH_SYNACK_OK, _): do_end_arm();
            (_, 1, 3w4 &&& 3w7, 0): do_end_fwd();
            (_, 1, 3w4 &&& 3w7, _): do_end_commit();
            (_, 2, (bit<3>)r_SH_ACK, _): do_end_rev();
        }
    }

    Register<bit<32>, r_slot_t>(16, 0) img_start;
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_start) start_arm = {     // virtual image: ISN+1-61
        void apply(inout bit<32> v) { v = hdr.tcp.seq + 32w0xFFFFFFC4; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_start) start_commit = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = hdr.tcp.seq - v; v = hdr.tcp.seq; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_start) start_fwd = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = hdr.tcp.seq - v; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_start) start_rev = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = v; } };
    action do_start_arm() { start_arm.execute(m.idx); }
    action do_start_commit() { m.p = start_commit.execute(m.idx); }
    action do_start_fwd() { m.p = start_fwd.execute(m.idx); }
    action do_start_rev() { m.p = start_rev.execute(m.idx); }
    table img_start_t {
        key = { m.first_synack : ternary; m.dir : exact; m.shape : ternary; m.grant : ternary; }
        actions = { do_start_arm; do_start_commit; do_start_fwd; do_start_rev; NoAction; } size = 8;
        const default_action = NoAction();
        const entries = {
            (1w1, 1, (bit<3>)r_SH_SYNACK_OK, _): do_start_arm();
            (_, 1, 3w4 &&& 3w7, 0): do_start_fwd();
            (_, 1, 3w4 &&& 3w7, _): do_start_commit();
            (_, 2, (bit<3>)r_SH_ACK, _): do_start_rev();
        }
    }

    action derive_end() { m.s_end = hdr.tcp.seq + m.leff; }
    table derive_t { actions = { derive_end; } size = 1; const default_action = derive_end(); }

    /* ============ forward classification (spec section 5) ============ */
    action fwd_prep_read(bit<32> negimg, bit<32> img) {
        m.ina = m.q + m.leff;
        m.z = m.p + m.leff;
        m.qx = m.p + negimg;
        m.t = m.q + img;
    }
    action fwd_prep_ctl() {
        m.ina = m.q + m.leff;
        m.z = m.p + m.leff;
        m.qx = m.p + 32w0xffffffc4;
        m.t = m.q + 32w60;
    }
    action fwd_prep_native() {
        m.ina = m.q + m.leff;
        m.z = m.p + m.leff;
        m.qx = m.p - m.leff;
        m.t = m.q + m.leff;
    }
    table fwd_prep_t { key = { m.read_shape : ternary; m.ctl_shape : ternary; hdr.dl.len : ternary; }
        actions = {
            fwd_prep_read;
            fwd_prep_ctl;
            fwd_prep_native;
        }
        size = 8;
        const default_action = fwd_prep_native();
        const entries = {
            (1, 0, 8w115):fwd_prep_read(32w0xffffff7a,32w134);
            (1, 0, 8w119):fwd_prep_read(32w0xffffff74,32w140);
            (1, 0, 8w133):fwd_prep_read(32w0xffffff52,32w174);
            (1, 0, 8w144):fwd_prep_read(32w0xffffff59,32w167);

            (1, _, 8w0x1d): fwd_prep_read(32w0xffffff7f, 32w129);
            (1, _, 8w0x69): fwd_prep_read(32w0xfffffefe, 32w258);
            (1, _, 8w0x65): fwd_prep_read(32w0xfffffefe, 32w258);
            (_, 1, _): fwd_prep_ctl();
        
}
        }

    action out_commit()    { m.qx = m.q;  m.result = r_OUT_COMMIT;    m.pad = 1; }
    action out_translate() { m.qx = m.q;  m.result = r_OUT_TRANSLATE; m.changed = 1; }
    action out_zero()      {  m.result = r_OUT_ZERO;      m.changed = 1; }
    action out_replay()    {  m.result = r_OUT_REPLAY;    m.pad = 1; }
    action out_stale()     {  m.result = r_OUT_STALE;     m.changed = 1; }
    action out_drop(bit<8> why) { m.qx = hdr.tcp.ack; m.result = why; md.drop_ctl = 3w1; }
    action out_reset_front_rd(bit<32> negn) {
        m.qx = m.q + negn;
        m.result = r_OUT_RESET_FRONT;
        m.changed = 1;
    }
    action out_zero_img_60() { m.qx = 32w0xffffffc4; m.result = r_OUT_ZERO; m.changed = 1; }
    action out_zero_img_61() { m.qx = 32w0xffffffc3; m.result = r_OUT_ZERO; m.changed = 1; }
    action out_zero_img_141() { m.qx = 32w0xffffff73; m.result = r_OUT_ZERO; m.changed = 1; }
    action out_zero_img_158() { m.qx = 32w0xffffff62; m.result = r_OUT_ZERO; m.changed = 1; }
    // boundary images (lin/derive_boundary.py); _141/_158 stay declared: the c72 observation map names them
    action out_zero_img_293() { m.qx = 32w0xffffff7f; m.result = r_OUT_ZERO; m.changed = 1; }
    action out_zero_img_294() { m.qx = 32w0; m.result = r_OUT_ZERO; m.changed = 1; }
    @stage(6)
    table classify_fwd {
        key = { m.front_ret : ternary; m.grant : ternary; m.q : ternary; m.leff : ternary;
                m.p : ternary; m.ina : ternary; m.z : ternary;
                m.read_shape : ternary; m.ctl_shape : ternary; m.badh : ternary;
                hdr.tcp.flags : ternary; }
        actions = {
            out_commit;
            out_translate;
            out_zero;
            out_replay;
            out_stale;
            out_drop;
            out_reset_front_rd;
            out_zero_img_60;
            out_zero_img_61;
            out_zero_img_141;
            out_zero_img_158;
            out_zero_img_293;
            out_zero_img_294;
        }
        size = 28;
        const default_action = out_drop(r_OUT_DROP_OVERLAP);
        const entries = {
            (0, 0, _, _, _, _, _, _, _, _, _): out_translate();
            (0, _, _, _, _, _, _, _, _, _, _): out_commit();
            (32w49, _, _, _, _, _, _, _, _, _, 8w0x04 &&& 8w0x04): out_reset_front_rd(32w0xffffffcf);
            (32w91, _, _, _, _, _, _, _, _, _, 8w0x04 &&& 8w0x04): out_reset_front_rd(32w0xffffffa5);
            (32w134, _, _, _, _, _, _, _, _, _, 8w0x04 &&& 8w0x04): out_reset_front_rd(32w0xffffff7a);
            (32w140, _, _, _, _, _, _, _, _, _, 8w0x04 &&& 8w0x04): out_reset_front_rd(32w0xffffff74);
            (32w0 &&& 32w0x80000000, _, _, _, _, _, _, _, _, _, _): out_drop(r_OUT_DROP_AHEAD);
            (_, _, 32w0 &&& 32w0x80000000, _, _, _, _, _, _, _, _): out_translate();
            (_, _, 32w0xffffffcf, 0, 32w0, _, _, _, _, _, _): out_zero_img_60();
            (_, _, 32w0xffffffc3, 0, 32w0, _, _, _, _, _, _): out_zero_img_61();
            (_, _, 32w0xffffffa5, 0, 32w0, _, _, _, _, _, _): out_zero_img_293();
            (_, _, 32w0xffffff7a, 0, 32w0, _, _, _, _, _, _): out_zero_img_294();
            (_, _, 32w0xffffff74, 0, 32w0, _, _, _, _, _, _): out_zero_img_294();
            (_, _, _, 0, _, _, _, _, _, _, _): out_zero();
            (_, _, _, _, 0, 0, _, 1, _, 0, 8w0 &&& 8w0x01): out_replay();
            (_, _, _, _, 0, 1, _, 1, _, 0, 8w1 &&& 8w0x01): out_replay();
            (_, _, _, _, 0, 0, _, _, 1, 0, 8w0 &&& 8w0x01): out_replay();
            (_, _, _, _, 0, 1, _, _, 1, 0, 8w1 &&& 8w0x01): out_replay();
            (_, _, _, _, 0, 32w0 &&& 32w0x80000000, _, 1, _, 0, _): out_drop(r_OUT_DROP_MERGED);
            (_, _, _, _, 0, 32w0 &&& 32w0x80000000, _, _, 1, 0, _): out_drop(r_OUT_DROP_MERGED);
            (_, _, _, _, _, _, 0, _, _, _, _): out_stale();
            (_, _, _, _, _, _, 32w0x80000000 &&& 32w0x80000000, _, _, _, _): out_stale();
        }
    }

    Register<bit<32>, r_slot_t>(16, 0) img_wend;
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_wend) wend_arm = {
        void apply(inout bit<32> v) { v = m.qx; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_wend) wend_commit = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = v; v = v + m.t; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_wend) wend_fwd = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = v; } };
    RegisterAction<bit<32>, r_slot_t, bit<32>>(img_wend) wend_rev = {
        void apply(inout bit<32> v, out bit<32> rv) { rv = m.qx - v; } };
    action do_wend_arm() { wend_arm.execute(m.idx); }
    action do_wend_commit() { m.r = wend_commit.execute(m.idx); }
    action do_wend_fwd() { m.r = wend_fwd.execute(m.idx); }
    action do_wend_rev() { m.r = wend_rev.execute(m.idx); }
    @stage(6)
    table img_wend_t {
        key = { m.first_synack : ternary; m.dir : exact; m.shape : ternary;
                m.grant : ternary; }
        actions = { do_wend_arm; do_wend_commit; do_wend_fwd; do_wend_rev; NoAction; } size = 8;
        const default_action = NoAction();
        const entries = {
            (1w1, 1, (bit<3>)r_SH_SYNACK_OK, _) : do_wend_arm();
            (_, 1, 3w4 &&& 3w7, 1) : do_wend_commit();
            (_, 1, 3w4 &&& 3w7, _) : do_wend_fwd();
            (_, 2, (bit<3>)r_SH_ACK, _) : do_wend_rev();
        }
    }
    action finish_forward_sequence() { hdr.tcp.seq = m.r + m.qx; }
    table finish_forward_sequence_t {
        actions = { finish_forward_sequence; } size = 1;
        const default_action = finish_forward_sequence();
    }

    /* ============ commit/replay of a prepared image: x already built it, E rebuilds the TCP checksum ============ */
    action read_eligible(){m.changed=1;}
    table read_pad_t{actions={read_eligible;}size=1;const default_action=read_eligible();}
    
    
    
    


    /* ============ reverse: monotone inverse on both window edges (spec section 6) ============ */
    /* r + window: the window r_is widened through an identity hash (a 16-bit metadata operand in a 32-bit
       add drew "invalid container action within a Tofino ALU"). Keyed so the hash runs on a hit. */
    Hash<bit<32>>(HashAlgorithm_t.IDENTITY) widen_win;
    Hash<bit<32>>(HashAlgorithm_t.IDENTITY) widen_win_d;
    action reverse_gap() { m.s_end = m.q - m.p; }
    table reverse_gap_t { actions = { reverse_gap; } size = 1; const default_action = reverse_gap(); }
    action reverse_window_base() { m.wnd = m.s_end + widen_win.get({hdr.tcp.window,7w0}); }
    table reverse_window_base_t {
        actions = {
            reverse_window_base;
        }
        size = 1;
        const default_action = reverse_window_base();
    }
    action rev_translate() { hdr.tcp.ack = m.q + m.r; m.result = r_OUT_REV_TRANSLATE; m.changed = 1; }
    action rev_withhold_zero() {
        hdr.tcp.ack = m.p;
        hdr.tcp.window = 0;
        m.result = r_OUT_REV_WITHHOLD;
        m.changed = 1;
    }
    action rev_withhold_open() { hdr.tcp.ack = m.p; m.wnd = m.wnd + m.r;
                                 m.r = m.r + widen_win_d.get({hdr.tcp.window,7w0}); m.wide = (bit<1>)(1);
                                 m.result = r_OUT_REV_WITHHOLD; m.changed = 1; }
    action rev_drop() { m.result = r_OUT_REV_DROP_STALE; md.drop_ctl = 3w1; }
    @stage(7)
    table classify_rev {
        key = { m.r : ternary; m.s_end[7:0] : ternary; }
        actions = { rev_translate; rev_withhold_zero; rev_withhold_open; rev_drop; }
        size = 22; const default_action = rev_drop();
        const entries = {
            (32w0xffffff52 &&& 32w0xfffffffe, 8w134):rev_withhold_open();
            (32w0xffffff54 &&& 32w0xfffffffc, 8w134):rev_withhold_open();
            (32w0xffffff58 &&& 32w0xfffffff8, 8w134):rev_withhold_open();
            (32w0xffffff60 &&& 32w0xffffffe0, 8w134):rev_withhold_open();
            (32w0xffffff80 &&& 32w0xffffff80, 8w134):rev_withhold_open();
            (32w0xffffff52 &&& 32w0xfffffffe, 8w140):rev_withhold_open();
            (32w0xffffff54 &&& 32w0xfffffffc, 8w140):rev_withhold_open();
            (32w0xffffff58 &&& 32w0xfffffff8, 8w140):rev_withhold_open();
            (32w0xffffff60 &&& 32w0xffffffe0, 8w140):rev_withhold_open();
            (32w0xffffff80 &&& 32w0xffffff80, 8w140):rev_withhold_open();


            (32w0 &&& 32w0x80000000, _) : rev_translate();
            (32w0xffffff7f &&& 32w0xffffffff, 8w91) : rev_withhold_open();
            (32w0xffffff80 &&& 32w0xffffff80, 8w91) : rev_withhold_open();
            (32w0xffffffc4 &&& 32w0xfffffffc, 8w49) : rev_withhold_open();
            (32w0xffffffc8 &&& 32w0xfffffff8, 8w49) : rev_withhold_open();
            (32w0xffffffd0 &&& 32w0xfffffff0, 8w49) : rev_withhold_open();
            (32w0xffffffe0 &&& 32w0xffffffe0, 8w49) : rev_withhold_open();

            (32w0xffffffc3 &&& 32w0xffffffff, 8w61) : rev_withhold_open();
            (32w0xffffffc4 &&& 32w0xfffffffc, 8w61) : rev_withhold_open();
            (32w0xffffffc8 &&& 32w0xfffffff8, 8w61) : rev_withhold_open();
            (32w0xffffffd0 &&& 32w0xfffffff0, 8w61) : rev_withhold_open();
            (32w0xffffffe0 &&& 32w0xffffffe0, 8w61) : rev_withhold_open();
               
}
    }

    Hash<bit<16>>(HashAlgorithm_t.IDENTITY) narrow_win;
    action window_exact() { hdr.tcp.window = narrow_win.get({m.wnd[22:7]}); }
    action window_clamp() { hdr.tcp.window = 0xffff; }
    action window_zero() { hdr.tcp.window = 0; }
    @stage(8)
    table window_t {
        key = { m.wnd : ternary; m.r : ternary; }
        actions = {
            window_exact;
            window_clamp;
            window_zero;
        }
        size = 3;
        const default_action = window_clamp();
        const entries = {
            (_, 32w0x80000000 &&& 32w0x80000000) : window_zero();
            (32w0 &&& 32w0xFF800000, _) : window_exact();
            (_, _) : window_clamp();
        }
    }

    /* settle_t drops untranslatable shapes on mapped connections (drop_odd) and gives m.result its value on
       paths no classifier writes. */
    action drop_odd() { m.result = r_OUT_DROP_ODD; md.drop_ctl = 3w1; }
    action native() { m.result = r_OUT_NATIVE; }
    action armed_map() { m.result = r_OUT_ARM_MAP; }
    action armed_nat() { m.result = r_OUT_ARM_NAT; }
    table settle_t {
        key = { m.dir : ternary; m.shape : ternary; m.mode : ternary; }
        actions = {
            drop_odd;
            native;
            armed_map;
            armed_nat;
            NoAction;
        }
        size = 8;
        const default_action = NoAction();
        const entries = {
            (0, _, _): NoAction();
            (1, (bit<3>)r_SH_SYNACK_OK, _): armed_map();
            (1, (bit<3>)r_SH_SYN, _): armed_nat();
            (_, (bit<3>)r_SH_ODD, 1): drop_odd();
            (_, _, 0): native();
        }
    }

    apply {
        /* stage 0 */
        conn.apply();
        if ((bit<8>)m.dir == 1 && hdr.ip.isValid()) { hdr.ip.flags = hdr.ip.flags | 3w2; m.df_set = 1; }
        normalization_ack_t.apply(); prepare_open_t.apply();
        shape_t.apply();
        if((hdr.prov.kind==8w0xe7 || hdr.prov.kind==8w0xe3) && hdr.oa.isValid() && hdr.ob.isValid() ||
           (hdr.prov.kind!=8w0xe0 && hdr.prov.kind!=8w0xe5 && hdr.prov.kind!=8w14 && hdr.tso.isValid() && hdr.tcp.offset==4w8)) {
            timestamp_policy.apply();
        }
        lifecycle_access.apply();
        leff_t.apply(); prep_t.apply();
        if (hdr.dl.isValid()) { in_dl_t.apply(); }
        if (hdr.rh.isValid()) { read_profile.apply(); }
        /* link-header CRC verdict: depends only on headers, read only by acct_t/classify_fwd, so it is computed here,
           off the lifecycle chain */
        if (hdr.dl.crc != (m.in_dl[7:0] ++ m.in_dl[15:8])) { m.badh = 1; }
        if ((bit<8>)m.dir != 0 && hdr.tcp.isValid()) {
            if (m.life_bad == 0 || (hdr.prov.kind != 8w0xe7 && m.life_bad == 32w0x80000000)) {
                isn_access.apply();
                if (m.normalize == 1) { normalization_result.apply(); }
                mode_t.apply();
                // Internal E0/E5 laps never translate. All accesses retain full epoch checks.
                if(hdr.prov.kind==8w0xe7) {
                    if(m.ts_enabled==1w1) {
                        if(m.dir==2w1 && m.shape==(bit<3>)r_SH_SYNACK_OK && m.life_bad==32w0 && hdr.oa.isValid() && hdr.ob.isValid() && m.mode==2w2) {
                            ts_anchor_t.apply();
                        } else {m.ts_ok=0;}
                    }
                } else if(hdr.prov.kind==8w0xe3 && hdr.oa.isValid() && hdr.ob.isValid() && m.ts_enabled==1w1) {
                    if(m.dir==2w1 && m.shape==(bit<3>)r_SH_SYNACK_OK && m.mode==2w1 && m.ts_ready_value[2:2]==1w1) {ts_syn_replay_t.apply();}else{m.ts_ok=0;}
                } else if(m.mode==2w1 && hdr.prov.kind!=8w0xe0 && hdr.prov.kind!=8w0xe5 && hdr.tso.isValid() && hdr.tcp.offset==4w8) {
                    if(m.ts_enabled==1w1) {
                        if(m.ts_ready_value[2:2]==1w1) {
                            if(m.dir==2w1){ts_forward_t.apply();}else if(m.dir==2w2){ts_reverse_t.apply();}
                        } else {m.ts_ok=0;}
                    }
                }
                if(m.ts_ok==1w1) {

        /* mapper state */
        settle_t.apply();      // outcomes no classifier produces; the classifiers overwrite m.result later
        front_t.apply();
        derive_t.apply();
        ina_img_t.apply();
        acct_t.apply();
        img_end_t.apply();
        img_start_t.apply();
        if ((bit<8>)m.dir == 2 && (bit<8>)m.shape == r_SH_ACK && (bit<8>)m.mode == 1 && m.normalize == 1) {
            reverse_gap_t.apply(); reverse_window_base_t.apply();
        }
        if ((bit<8>)m.dir == 1 && ((bit<8>)m.shape == r_SH_ACK || (bit<8>)m.shape == r_SH_NOACK)) {
            fwd_prep_t.apply();
        }
        if (((bit<8>)m.dir == 1 && (bit<8>)m.shape == r_SH_SYNACK_OK) || (bit<8>)m.mode == 1) {
            img_wend_t.apply();
        }
        if ((bit<8>)m.dir == 1 && ((bit<8>)m.shape == r_SH_ACK || (bit<8>)m.shape == r_SH_NOACK) && (bit<8>)m.mode == 1) {
            classify_fwd.apply();
            if ((bit<8>)m.shape == r_SH_ACK) { finish_forward_sequence_t.apply(); }
        }
        /* commit or replay of a prepared image (READ or SELECT/OPERATE) */
        if (m.pad == 1) {
            read_pad_t.apply();
        } else if ((bit<8>)m.dir == 2 && (bit<8>)m.shape == r_SH_ACK && (bit<8>)m.mode == 1 && m.normalize == 1) {
        // exclusive with padding
            classify_rev.apply();
            if ((bit<8>)m.wide == 1) { window_t.apply(); }
        }
        if (hdr.prov.reserved != 0 && m.pad == 0) { md.drop_ctl = 3w1; }
        envelope_result.apply();

                } else {drop_lifetime();}
            } else { drop_lifetime(); }
        } else {
            if ((bit<8>)m.ip_odd == 1) { odd_ip_t.apply(); }
            fallback_t.apply();
        }
        if(m.ts_data_changed==1w1){timestamp_checksum_t.apply();}
    }
}

control r_EgDeparser(packet_out pkt, inout r_headers_t hdr, in r_meta_t m, in egress_intrinsic_metadata_for_deparser_t md) {
    Checksum() ip_new; Checksum() tcp_plain; Checksum() tcp_read; Checksum() tcp_syn;
    apply {
        if (m.df_set == 1w1) {
            hdr.ip.checksum = ip_new.update({hdr.ip.version, hdr.ip.ihl, hdr.ip.tos, hdr.ip.len, hdr.ip.id, hdr.ip.flags,
                                             hdr.ip.frag, hdr.ip.ttl, hdr.ip.proto, hdr.ip.src, hdr.ip.dst});
        }
        /* Absent padding-header storage may share PHV with live metadata.
           Each checksum branch therefore includes padding headers under their validity conditions. */
        if (m.changed == 1w1) {
            /* Incremental: r_residual + current values of every word the parser r_subtracted. Field order keeps
               each header's byte parity equal to its parity in the segment; 8w0 pads the odd-length ones. */
            hdr.tcp.checksum = tcp_plain.update({hdr.tcp.seq, hdr.tcp.ack, hdr.tcp.window, m.len_delta, hdr.tso.a, hdr.tso.b, hdr.tso.c,
                hdr.dl.start, hdr.dl.len, hdr.dl.ctrl, hdr.dl.dst, hdr.dl.src, hdr.dl.crc,
                hdr.rh.tpctrl, hdr.rh.appctrl, hdr.rh.func, hdr.rh.iin, hdr.robj.g_group, hdr.robj.g_var, hdr.robj.g_qual,
                hdr.robj.g_start, hdr.robj.g_stop,
                m.r_residual});
        }
        if (m.ts_syn_changed == 1w1) {
            hdr.tcp.checksum=tcp_syn.update({hdr.tcp.seq,hdr.tcp.ack,hdr.tcp.window,m.len_delta,
                hdr.mss.kind,hdr.mss.len,hdr.mss.mss,hdr.tso.a,hdr.tso.b,hdr.tso.c,hdr.linux_pre.v,hdr.oa.v,hdr.ob.v,hdr.linux_post.v,m.r_residual});
        }
        pkt.emit(hdr.prov);
        pkt.emit(hdr.eth);
        pkt.emit(hdr.ip);
        pkt.emit(hdr.tcp);
        pkt.emit(hdr.mss);
        pkt.emit(hdr.tso);
        pkt.emit(hdr.linux_pre);
         pkt.emit(hdr.oa);
        pkt.emit(hdr.ob);
         pkt.emit(hdr.linux_post);
        pkt.emit(hdr.dl);
        pkt.emit(hdr.rh); pkt.emit(hdr.robj);
    }
}


/* Generated isolated T reconnect candidate. */
// timing_contract: response_ready_ack_d_no_j_v3
// Queue-resident ACK/response timing: originals use qid6/qid4 and blockers qid7/qid5.
// READ, SELECT and OPERATE share response-ready ACK commit and the configured D release gap.
#ifndef CASE4_READ_PORTS_P4
#define CASE4_READ_PORTS_P4
// Current T private-port constants; p0 binds N/E and p1 binds T/x_Egress.
// Device port = pipe * 128 + pipe-local port (9 bits).
// Internal recirculation uses dev68 in pipe0 and dev196 in pipe1.
// Front-panel dev48/180/182 require MAC loopback in the current installer.
// Endpoint ports are master dev9 and relay dev64.
// scripts/hardware/build_ports.py checks compiled constants and endpoint/loop roles.
// scripts/hardware/t_config.py creates queue, mirror and supported app0 generator operations.
// t_IngressParser distinguishes clone tags and supported timer headers by their content.
//
//
//
//
//
//
//
//
const PortId_t t_PKTGEN_RETURN = 9w196;
// ingress pipe 1 local 68: mirror-clone recirculation into T ($mirror.cfg)
const PortId_t t_T_IN          = 9w180;
/* dev180, pipe1 local52: N-to-T handoff; matches n_READ_HANDOFF_PORT. */
const PortId_t t_HELD_RETURN   = 9w182;
/* dev182, pipe1 local54: front-panel return for held ACK/response traffic. */
const PortId_t t_FORWARD_PORT  = 9w9;
// egress pipe 0 local 9: master side (cross-pipe, egress pipe not bypassed)
const PortId_t t_RELAY_PORT    = 9w64; /* egress dev64, pipe0 local64: outstation relay. */
// peer pipe 0 local 68: N's own recirculation
const PortId_t t_MODEL_PKTGEN_IN = 9w0;
// peer pipe 0 local 0: ingress_port the tofino-model gives generator packets
                                      // (a pipe-0 port, so it never reaches T's pipe 1 t_on silicon)
const bit<2> t_PKTGEN_PIPE = 1;         // pipe whose packet generator drives T (T's pipe)
#endif

// t_PKTGEN_RETURN is the mirror-clone return port at dev196.
// t_IngressDeparser emits the clone tag through mirror type1.
// md.clone_ses carries the selected session to clone_mirror.emit.
// scripts/hardware/t_config.py configures the session from compiled constants.
//
const bit<3> t_MIRROR_TYPE_CLONE = 1;
// t_IngressParser distinguishes clone tags from timer headers by content.
// Clone tags begin with the exact byte t_CLONE_MARKER.
// parse_timer admits the configured pipe/app0 timer format.
// Keep the full-byte clone marker match so the two formats remain distinct.
const bit<8> t_CLONE_MARKER = 0xE1;
const MirrorId_t t_CLONE_SESSION_ID = 10w7;
// Each pass selects the clone-mirror type; md.clone_ses controls the session.
// Request admission selects t_CLONE_SESSION_ID; other paths use t_NO_MIRROR_SESSION.
// The clone tag/session fields have dedicated PHV constraints above.
// Source assignments alone do not prove PHV isolation; preserve those constraints when changing placement.
// t_IngressDeparser passes md.clone_ses to clone_mirror.emit.
//
//
//
//
//
const MirrorId_t t_NO_MIRROR_SESSION = 10w0;

// Active ladder roles: ACK blocker, response blocker, held ACK and held response.
const bit<8> t_ROLE_ACK_BLK  = 11; const bit<8> t_ROLE_RESP_BLK = 12;
const bit<8> t_ROLE_ACK_HELD = 14; const bit<8> t_ROLE_RESP_HELD = 15;

// tev.kind/stage occupy wire bytes12-13 on the front-panel t_T_IN loop.
// Their combined value must remain an EtherType, not an 802.3 length or reserved control type.
// Current event kinds are declared below; RESET is13.
// N emit_reset and these T constants must agree on this private format.
// scripts/model/port_map.py defines the current reserved-type check.
const bit<8> t_KIND_REQUEST = 9; const bit<8> t_KIND_ACK = 10; const bit<8> t_KIND_RESPONSE = 11;
const bit<8> t_KIND_OPERATE = 12; const bit<8> t_KIND_RESET = 13; const bit<8> t_KIND_OPEN = 14;
// An identical OPERATE TCP retry: suppress while a response is retained; never clone or rearm.
const bit<8> t_KIND_OPERATE_DUP = 15;
const bit<8> t_KIND_REQUEST_DUP = 16;


header t_tev_t { bit<32> epoch; bit<32> wgen; bit<32> t0q; bit<8> kind; bit<8> stage; bit<16> reserved; }
header t_ladder_t { bit<8> role; bit<8> child; bit<16> generation; bit<32> budget; }
header t_clone_hdr_t { bit<32> tag; }
header t_ethernet_t { bit<48> dst; bit<48> src; bit<16> type; }
header x_ip_h { bit<4> version; bit<4> ihl; bit<8> tos; bit<16> len; bit<16> id; bit<3> flags;
              bit<13> frag; bit<8> ttl; bit<8> proto; bit<16> checksum; bit<32> src; bit<32> dst; }
header x_tcp_h { bit<16> sport; bit<16> dport; bit<32> seq; bit<32> ack; bit<4> offset; bit<4> reserved;
               bit<8> flags; bit<16> window; bit<16> checksum; bit<16> urgent; }
header x_dl_h { bit<16> start; bit<8> len; bit<8> ctrl; bit<16> dst; bit<16> src; bit<16> crc; }

header x_ts12_h{bit<32> a;bit<32> b;bit<32> c;}
header x_crc_h { bit<16> crc; }
header x_ft3_h { bit<128> data; bit<16> crc; }
header x_dl_core_h { bit<16> start; bit<8> len; bit<8> ctrl; }
header x_dl_addrs_h { bit<16> dst; bit<16> src; }
header x_part_2_h { bit<16> data; }
header x_part_12_h { bit<96> data; }
header x_part_14_h { bit<112> data; }

header matched_bytes_136_h { bit<144> data; }
header matched_bytes_154_h { bit<104> data; }
header matched_bytes_165_h { bit<56> data; }
header matched_tail_fixed_h { bit<80> link; }
header matched_tp_h { bit<8> seq; }
struct t_header_t {
    pktgen_timer_header_t timer;
    t_clone_hdr_t clone;
    t_tev_t tev;
    t_ladder_t ladder;
    t_ethernet_t eth;
 x_ip_h ip;
 x_tcp_h tcp;
 x_ts12_h tso;
 x_dl_core_h dl;
 x_dl_addrs_h dl_addrs;
 x_crc_h link_crc;
 x_ft3_h[7] keep;
   x_part_2_h tail2;
  x_part_14_h tail14;

 x_crc_h old_crc;
 matched_bytes_136_h matched_bytes_136;
 matched_bytes_154_h matched_bytes_154;
 matched_tail_fixed_h matched_tail_fixed;
 matched_tp_h matched_tail_tp;
 matched_bytes_165_h matched_bytes_165;
 x_crc_h matched_tail_crc;
}

struct t_metadata_t {
    bit<1> matched_ok; bit<1> native_profile; bit<2> output_code; bit<1> choice;
    bit<16> payload_sum; bit<16> matched_tcp_len;
    bit<1> match0; bit<1> match1; bit<1> match2; bit<1> match3; bit<1> match4; bit<1> allowed;
    // 1 when the parser t_saw a generator token of the expected format (pipe t_PKTGEN_PIPE, app 0) t_on a
    // generator port; the only way into the token branch.
    bit<8> token_ok;
    // Per-pass action data: response release gap, blocker lap budget and timing enable.
    bit<32> gap; bit<32> budget_cap; bit<32> enabled;
    bit<32> now;
    // hdr.tev.epoch XOR the quarantined epoch, from quarantine_read: 0 exactly when this event's epoch is
    // quarantined. One value, so register actions that need the condition take one input (see t0_admit).
    // e_bad: 0 exactly when the event's epoch is the current epoch and not quarantined (epoch_check).
    bit<8> e_bad;  bit<32> packet_epoch; bit<32> epoch_delta; bit<8> event_kind;
    bit<32> cur_gen; 
    // lgen_diff: the ladder record's 16-bit generation XOR the live generation's low 16 bits; 0 = current.
    bit<16> lgen_diff;
    // Narrow: these only ever hold a 3-bit child mask or a 0/1 flag -- bit<32> would occupy 4x the
    // PHV this design doesn't have to spare (see TIMING_QUEUE_MIGRATION_STATUS.md's PHV finding).
    // seen<k>_diff: child_seen<k>_reg XOR cur_gen, 0 = response child k admitted in this generation.
    // dup_diff: the same for the child being admitted t_on this t_T_IN pass, before it is recorded.
    bit<32> seen0_diff; bit<32> dup_diff;
    bit<32> commit_diff;   // ack_commit_gen_reg XOR cur_gen: 0 = genuine ACK commit in this generation
    // 1 when this held ACK may commit on this pass; set by the action ack_completion_access selects, and read
    // by commit_at_access, commit_generation_access and held_verdict.
    bit<8> ack_go; bit<8> resp_go;
    // Tofino's conditional-execution gateway cannot evaluate a live comparison between two fully
    // dynamic values (bf-p4c: "condition too complex ... one operand must be constant"), so every
    // now-vs-deadline check here is precomputed as delta = now - deadline, and its sign bit is matched
    // as a ternary key (32w0 &&& 32w0x80000000 = "deadline passed") in the go and verdict tables --
    // response_completion_access matches the signed response-gap delta after ACK commit.
    // now_m_X = now - X: delta = now - (t0 + X) is computed as now_m_X - t0, the same value mod 2^32
    // in one subtraction after the register read instead of two (stage budget).
    
    bit<32> ack_diff; bit<32> resp_diff;
    bit<32> now_m_gap; bit<32> gap_delta;
    bit<32> clone_tag;
    // Generator token's batch_id XOR each domain's live generation (low 16 bits); 0 = current.
    bit<16> rd_tok_diff;
    MirrorId_t clone_ses;
}

parser t_IngressParser(packet_in pkt, out t_header_t hdr, out t_metadata_t md,
                     out ingress_intrinsic_metadata_t ig_intr_md) {
    state start {
        md.event_kind = 0; md.packet_epoch = 0; pkt.extract(ig_intr_md); pkt.advance(PORT_METADATA_SIZE);
        md.token_ok=0; md.matched_ok=0;
        md.allowed=0; md.match0=0; md.match1=0; md.match2=0; md.match3=0; md.match4=0;
        transition select(ig_intr_md.ingress_port) {
            t_T_IN : parse_tev;
            t_HELD_RETURN : parse_ladder;
            t_PKTGEN_RETURN : clone_or_token;
            t_MODEL_PKTGEN_IN : parse_timer;
            // the model's generator; t_on silicon tokens come in t_on t_PKTGEN_RETURN
            // Any other pipe-1 ingress (front-panel 164-191 included) parses nothing and is dropped explicitly
            // in the apply block: no frame from a front-panel port can enter the token or clone t_path.
            default : accept;
        }
    }
    state parse_tev {
        pkt.extract(hdr.tev); md.event_kind = hdr.tev.kind; md.packet_epoch = hdr.tev.epoch;
        md.epoch_delta = 1w1 ++ hdr.tev.epoch[30:0];
        transition select(hdr.tev.kind, hdr.tev.reserved) {
            (9, 0) : opaque_ethernet;
            (10, 0) : opaque_ethernet;
            (11, 0) : single_response_child;
            (12, 0) : opaque_ethernet;
            (t_KIND_OPERATE_DUP, 0) : opaque_ethernet;
            (t_KIND_REQUEST_DUP, 0) : opaque_ethernet;
            (t_KIND_RESET, 0) : opaque_ethernet;
            (t_KIND_OPEN, 0) : opaque_ethernet;
            default : reject;
        }
    }
    state single_response_child { transition select(hdr.tev.stage) { 0: response_recipe; default: reject; } }
    state response_recipe { transition select(hdr.tev.t0q) { 32w256 &&& 32w0xfffffffe: mixed_eth; 32w0: opaque_ethernet; default: reject; } }
    state parse_ladder {
        pkt.extract(hdr.ladder); md.packet_epoch = hdr.ladder.budget;
        transition select(hdr.ladder.role, hdr.ladder.child) {
            (11, 0): accept;
            (12, 0): accept;
            (14, 0): opaque_ethernet;
            (15, 0): opaque_ethernet;
            (15, 8w134): opaque_ethernet;
            (15, 8w140): opaque_ethernet;
            default: reject;
        }
    }
    // Common E100 admission clones trigger the app0 blockers; their pristine originals
    // have already forwarded and the clone itself is dropped. Legacy command trigger tags reject.
    state clone_or_token {
        transition select(pkt.lookahead<bit<8>>()) {
            t_CLONE_MARKER : parse_clone;
            default : parse_timer;
        }
    }
    state parse_clone {
        pkt.extract(hdr.clone);
        transition select(hdr.clone.tag[31:16]) {
            16w0xE100 : parse_clone_tev;
            default : reject;
        }
    }
    state parse_clone_tev {
        pkt.extract(hdr.tev); md.event_kind = hdr.tev.kind; md.packet_epoch = hdr.tev.epoch;
        md.epoch_delta = 1w1 ++ hdr.tev.epoch[30:0];
        transition select(hdr.tev.kind, hdr.tev.reserved) {
            (9, 0) : opaque_ethernet;
            (12, 0) : opaque_ethernet;
            default : reject;
        }
    }
    state parse_timer {
        pkt.extract(hdr.timer);
        // Only the common response-timing app0 format is a token on T's pipe.
        transition select(hdr.timer.pipe_id, hdr.timer.app_id) {
            (t_PKTGEN_PIPE, 0) : token_format_ok;
            default : accept;
        }
    }
    state token_format_ok { md.token_ok = 1; transition accept; }
state mixed_eth { pkt.extract(hdr.eth); transition select(hdr.eth.type){16w0x0800:ip;default:reject;} }
 state ip { pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.frag,hdr.ip.flags) {
   (4w4,4w5,8w6,13w0,3w0):tcp; (4w4,4w5,8w6,13w0,3w2):tcp; default:reject; } }
 state tcp { pkt.extract(hdr.tcp); transition select(hdr.tcp.offset){4w8:ts;default:reject;} }
 state ts { pkt.extract(hdr.tso); transition select(hdr.tso.a){32w0x0101080a:dl;default:reject;} }
 state dl { pkt.extract(hdr.dl); transition select(hdr.dl.start,hdr.dl.ctrl){
    (16w0x0564,8w0x44):dl_addrs;default:reject;} }
 state dl_addrs { pkt.extract(hdr.dl_addrs); transition select(hdr.dl_addrs.dst,hdr.dl_addrs.src){
    (16w0x0100,16w0):known_len;default:reject;} }
 state known_len { pkt.extract(hdr.link_crc); transition select(hdr.dl.len){8w115:block1;8w119:block1;default:reject;} }
 state block1 { pkt.extract(hdr.keep.next); transition block2; } state block2 { pkt.extract(hdr.keep.next); transition block3; } state block3 { pkt.extract(hdr.keep.next); transition block4; } state block4 { pkt.extract(hdr.keep.next); transition block5; } state block5 { pkt.extract(hdr.keep.next); transition block6; } state block6 { pkt.extract(hdr.keep.next); transition select(hdr.dl.len){8w115:tail14;default:block7;} } state block7 { pkt.extract(hdr.keep.next); transition select(hdr.dl.len){8w119:tail2;default:reject;} }
 state tail2 { pkt.extract(hdr.tail2); transition old_crc; }
state tail14 { pkt.extract(hdr.tail14); transition old_crc; }
 state old_crc {pkt.extract(hdr.old_crc);transition accept;}
    state opaque_ethernet { pkt.extract(hdr.eth); transition accept; }
}

@pa_no_overlay("ingress", "ig_intr_md_for_dprsr.mirror_type")
@pa_no_overlay("ingress", "md.clone_ses")
control t_Ingress(inout t_header_t hdr, inout t_metadata_t md,
                in ingress_intrinsic_metadata_t ig_intr_md,
                in ingress_intrinsic_metadata_from_parser_t ig_prsr_md,
                inout ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md,
                inout ingress_intrinsic_metadata_for_tm_t ig_tm_md) {
    // ---- configuration (per-pass action data, not registers) --------------------------------
    action set_params(bit<32> gap, bit<32> budget, bit<32> enabled) {
        md.gap=gap; md.budget_cap=budget; md.enabled=enabled;
    }
    table params { actions={set_params;} default_action=set_params(19534,60000,1); size=1; }
    action clock_sample() { md.now = ig_prsr_md.global_tstamp[39:8] & 32w0xfffffffe; }
    table clock { actions = { clock_sample; } default_action = clock_sample(); size = 1; }

    // ---- epoch / generation state -------------------------------------------------------------
    // bit31 seals the current lifetime; bits30:0 retain its bounded epoch.
    Register<bit<32>, bit<1>>(1, 0) cur_epoch_reg;
    RegisterAction<bit<32>, bit<1>, bit<32>>(cur_epoch_reg) epoch_open = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            // A live epoch is positive; a sealed epoch is negative as int32.
            // Exactly one comparison can accept each encoding. Bounds are
            // rejected by lifetime_access before this action can write.
            if (value < md.packet_epoch || (int<32>)value < (int<32>)md.epoch_delta) {
                value = md.packet_epoch; out_value = 0;
            } else { out_value = 1; }
        }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(cur_epoch_reg) epoch_read = {
        void apply(inout bit<32> value, out bit<32> out_value) { out_value = value; }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(cur_epoch_reg) epoch_match = {
        void apply(inout bit<32> value, out bit<32> out_value) { out_value = value ^ md.packet_epoch; }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(cur_epoch_reg) epoch_close = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            out_value = value ^ md.packet_epoch;
            if (value == md.packet_epoch && md.packet_epoch != 0) { value = value | 32w0x80000000; }
        }
    };
    action open_epoch() { md.epoch_delta = epoch_open.execute(0); }
    action read_epoch() { md.packet_epoch = epoch_read.execute(0); md.epoch_delta = 0; }
    action match_epoch() { md.epoch_delta = epoch_match.execute(0); }
    action close_epoch() { md.epoch_delta = epoch_close.execute(0); }
    action reject_open() { md.epoch_delta = 1; }
    table lifetime_access {
        key = { ig_intr_md.ingress_port : ternary; md.event_kind : ternary;
                hdr.ladder.role : ternary; md.packet_epoch : ternary; }
        actions = { open_epoch; read_epoch; match_epoch; close_epoch; reject_open; }
        const entries = {
            (t_T_IN, t_KIND_OPEN, _, 0) : reject_open();
            (t_T_IN, t_KIND_OPEN, _, 32w0x7fffffff) : reject_open();
            (t_T_IN, t_KIND_OPEN, _, 32w0x80000000 &&& 32w0x80000000) : reject_open();
            (t_T_IN, t_KIND_OPEN, _, _) : open_epoch();
            (t_T_IN, t_KIND_RESET, _, _) : close_epoch();
            (t_T_IN, _, _, _) : match_epoch();
            (t_HELD_RETURN, _, t_ROLE_ACK_HELD, _) : match_epoch();
            (t_HELD_RETURN, _, t_ROLE_RESP_HELD, _) : match_epoch();
        }
        default_action = read_epoch(); size = 8;
    }
    Register<bit<32>, bit<1>>(1, 0) gen_alloc_reg;
    RegisterAction<bit<32>, bit<1>, bit<32>>(gen_alloc_reg) gen_peek = {
        void apply(inout bit<32> value, out bit<32> out_value) { out_value = value; }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(gen_alloc_reg) gen_bump = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            if (value < 32w0xffff) {
                value = value + 1;
            }
            out_value = value;
        }
    };
    // An enabled REQUEST pass: opens a new generation unless the request's epoch is quarantined.
    RegisterAction<bit<32>, bit<1>, bit<32>>(gen_alloc_reg) gen_admit = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            if (value < 32w0xfffe) { value = value + 1; }
            else { value = 32w0xffff; }
            out_value = value;
        }
    };
    // Request admission allocates a generation; this contract has no request-age t0 register.
    // ACK readiness uses current epoch/generation and admitted child0 state.
    // Response release is anchored at ACK commit through commit_at_gap.
//
    
    
    // Current generation access is through gen_access below.
    // Whole-response admission is recorded by child_seen0_reg; ACK commit supplies the response-delay anchor.
//
//
    
    // Tofino requires every table (and every bare action call becomes one) to address at most one
    // indirect extern, so reads/writes spanning multiple registers are always split into separate
    // single-register actions called as separate statements, never bundled into one action body.
    // gen_access selects one current-generation action after epoch classification.
    // live_gen/bad_gen/duplicate_close_gen read; live_admit_gen allocates; live_reset_gen advances.
    // Disabled REQUEST/OPERATE rows read rather than allocating.
    // The explicit rows below define current OPEN/RESET and epoch behavior.
//
//
//
    action live_gen() { md.cur_gen = gen_peek.execute(0); md.e_bad = 0; }
    action bad_gen() { md.cur_gen = gen_peek.execute(0); md.e_bad = 1; }
    action duplicate_close_gen() { md.cur_gen = gen_peek.execute(0); md.e_bad = 2; }
    action live_admit_gen() { md.cur_gen = gen_admit.execute(0); md.e_bad = 0; }
    action live_reset_gen() { md.cur_gen = gen_bump.execute(0); md.e_bad = 0; }
    table gen_access {
        key = { ig_intr_md.ingress_port : ternary; md.event_kind : ternary;
                md.enabled : ternary; md.packet_epoch : ternary; md.epoch_delta : ternary; }
        actions = { live_gen; bad_gen; duplicate_close_gen; live_admit_gen; live_reset_gen; }
        const entries = {
            (_, _, _, 0, _) : bad_gen();
            (_, _, _, 32w0x7fffffff, _) : bad_gen();
            (_, _, _, 32w0x80000000 &&& 32w0x80000000, _) : bad_gen();
            (t_T_IN, t_KIND_OPEN, _, _, 0) : live_reset_gen();
            (t_T_IN, t_KIND_RESET, _, _, 32w0x80000000) : duplicate_close_gen();
            (t_T_IN, t_KIND_RESET, _, _, 0) : live_reset_gen();
            (t_T_IN, t_KIND_REQUEST, 0, _, 0) : live_gen();
            (t_T_IN, t_KIND_REQUEST, _, _, 0) : live_admit_gen();
            (t_T_IN, t_KIND_OPERATE, 0, _, 0) : live_gen();
            (t_T_IN, t_KIND_OPERATE, _, _, 0) : live_admit_gen();
            (_, _, _, _, 0) : live_gen();
        }
        default_action = bad_gen(); size = 11;
    }
    
    
    
    // ack_done_reg stores the generation for which ACK completion committed.
    // ack_done_read/commit compare by XOR; ack_done_commit writes on the eligible held-ACK row only.
//
    Register<bit<32>, bit<1>>(1,0) ack_done_reg;
    RegisterAction<bit<32>,bit<1>,bit<32>>(ack_done_reg) ack_done_read={
        void apply(inout bit<32> v,out bit<32> r){r=v^md.cur_gen;}
    };
    RegisterAction<bit<32>,bit<1>,bit<32>>(ack_done_reg) ack_done_commit={
        void apply(inout bit<32> v,out bit<32> r){r=v^md.cur_gen;v=md.cur_gen;}
    };
    action read_ack_completion(){md.ack_diff=ack_done_read.execute(0);md.ack_go=0;}
    action commit_ack_completion(){md.ack_diff=ack_done_commit.execute(0);md.ack_go=1;}
    table ack_completion_access {
        key={md.e_bad:ternary;ig_intr_md.ingress_port:ternary;hdr.ladder.role:ternary;md.lgen_diff:ternary;md.seen0_diff:ternary;}
        actions={read_ack_completion;commit_ack_completion;}
        const entries={(0,t_HELD_RETURN,t_ROLE_ACK_HELD,0,0):commit_ack_completion();}
        default_action=read_ack_completion();size=1;
    }
    // ACK commit uses ack_commit_at_reg for md.now and ack_commit_gen_reg for md.cur_gen.
    // Their access tables guard writes using held-ACK eligibility.
    // commit_diff compares the recorded commit generation with cur_gen.
    // commit_at_gap computes now_m_gap minus the stored ACK-commit timestamp.
    // response_completion_access combines that signed delta with the current-generation association.
    // A generation change invalidates an older commit association without clearing the timestamp.
//
//
//
    Register<bit<32>, bit<1>>(1, 0) ack_commit_at_reg;
    // Returns the response gap delta directly: (now - gap) - a_commit = now - (a_commit + gap).
    RegisterAction<bit<32>, bit<1>, bit<32>>(ack_commit_at_reg) commit_at_gap = {
        void apply(inout bit<32> value, out bit<32> out_value) { out_value = md.now_m_gap - value; }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(ack_commit_at_reg) commit_at_write = {
        void apply(inout bit<32> value, out bit<32> out_value) { value = md.now; out_value = value; }
    };
    // Initial value 0xffffffff, not 0: generation 0 is the live READ generation before the first request,
    // so a register holding 0 would read as "a genuine commit in generation 0" (commit_diff == 0). Any
    // control-t_plane or hardware clear of this register must restore 0xffffffff, not 0.
    Register<bit<32>, bit<1>>(1, 0xffffffff) ack_commit_gen_reg;
    // value XOR cur_gen: 0 exactly when a genuine ACK commit happened in the current generation.
    RegisterAction<bit<32>, bit<1>, bit<32>>(ack_commit_gen_reg) commit_gen_read = {
        void apply(inout bit<32> value, out bit<32> out_value) { out_value = value ^ md.cur_gen; }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(ack_commit_gen_reg) commit_gen_write = {
        void apply(inout bit<32> value, out bit<32> out_value) { value = md.cur_gen; out_value = value; }
    };

    // ---- response domain --------------------------------------------------------------------
    Register<bit<32>, bit<1>>(1, 0) resp_done_reg;
    RegisterAction<bit<32>, bit<1>, bit<32>>(resp_done_reg) resp_done_read = {
        void apply(inout bit<32> value, out bit<32> out_value) { out_value = value ^ md.cur_gen; }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(resp_done_reg) resp_done_commit = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            out_value = value ^ md.cur_gen;
            value = md.cur_gen;
        }
    };
    // No resp_deadline register (removed 2026-10-09, route_ab_01/b28). It was armed (once per RESET, only
    // while 0) and cleared, but no decision ever read it: response release is decided from
    // ack_commit_at_reg (commit_at_gap) and the configured gap. Its value, a_commit + gap, is derivable
    // from ack_commit_at_reg + gap; the tests now check ack_commit_at_reg directly.
    // Response children (route_ab_01/b40): one single-word register per child k (tev.stage 0, 1, 2+),
    // holding the READ generation in which child k was last admitted; initial 0xffffffff so that no
    // child reads as seen in generation 0 (restore that value, not 0, t_on any clear). Replaces a {gen,
    // mask} pair whose `(value.mask & BIT) != 0` condition bfas rejects ("expecting register slice").
    Register<bit<32>, bit<1>>(1, 0xffffffff) child_seen0_reg;
    RegisterAction<bit<32>, bit<1>, bit<32>>(child_seen0_reg) child_try0 = {
        void apply(inout bit<32> value, out bit<32> out_value) {
            out_value = value ^ md.cur_gen;
            value = md.cur_gen;
        }
    };
    RegisterAction<bit<32>, bit<1>, bit<32>>(child_seen0_reg) child_read0 = {
        void apply(inout bit<32> value, out bit<32> out_value) { out_value = value ^ md.cur_gen; }
    };






    action read_seen0() { md.seen0_diff = child_read0.execute(0); }



    action try_seen0() { md.seen0_diff = child_try0.execute(0); }
    table child_seen0_access {
        key = { ig_intr_md.ingress_port : ternary; md.event_kind : ternary;
                hdr.tev.stage : ternary; md.e_bad : ternary; md.enabled : ternary; }
        actions = { read_seen0; try_seen0; NoAction; }
        const entries = {
            (t_HELD_RETURN, _, _, _, _) : read_seen0();
            (t_T_IN,t_KIND_REQUEST_DUP,_,0,_):read_seen0();
            (t_T_IN,t_KIND_OPERATE_DUP,_,0,_):read_seen0();
            (t_T_IN, t_KIND_RESPONSE, 0, _, 0) : NoAction();
            (t_T_IN, t_KIND_RESPONSE, 0, 0, _) : try_seen0();
        }
        default_action = NoAction(); size = 5;
    }




    // ---- request admission ---------------------------------------------------------------------
    // new_gen is gen_access's output from an earlier stage, so masking it here is an ordinary ALU op
    // (masking a stateful ALU's output in the action that receives it was IMPOSSIBLE_ALIGNMENT, b7).
    action admit_request() {
        
        ig_tm_md.ucast_egress_port = t_RELAY_PORT;
        ig_dprsr_md.mirror_type = 1;
        md.clone_ses = t_CLONE_SESSION_ID;
        md.clone_tag = 16w0xE100 ++ md.cur_gen[15:0];   // t_CLONE_MARKER in the top byte
    }
    // ---- hold admission (ACK / response) --------------------------------------------------------
    action hold_ack() {
        hdr.tev.setInvalid();
        hdr.ladder.setValid();
        hdr.ladder.role = t_ROLE_ACK_HELD; hdr.ladder.child = 0;
        hdr.ladder.generation = (bit<16>)md.cur_gen; hdr.ladder.budget = md.packet_epoch;
        ig_tm_md.ucast_egress_port = t_HELD_RETURN; ig_tm_md.qid = 6;
    }
    action admit_response() {
        hdr.ladder.setValid();
        hdr.ladder.role = t_ROLE_RESP_HELD; hdr.ladder.child = hdr.tev.t0q[7:0];
        hdr.ladder.generation = (bit<16>)md.cur_gen; hdr.ladder.budget = md.packet_epoch;
        hdr.tev.setInvalid();
        ig_tm_md.ucast_egress_port = t_HELD_RETURN; ig_tm_md.qid = 4;
    }
    action drop_duplicate_response() { ig_dprsr_md.drop_ctl = 1; }
    action passthrough_tev_forward() {
        hdr.tev.reserved = hdr.tev.t0q[15:0];
        ig_tm_md.ucast_egress_port = t_FORWARD_PORT;
    }
    action drop_clone() { ig_dprsr_md.drop_ctl = 1; }
    action passthrough_tev_relay() {  ig_tm_md.ucast_egress_port = t_RELAY_PORT; }

    // ---- generator token -> blocker (ports 0, generator app) -----------------------------------
    action seed_ack_blocker() {
        hdr.ladder.setValid();
        hdr.ladder.role = t_ROLE_ACK_BLK; hdr.ladder.child = 0;
        hdr.ladder.generation = hdr.timer.batch_id; hdr.ladder.budget = md.budget_cap;
        hdr.timer.setInvalid();   // after reading batch_id
        ig_tm_md.ucast_egress_port = t_HELD_RETURN; ig_tm_md.qid = 7;
    }
    action seed_resp_blocker() {
        hdr.ladder.setValid();
        hdr.ladder.role = t_ROLE_RESP_BLK; hdr.ladder.child = 0;
        hdr.ladder.generation = hdr.timer.batch_id; hdr.ladder.budget = md.budget_cap;
        hdr.timer.setInvalid();   // after reading batch_id
        ig_tm_md.ucast_egress_port = t_HELD_RETURN; ig_tm_md.qid = 5;
    }
    // Token staleness without a gateway comparing two runtime fields: `token_gen != (gen & 0xffff)` in a
    // gateway (token_gen is the zero-extended 16-bit batch_id) was what turned this program's placement
    // errors into bf-p4c's bare "Internal compiler error" (route_ab_01/b19_port0_bisect: removing both such
    // comparisons, p3, gives readable errors; removing either alone, p1/p2, still crashes). The XOR is
    // zero exactly when batch_id equals the generation's low 16 bits, so `tok_diff != 0` is the same test.
    action token_diffs() {
        md.rd_tok_diff = hdr.timer.batch_id ^ (bit<16>)md.cur_gen;
    }
    action drop_timer_stale_read() { hdr.timer.setInvalid(); ig_dprsr_md.drop_ctl = 1; }

    // ---- ladder dispatch: blockers re-circulate or die ------------------------------------------
    action keep_blocking(PortId_t port, bit<5> qid) {
        hdr.ladder.budget = hdr.ladder.budget - 1;
        ig_tm_md.ucast_egress_port = port; ig_tm_md.qid = qid;
    }
    action stop_blocking() { ig_dprsr_md.drop_ctl = 1; }
    action stop_blocking_stale() { ig_dprsr_md.drop_ctl = 1; }
    action stop_blocking_tmo() { ig_dprsr_md.drop_ctl = 1; }

    // ---- response deadline: delta followed by a ternary sign-bit match ------------------------
    // held_offsets computes now-gap; commit_at_gap subtracts the stored ACK-commit timestamp.
    // response_completion_access matches the signed delta with a ternary key.
    // This avoids a direct dynamic now>=deadline gateway comparison and an explicit bit31 PHV slice.
//
//
//
//
    action held_offsets() { md.now_m_gap=md.now-md.gap; }
    
    action read_gap_delta() { md.gap_delta = commit_at_gap.execute(0); }
    action read_lgen_diff() { md.lgen_diff = hdr.ladder.generation ^ (bit<16>)md.cur_gen; }
    // ACK completion is updated by ack_done_commit through ack_completion_access.
    // ACK-commit timestamp/generation writes use separate single-register access actions.
    // The commit row requires current epoch/generation, held-ACK role and admitted child0; every other
    // packet sets ack_go to 0. The current contract has no request-age/readiness fallback.
//
//
//
//
//
//
//
//
    action export_held() {
        hdr.tev.setValid(); hdr.tev.epoch = hdr.ladder.budget;
        hdr.tev.wgen = 0; hdr.tev.t0q = 0; hdr.tev.kind = 8w0xe3;
        hdr.tev.stage = 0; hdr.tev.reserved = 8w0 ++ hdr.ladder.child; hdr.ladder.setInvalid();
    }
    action release_ack() {
        export_held();
        ig_tm_md.ucast_egress_port = t_FORWARD_PORT;
    }
    action mark_ack_commit_at() { commit_at_write.execute(0); }
    action mark_ack_commit_gen() { commit_gen_write.execute(0); }
    action read_commit_gen() { md.commit_diff = commit_gen_read.execute(0); }
    table commit_at_access {
        key = {
            ig_intr_md.ingress_port : ternary;
            hdr.ladder.role : ternary;
            md.ack_diff : ternary;
            md.ack_go : ternary;
        }
        actions = { mark_ack_commit_at; read_gap_delta; NoAction; }
        const entries = {
            (t_HELD_RETURN, t_ROLE_ACK_HELD, 0, _) : NoAction();
            (t_HELD_RETURN, t_ROLE_ACK_HELD, _, 1) : mark_ack_commit_at();
            (t_HELD_RETURN, t_ROLE_RESP_HELD, _, _) : read_gap_delta();
            (t_HELD_RETURN, t_ROLE_RESP_BLK, _, _) : read_gap_delta();
        } default_action = NoAction(); size = 4;
    }
    table commit_generation_access {
        key = {
            ig_intr_md.ingress_port : ternary;
            hdr.ladder.role : ternary;
            md.ack_diff : ternary;
            md.ack_go : ternary;
        }
        actions = { mark_ack_commit_gen; read_commit_gen; NoAction; }
        const entries = {
            (t_HELD_RETURN, t_ROLE_ACK_HELD, 0, _) : NoAction();
            (t_HELD_RETURN, t_ROLE_ACK_HELD, _, 1) : mark_ack_commit_gen();
            (t_HELD_RETURN, t_ROLE_RESP_HELD, _, _) : read_commit_gen();
            (t_HELD_RETURN, t_ROLE_RESP_BLK, _, _) : read_commit_gen();
        } default_action = NoAction(); size = 4;
    }
    action rewait_ack() {
        ig_tm_md.ucast_egress_port = t_HELD_RETURN; ig_tm_md.qid = 6;
    }
    action flush_ack_stale() { ig_dprsr_md.drop_ctl = 1; }

    // response_completion_access checks current epoch/generation, signed D delta and ACK-commit association.
    // The matching held-response row commits resp_done_reg; the response-blocker row reads completion state.
    // Nonmatching rows wait; there is no request-age/readiness fallback.
//
    action response_done_wait() { md.resp_go = 0; md.resp_diff = resp_done_read.execute(0); }
    action response_done_blocker_ready() { md.resp_go = 1; md.resp_diff = resp_done_read.execute(0); }
    action response_done_commit() { md.resp_go = 1; md.resp_diff = resp_done_commit.execute(0); }
    // One global access point keeps T_IN reads and held commits in one
    // physical stateful bank; separate call sites may be replicated by bf-p4c.
    table response_completion_access {
        key = {
            ig_intr_md.ingress_port : ternary;
            md.event_kind : ternary;
            md.e_bad : ternary;
            md.lgen_diff : ternary;
            md.gap_delta : ternary;
            md.commit_diff : ternary;
            hdr.ladder.role : ternary;
        }
        actions = { response_done_wait; response_done_blocker_ready; response_done_commit; NoAction; }
        const entries = {
            (t_T_IN, t_KIND_RESPONSE, 0, _, _, _, _) : response_done_wait();
            (t_T_IN, t_KIND_REQUEST_DUP, 0, _, _, _, _) : response_done_wait();
            (t_T_IN, t_KIND_OPERATE_DUP, 0, _, _, _, _) : response_done_wait();
            (t_HELD_RETURN, _, 0, 0, 32w0 &&& 32w0x80000000, 0, t_ROLE_RESP_HELD) : response_done_commit();
            (t_HELD_RETURN, _, _, _, _, _, t_ROLE_RESP_HELD) : response_done_wait();
            (t_HELD_RETURN, _, 0, 0, 32w0 &&& 32w0x80000000, 0, t_ROLE_RESP_BLK) : response_done_blocker_ready();
            (t_HELD_RETURN, _, _, _, _, _, t_ROLE_RESP_BLK) : response_done_wait();
        } default_action = NoAction(); size = 7;
    }
    // Release only; resp_done_reg was already committed by resp_done_try t_on this same pass.
    action release_response() {
        export_held();
        ig_tm_md.ucast_egress_port = t_FORWARD_PORT;
    }
    action rewait_response() {
        ig_tm_md.ucast_egress_port = t_HELD_RETURN; ig_tm_md.qid = 4;
    }
    action flush_response_stale() { ig_dprsr_md.drop_ctl = 1; }

    action release_ack_commit() { release_ack(); }
    action drop_request_duplicate(){ig_dprsr_md.drop_ctl=1;}
    action release_response_counted() { release_response(); }
    action drop_tin() { ig_dprsr_md.drop_ctl = 1; }
    action drop_old_epoch() { ig_dprsr_md.drop_ctl = 1; }
    // The duplicate leaves as an OPERATE passthrough: E accepts only provenance kinds it knows.
    action passthrough_operate_dup(){hdr.tev.kind=t_KIND_OPERATE;ig_tm_md.ucast_egress_port=t_RELAY_PORT;}
    action passthrough_request_dup(){hdr.tev.kind=t_KIND_REQUEST;ig_tm_md.ucast_egress_port=t_RELAY_PORT;}
    action drop_exhausted() { ig_dprsr_md.drop_ctl = 1; }
    // Not T's traffic (front-panel ingress, or a generator-port frame of the wrong format): dropped explicitly,
    // nothing counted, no register touched (every prologue default above only reads).
    action drop_foreign() { ig_dprsr_md.drop_ctl = 1; }

    // ---- verdict tables (route_ab_01/b35) ---------------------------------------------------------
    // Each port's terminal decision is one const-entries ternary table instead of a chain of gateways and
    // one-action tables: bf-p4c ran out of logical tables per stage ("too many tables total", b30..b33).
    // Rows are in the original if/else priority order and the first matching row wins. A row matching
    // 0 t_on a key makes "_" t_on that key mean "!= 0" in every later row of the same role/kind. Keys:
    // lgen_diff == 0 (ladder generation is current), 32w0 &&& 32w0x80000000 t_on a delta (that deadline has passed), commit_diff == 0
    // (genuine a_commit in this generation), seen<k>_diff == 0 (response child k seen in this generation;
    // one row per child), budget == 0 (blocker budget exhausted).
    table tin_verdict {
        key = {
            md.event_kind : ternary;
            md.enabled : ternary;
            md.e_bad : ternary;
            md.ack_diff : ternary;
            md.resp_diff : ternary;
            md.dup_diff : ternary;
            md.seen0_diff : ternary;
            hdr.tev.stage : ternary;
            md.cur_gen : ternary;
        }
        actions = {
            passthrough_tev_relay;
            passthrough_tev_forward;
            drop_tin;
            admit_request;
            hold_ack;
            drop_duplicate_response;
            admit_response;
            drop_old_epoch;
            drop_exhausted;
            passthrough_request_dup;
            passthrough_operate_dup;
            drop_request_duplicate;
        }
        const entries = {
            (t_KIND_OPEN, _, 0, _, _, _, _, _, _) : passthrough_tev_relay();
            (t_KIND_RESET, _, 8w2, _, _, _, _, 1, _) : passthrough_tev_relay();
            (t_KIND_RESET, _, 8w2, _, _, _, _, 2, _) : passthrough_tev_forward();
            (t_KIND_RESET, _, 0, _, _, _, _, 1, _) : passthrough_tev_relay();
            (t_KIND_RESET, _, 0, _, _, _, _, 2, _) : passthrough_tev_forward();
            (t_KIND_RESET, _, 0, _, _, _, _, _, _) : drop_tin();
            (t_KIND_REQUEST, _, 0, _, _, _, _, _, 32w0xffff) : drop_exhausted();
            (t_KIND_OPERATE, _, 0, _, _, _, _, _, 32w0xffff) : drop_exhausted();
            (t_KIND_REQUEST_DUP, 0, 0, _, _, _, _, _, _) : passthrough_request_dup();
            (t_KIND_OPERATE_DUP, 0, 0, _, _, _, _, _, _) : passthrough_operate_dup();
            (t_KIND_REQUEST_DUP, _, 0, _, 0, _, _, _, _) : passthrough_request_dup();
            (t_KIND_REQUEST_DUP, _, 0, _, _, _, 0, _, _) : drop_request_duplicate();
            (t_KIND_REQUEST_DUP, _, 0, _, _, _, _, _, _) : passthrough_request_dup();
            (t_KIND_OPERATE_DUP, _, 0, _, 0, _, _, _, _) : passthrough_operate_dup();
            (t_KIND_OPERATE_DUP, _, 0, _, _, _, 0, _, _) : drop_request_duplicate();
            (t_KIND_OPERATE_DUP, _, 0, _, _, _, _, _, _) : passthrough_operate_dup();
            (t_KIND_REQUEST, 0, 0, _, _, _, _, _, _) : passthrough_tev_relay();
            (t_KIND_OPERATE, 0, 0, _, _, _, _, _, _) : passthrough_tev_relay();
            (_, 0, 0, _, _, _, _, _, _) : passthrough_tev_forward();
            (t_KIND_REQUEST, _, 0, _, _, _, _, _, _) : admit_request();
            (t_KIND_ACK, _, 0, 0, _, _, _, _, _) : drop_tin();
            (t_KIND_ACK, _, 0, _, _, _, _, _, _) : hold_ack();
            (t_KIND_RESPONSE, _, 0, _, 0, _, _, _, _) : passthrough_tev_forward();
            (t_KIND_RESPONSE, _, 0, _, _, 0, _, _, _) : drop_duplicate_response();
            (t_KIND_RESPONSE, _, 0, _, _, _, _, _, _) : admit_response();
            (t_KIND_OPERATE, _, 0, _, _, _, _, _, _) : admit_request();
        } default_action = drop_old_epoch(); size = 26;
    }
    table token_verdict {
        key = { md.e_bad : ternary; hdr.timer.app_id : ternary; hdr.timer.packet_id : ternary;
                md.rd_tok_diff : ternary; hdr.timer.batch_id : ternary; }
        actions = { seed_ack_blocker; seed_resp_blocker; drop_timer_stale_read; }
        const entries = {
            (_, _, _, _, 16w0xffff) : drop_timer_stale_read();
            (0, 0, 16w0 &&& 16w1, 0, _) : seed_ack_blocker();
            (0, 0, 16w0 &&& 16w1, _, _) : drop_timer_stale_read();
            (0, 0, _, 0, _) : seed_resp_blocker();
        }
        default_action = drop_timer_stale_read(); size = 4;
    }
    table held_verdict {
        key = {
            md.e_bad : ternary;
            hdr.ladder.role : ternary;
            md.lgen_diff : ternary;
            md.ack_diff : ternary;
            md.ack_go : ternary;
            md.resp_go : ternary;
            md.resp_diff : ternary;
            hdr.ladder.budget : ternary;
            md.seen0_diff : ternary;
        }
        actions = {
            stop_blocking;
            stop_blocking_tmo;
            stop_blocking_stale;
            keep_blocking;
            drop_tin;
            release_ack_commit;
            rewait_ack;
            flush_ack_stale;
            drop_duplicate_response;
            release_response_counted;
            rewait_response;
            flush_response_stale;
            drop_old_epoch;
        }
        const entries = {
            (0, t_ROLE_ACK_BLK, 0, 0, _, _, _, _, _) : stop_blocking();
            (0, t_ROLE_ACK_BLK, 0, _, _, _, _, _, 0) : stop_blocking();
            (0, t_ROLE_ACK_BLK, 0, _, _, _, _, 0, _) : stop_blocking_tmo();
            (0, t_ROLE_ACK_BLK, 0, _, _, _, _, _, _) : keep_blocking(t_HELD_RETURN,7);
            (0, t_ROLE_ACK_BLK, _, _, _, _, _, _, _) : stop_blocking_stale();
            (0, t_ROLE_RESP_BLK, 0, _, _, 1, _, _, _) : stop_blocking();
            (0, t_ROLE_RESP_BLK, 0, _, _, _, 0, _, _) : stop_blocking();
            (0, t_ROLE_RESP_BLK, 0, _, _, _, _, 0, _) : stop_blocking_tmo();
            (0, t_ROLE_RESP_BLK, 0, _, _, _, _, _, _) : keep_blocking(t_HELD_RETURN,5);
            (0, t_ROLE_RESP_BLK, _, _, _, _, _, _, _) : stop_blocking_stale();
            (0, t_ROLE_ACK_HELD, 0, 0, _, _, _, _, _) : drop_tin();
            (0, t_ROLE_ACK_HELD, 0, _, 1, _, _, _, _) : release_ack_commit();
            (0, t_ROLE_ACK_HELD, 0, _, _, _, _, _, _) : rewait_ack();
            (0, t_ROLE_ACK_HELD, _, _, _, _, _, _, _) : flush_ack_stale();
            (0, t_ROLE_RESP_HELD, 0, _, _, _, 0, _, _) : drop_duplicate_response();
            (0, t_ROLE_RESP_HELD, 0, _, _, 1, _, _, _) : release_response_counted();
            (0, t_ROLE_RESP_HELD, 0, _, _, _, _, _, _) : rewait_response();
            (0, t_ROLE_RESP_HELD, _, _, _, _, _, _, _) : flush_response_stale();
        } default_action = drop_old_epoch(); size = 18;
    }
action read_matched_choice() { md.choice = hdr.tev.t0q[0:0]; }
    action admit_matched(bit<1> profile) {
        md.native_profile = profile; md.allowed = 1;
    }
    action matched_native_751() { hdr.tev.t0q = 32w134; }
    action matched_native_787() { hdr.tev.t0q = 32w140; }
 table matched_admit {
    key = { hdr.ip.src: exact; hdr.dl.len: exact; hdr.ip.len: exact; hdr.link_crc.crc: exact; hdr.keep[0].data[127:126]: exact; hdr.keep[0].data[119:112]: exact; }
    actions = { admit_matched; NoAction; }
    size = 10; const default_action = NoAction();
    const entries = {
      (32w0xc0a80a07,8w115,16w186,16w0x1a59,2w3,8w192): admit_matched(1w0);
      (32w0xc0a80a07,8w115,16w186,16w0x1a59,2w3,8w193): admit_matched(1w0);
      (32w0xc0a80a07,8w115,16w186,16w0x1a59,2w3,8w194): admit_matched(1w0);
      (32w0xc0a80a07,8w115,16w186,16w0x1a59,2w3,8w195): admit_matched(1w0);
      (32w0xc0a80a07,8w115,16w186,16w0x1a59,2w3,8w196): admit_matched(1w0);
      (32w0xc0a80a08,8w119,16w192,16w0x7414,2w3,8w192): admit_matched(1w1);
      (32w0xc0a80a08,8w119,16w192,16w0x7414,2w3,8w193): admit_matched(1w1);
      (32w0xc0a80a08,8w119,16w192,16w0x7414,2w3,8w194): admit_matched(1w1);
      (32w0xc0a80a08,8w119,16w192,16w0x7414,2w3,8w195): admit_matched(1w1);
      (32w0xc0a80a08,8w119,16w192,16w0x7414,2w3,8w196): admit_matched(1w1);
    }
 }
 action matched_check_0_0_ok() {
    md.match0=1;
 }
 table matched_check_0_0 {
    key = { hdr.keep[0].data[111:0]: exact; }
    actions = { matched_check_0_0_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (112w0x818000010200000f810101010101): matched_check_0_0_ok();
    }
 }
 action matched_check_0_1_ok() {
    md.match0=1;
 }
 table matched_check_0_1 {
    key = { hdr.keep[0].data[111:0]: exact; }
    actions = { matched_check_0_1_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (112w0x818000010200000f810101010101): matched_check_0_1_ok();
    }
 }
 action matched_check_1_0_ok() {
    md.match1=1;
 }
 table matched_check_1_0 {
    key = { hdr.keep[1].data: exact; hdr.keep[1].crc: exact; hdr.keep[2].data: exact; hdr.keep[2].crc: exact; }
    actions = { matched_check_1_0_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (128w0x010101010101010101010a0200001f01,16w0xfee8,128w0x01010101010101010101010101010101,16w0xbbc3): matched_check_1_0_ok();
    }
 }
 action matched_check_1_1_ok() {
    md.match1=1;
 }
 table matched_check_1_1 {
    key = { hdr.keep[1].data: exact; hdr.keep[1].crc: exact; hdr.keep[2].data: exact; hdr.keep[2].crc: exact; }
    actions = { matched_check_1_1_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (128w0x010101010101010101010a0200001f01,16w0xfee8,128w0x01010101010101010101010101010101,16w0xbbc3): matched_check_1_1_ok();
    }
 }
 action matched_check_2_0_ok() {
    md.match2=1;
 }
 table matched_check_2_0 {
    key = { hdr.keep[3].data: exact; hdr.keep[3].crc: exact; hdr.keep[4].data: exact; hdr.keep[4].crc: exact; }
    actions = { matched_check_2_0_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (128w0x0101010101010101010101010101011e,16w0xc30d,128w0x04000014040002000300060000000300,16w0x993d): matched_check_2_0_ok();
    }
 }
 action matched_check_2_1_ok() {
    md.match2=1;
 }
 table matched_check_2_1 {
    key = { hdr.keep[3].data: exact; hdr.keep[3].crc: exact; hdr.keep[4].data: exact; hdr.keep[4].crc: exact; }
    actions = { matched_check_2_1_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (128w0x0101010101010101010101010101011e,16w0xc30d,128w0x04000016000000000000000000000000,16w0x01cd): matched_check_2_1_ok();
    }
 }
 action matched_check_3_0_ok() {
    md.match3=1;
 }
 table matched_check_3_0 {
    key = { hdr.keep[5].data: exact; hdr.keep[5].crc: exact; }
    actions = { matched_check_3_0_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (128w0x04003c00070005000800070002000000,16w0x332f): matched_check_3_0_ok();
    }
 }
 action matched_check_3_1_ok() {
    md.match3=1;
 }
 table matched_check_3_1 {
    key = { hdr.keep[5].data: exact; hdr.keep[5].crc: exact; }
    actions = { matched_check_3_1_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (128w0x00000000000000000000000000000000,16w0xffff): matched_check_3_1_ok();
    }
 }
 action matched_check_4_0_ok() {
    md.match4=1;
 }
 table matched_check_4_0 {
    key = { hdr.tail14.data: exact; hdr.old_crc.crc: exact; }
    actions = { matched_check_4_0_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (112w0x00000000fdff0000000000000000,16w0x9278): matched_check_4_0_ok();
    }
 }
 action matched_check_4_1_ok() {
    md.match4=1;
 }
 table matched_check_4_1 {
    key = { hdr.keep[6].data: exact; hdr.keep[6].crc: exact; hdr.tail2.data: exact; hdr.old_crc.crc: exact; }
    actions = { matched_check_4_1_ok; NoAction; }
    size = 1; const default_action = NoAction();
    const entries = {
      (128w0x00000000000000000000000000000a00,16w0x8e8b,16w0x3c00,16w0xa08b): matched_check_4_1_ok();
    }
 }
 action matched_bytes_0_0() {
    hdr.dl.len = 8w0x90;
    hdr.link_crc.crc = 16w0x3684;
 }
 action matched_bytes_0_1() {
    hdr.dl.len = 8w0x85;
    hdr.link_crc.crc = 16w0x7e04;
 }
 action matched_bytes_0_2() {
    hdr.dl.len = 8w0x90;
    hdr.link_crc.crc = 16w0x3684;
 }
 action matched_bytes_0_3() {
    hdr.dl.len = 8w0x85;
    hdr.link_crc.crc = 16w0x7e04;
 }
 table matched_bytes_0 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_0_0; matched_bytes_0_1; matched_bytes_0_2; matched_bytes_0_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_0_0();
      2w1: matched_bytes_0_1();
      2w2: matched_bytes_0_2();
      2w3: matched_bytes_0_3();
    }
 }
 action matched_bytes_12_0() {
    hdr.keep[0].data[111:0] = 112w0x818000010200000f810101010101;
 }
 action matched_bytes_12_1() {
    hdr.keep[0].data[111:0] = 112w0x818000010200000d810101010101;
 }
 action matched_bytes_12_2() {
    hdr.keep[0].data[111:0] = 112w0x818000010200000f810101010101;
 }
 action matched_bytes_12_3() {
    hdr.keep[0].data[111:0] = 112w0x818000010200000f810101010101;
 }
 table matched_bytes_12 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_12_0; matched_bytes_12_1; matched_bytes_12_2; matched_bytes_12_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_12_0();
      2w1: matched_bytes_12_1();
      2w2: matched_bytes_12_2();
      2w3: matched_bytes_12_3();
    }
 }
 action matched_bytes_28_0() {
    hdr.keep[1].data = 128w0x01010101010101010101010201000401;
    hdr.keep[1].crc = 16w0x8d23;
 }
 action matched_bytes_28_1() {
    hdr.keep[1].data = 128w0x01010101010101010a0200001f010101;
    hdr.keep[1].crc = 16w0xd078;
 }
 action matched_bytes_28_2() {
    hdr.keep[1].data = 128w0x01010101010101010101010201000400;
    hdr.keep[1].crc = 16w0xd315;
 }
 action matched_bytes_28_3() {
    hdr.keep[1].data = 128w0x01010101010101010101010201000400;
    hdr.keep[1].crc = 16w0xd315;
 }
 table matched_bytes_28 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_28_0; matched_bytes_28_1; matched_bytes_28_2; matched_bytes_28_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_28_0();
      2w1: matched_bytes_28_1();
      2w2: matched_bytes_28_2();
      2w3: matched_bytes_28_3();
    }
 }
 action matched_bytes_46_0() {
    hdr.keep[2].data = 128w0x0401010a0200001f0101010101010101;
    hdr.keep[2].crc = 16w0x78ba;
 }
 action matched_bytes_46_1() {
    hdr.keep[2].data = 128w0x01010101010101010101010101010101;
    hdr.keep[2].crc = 16w0xbbc3;
 }
 action matched_bytes_46_2() {
    hdr.keep[2].data = 128w0x04010a0200001f010101010101010101;
    hdr.keep[2].crc = 16w0xf540;
 }
 action matched_bytes_46_3() {
    hdr.keep[2].data = 128w0x04010a0200001f010101010101010101;
    hdr.keep[2].crc = 16w0xf540;
 }
 table matched_bytes_46 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_46_0; matched_bytes_46_1; matched_bytes_46_2; matched_bytes_46_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_46_0();
      2w1: matched_bytes_46_1();
      2w2: matched_bytes_46_2();
      2w3: matched_bytes_46_3();
    }
 }
 action matched_bytes_64_0() {
    hdr.keep[3].data = 128w0x01010101010101010101010101010101;
    hdr.keep[3].crc = 16w0xbbc3;
 }
 action matched_bytes_64_1() {
    hdr.keep[3].data = 128w0x010101010101010101010101010a0201;
    hdr.keep[3].crc = 16w0x1894;
 }
 action matched_bytes_64_2() {
    hdr.keep[3].data = 128w0x01010101010101010101010101010101;
    hdr.keep[3].crc = 16w0xbbc3;
 }
 action matched_bytes_64_3() {
    hdr.keep[3].data = 128w0x01010101010101010101010101010101;
    hdr.keep[3].crc = 16w0xbbc3;
 }
 table matched_bytes_64 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_64_0; matched_bytes_64_1; matched_bytes_64_2; matched_bytes_64_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_64_0();
      2w1: matched_bytes_64_1();
      2w2: matched_bytes_64_2();
      2w3: matched_bytes_64_3();
    }
 }
 action matched_bytes_82_0() {
    hdr.keep[4].data = 128w0x01010101010101010a02010004010401;
    hdr.keep[4].crc = 16w0xfa09;
 }
 action matched_bytes_82_1() {
    hdr.keep[4].data = 128w0x0004010401011e040000140400020003;
    hdr.keep[4].crc = 16w0x06d4;
 }
 action matched_bytes_82_2() {
    hdr.keep[4].data = 128w0x010101010101010a020100040004011e;
    hdr.keep[4].crc = 16w0xe1aa;
 }
 action matched_bytes_82_3() {
    hdr.keep[4].data = 128w0x010101010101010a020100040004011e;
    hdr.keep[4].crc = 16w0xe1aa;
 }
 table matched_bytes_82 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_82_0; matched_bytes_82_1; matched_bytes_82_2; matched_bytes_82_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_82_0();
      2w1: matched_bytes_82_1();
      2w2: matched_bytes_82_2();
      2w3: matched_bytes_82_3();
    }
 }
 action matched_bytes_100_0() {
    hdr.keep[5].data = 128w0x011e0400001404000200030006000000;
    hdr.keep[5].crc = 16w0x6aca;
 }
 action matched_bytes_100_1() {
    hdr.keep[5].data = 128w0x0006000000030004003c000700050008;
    hdr.keep[5].crc = 16w0x2e70;
 }
 action matched_bytes_100_2() {
    hdr.keep[5].data = 128w0x04000016000000000000000000000000;
    hdr.keep[5].crc = 16w0x01cd;
 }
 action matched_bytes_100_3() {
    hdr.keep[5].data = 128w0x04000015000000000000000000000000;
    hdr.keep[5].crc = 16w0x4c2c;
 }
 table matched_bytes_100 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_100_0; matched_bytes_100_1; matched_bytes_100_2; matched_bytes_100_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_100_0();
      2w1: matched_bytes_100_1();
      2w2: matched_bytes_100_2();
      2w3: matched_bytes_100_3();
    }
 }
 action matched_bytes_118_0() {
    hdr.keep[6].data = 128w0x030004003c0007000500080007000200;
    hdr.keep[6].crc = 16w0x519f;
 }
 action matched_bytes_118_1() {
    hdr.keep[6].data = 128w0x0007000200000000000000fdff000000;
    hdr.keep[6].crc = 16w0x0992;
 }
 action matched_bytes_118_2() {
    hdr.keep[6].data = 128w0x00000000000000000000000000000000;
    hdr.keep[6].crc = 16w0xffff;
 }
 action matched_bytes_118_3() {
    hdr.keep[6].data = 128w0x00000000000000000000000000000000;
    hdr.keep[6].crc = 16w0xffff;
 }
 table matched_bytes_118 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_118_0; matched_bytes_118_1; matched_bytes_118_2; matched_bytes_118_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_118_0();
      2w1: matched_bytes_118_1();
      2w2: matched_bytes_118_2();
      2w3: matched_bytes_118_3();
    }
 }
 action matched_bytes_136_0() {
    hdr.matched_bytes_136.setValid();
    hdr.matched_bytes_136.data = 144w0x000000000000fdff00000000000000009278;
 }
 action matched_bytes_136_1() {
    hdr.matched_bytes_136.setValid();
    hdr.matched_bytes_136.data = 144w0x00000000001e04010004010400000000fe14;
 }
 action matched_bytes_136_2() {
    hdr.matched_bytes_136.setValid();
    hdr.matched_bytes_136.data = 144w0x00000000000000000000000000000a008e8b;
 }
 action matched_bytes_136_3() {
    hdr.matched_bytes_136.setValid();
    hdr.matched_bytes_136.data = 144w0x00000000000000000000000000000a008e8b;
 }
 table matched_bytes_136 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_136_0; matched_bytes_136_1; matched_bytes_136_2; matched_bytes_136_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_136_0();
      2w1: matched_bytes_136_1();
      2w2: matched_bytes_136_2();
      2w3: matched_bytes_136_3();
    }
 }
 action matched_bytes_154_0() {
    hdr.matched_bytes_154.setValid();
    hdr.matched_bytes_154.data = 104w0x1e04010004010400000000fe14;
 }
 action matched_bytes_154_2() {
    hdr.matched_bytes_154.setValid();
    hdr.matched_bytes_154.data = 104w0x3c001e0401000400043c004c86;
 }
 table matched_bytes_154 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_154_0; matched_bytes_154_2; NoAction; }
    size = 2; const default_action = NoAction();
    const entries = {
      2w0: matched_bytes_154_0();
      2w2: matched_bytes_154_2();
    }
 }
 action matched_bytes_165_1() {
    hdr.matched_bytes_165.setValid();
    hdr.matched_bytes_165.data = 56w0x0102000e0f0101;
 }
 action matched_bytes_165_3() {
    hdr.matched_bytes_165.setValid();
    hdr.matched_bytes_165.data = 56w0x1e040016163c00;
 }
 table matched_bytes_165 {
    key = { md.output_code: exact; }
    actions = { matched_bytes_165_1; matched_bytes_165_3; NoAction; }
    size = 2; const default_action = NoAction();
    const entries = {
      2w1: matched_bytes_165_1();
      2w3: matched_bytes_165_3();
    }
 }
 action matched_wire_ready(bit<2> code,bit<16> identity,bit<16> head_crc,bit<8> tp,bit<16> tail_crc,bit<16> payload_sum,bit<16> tcp_len) {
    md.output_code = code;
    md.matched_ok = 1;
    hdr.keep[0].data[127:112] = identity;
    hdr.keep[0].crc = head_crc;
    hdr.matched_tail_tp.seq = tp;
    hdr.matched_tail_crc.crc = tail_crc;
    md.payload_sum = payload_sum;
    md.matched_tcp_len = tcp_len;
 }
 table matched_wire {
    key = { md.native_profile: exact; md.choice: exact; hdr.keep[0].data[125:120]: exact; hdr.keep[0].data[115:112]: exact; hdr.keep[0].crc: exact; }
    actions = { matched_wire_ready; NoAction; }
    size = 1280; const default_action = NoAction();
    const entries = {
      (1w0,1w0,6w0,4w0,16w0x0b08): matched_wire_ready(2w0,16w0xc0c0,16w0x0b08,8w0,16w0,16w36243,16w199);
      (1w0,1w1,6w0,4w0,16w0x0b08): matched_wire_ready(2w1,16w0x40c0,16w0xc381,8w0x81,16w0xdc42,16w4747,16w206);
      (1w0,1w0,6w0,4w1,16w0x1366): matched_wire_ready(2w0,16w0xc0c1,16w0x1366,8w0,16w0,16w38386,16w199);
      (1w0,1w1,6w0,4w1,16w0x1366): matched_wire_ready(2w1,16w0x40c1,16w0xdbef,8w0x81,16w0xdc42,16w11002,16w206);
      (1w0,1w0,6w0,4w2,16w0x3bd4): matched_wire_ready(2w0,16w0xc0c2,16w0x3bd4,8w0,16w0,16w48737,16w199);
      (1w0,1w1,6w0,4w2,16w0x3bd4): matched_wire_ready(2w1,16w0x40c2,16w0xf35d,8w0x81,16w0xdc42,16w17001,16w206);
      (1w0,1w0,6w0,4w3,16w0x23ba): matched_wire_ready(2w0,16w0xc0c3,16w0x23ba,8w0,16w0,16w42568,16w199);
      (1w0,1w1,6w0,4w3,16w0x23ba): matched_wire_ready(2w1,16w0x40c3,16w0xeb33,8w0x81,16w0xdc42,16w14912,16w206);
      (1w0,1w0,6w0,4w4,16w0x12fd): matched_wire_ready(2w0,16w0xc0c4,16w0x12fd,8w0,16w0,16w38284,16w199);
      (1w0,1w1,6w0,4w4,16w0x12fd): matched_wire_ready(2w1,16w0x40c4,16w0xda74,8w0x81,16w0xdc42,16w10626,16w206);
      (1w0,1w0,6w1,4w0,16w0x8745): matched_wire_ready(2w0,16w0xc1c0,16w0x8745,8w0,16w0,16w2769,16w199);
      (1w0,1w1,6w1,4w0,16w0x8745): matched_wire_ready(2w1,16w0x41c0,16w0x4fcc,8w0x82,16w0xea78,16w44811,16w206);
      (1w0,1w0,6w1,4w1,16w0x9f2b): matched_wire_ready(2w0,16w0xc1c1,16w0x9f2b,8w0,16w0,16w8888,16w199);
      (1w0,1w1,6w1,4w1,16w0x9f2b): matched_wire_ready(2w1,16w0x41c1,16w0x57a2,8w0x82,16w0xea78,16w46818,16w206);
      (1w0,1w0,6w1,4w2,16w0xb799): matched_wire_ready(2w0,16w0xc1c2,16w0xb799,8w0,16w0,16w15143,16w199);
      (1w0,1w1,6w1,4w2,16w0xb799): matched_wire_ready(2w1,16w0x41c2,16w0x7f10,8w0x82,16w0xea78,16w56913,16w206);
      (1w0,1w0,6w1,4w3,16w0xaff7): matched_wire_ready(2w0,16w0xc1c3,16w0xaff7,8w0,16w0,16w13190,16w199);
      (1w0,1w1,6w1,4w3,16w0xaff7): matched_wire_ready(2w1,16w0x41c3,16w0x677e,8w0x82,16w0xea78,16w50880,16w206);
      (1w0,1w0,6w1,4w4,16w0x9eb0): matched_wire_ready(2w0,16w0xc1c4,16w0x9eb0,8w0,16w0,16w8768,16w199);
      (1w0,1w1,6w1,4w4,16w0x9eb0): matched_wire_ready(2w1,16w0x41c4,16w0x5639,8w0x82,16w0xea78,16w46460,16w206);
      (1w0,1w0,6w2,4w0,16w0x1393): matched_wire_ready(2w0,16w0xc2c0,16w0x1393,8w0,16w0,16w38942,16w199);
      (1w0,1w1,6w2,4w0,16w0x1393): matched_wire_ready(2w1,16w0x42c0,16w0xdb1a,8w0x83,16w0xf86e,16w19024,16w206);
      (1w0,1w0,6w2,4w1,16w0x0bfd): matched_wire_ready(2w0,16w0xc2c1,16w0x0bfd,8w0,16w0,16w37001,16w199);
      (1w0,1w1,6w2,4w1,16w0x0bfd): matched_wire_ready(2w1,16w0x42c1,16w0xc374,8w0x83,16w0xf86e,16w12971,16w206);
      (1w0,1w0,6w2,4w2,16w0x234f): matched_wire_ready(2w0,16w0xc2c2,16w0x234f,8w0,16w0,16w42972,16w199);
      (1w0,1w1,6w2,4w2,16w0x234f): matched_wire_ready(2w1,16w0x42c2,16w0xebc6,8w0x83,16w0xf86e,16w23294,16w206);
      (1w0,1w0,6w2,4w3,16w0x3b21): matched_wire_ready(2w0,16w0xc2c3,16w0x3b21,8w0,16w0,16w49071,16w199);
      (1w0,1w1,6w2,4w3,16w0x3b21): matched_wire_ready(2w1,16w0x42c3,16w0xf3a8,8w0x83,16w0xf86e,16w25313,16w206);
      (1w0,1w0,6w2,4w4,16w0x0a66): matched_wire_ready(2w0,16w0xc2c4,16w0x0a66,8w0,16w0,16w36597,16w199);
      (1w0,1w1,6w2,4w4,16w0x0a66): matched_wire_ready(2w1,16w0x42c4,16w0xc2ef,8w0x83,16w0xf86e,16w12841,16w206);
      (1w0,1w0,6w3,4w0,16w0x9fde): matched_wire_ready(2w0,16w0xc3c0,16w0x9fde,8w0,16w0,16w9578,16w199);
      (1w0,1w1,6w3,4w0,16w0x9fde): matched_wire_ready(2w1,16w0x43c0,16w0x5757,8w0x84,16w0x860c,16w22058,16w206);
      (1w0,1w0,6w3,4w1,16w0x87b0): matched_wire_ready(2w0,16w0xc3c1,16w0x87b0,8w0,16w0,16w3389,16w199);
      (1w0,1w1,6w3,4w1,16w0x87b0): matched_wire_ready(2w1,16w0x43c1,16w0x4f39,8w0x84,16w0x860c,16w19981,16w206);
      (1w0,1w0,6w3,4w2,16w0xaf02): matched_wire_ready(2w0,16w0xc3c2,16w0xaf02,8w0,16w0,16w13456,16w199);
      (1w0,1w1,6w3,4w2,16w0xaf02): matched_wire_ready(2w1,16w0x43c2,16w0x678b,8w0x84,16w0x860c,16w26208,16w206);
      (1w0,1w0,6w3,4w3,16w0xb76c): matched_wire_ready(2w0,16w0xc3c3,16w0xb76c,8w0,16w0,16w15611,16w199);
      (1w0,1w1,6w3,4w3,16w0xb76c): matched_wire_ready(2w1,16w0x43c3,16w0x7fe5,8w0x84,16w0x860c,16w32443,16w206);
      (1w0,1w0,6w3,4w4,16w0x862b): matched_wire_ready(2w0,16w0xc3c4,16w0x862b,8w0,16w0,16w3003,16w199);
      (1w0,1w1,6w3,4w4,16w0x862b): matched_wire_ready(2w1,16w0x43c4,16w0x4ea2,8w0x84,16w0x860c,16w19833,16w206);
      (1w0,1w0,6w4,4w0,16w0x4273): matched_wire_ready(2w0,16w0xc4c0,16w0x4273,8w0,16w0,16w51454,16w199);
      (1w0,1w1,6w4,4w0,16w0x4273): matched_wire_ready(2w1,16w0x44c0,16w0x8afa,8w0x85,16w0x941a,16w39387,16w206);
      (1w0,1w0,6w4,4w1,16w0x5a1d): matched_wire_ready(2w0,16w0xc4c1,16w0x5a1d,8w0,16w0,16w57513,16w199);
      (1w0,1w1,6w4,4w1,16w0x5a1d): matched_wire_ready(2w1,16w0x44c1,16w0x9294,8w0x85,16w0x941a,16w41334,16w206);
      (1w0,1w0,6w4,4w2,16w0x72af): matched_wire_ready(2w0,16w0xc4c2,16w0x72af,8w0,16w0,16w63804,16w199);
      (1w0,1w1,6w4,4w2,16w0x72af): matched_wire_ready(2w1,16w0x44c2,16w0xba26,8w0x85,16w0x941a,16w51465,16w206);
      (1w0,1w0,6w4,4w3,16w0x6ac1): matched_wire_ready(2w0,16w0xc4c3,16w0x6ac1,8w0,16w0,16w61775,16w199);
      (1w0,1w1,6w4,4w3,16w0x6ac1): matched_wire_ready(2w1,16w0x44c3,16w0xa248,8w0x85,16w0x941a,16w45356,16w206);
      (1w0,1w0,6w4,4w4,16w0x5b86): matched_wire_ready(2w0,16w0xc4c4,16w0x5b86,8w0,16w0,16w57877,16w199);
      (1w0,1w1,6w4,4w4,16w0x5b86): matched_wire_ready(2w1,16w0x44c4,16w0x930f,8w0x85,16w0x941a,16w41460,16w206);
      (1w0,1w0,6w5,4w0,16w0xce3e): matched_wire_ready(2w0,16w0xc5c0,16w0xce3e,8w0,16w0,16w21962,16w199);
      (1w0,1w1,6w5,4w0,16w0xce3e): matched_wire_ready(2w1,16w0x45c0,16w0x06b7,8w0x86,16w0xa220,16w9630,16w206);
      (1w0,1w0,6w5,4w1,16w0xd650): matched_wire_ready(2w0,16w0xc5c1,16w0xd650,8w0,16w0,16w24029,16w199);
      (1w0,1w1,6w5,4w1,16w0xd650): matched_wire_ready(2w1,16w0x45c1,16w0x1ed9,8w0x86,16w0xa220,16w15809,16w206);
      (1w0,1w0,6w5,4w2,16w0xfee2): matched_wire_ready(2w0,16w0xc5c2,16w0xfee2,8w0,16w0,16w34416,16w199);
      (1w0,1w1,6w5,4w2,16w0xfee2): matched_wire_ready(2w1,16w0x45c2,16w0x366b,8w0x86,16w0xa220,16w21844,16w206);
      (1w0,1w0,6w5,4w3,16w0xe68c): matched_wire_ready(2w0,16w0xc5c3,16w0xe68c,8w0,16w0,16w28187,16w199);
      (1w0,1w1,6w5,4w3,16w0xe68c): matched_wire_ready(2w1,16w0x45c3,16w0x2e05,8w0x86,16w0xa220,16w19695,16w206);
      (1w0,1w0,6w5,4w4,16w0xd7cb): matched_wire_ready(2w0,16w0xc5c4,16w0xd7cb,8w0,16w0,16w24411,16w199);
      (1w0,1w1,6w5,4w4,16w0xd7cb): matched_wire_ready(2w1,16w0x45c4,16w0x1f42,8w0x86,16w0xa220,16w15917,16w206);
      (1w0,1w0,6w6,4w0,16w0x5ae8): matched_wire_ready(2w0,16w0xc6c0,16w0x5ae8,8w0,16w0,16w58227,16w199);
      (1w0,1w1,6w6,4w0,16w0x5ae8): matched_wire_ready(2w1,16w0x46c0,16w0x9261,8w0x87,16w0xb036,16w49502,16w206);
      (1w0,1w0,6w6,4w1,16w0x4286): matched_wire_ready(2w0,16w0xc6c1,16w0x4286,8w0,16w0,16w51986,16w199);
      (1w0,1w1,6w6,4w1,16w0x4286): matched_wire_ready(2w1,16w0x46c1,16w0x8a0f,8w0x87,16w0xb036,16w47373,16w206);
      (1w0,1w0,6w6,4w2,16w0x6a34): matched_wire_ready(2w0,16w0xc6c2,16w0x6a34,8w0,16w0,16w62145,16w199);
      (1w0,1w1,6w6,4w2,16w0x6a34): matched_wire_ready(2w1,16w0x46c2,16w0xa2bd,8w0x87,16w0xb036,16w53692,16w206);
      (1w0,1w0,6w6,4w3,16w0x725a): matched_wire_ready(2w0,16w0xc6c3,16w0x725a,8w0,16w0,16w64232,16w199);
      (1w0,1w1,6w6,4w3,16w0x725a): matched_wire_ready(2w1,16w0x46c3,16w0xbad3,8w0x87,16w0xb036,16w59859,16w206);
      (1w0,1w0,6w6,4w4,16w0x431d): matched_wire_ready(2w0,16w0xc6c4,16w0x431d,8w0,16w0,16w52140,16w199);
      (1w0,1w1,6w6,4w4,16w0x431d): matched_wire_ready(2w1,16w0x46c4,16w0x8b94,8w0x87,16w0xb036,16w47765,16w206);
      (1w0,1w0,6w7,4w0,16w0xd6a5): matched_wire_ready(2w0,16w0xc7c0,16w0xd6a5,8w0,16w0,16w24625,16w199);
      (1w0,1w1,6w7,4w0,16w0xd6a5): matched_wire_ready(2w1,16w0x47c0,16w0x1e2c,8w0x88,16w0x5ee4,16w64982,16w206);
      (1w0,1w0,6w7,4w1,16w0xcecb): matched_wire_ready(2w0,16w0xc7c1,16w0xcecb,8w0,16w0,16w22616,16w199);
      (1w0,1w1,6w7,4w1,16w0xcecb): matched_wire_ready(2w1,16w0x47c1,16w0x0642,8w0x88,16w0x5ee4,16w58861,16w206);
      (1w0,1w0,6w7,4w2,16w0xe679): matched_wire_ready(2w0,16w0xc7c2,16w0xe679,8w0,16w0,16w28679,16w199);
      (1w0,1w1,6w7,4w2,16w0xe679): matched_wire_ready(2w1,16w0x47c2,16w0x2ef0,8w0x88,16w0x5ee4,16w3741,16w206);
      (1w0,1w0,6w7,4w3,16w0xfe17): matched_wire_ready(2w0,16w0xc7c3,16w0xfe17,8w0,16w0,16w34726,16w199);
      (1w0,1w1,6w7,4w3,16w0xfe17): matched_wire_ready(2w1,16w0x47c3,16w0x369e,8w0x88,16w0x5ee4,16w5708,16w206);
      (1w0,1w0,6w7,4w4,16w0xcf50): matched_wire_ready(2w0,16w0xc7c4,16w0xcf50,8w0,16w0,16w22752,16w199);
      (1w0,1w1,6w7,4w4,16w0xcf50): matched_wire_ready(2w1,16w0x47c4,16w0x07d9,8w0x88,16w0x5ee4,16w59271,16w206);
      (1w0,1w0,6w8,4w0,16w0x99fe): matched_wire_ready(2w0,16w0xc8c0,16w0x99fe,8w0,16w0,16w9354,16w199);
      (1w0,1w1,6w8,4w0,16w0x99fe): matched_wire_ready(2w1,16w0x48c0,16w0x5177,8w0x89,16w0x4cf2,16w8496,16w206);
      (1w0,1w0,6w8,4w1,16w0x8190): matched_wire_ready(2w0,16w0xc8c1,16w0x8190,8w0,16w0,16w3101,16w199);
      (1w0,1w1,6w8,4w1,16w0x8190): matched_wire_ready(2w1,16w0x48c1,16w0x4919,8w0x89,16w0x4cf2,16w6355,16w206);
      (1w0,1w0,6w8,4w2,16w0xa922): matched_wire_ready(2w0,16w0xc8c2,16w0xa922,8w0,16w0,16w13232,16w199);
      (1w0,1w1,6w8,4w2,16w0xa922): matched_wire_ready(2w1,16w0x48c2,16w0x61ab,8w0x89,16w0x4cf2,16w12646,16w206);
      (1w0,1w0,6w8,4w3,16w0xb14c): matched_wire_ready(2w0,16w0xc8c3,16w0xb14c,8w0,16w0,16w15323,16w199);
      (1w0,1w1,6w8,4w3,16w0xb14c): matched_wire_ready(2w1,16w0x48c3,16w0x79c5,8w0x89,16w0x4cf2,16w18817,16w206);
      (1w0,1w0,6w8,4w4,16w0x800b): matched_wire_ready(2w0,16w0xc8c4,16w0x800b,8w0,16w0,16w2715,16w199);
      (1w0,1w1,6w8,4w4,16w0x800b): matched_wire_ready(2w1,16w0x48c4,16w0x4882,8w0x89,16w0x4cf2,16w6207,16w206);
      (1w0,1w0,6w9,4w0,16w0x15b3): matched_wire_ready(2w0,16w0xc9c0,16w0x15b3,8w0,16w0,16w41278,16w199);
      (1w0,1w1,6w9,4w0,16w0x15b3): matched_wire_ready(2w1,16w0x49c0,16w0xdd3a,8w0x8a,16w0x7ac8,16w56521,16w206);
      (1w0,1w0,6w9,4w1,16w0x0ddd): matched_wire_ready(2w0,16w0xc9c1,16w0x0ddd,8w0,16w0,16w39273,16w199);
      (1w0,1w1,6w9,4w1,16w0x0ddd): matched_wire_ready(2w1,16w0x49c1,16w0xc554,8w0x8a,16w0x7ac8,16w50404,16w206);
      (1w0,1w0,6w9,4w2,16w0x256f): matched_wire_ready(2w0,16w0xc9c2,16w0x256f,8w0,16w0,16w45308,16w199);
      (1w0,1w1,6w9,4w2,16w0x256f): matched_wire_ready(2w1,16w0x49c2,16w0xede6,8w0x8a,16w0x7ac8,16w60791,16w206);
      (1w0,1w0,6w9,4w3,16w0x3d01): matched_wire_ready(2w0,16w0xc9c3,16w0x3d01,8w0,16w0,16w51343,16w199);
      (1w0,1w1,6w9,4w3,16w0x3d01): matched_wire_ready(2w1,16w0x49c3,16w0xf588,8w0x8a,16w0x7ac8,16w62746,16w206);
      (1w0,1w0,6w9,4w4,16w0x0c46): matched_wire_ready(2w0,16w0xc9c4,16w0x0c46,8w0,16w0,16w38869,16w199);
      (1w0,1w1,6w9,4w4,16w0x0c46): matched_wire_ready(2w1,16w0x49c4,16w0xc4cf,8w0x8a,16w0x7ac8,16w50274,16w206);
      (1w0,1w0,6w10,4w0,16w0x8165): matched_wire_ready(2w0,16w0xcac0,16w0x8165,8w0,16w0,16w3569,16w199);
      (1w0,1w1,6w10,4w0,16w0x8165): matched_wire_ready(2w1,16w0x4ac0,16w0x49ec,8w0x8b,16w0x68de,16w14737,16w206);
      (1w0,1w0,6w10,4w1,16w0x990b): matched_wire_ready(2w0,16w0xcac1,16w0x990b,8w0,16w0,16w9624,16w199);
      (1w0,1w1,6w10,4w1,16w0x990b): matched_wire_ready(2w1,16w0x4ac1,16w0x5182,8w0x8b,16w0x68de,16w16680,16w206);
      (1w0,1w0,6w10,4w2,16w0xb1b9): matched_wire_ready(2w0,16w0xcac2,16w0xb1b9,8w0,16w0,16w15943,16w199);
      (1w0,1w1,6w10,4w2,16w0xb1b9): matched_wire_ready(2w1,16w0x4ac2,16w0x7930,8w0x8b,16w0x68de,16w26839,16w206);
      (1w0,1w0,6w10,4w3,16w0xa9d7): matched_wire_ready(2w0,16w0xcac3,16w0xa9d7,8w0,16w0,16w13926,16w199);
      (1w0,1w1,6w10,4w3,16w0xa9d7): matched_wire_ready(2w1,16w0x4ac3,16w0x615e,8w0x8b,16w0x68de,16w20742,16w206);
      (1w0,1w0,6w10,4w4,16w0x9890): matched_wire_ready(2w0,16w0xcac4,16w0x9890,8w0,16w0,16w9504,16w199);
      (1w0,1w1,6w10,4w4,16w0x9890): matched_wire_ready(2w1,16w0x4ac4,16w0x5019,8w0x8b,16w0x68de,16w16322,16w206);
      (1w0,1w0,6w11,4w0,16w0x0d28): matched_wire_ready(2w0,16w0xcbc0,16w0x0d28,8w0,16w0,16w39603,16w199);
      (1w0,1w1,6w11,4w0,16w0x0d28): matched_wire_ready(2w1,16w0x4bc0,16w0xc5a1,8w0x8c,16w0x16bc,16w25892,16w206);
      (1w0,1w0,6w11,4w1,16w0x1546): matched_wire_ready(2w0,16w0xcbc1,16w0x1546,8w0,16w0,16w41682,16w199);
      (1w0,1w1,6w11,4w1,16w0x1546): matched_wire_ready(2w1,16w0x4bc1,16w0xddcf,8w0x8c,16w0x16bc,16w32083,16w206);
      (1w0,1w0,6w11,4w2,16w0x3df4): matched_wire_ready(2w0,16w0xcbc2,16w0x3df4,8w0,16w0,16w52097,16w199);
      (1w0,1w1,6w11,4w2,16w0x3df4): matched_wire_ready(2w1,16w0x4bc2,16w0xf57d,8w0x8c,16w0x16bc,16w38146,16w206);
      (1w0,1w0,6w11,4w3,16w0x259a): matched_wire_ready(2w0,16w0xcbc3,16w0x259a,8w0,16w0,16w45864,16w199);
      (1w0,1w1,6w11,4w3,16w0x259a): matched_wire_ready(2w1,16w0x4bc3,16w0xed13,8w0x8c,16w0x16bc,16w35993,16w206);
      (1w0,1w0,6w11,4w4,16w0x14dd): matched_wire_ready(2w0,16w0xcbc4,16w0x14dd,8w0,16w0,16w41580,16w199);
      (1w0,1w1,6w11,4w4,16w0x14dd): matched_wire_ready(2w1,16w0x4bc4,16w0xdc54,8w0x8c,16w0x16bc,16w31707,16w206);
      (1w0,1w0,6w12,4w0,16w0xd085): matched_wire_ready(2w0,16w0xccc0,16w0xd085,8w0,16w0,16w24337,16w199);
      (1w0,1w1,6w12,4w0,16w0xd085): matched_wire_ready(2w1,16w0x4cc0,16w0x180c,8w0x8d,16w0x04aa,16w42876,16w206);
      (1w0,1w0,6w12,4w1,16w0xc8eb): matched_wire_ready(2w0,16w0xccc1,16w0xc8eb,8w0,16w0,16w22392,16w199);
      (1w0,1w1,6w12,4w1,16w0xc8eb): matched_wire_ready(2w1,16w0x4cc1,16w0x0062,8w0x8d,16w0x04aa,16w36819,16w206);
      (1w0,1w0,6w12,4w2,16w0xe059): matched_wire_ready(2w0,16w0xccc2,16w0xe059,8w0,16w0,16w28391,16w199);
      (1w0,1w1,6w12,4w2,16w0xe059): matched_wire_ready(2w1,16w0x4cc2,16w0x28d0,8w0x8d,16w0x04aa,16w47170,16w206);
      (1w0,1w0,6w12,4w3,16w0xf837): matched_wire_ready(2w0,16w0xccc3,16w0xf837,8w0,16w0,16w34502,16w199);
      (1w0,1w1,6w12,4w3,16w0xf837): matched_wire_ready(2w1,16w0x4cc3,16w0x30be,8w0x8d,16w0x04aa,16w49201,16w206);
      (1w0,1w0,6w12,4w4,16w0xc970): matched_wire_ready(2w0,16w0xccc4,16w0xc970,8w0,16w0,16w22528,16w199);
      (1w0,1w1,6w12,4w4,16w0xc970): matched_wire_ready(2w1,16w0x4cc4,16w0x01f9,8w0x8d,16w0x04aa,16w37229,16w206);
      (1w0,1w0,6w13,4w0,16w0x5cc8): matched_wire_ready(2w0,16w0xcdc0,16w0x5cc8,8w0,16w0,16w60499,16w199);
      (1w0,1w1,6w13,4w0,16w0x5cc8): matched_wire_ready(2w1,16w0x4dc0,16w0x9441,8w0x8e,16w0x3290,16w21400,16w206);
      (1w0,1w0,6w13,4w1,16w0x44a6): matched_wire_ready(2w0,16w0xcdc1,16w0x44a6,8w0,16w0,16w54322,16w199);
      (1w0,1w1,6w13,4w1,16w0x44a6): matched_wire_ready(2w1,16w0x4dc1,16w0x8c2f,8w0x8e,16w0x3290,16w19335,16w206);
      (1w0,1w0,6w13,4w2,16w0x6c14): matched_wire_ready(2w0,16w0xcdc2,16w0x6c14,8w0,16w0,16w64417,16w199);
      (1w0,1w1,6w13,4w2,16w0x6c14): matched_wire_ready(2w1,16w0x4dc2,16w0xa49d,8w0x8e,16w0x3290,16w25590,16w206);
      (1w0,1w0,6w13,4w3,16w0x747a): matched_wire_ready(2w0,16w0xcdc3,16w0x747a,8w0,16w0,16w1033,16w199);
      (1w0,1w1,6w13,4w3,16w0x747a): matched_wire_ready(2w1,16w0x4dc3,16w0xbcf3,8w0x8e,16w0x3290,16w31821,16w206);
      (1w0,1w0,6w13,4w4,16w0x453d): matched_wire_ready(2w0,16w0xcdc4,16w0x453d,8w0,16w0,16w54476,16w199);
      (1w0,1w1,6w13,4w4,16w0x453d): matched_wire_ready(2w1,16w0x4dc4,16w0x8db4,8w0x8e,16w0x3290,16w19727,16w206);
      (1w0,1w0,6w14,4w0,16w0xc81e): matched_wire_ready(2w0,16w0xcec0,16w0xc81e,8w0,16w0,16w22698,16w199);
      (1w0,1w1,6w14,4w0,16w0xc81e): matched_wire_ready(2w1,16w0x4ec0,16w0x0097,8w0x8f,16w0x2086,16w45027,16w206);
      (1w0,1w0,6w14,4w1,16w0xd070): matched_wire_ready(2w0,16w0xcec1,16w0xd070,8w0,16w0,16w24829,16w199);
      (1w0,1w1,6w14,4w1,16w0xd070): matched_wire_ready(2w1,16w0x4ec1,16w0x18f9,8w0x8f,16w0x2086,16w51270,16w206);
      (1w0,1w0,6w14,4w2,16w0xf8c2): matched_wire_ready(2w0,16w0xcec2,16w0xf8c2,8w0,16w0,16w35152,16w199);
      (1w0,1w1,6w14,4w2,16w0xf8c2): matched_wire_ready(2w1,16w0x4ec2,16w0x304b,8w0x8f,16w0x2086,16w57241,16w206);
      (1w0,1w0,6w14,4w3,16w0xe0ac): matched_wire_ready(2w0,16w0xcec3,16w0xe0ac,8w0,16w0,16w28987,16w199);
      (1w0,1w1,6w14,4w3,16w0xe0ac): matched_wire_ready(2w1,16w0x4ec3,16w0x2825,8w0x8f,16w0x2086,16w55156,16w206);
      (1w0,1w0,6w14,4w4,16w0xd1eb): matched_wire_ready(2w0,16w0xcec4,16w0xd1eb,8w0,16w0,16w25211,16w199);
      (1w0,1w1,6w14,4w4,16w0xd1eb): matched_wire_ready(2w1,16w0x4ec4,16w0x1962,8w0x8f,16w0x2086,16w51378,16w206);
      (1w0,1w0,6w15,4w0,16w0x4453): matched_wire_ready(2w0,16w0xcfc0,16w0x4453,8w0,16w0,16w54750,16w199);
      (1w0,1w1,6w15,4w0,16w0x4453): matched_wire_ready(2w1,16w0x4fc0,16w0x8cda,8w0x90,16w0x9778,16w46361,16w206);
      (1w0,1w0,6w15,4w1,16w0x5c3d): matched_wire_ready(2w0,16w0xcfc1,16w0x5c3d,8w0,16w0,16w60873,16w199);
      (1w0,1w1,6w15,4w1,16w0x5c3d): matched_wire_ready(2w1,16w0x4fc1,16w0x94b4,8w0x90,16w0x9778,16w48372,16w206);
      (1w0,1w0,6w15,4w2,16w0x748f): matched_wire_ready(2w0,16w0xcfc2,16w0x748f,8w0,16w0,16w1565,16w199);
      (1w0,1w1,6w15,4w2,16w0x748f): matched_wire_ready(2w1,16w0x4fc2,16w0xbc06,8w0x90,16w0x9778,16w58439,16w206);
      (1w0,1w0,6w15,4w3,16w0x6ce1): matched_wire_ready(2w0,16w0xcfc3,16w0x6ce1,8w0,16w0,16w65135,16w199);
      (1w0,1w1,6w15,4w3,16w0x6ce1): matched_wire_ready(2w1,16w0x4fc3,16w0xa468,8w0x90,16w0x9778,16w52394,16w206);
      (1w0,1w0,6w15,4w4,16w0x5da6): matched_wire_ready(2w0,16w0xcfc4,16w0x5da6,8w0,16w0,16w61237,16w199);
      (1w0,1w1,6w15,4w4,16w0x5da6): matched_wire_ready(2w1,16w0x4fc4,16w0x952f,8w0x90,16w0x9778,16w48498,16w206);
      (1w0,1w0,6w16,4w0,16w0x56a8): matched_wire_ready(2w0,16w0xd0c0,16w0x56a8,8w0,16w0,16w59699,16w199);
      (1w0,1w1,6w16,4w0,16w0x56a8): matched_wire_ready(2w1,16w0x50c0,16w0x9e21,8w0x91,16w0x856e,16w46678,16w206);
      (1w0,1w0,6w16,4w1,16w0x4ec6): matched_wire_ready(2w0,16w0xd0c1,16w0x4ec6,8w0,16w0,16w57682,16w199);
      (1w0,1w1,6w16,4w1,16w0x4ec6): matched_wire_ready(2w1,16w0x50c1,16w0x864f,8w0x91,16w0x856e,16w40581,16w206);
      (1w0,1w0,6w16,4w2,16w0x6674): matched_wire_ready(2w0,16w0xd0c2,16w0x6674,8w0,16w0,16w63745,16w199);
      (1w0,1w1,6w16,4w2,16w0x6674): matched_wire_ready(2w1,16w0x50c2,16w0xaefd,8w0x91,16w0x856e,16w50996,16w206);
      (1w0,1w0,6w16,4w3,16w0x7e1a): matched_wire_ready(2w0,16w0xd0c3,16w0x7e1a,8w0,16w0,16w4265,16w199);
      (1w0,1w1,6w16,4w3,16w0x7e1a): matched_wire_ready(2w1,16w0x50c3,16w0xb693,8w0x91,16w0x856e,16w52939,16w206);
      (1w0,1w0,6w16,4w4,16w0x4f5d): matched_wire_ready(2w0,16w0xd0c4,16w0x4f5d,8w0,16w0,16w57836,16w199);
      (1w0,1w1,6w16,4w4,16w0x4f5d): matched_wire_ready(2w1,16w0x50c4,16w0x87d4,8w0x91,16w0x856e,16w40973,16w206);
      (1w0,1w0,6w17,4w0,16w0xdae5): matched_wire_ready(2w0,16w0xd1c0,16w0xdae5,8w0,16w0,16w28273,16w199);
      (1w0,1w1,6w17,4w0,16w0xdae5): matched_wire_ready(2w1,16w0x51c0,16w0x126c,8w0x92,16w0xb354,16w23175,16w206);
      (1w0,1w0,6w17,4w1,16w0xc28b): matched_wire_ready(2w0,16w0xd1c1,16w0xc28b,8w0,16w0,16w22040,16w199);
      (1w0,1w1,6w17,4w1,16w0xc28b): matched_wire_ready(2w1,16w0x51c1,16w0x0a02,8w0x92,16w0xb354,16w21022,16w206);
      (1w0,1w0,6w17,4w2,16w0xea39): matched_wire_ready(2w0,16w0xd1c2,16w0xea39,8w0,16w0,16w32199,16w199);
      (1w0,1w1,6w17,4w2,16w0xea39): matched_wire_ready(2w1,16w0x51c2,16w0x22b0,8w0x92,16w0xb354,16w27341,16w206);
      (1w0,1w0,6w17,4w3,16w0xf257): matched_wire_ready(2w0,16w0xd1c3,16w0xf257,8w0,16w0,16w34278,16w199);
      (1w0,1w1,6w17,4w3,16w0xf257): matched_wire_ready(2w1,16w0x51c3,16w0x3ade,8w0x92,16w0xb354,16w33532,16w206);
      (1w0,1w0,6w17,4w4,16w0xc310): matched_wire_ready(2w0,16w0xd1c4,16w0xc310,8w0,16w0,16w22176,16w199);
      (1w0,1w1,6w17,4w4,16w0xc310): matched_wire_ready(2w1,16w0x51c4,16w0x0b99,8w0x92,16w0xb354,16w21432,16w206);
      (1w0,1w0,6w18,4w0,16w0x4e33): matched_wire_ready(2w0,16w0xd2c0,16w0x4e33,8w0,16w0,16w58046,16w199);
      (1w0,1w1,6w18,4w0,16w0x4e33): matched_wire_ready(2w1,16w0x52c0,16w0x86ba,8w0x93,16w0xa142,16w48835,16w206);
      (1w0,1w0,6w18,4w1,16w0x565d): matched_wire_ready(2w0,16w0xd2c1,16w0x565d,8w0,16w0,16w60137,16w199);
      (1w0,1w1,6w18,4w1,16w0x565d): matched_wire_ready(2w1,16w0x52c1,16w0x9ed4,8w0x93,16w0xa142,16w55006,16w206);
      (1w0,1w0,6w18,4w2,16w0x7eef): matched_wire_ready(2w0,16w0xd2c2,16w0x7eef,8w0,16w0,16w4989,16w199);
      (1w0,1w1,6w18,4w2,16w0x7eef): matched_wire_ready(2w1,16w0x52c2,16w0xb666,8w0x93,16w0xa142,16w61041,16w206);
      (1w0,1w0,6w18,4w3,16w0x6681): matched_wire_ready(2w0,16w0xd2c3,16w0x6681,8w0,16w0,16w64271,16w199);
      (1w0,1w1,6w18,4w3,16w0x6681): matched_wire_ready(2w1,16w0x52c3,16w0xae08,8w0x93,16w0xa142,16w58900,16w206);
      (1w0,1w0,6w18,4w4,16w0x57c6): matched_wire_ready(2w0,16w0xd2c4,16w0x57c6,8w0,16w0,16w60501,16w199);
      (1w0,1w1,6w18,4w4,16w0x57c6): matched_wire_ready(2w1,16w0x52c4,16w0x9f4f,8w0x93,16w0xa142,16w55132,16w206);
      (1w0,1w0,6w19,4w0,16w0xc27e): matched_wire_ready(2w0,16w0xd3c0,16w0xc27e,8w0,16w0,16w22538,16w199);
      (1w0,1w1,6w19,4w0,16w0xc27e): matched_wire_ready(2w1,16w0x53c0,16w0x0af7,8w0x94,16w0xdf20,16w33502,16w206);
      (1w0,1w0,6w19,4w1,16w0xda10): matched_wire_ready(2w0,16w0xd3c1,16w0xda10,8w0,16w0,16w28573,16w199);
      (1w0,1w1,6w19,4w1,16w0xda10): matched_wire_ready(2w1,16w0x53c1,16w0x1299,8w0x94,16w0xdf20,16w35457,16w206);
      (1w0,1w0,6w19,4w2,16w0xf2a2): matched_wire_ready(2w0,16w0xd3c2,16w0xf2a2,8w0,16w0,16w34864,16w199);
      (1w0,1w1,6w19,4w2,16w0xf2a2): matched_wire_ready(2w1,16w0x53c2,16w0x3a2b,8w0x94,16w0xdf20,16w45588,16w206);
      (1w0,1w0,6w19,4w3,16w0xeacc): matched_wire_ready(2w0,16w0xd3c3,16w0xeacc,8w0,16w0,16w32859,16w199);
      (1w0,1w1,6w19,4w3,16w0xeacc): matched_wire_ready(2w1,16w0x53c3,16w0x2245,8w0x94,16w0xdf20,16w39471,16w206);
      (1w0,1w0,6w19,4w4,16w0xdb8b): matched_wire_ready(2w0,16w0xd3c4,16w0xdb8b,8w0,16w0,16w28955,16w199);
      (1w0,1w1,6w19,4w4,16w0xdb8b): matched_wire_ready(2w1,16w0x53c4,16w0x1302,8w0x94,16w0xdf20,16w35565,16w206);
      (1w0,1w0,6w20,4w0,16w0x1fd3): matched_wire_ready(2w0,16w0xd4c0,16w0x1fd3,8w0,16w0,16w46686,16w199);
      (1w0,1w1,6w20,4w0,16w0x1fd3): matched_wire_ready(2w1,16w0x54c0,16w0xd75a,8w0x95,16w0xcd36,16w16216,16w206);
      (1w0,1w0,6w20,4w1,16w0x07bd): matched_wire_ready(2w0,16w0xd4c1,16w0x07bd,8w0,16w0,16w40521,16w199);
      (1w0,1w1,6w20,4w1,16w0x07bd): matched_wire_ready(2w1,16w0x54c1,16w0xcf34,8w0x95,16w0xcd36,16w14131,16w206);
      (1w0,1w0,6w20,4w2,16w0x2f0f): matched_wire_ready(2w0,16w0xd4c2,16w0x2f0f,8w0,16w0,16w50588,16w199);
      (1w0,1w1,6w20,4w2,16w0x2f0f): matched_wire_ready(2w1,16w0x54c2,16w0xe786,8w0x95,16w0xcd36,16w20358,16w206);
      (1w0,1w0,6w20,4w3,16w0x3761): matched_wire_ready(2w0,16w0xd4c3,16w0x3761,8w0,16w0,16w52719,16w199);
      (1w0,1w1,6w20,4w3,16w0x3761): matched_wire_ready(2w1,16w0x54c3,16w0xffe8,8w0x95,16w0xcd36,16w26601,16w206);
      (1w0,1w0,6w20,4w4,16w0x0626): matched_wire_ready(2w0,16w0xd4c4,16w0x0626,8w0,16w0,16w40117,16w199);
      (1w0,1w1,6w20,4w4,16w0x0626): matched_wire_ready(2w1,16w0x54c4,16w0xceaf,8w0x95,16w0xcd36,16w14001,16w206);
      (1w0,1w0,6w21,4w0,16w0x939e): matched_wire_ready(2w0,16w0xd5c0,16w0x939e,8w0,16w0,16w11050,16w199);
      (1w0,1w1,6w21,4w0,16w0x939e): matched_wire_ready(2w1,16w0x55c0,16w0x5b17,8w0x96,16w0xfb0c,16w62186,16w206);
      (1w0,1w0,6w21,4w1,16w0x8bf0): matched_wire_ready(2w0,16w0xd5c1,16w0x8bf0,8w0,16w0,16w9085,16w199);
      (1w0,1w1,6w21,4w1,16w0x8bf0): matched_wire_ready(2w1,16w0x55c1,16w0x4379,8w0x96,16w0xfb0c,16w56141,16w206);
      (1w0,1w0,6w21,4w2,16w0xa342): matched_wire_ready(2w0,16w0xd5c2,16w0xa342,8w0,16w0,16w15056,16w199);
      (1w0,1w1,6w21,4w2,16w0xa342): matched_wire_ready(2w1,16w0x55c2,16w0x6bcb,8w0x96,16w0xfb0c,16w929,16w206);
      (1w0,1w0,6w21,4w3,16w0xbb2c): matched_wire_ready(2w0,16w0xd5c3,16w0xbb2c,8w0,16w0,16w21179,16w199);
      (1w0,1w1,6w21,4w3,16w0xbb2c): matched_wire_ready(2w1,16w0x55c3,16w0x73a5,8w0x96,16w0xfb0c,16w2940,16w206);
      (1w0,1w0,6w21,4w4,16w0x8a6b): matched_wire_ready(2w0,16w0xd5c4,16w0x8a6b,8w0,16w0,16w8699,16w199);
      (1w0,1w1,6w21,4w4,16w0x8a6b): matched_wire_ready(2w1,16w0x55c4,16w0x42e2,8w0x96,16w0xfb0c,16w55993,16w206);
      (1w0,1w0,6w22,4w0,16w0x0748): matched_wire_ready(2w0,16w0xd6c0,16w0x0748,8w0,16w0,16w40915,16w199);
      (1w0,1w1,6w22,4w0,16w0x0748): matched_wire_ready(2w1,16w0x56c0,16w0xcfc1,8w0x97,16w0xe91a,16w22435,16w206);
      (1w0,1w0,6w22,4w1,16w0x1f26): matched_wire_ready(2w0,16w0xd6c1,16w0x1f26,8w0,16w0,16w47026,16w199);
      (1w0,1w1,6w22,4w1,16w0x1f26): matched_wire_ready(2w1,16w0x56c1,16w0xd7af,8w0x97,16w0xe91a,16w24466,16w206);
      (1w0,1w0,6w22,4w2,16w0x3794): matched_wire_ready(2w0,16w0xd6c2,16w0x3794,8w0,16w0,16w53281,16w199);
      (1w0,1w1,6w22,4w2,16w0x3794): matched_wire_ready(2w1,16w0x56c2,16w0xff1d,8w0x97,16w0xe91a,16w34561,16w206);
      (1w0,1w0,6w22,4w3,16w0x2ffa): matched_wire_ready(2w0,16w0xd6c3,16w0x2ffa,8w0,16w0,16w51336,16w199);
      (1w0,1w1,6w22,4w3,16w0x2ffa): matched_wire_ready(2w1,16w0x56c3,16w0xe773,8w0x97,16w0xe91a,16w28504,16w206);
      (1w0,1w0,6w22,4w4,16w0x1ebd): matched_wire_ready(2w0,16w0xd6c4,16w0x1ebd,8w0,16w0,16w46924,16w199);
      (1w0,1w1,6w22,4w4,16w0x1ebd): matched_wire_ready(2w1,16w0x56c4,16w0xd634,8w0x97,16w0xe91a,16w24090,16w206);
      (1w0,1w0,6w23,4w0,16w0x8b05): matched_wire_ready(2w0,16w0xd7c0,16w0x8b05,8w0,16w0,16w9361,16w199);
      (1w0,1w1,6w23,4w0,16w0x8b05): matched_wire_ready(2w1,16w0x57c0,16w0x438c,8w0x98,16w0x07c8,16w60442,16w206);
      (1w0,1w0,6w23,4w1,16w0x936b): matched_wire_ready(2w0,16w0xd7c1,16w0x936b,8w0,16w0,16w11512,16w199);
      (1w0,1w1,6w23,4w1,16w0x936b): matched_wire_ready(2w1,16w0x57c1,16w0x5be2,8w0x98,16w0x07c8,16w1138,16w206);
      (1w0,1w0,6w23,4w2,16w0xbbd9): matched_wire_ready(2w0,16w0xd7c2,16w0xbbd9,8w0,16w0,16w21863,16w199);
      (1w0,1w1,6w23,4w2,16w0xbbd9): matched_wire_ready(2w1,16w0x57c2,16w0x7350,8w0x98,16w0x07c8,16w7137,16w206);
      (1w0,1w0,6w23,4w3,16w0xa3b7): matched_wire_ready(2w0,16w0xd7c3,16w0xa3b7,8w0,16w0,16w15686,16w199);
      (1w0,1w1,6w23,4w3,16w0xa3b7): matched_wire_ready(2w1,16w0x57c3,16w0x6b3e,8w0x98,16w0x07c8,16w5072,16w206);
      (1w0,1w0,6w23,4w4,16w0x92f0): matched_wire_ready(2w0,16w0xd7c4,16w0x92f0,8w0,16w0,16w11392,16w199);
      (1w0,1w1,6w23,4w4,16w0x92f0): matched_wire_ready(2w1,16w0x57c4,16w0x5a79,8w0x98,16w0x07c8,16w780,16w206);
      (1w0,1w0,6w24,4w0,16w0xc45e): matched_wire_ready(2w0,16w0xd8c0,16w0xc45e,8w0,16w0,16w24298,16w199);
      (1w0,1w1,6w24,4w0,16w0xc45e): matched_wire_ready(2w1,16w0x58c0,16w0x0cd7,8w0x99,16w0x15de,16w50555,16w206);
      (1w0,1w0,6w24,4w1,16w0xdc30): matched_wire_ready(2w0,16w0xd8c1,16w0xdc30,8w0,16w0,16w30397,16w199);
      (1w0,1w1,6w24,4w1,16w0xdc30): matched_wire_ready(2w1,16w0x58c1,16w0x14b9,8w0x99,16w0x15de,16w52574,16w206);
      (1w0,1w0,6w24,4w2,16w0xf482): matched_wire_ready(2w0,16w0xd8c2,16w0xf482,8w0,16w0,16w36624,16w199);
      (1w0,1w1,6w24,4w2,16w0xf482): matched_wire_ready(2w1,16w0x58c2,16w0x3c0b,8w0x99,16w0x15de,16w62641,16w206);
      (1w0,1w0,6w24,4w3,16w0xecec): matched_wire_ready(2w0,16w0xd8c3,16w0xecec,8w0,16w0,16w34683,16w199);
      (1w0,1w1,6w24,4w3,16w0xecec): matched_wire_ready(2w1,16w0x58c3,16w0x2465,8w0x99,16w0x15de,16w56588,16w206);
      (1w0,1w0,6w24,4w4,16w0xddab): matched_wire_ready(2w0,16w0xd8c4,16w0xddab,8w0,16w0,16w30779,16w199);
      (1w0,1w1,6w24,4w4,16w0xddab): matched_wire_ready(2w1,16w0x58c4,16w0x1522,8w0x99,16w0x15de,16w52682,16w206);
      (1w0,1w0,6w25,4w0,16w0x4813): matched_wire_ready(2w0,16w0xd9c0,16w0x4813,8w0,16w0,16w58270,16w199);
      (1w0,1w1,6w25,4w0,16w0x4813): matched_wire_ready(2w1,16w0x59c0,16w0x809a,8w0x9a,16w0x23e4,16w18757,16w206);
      (1w0,1w0,6w25,4w1,16w0x507d): matched_wire_ready(2w0,16w0xd9c1,16w0x507d,8w0,16w0,16w60425,16w199);
      (1w0,1w1,6w25,4w1,16w0x507d): matched_wire_ready(2w1,16w0x59c1,16w0x98f4,8w0x9a,16w0x23e4,16w24992,16w206);
      (1w0,1w0,6w25,4w2,16w0x78cf): matched_wire_ready(2w0,16w0xd9c2,16w0x78cf,8w0,16w0,16w5213,16w199);
      (1w0,1w1,6w25,4w2,16w0x78cf): matched_wire_ready(2w1,16w0x59c2,16w0xb046,8w0x9a,16w0x23e4,16w30963,16w206);
      (1w0,1w0,6w25,4w3,16w0x60a1): matched_wire_ready(2w0,16w0xd9c3,16w0x60a1,8w0,16w0,16w64559,16w199);
      (1w0,1w1,6w25,4w3,16w0x60a1): matched_wire_ready(2w1,16w0x59c3,16w0xa828,8w0x9a,16w0x23e4,16w28886,16w206);
      (1w0,1w0,6w25,4w4,16w0x51e6): matched_wire_ready(2w0,16w0xd9c4,16w0x51e6,8w0,16w0,16w60789,16w199);
      (1w0,1w1,6w25,4w4,16w0x51e6): matched_wire_ready(2w1,16w0x59c4,16w0x996f,8w0x9a,16w0x23e4,16w25118,16w206);
      (1w0,1w0,6w26,4w0,16w0xdcc5): matched_wire_ready(2w0,16w0xdac0,16w0xdcc5,8w0,16w0,16w31057,16w199);
      (1w0,1w1,6w26,4w0,16w0xdcc5): matched_wire_ready(2w1,16w0x5ac0,16w0x144c,8w0x9b,16w0x31f2,16w60676,16w206);
      (1w0,1w0,6w26,4w1,16w0xc4ab): matched_wire_ready(2w0,16w0xdac1,16w0xc4ab,8w0,16w0,16w24888,16w199);
      (1w0,1w1,6w26,4w1,16w0xc4ab): matched_wire_ready(2w1,16w0x5ac1,16w0x0c22,8w0x9b,16w0x31f2,16w58587,16w206);
      (1w0,1w0,6w26,4w2,16w0xec19): matched_wire_ready(2w0,16w0xdac2,16w0xec19,8w0,16w0,16w34983,16w199);
      (1w0,1w1,6w26,4w2,16w0xec19): matched_wire_ready(2w1,16w0x5ac2,16w0x2490,8w0x9b,16w0x31f2,16w64842,16w206);
      (1w0,1w0,6w26,4w3,16w0xf477): matched_wire_ready(2w0,16w0xdac3,16w0xf477,8w0,16w0,16w37126,16w199);
      (1w0,1w1,6w26,4w3,16w0xf477): matched_wire_ready(2w1,16w0x5ac3,16w0x3cfe,8w0x9b,16w0x31f2,16w5562,16w206);
      (1w0,1w0,6w26,4w4,16w0xc530): matched_wire_ready(2w0,16w0xdac4,16w0xc530,8w0,16w0,16w25024,16w199);
      (1w0,1w1,6w26,4w4,16w0xc530): matched_wire_ready(2w1,16w0x5ac4,16w0x0db9,8w0x9b,16w0x31f2,16w58997,16w206);
      (1w0,1w0,6w27,4w0,16w0x5088): matched_wire_ready(2w0,16w0xdbc0,16w0x5088,8w0,16w0,16w60947,16w199);
      (1w0,1w1,6w27,4w0,16w0x5088): matched_wire_ready(2w1,16w0x5bc0,16w0x9801,8w0x9c,16w0x4f90,16w36952,16w206);
      (1w0,1w0,6w27,4w1,16w0x48e6): matched_wire_ready(2w0,16w0xdbc1,16w0x48e6,8w0,16w0,16w58994,16w199);
      (1w0,1w1,6w27,4w1,16w0x48e6): matched_wire_ready(2w1,16w0x5bc1,16w0x806f,8w0x9c,16w0x4f90,16w30919,16w206);
      (1w0,1w0,6w27,4w2,16w0x6054): matched_wire_ready(2w0,16w0xdbc2,16w0x6054,8w0,16w0,16w64993,16w199);
      (1w0,1w1,6w27,4w2,16w0x6054): matched_wire_ready(2w1,16w0x5bc2,16w0xa8dd,8w0x9c,16w0x4f90,16w41270,16w206);
      (1w0,1w0,6w27,4w3,16w0x783a): matched_wire_ready(2w0,16w0xdbc3,16w0x783a,8w0,16w0,16w5577,16w199);
      (1w0,1w1,6w27,4w3,16w0x783a): matched_wire_ready(2w1,16w0x5bc3,16w0xb0b3,8w0x9c,16w0x4f90,16w43277,16w206);
      (1w0,1w0,6w27,4w4,16w0x497d): matched_wire_ready(2w0,16w0xdbc4,16w0x497d,8w0,16w0,16w59148,16w199);
      (1w0,1w1,6w27,4w4,16w0x497d): matched_wire_ready(2w1,16w0x5bc4,16w0x81f4,8w0x9c,16w0x4f90,16w31311,16w206);
      (1w0,1w0,6w28,4w0,16w0x8d25): matched_wire_ready(2w0,16w0xdcc0,16w0x8d25,8w0,16w0,16w11185,16w199);
      (1w0,1w1,6w28,4w0,16w0x8d25): matched_wire_ready(2w1,16w0x5cc0,16w0x45ac,8w0x9d,16w0x5d86,16w19961,16w206);
      (1w0,1w0,6w28,4w1,16w0x954b): matched_wire_ready(2w0,16w0xdcc1,16w0x954b,8w0,16w0,16w13272,16w199);
      (1w0,1w1,6w28,4w1,16w0x954b): matched_wire_ready(2w1,16w0x5cc1,16w0x5dc2,8w0x9d,16w0x5d86,16w26128,16w206);
      (1w0,1w0,6w28,4w2,16w0xbdf9): matched_wire_ready(2w0,16w0xdcc2,16w0xbdf9,8w0,16w0,16w23687,16w199);
      (1w0,1w1,6w28,4w2,16w0xbdf9): matched_wire_ready(2w1,16w0x5cc2,16w0x7570,8w0x9d,16w0x5d86,16w32191,16w206);
      (1w0,1w0,6w28,4w3,16w0xa597): matched_wire_ready(2w0,16w0xdcc3,16w0xa597,8w0,16w0,16w17446,16w199);
      (1w0,1w1,6w28,4w3,16w0xa597): matched_wire_ready(2w1,16w0x5cc3,16w0x6d1e,8w0x9d,16w0x5d86,16w30062,16w206);
      (1w0,1w0,6w28,4w4,16w0x94d0): matched_wire_ready(2w0,16w0xdcc4,16w0x94d0,8w0,16w0,16w13152,16w199);
      (1w0,1w1,6w28,4w4,16w0x94d0): matched_wire_ready(2w1,16w0x5cc4,16w0x5c59,8w0x9d,16w0x5d86,16w25770,16w206);
      (1w0,1w0,6w29,4w0,16w0x0168): matched_wire_ready(2w0,16w0xddc0,16w0x0168,8w0,16w0,16w41203,16w199);
      (1w0,1w1,6w29,4w0,16w0x0168): matched_wire_ready(2w1,16w0x5dc0,16w0xc9e1,8w0x9e,16w0x6bbc,16w57956,16w206);
      (1w0,1w0,6w29,4w1,16w0x1906): matched_wire_ready(2w0,16w0xddc1,16w0x1906,8w0,16w0,16w47250,16w199);
      (1w0,1w1,6w29,4w1,16w0x1906): matched_wire_ready(2w1,16w0x5dc1,16w0xd18f,8w0x9e,16w0x6bbc,16w59923,16w206);
      (1w0,1w0,6w29,4w2,16w0x31b4): matched_wire_ready(2w0,16w0xddc2,16w0x31b4,8w0,16w0,16w53569,16w199);
      (1w0,1w1,6w29,4w2,16w0x31b4): matched_wire_ready(2w1,16w0x5dc2,16w0xf93d,8w0x9e,16w0x6bbc,16w4547,16w206);
      (1w0,1w0,6w29,4w3,16w0x29da): matched_wire_ready(2w0,16w0xddc3,16w0x29da,8w0,16w0,16w51560,16w199);
      (1w0,1w1,6w29,4w3,16w0x29da): matched_wire_ready(2w1,16w0x5dc3,16w0xe153,8w0x9e,16w0x6bbc,16w63961,16w206);
      (1w0,1w0,6w29,4w4,16w0x189d): matched_wire_ready(2w0,16w0xddc4,16w0x189d,8w0,16w0,16w47148,16w199);
      (1w0,1w1,6w29,4w4,16w0x189d): matched_wire_ready(2w1,16w0x5dc4,16w0xd014,8w0x9e,16w0x6bbc,16w59547,16w206);
      (1w0,1w0,6w30,4w0,16w0x95be): matched_wire_ready(2w0,16w0xdec0,16w0x95be,8w0,16w0,16w13898,16w199);
      (1w0,1w1,6w30,4w0,16w0x95be): matched_wire_ready(2w1,16w0x5ec0,16w0x5d37,8w0x9f,16w0x79aa,16w34216,16w206);
      (1w0,1w0,6w30,4w1,16w0x8dd0): matched_wire_ready(2w0,16w0xdec1,16w0x8dd0,8w0,16w0,16w11869,16w199);
      (1w0,1w1,6w30,4w1,16w0x8dd0): matched_wire_ready(2w1,16w0x5ec1,16w0x4559,8w0x9f,16w0x79aa,16w28107,16w206);
      (1w0,1w0,6w30,4w2,16w0xa562): matched_wire_ready(2w0,16w0xdec2,16w0xa562,8w0,16w0,16w17904,16w199);
      (1w0,1w1,6w30,4w2,16w0xa562): matched_wire_ready(2w1,16w0x5ec2,16w0x6deb,8w0x9f,16w0x79aa,16w38494,16w206);
      (1w0,1w0,6w30,4w3,16w0xbd0c): matched_wire_ready(2w0,16w0xdec3,16w0xbd0c,8w0,16w0,16w23963,16w199);
      (1w0,1w1,6w30,4w3,16w0xbd0c): matched_wire_ready(2w1,16w0x5ec3,16w0x7585,8w0x9f,16w0x79aa,16w40441,16w206);
      (1w0,1w0,6w30,4w4,16w0x8c4b): matched_wire_ready(2w0,16w0xdec4,16w0x8c4b,8w0,16w0,16w11483,16w199);
      (1w0,1w1,6w30,4w4,16w0x8c4b): matched_wire_ready(2w1,16w0x5ec4,16w0x44c2,8w0x9f,16w0x79aa,16w27959,16w206);
      (1w0,1w0,6w31,4w0,16w0x19f3): matched_wire_ready(2w0,16w0xdfc0,16w0x19f3,8w0,16w0,16w47998,16w199);
      (1w0,1w1,6w31,4w0,16w0x19f3): matched_wire_ready(2w1,16w0x5fc0,16w0xd17a,8w0xa0,16w0x7c0c,16w65101,16w206);
      (1w0,1w0,6w31,4w1,16w0x019d): matched_wire_ready(2w0,16w0xdfc1,16w0x019d,8w0,16w0,16w41769,16w199);
      (1w0,1w1,6w31,4w1,16w0x019d): matched_wire_ready(2w1,16w0x5fc1,16w0xc914,8w0xa0,16w0x7c0c,16w62952,16w206);
      (1w0,1w0,6w31,4w2,16w0x292f): matched_wire_ready(2w0,16w0xdfc2,16w0x292f,8w0,16w0,16w51900,16w199);
      (1w0,1w1,6w31,4w2,16w0x292f): matched_wire_ready(2w1,16w0x5fc2,16w0xe1a6,8w0xa0,16w0x7c0c,16w3708,16w206);
      (1w0,1w0,6w31,4w3,16w0x3141): matched_wire_ready(2w0,16w0xdfc3,16w0x3141,8w0,16w0,16w53967,16w199);
      (1w0,1w1,6w31,4w3,16w0x3141): matched_wire_ready(2w1,16w0x5fc3,16w0xf9c8,8w0xa0,16w0x7c0c,16w9887,16w206);
      (1w0,1w0,6w31,4w4,16w0x0006): matched_wire_ready(2w0,16w0xdfc4,16w0x0006,8w0,16w0,16w41365,16w199);
      (1w0,1w1,6w31,4w4,16w0x0006): matched_wire_ready(2w1,16w0x5fc4,16w0xc88f,8w0xa0,16w0x7c0c,16w62822,16w206);
      (1w0,1w0,6w32,4w0,16w0xc805): matched_wire_ready(2w0,16w0xe0c0,16w0xc805,8w0,16w0,16w27281,16w199);
      (1w0,1w1,6w32,4w0,16w0xc805): matched_wire_ready(2w1,16w0x60c0,16w0x008c,8w0xa1,16w0x6e1a,16w8557,16w206);
      (1w0,1w0,6w32,4w1,16w0xd06b): matched_wire_ready(2w0,16w0xe0c1,16w0xd06b,8w0,16w0,16w29432,16w199);
      (1w0,1w1,6w32,4w1,16w0xd06b): matched_wire_ready(2w1,16w0x60c1,16w0x18e2,8w0xa1,16w0x6e1a,16w14788,16w206);
      (1w0,1w0,6w32,4w2,16w0xf8d9): matched_wire_ready(2w0,16w0xe0c2,16w0xf8d9,8w0,16w0,16w39783,16w199);
      (1w0,1w1,6w32,4w2,16w0xf8d9): matched_wire_ready(2w1,16w0x60c2,16w0x3050,8w0xa1,16w0x6e1a,16w20787,16w206);
      (1w0,1w0,6w32,4w3,16w0xe0b7): matched_wire_ready(2w0,16w0xe0c3,16w0xe0b7,8w0,16w0,16w33606,16w199);
      (1w0,1w1,6w32,4w3,16w0xe0b7): matched_wire_ready(2w1,16w0x60c3,16w0x283e,8w0xa1,16w0x6e1a,16w18722,16w206);
      (1w0,1w0,6w32,4w4,16w0xd1f0): matched_wire_ready(2w0,16w0xe0c4,16w0xd1f0,8w0,16w0,16w29824,16w199);
      (1w0,1w1,6w32,4w4,16w0xd1f0): matched_wire_ready(2w1,16w0x60c4,16w0x1979,8w0xa1,16w0x6e1a,16w14942,16w206);
      (1w0,1w0,6w33,4w0,16w0x4448): matched_wire_ready(2w0,16w0xe1c0,16w0x4448,8w0,16w0,16w59347,16w199);
      (1w0,1w1,6w33,4w0,16w0x4448): matched_wire_ready(2w1,16w0x61c0,16w0x8cc1,8w0xa2,16w0x5820,16w39336,16w206);
      (1w0,1w0,6w33,4w1,16w0x5c26): matched_wire_ready(2w0,16w0xe1c1,16w0x5c26,8w0,16w0,16w65458,16w199);
      (1w0,1w1,6w33,4w1,16w0x5c26): matched_wire_ready(2w1,16w0x61c1,16w0x94af,8w0xa2,16w0x5820,16w41367,16w206);
      (1w0,1w0,6w33,4w2,16w0x7494): matched_wire_ready(2w0,16w0xe1c2,16w0x7494,8w0,16w0,16w6178,16w199);
      (1w0,1w1,6w33,4w2,16w0x7494): matched_wire_ready(2w1,16w0x61c2,16w0xbc1d,8w0xa2,16w0x5820,16w51462,16w206);
      (1w0,1w0,6w33,4w3,16w0x6cfa): matched_wire_ready(2w0,16w0xe1c3,16w0x6cfa,8w0,16w0,16w4233,16w199);
      (1w0,1w1,6w33,4w3,16w0x6cfa): matched_wire_ready(2w1,16w0x61c3,16w0xa473,8w0xa2,16w0x5820,16w45405,16w206);
      (1w0,1w0,6w33,4w4,16w0x5dbd): matched_wire_ready(2w0,16w0xe1c4,16w0x5dbd,8w0,16w0,16w333,16w199);
      (1w0,1w1,6w33,4w4,16w0x5dbd): matched_wire_ready(2w1,16w0x61c4,16w0x9534,8w0xa2,16w0x5820,16w41503,16w206);
      (1w0,1w0,6w34,4w0,16w0xd09e): matched_wire_ready(2w0,16w0xe2c0,16w0xd09e,8w0,16w0,16w29994,16w199);
      (1w0,1w1,6w34,4w0,16w0xd09e): matched_wire_ready(2w1,16w0x62c0,16w0x1817,8w0xa3,16w0x4a36,16w6420,16w206);
      (1w0,1w0,6w34,4w1,16w0xc8f0): matched_wire_ready(2w0,16w0xe2c1,16w0xc8f0,8w0,16w0,16w28029,16w199);
      (1w0,1w1,6w34,4w1,16w0xc8f0): matched_wire_ready(2w1,16w0x62c1,16w0x0079,8w0xa3,16w0x4a36,16w375,16w206);
      (1w0,1w0,6w34,4w2,16w0xe042): matched_wire_ready(2w0,16w0xe2c2,16w0xe042,8w0,16w0,16w34000,16w199);
      (1w0,1w1,6w34,4w2,16w0xe042): matched_wire_ready(2w1,16w0x62c2,16w0x28cb,8w0xa3,16w0x4a36,16w10698,16w206);
      (1w0,1w0,6w34,4w3,16w0xf82c): matched_wire_ready(2w0,16w0xe2c3,16w0xf82c,8w0,16w0,16w40123,16w199);
      (1w0,1w1,6w34,4w3,16w0xf82c): matched_wire_ready(2w1,16w0x62c3,16w0x30a5,8w0xa3,16w0x4a36,16w12709,16w206);
      (1w0,1w0,6w34,4w4,16w0xc96b): matched_wire_ready(2w0,16w0xe2c4,16w0xc96b,8w0,16w0,16w28155,16w199);
      (1w0,1w1,6w34,4w4,16w0xc96b): matched_wire_ready(2w1,16w0x62c4,16w0x01e2,8w0xa3,16w0x4a36,16w739,16w206);
      (1w0,1w0,6w35,4w0,16w0x5cd3): matched_wire_ready(2w0,16w0xe3c0,16w0x5cd3,8w0,16w0,16w607,16w199);
      (1w0,1w1,6w35,4w0,16w0x5cd3): matched_wire_ready(2w1,16w0x63c0,16w0x945a,8w0xa4,16w0x3454,16w33141,16w206);
      (1w0,1w0,6w35,4w1,16w0x44bd): matched_wire_ready(2w0,16w0xe3c1,16w0x44bd,8w0,16w0,16w59977,16w199);
      (1w0,1w1,6w35,4w1,16w0x44bd): matched_wire_ready(2w1,16w0x63c1,16w0x8c34,8w0xa4,16w0x3454,16w31056,16w206);
      (1w0,1w0,6w35,4w2,16w0x6c0f): matched_wire_ready(2w0,16w0xe3c2,16w0x6c0f,8w0,16w0,16w4509,16w199);
      (1w0,1w1,6w35,4w2,16w0x6c0f): matched_wire_ready(2w1,16w0x63c2,16w0xa486,8w0xa4,16w0x3454,16w37283,16w206);
      (1w0,1w0,6w35,4w3,16w0x7461): matched_wire_ready(2w0,16w0xe3c3,16w0x7461,8w0,16w0,16w6640,16w199);
      (1w0,1w1,6w35,4w3,16w0x7461): matched_wire_ready(2w1,16w0x63c3,16w0xbce8,8w0xa4,16w0x3454,16w43526,16w206);
      (1w0,1w0,6w35,4w4,16w0x4526): matched_wire_ready(2w0,16w0xe3c4,16w0x4526,8w0,16w0,16w60085,16w199);
      (1w0,1w1,6w35,4w4,16w0x4526): matched_wire_ready(2w1,16w0x63c4,16w0x8daf,8w0xa4,16w0x3454,16w31438,16w206);
      (1w0,1w0,6w36,4w0,16w0x817e): matched_wire_ready(2w0,16w0xe4c0,16w0x817e,8w0,16w0,16w10250,16w199);
      (1w0,1w1,6w36,4w0,16w0x817e): matched_wire_ready(2w1,16w0x64c0,16w0x49f7,8w0xa5,16w0x2642,16w11008,16w206);
      (1w0,1w0,6w36,4w1,16w0x9910): matched_wire_ready(2w0,16w0xe4c1,16w0x9910,8w0,16w0,16w16285,16w199);
      (1w0,1w1,6w36,4w1,16w0x9910): matched_wire_ready(2w1,16w0x64c1,16w0x5199,8w0xa5,16w0x2642,16w12963,16w206);
      (1w0,1w0,6w36,4w2,16w0xb1a2): matched_wire_ready(2w0,16w0xe4c2,16w0xb1a2,8w0,16w0,16w22576,16w199);
      (1w0,1w1,6w36,4w2,16w0xb1a2): matched_wire_ready(2w1,16w0x64c2,16w0x792b,8w0xa5,16w0x2642,16w23094,16w206);
      (1w0,1w0,6w36,4w3,16w0xa9cc): matched_wire_ready(2w0,16w0xe4c3,16w0xa9cc,8w0,16w0,16w20571,16w199);
      (1w0,1w1,6w36,4w3,16w0xa9cc): matched_wire_ready(2w1,16w0x64c3,16w0x6145,8w0xa5,16w0x2642,16w16977,16w206);
      (1w0,1w0,6w36,4w4,16w0x988b): matched_wire_ready(2w0,16w0xe4c4,16w0x988b,8w0,16w0,16w16155,16w199);
      (1w0,1w1,6w36,4w4,16w0x988b): matched_wire_ready(2w1,16w0x64c4,16w0x5002,8w0xa5,16w0x2642,16w12559,16w206);
      (1w0,1w0,6w37,4w0,16w0x0d33): matched_wire_ready(2w0,16w0xe5c0,16w0x0d33,8w0,16w0,16w46270,16w199);
      (1w0,1w1,6w37,4w0,16w0x0d33): matched_wire_ready(2w1,16w0x65c0,16w0xc5ba,8w0xa6,16w0x1078,16w37625,16w206);
      (1w0,1w0,6w37,4w1,16w0x155d): matched_wire_ready(2w0,16w0xe5c1,16w0x155d,8w0,16w0,16w48361,16w199);
      (1w0,1w1,6w37,4w1,16w0x155d): matched_wire_ready(2w1,16w0x65c1,16w0xddd4,8w0xa6,16w0x1078,16w43796,16w206);
      (1w0,1w0,6w37,4w2,16w0x3def): matched_wire_ready(2w0,16w0xe5c2,16w0x3def,8w0,16w0,16w58748,16w199);
      (1w0,1w1,6w37,4w2,16w0x3def): matched_wire_ready(2w1,16w0x65c2,16w0xf566,8w0xa6,16w0x1078,16w49831,16w206);
      (1w0,1w0,6w37,4w3,16w0x2581): matched_wire_ready(2w0,16w0xe5c3,16w0x2581,8w0,16w0,16w52495,16w199);
      (1w0,1w1,6w37,4w3,16w0x2581): matched_wire_ready(2w1,16w0x65c3,16w0xed08,8w0xa6,16w0x1078,16w47690,16w206);
      (1w0,1w0,6w37,4w4,16w0x14c6): matched_wire_ready(2w0,16w0xe5c4,16w0x14c6,8w0,16w0,16w48213,16w199);
      (1w0,1w1,6w37,4w4,16w0x14c6): matched_wire_ready(2w1,16w0x65c4,16w0xdc4f,8w0xa6,16w0x1078,16w43410,16w206);
      (1w0,1w0,6w38,4w0,16w0x99e5): matched_wire_ready(2w0,16w0xe6c0,16w0x99e5,8w0,16w0,16w17009,16w199);
      (1w0,1w1,6w38,4w0,16w0x99e5): matched_wire_ready(2w1,16w0x66c0,16w0x516c,8w0xa7,16w0x026e,16w4769,16w206);
      (1w0,1w0,6w38,4w1,16w0x818b): matched_wire_ready(2w0,16w0xe6c1,16w0x818b,8w0,16w0,16w10776,16w199);
      (1w0,1w1,6w38,4w1,16w0x818b): matched_wire_ready(2w1,16w0x66c1,16w0x4902,8w0xa7,16w0x026e,16w2616,16w206);
      (1w0,1w0,6w38,4w2,16w0xa939): matched_wire_ready(2w0,16w0xe6c2,16w0xa939,8w0,16w0,16w20935,16w199);
      (1w0,1w1,6w38,4w2,16w0xa939): matched_wire_ready(2w1,16w0x66c2,16w0x61b0,8w0xa7,16w0x026e,16w8935,16w206);
      (1w0,1w0,6w38,4w3,16w0xb157): matched_wire_ready(2w0,16w0xe6c3,16w0xb157,8w0,16w0,16w23014,16w199);
      (1w0,1w1,6w38,4w3,16w0xb157): matched_wire_ready(2w1,16w0x66c3,16w0x79de,8w0xa7,16w0x026e,16w15126,16w206);
      (1w0,1w0,6w38,4w4,16w0x8010): matched_wire_ready(2w0,16w0xe6c4,16w0x8010,8w0,16w0,16w10400,16w199);
      (1w0,1w1,6w38,4w4,16w0x8010): matched_wire_ready(2w1,16w0x66c4,16w0x4899,8w0xa7,16w0x026e,16w2514,16w206);
      (1w0,1w0,6w39,4w0,16w0x15a8): matched_wire_ready(2w0,16w0xe7c0,16w0x15a8,8w0,16w0,16w48947,16w199);
      (1w0,1w1,6w39,4w0,16w0x15a8): matched_wire_ready(2w1,16w0x67c0,16w0xdd21,8w0xa8,16w0xecbc,16w35493,16w206);
      (1w0,1w0,6w39,4w1,16w0x0dc6): matched_wire_ready(2w0,16w0xe7c1,16w0x0dc6,8w0,16w0,16w46930,16w199);
      (1w0,1w1,6w39,4w1,16w0x0dc6): matched_wire_ready(2w1,16w0x67c1,16w0xc54f,8w0xa8,16w0xecbc,16w29396,16w206);
      (1w0,1w0,6w39,4w2,16w0x2574): matched_wire_ready(2w0,16w0xe7c2,16w0x2574,8w0,16w0,16w52993,16w199);
      (1w0,1w1,6w39,4w2,16w0x2574): matched_wire_ready(2w1,16w0x67c2,16w0xedfd,8w0xa8,16w0xecbc,16w39811,16w206);
      (1w0,1w0,6w39,4w3,16w0x3d1a): matched_wire_ready(2w0,16w0xe7c3,16w0x3d1a,8w0,16w0,16w59048,16w199);
      (1w0,1w1,6w39,4w3,16w0x3d1a): matched_wire_ready(2w1,16w0x67c3,16w0xf593,8w0xa8,16w0xecbc,16w41754,16w206);
      (1w0,1w0,6w39,4w4,16w0x0c5d): matched_wire_ready(2w0,16w0xe7c4,16w0x0c5d,8w0,16w0,16w46572,16w199);
      (1w0,1w1,6w39,4w4,16w0x0c5d): matched_wire_ready(2w1,16w0x67c4,16w0xc4d4,8w0xa8,16w0xecbc,16w29276,16w206);
      (1w0,1w0,6w40,4w0,16w0x5af3): matched_wire_ready(2w0,16w0xe8c0,16w0x5af3,8w0,16w0,16w1407,16w199);
      (1w0,1w1,6w40,4w0,16w0x5af3): matched_wire_ready(2w1,16w0x68c0,16w0x927a,8w0xa9,16w0xfeaa,16w21484,16w206);
      (1w0,1w0,6w40,4w1,16w0x429d): matched_wire_ready(2w0,16w0xe8c1,16w0x429d,8w0,16w0,16w60713,16w199);
      (1w0,1w1,6w40,4w1,16w0x429d): matched_wire_ready(2w1,16w0x68c1,16w0x8a14,8w0xa9,16w0xfeaa,16w19335,16w206);
      (1w0,1w0,6w40,4w2,16w0x6a2f): matched_wire_ready(2w0,16w0xe8c2,16w0x6a2f,8w0,16w0,16w5309,16w199);
      (1w0,1w1,6w40,4w2,16w0x6a2f): matched_wire_ready(2w1,16w0x68c2,16w0xa2a6,8w0xa9,16w0xfeaa,16w25626,16w206);
      (1w0,1w0,6w40,4w3,16w0x7241): matched_wire_ready(2w0,16w0xe8c3,16w0x7241,8w0,16w0,16w7376,16w199);
      (1w0,1w1,6w40,4w3,16w0x7241): matched_wire_ready(2w1,16w0x68c3,16w0xbac8,8w0xa9,16w0xfeaa,16w31805,16w206);
      (1w0,1w0,6w40,4w4,16w0x4306): matched_wire_ready(2w0,16w0xe8c4,16w0x4306,8w0,16w0,16w60821,16w199);
      (1w0,1w1,6w40,4w4,16w0x4306): matched_wire_ready(2w1,16w0x68c4,16w0x8b8f,8w0xa9,16w0xfeaa,16w19717,16w206);
      (1w0,1w0,6w41,4w0,16w0xd6be): matched_wire_ready(2w0,16w0xe9c0,16w0xd6be,8w0,16w0,16w33354,16w199);
      (1w0,1w1,6w41,4w0,16w0xd6be): matched_wire_ready(2w1,16w0x69c0,16w0x1e37,8w0xaa,16w0xc890,16w43918,16w206);
      (1w0,1w0,6w41,4w1,16w0xced0): matched_wire_ready(2w0,16w0xe9c1,16w0xced0,8w0,16w0,16w31325,16w199);
      (1w0,1w1,6w41,4w1,16w0xced0): matched_wire_ready(2w1,16w0x69c1,16w0x0659,8w0xaa,16w0xc890,16w37809,16w206);
      (1w0,1w0,6w41,4w2,16w0xe662): matched_wire_ready(2w0,16w0xe9c2,16w0xe662,8w0,16w0,16w37360,16w199);
      (1w0,1w1,6w41,4w2,16w0xe662): matched_wire_ready(2w1,16w0x69c2,16w0x2eeb,8w0xaa,16w0xc890,16w48196,16w206);
      (1w0,1w0,6w41,4w3,16w0xfe0c): matched_wire_ready(2w0,16w0xe9c3,16w0xfe0c,8w0,16w0,16w43419,16w199);
      (1w0,1w1,6w41,4w3,16w0xfe0c): matched_wire_ready(2w1,16w0x69c3,16w0x3685,8w0xaa,16w0xc890,16w50143,16w206);
      (1w0,1w0,6w41,4w4,16w0xcf4b): matched_wire_ready(2w0,16w0xe9c4,16w0xcf4b,8w0,16w0,16w31451,16w199);
      (1w0,1w1,6w41,4w4,16w0xcf4b): matched_wire_ready(2w1,16w0x69c4,16w0x07c2,8w0xaa,16w0xc890,16w38173,16w206);
      (1w0,1w0,6w42,4w0,16w0x4268): matched_wire_ready(2w0,16w0xeac0,16w0x4268,8w0,16w0,16w61171,16w199);
      (1w0,1w1,6w42,4w0,16w0x4268): matched_wire_ready(2w1,16w0x6ac0,16w0x8ae1,8w0xab,16w0xda86,16w11311,16w206);
      (1w0,1w0,6w42,4w1,16w0x5a06): matched_wire_ready(2w0,16w0xeac1,16w0x5a06,8w0,16w0,16w1683,16w199);
      (1w0,1w1,6w42,4w1,16w0x5a06): matched_wire_ready(2w1,16w0x6ac1,16w0x928f,8w0xab,16w0xda86,16w13278,16w206);
      (1w0,1w0,6w42,4w2,16w0x72b4): matched_wire_ready(2w0,16w0xeac2,16w0x72b4,8w0,16w0,16w8002,16w199);
      (1w0,1w1,6w42,4w2,16w0x72b4): matched_wire_ready(2w1,16w0x6ac2,16w0xba3d,8w0xab,16w0xda86,16w23437,16w206);
      (1w0,1w0,6w42,4w3,16w0x6ada): matched_wire_ready(2w0,16w0xeac3,16w0x6ada,8w0,16w0,16w5993,16w199);
      (1w0,1w1,6w42,4w3,16w0x6ada): matched_wire_ready(2w1,16w0x6ac3,16w0xa253,8w0xab,16w0xda86,16w17316,16w206);
      (1w0,1w0,6w42,4w4,16w0x5b9d): matched_wire_ready(2w0,16w0xeac4,16w0x5b9d,8w0,16w0,16w2093,16w199);
      (1w0,1w1,6w42,4w4,16w0x5b9d): matched_wire_ready(2w1,16w0x6ac4,16w0x9314,8w0xab,16w0xda86,16w13414,16w206);
      (1w0,1w0,6w43,4w0,16w0xce25): matched_wire_ready(2w0,16w0xebc0,16w0xce25,8w0,16w0,16w31665,16w199);
      (1w0,1w1,6w43,4w0,16w0xce25): matched_wire_ready(2w1,16w0x6bc0,16w0x06ac,8w0xac,16w0xa4e4,16w29783,16w206);
      (1w0,1w0,6w43,4w1,16w0xd64b): matched_wire_ready(2w0,16w0xebc1,16w0xd64b,8w0,16w0,16w33752,16w199);
      (1w0,1w1,6w43,4w1,16w0xd64b): matched_wire_ready(2w1,16w0x6bc1,16w0x1ec2,8w0xac,16w0xa4e4,16w35950,16w206);
      (1w0,1w0,6w43,4w2,16w0xfef9): matched_wire_ready(2w0,16w0xebc2,16w0xfef9,8w0,16w0,16w44167,16w199);
      (1w0,1w1,6w43,4w2,16w0xfef9): matched_wire_ready(2w1,16w0x6bc2,16w0x3670,8w0xac,16w0xa4e4,16w42013,16w206);
      (1w0,1w0,6w43,4w3,16w0xe697): matched_wire_ready(2w0,16w0xebc3,16w0xe697,8w0,16w0,16w37926,16w199);
      (1w0,1w1,6w43,4w3,16w0xe697): matched_wire_ready(2w1,16w0x6bc3,16w0x2e1e,8w0xac,16w0xa4e4,16w39884,16w206);
      (1w0,1w0,6w43,4w4,16w0xd7d0): matched_wire_ready(2w0,16w0xebc4,16w0xd7d0,8w0,16w0,16w34144,16w199);
      (1w0,1w1,6w43,4w4,16w0xd7d0): matched_wire_ready(2w1,16w0x6bc4,16w0x1f59,8w0xac,16w0xa4e4,16w36104,16w206);
      (1w0,1w0,6w44,4w0,16w0x1388): matched_wire_ready(2w0,16w0xecc0,16w0x1388,8w0,16w0,16w49683,16w199);
      (1w0,1w1,6w44,4w0,16w0x1388): matched_wire_ready(2w1,16w0x6cc0,16w0xdb01,8w0xad,16w0xb6f2,16w23739,16w206);
      (1w0,1w0,6w44,4w1,16w0x0be6): matched_wire_ready(2w0,16w0xecc1,16w0x0be6,8w0,16w0,16w47730,16w199);
      (1w0,1w1,6w44,4w1,16w0x0be6): matched_wire_ready(2w1,16w0x6cc1,16w0xc36f,8w0xad,16w0xb6f2,16w17706,16w206);
      (1w0,1w0,6w44,4w2,16w0x2354): matched_wire_ready(2w0,16w0xecc2,16w0x2354,8w0,16w0,16w53729,16w199);
      (1w0,1w1,6w44,4w2,16w0x2354): matched_wire_ready(2w1,16w0x6cc2,16w0xebdd,8w0xad,16w0xb6f2,16w28057,16w206);
      (1w0,1w0,6w44,4w3,16w0x3b3a): matched_wire_ready(2w0,16w0xecc3,16w0x3b3a,8w0,16w0,16w59848,16w199);
      (1w0,1w1,6w44,4w3,16w0x3b3a): matched_wire_ready(2w1,16w0x6cc3,16w0xf3b3,8w0xad,16w0xb6f2,16w30064,16w206);
      (1w0,1w0,6w44,4w4,16w0x0a7d): matched_wire_ready(2w0,16w0xecc4,16w0x0a7d,8w0,16w0,16w47372,16w199);
      (1w0,1w1,6w44,4w4,16w0x0a7d): matched_wire_ready(2w1,16w0x6cc4,16w0xc2f4,8w0xad,16w0xb6f2,16w17586,16w206);
      (1w0,1w0,6w45,4w0,16w0x9fc5): matched_wire_ready(2w0,16w0xedc0,16w0x9fc5,8w0,16w0,16w20305,16w199);
      (1w0,1w1,6w45,4w0,16w0x9fc5): matched_wire_ready(2w1,16w0x6dc0,16w0x574c,8w0xae,16w0x80c8,16w42203,16w206);
      (1w0,1w0,6w45,4w1,16w0x87ab): matched_wire_ready(2w0,16w0xedc1,16w0x87ab,8w0,16w0,16w14136,16w199);
      (1w0,1w1,6w45,4w1,16w0x87ab): matched_wire_ready(2w1,16w0x6dc1,16w0x4f22,8w0xae,16w0x80c8,16w40114,16w206);
      (1w0,1w0,6w45,4w2,16w0xaf19): matched_wire_ready(2w0,16w0xedc2,16w0xaf19,8w0,16w0,16w24231,16w199);
      (1w0,1w1,6w45,4w2,16w0xaf19): matched_wire_ready(2w1,16w0x6dc2,16w0x6790,8w0xae,16w0x80c8,16w46369,16w206);
      (1w0,1w0,6w45,4w3,16w0xb777): matched_wire_ready(2w0,16w0xedc3,16w0xb777,8w0,16w0,16w26374,16w199);
      (1w0,1w1,6w45,4w3,16w0xb777): matched_wire_ready(2w1,16w0x6dc3,16w0x7ffe,8w0xae,16w0x80c8,16w52624,16w206);
      (1w0,1w0,6w45,4w4,16w0x8630): matched_wire_ready(2w0,16w0xedc4,16w0x8630,8w0,16w0,16w13760,16w199);
      (1w0,1w1,6w45,4w4,16w0x8630): matched_wire_ready(2w1,16w0x6dc4,16w0x4eb9,8w0xae,16w0x80c8,16w40012,16w206);
      (1w0,1w0,6w46,4w0,16w0x0b13): matched_wire_ready(2w0,16w0xeec0,16w0x0b13,8w0,16w0,16w48030,16w199);
      (1w0,1w1,6w46,4w0,16w0x0b13): matched_wire_ready(2w1,16w0x6ec0,16w0xc39a,8w0xaf,16w0x92de,16w9536,16w206);
      (1w0,1w0,6w46,4w1,16w0x137d): matched_wire_ready(2w0,16w0xeec1,16w0x137d,8w0,16w0,16w50185,16w199);
      (1w0,1w1,6w46,4w1,16w0x137d): matched_wire_ready(2w1,16w0x6ec1,16w0xdbf4,8w0xaf,16w0x92de,16w15771,16w206);
      (1w0,1w0,6w46,4w2,16w0x3bcf): matched_wire_ready(2w0,16w0xeec2,16w0x3bcf,8w0,16w0,16w60508,16w199);
      (1w0,1w1,6w46,4w2,16w0x3bcf): matched_wire_ready(2w1,16w0x6ec2,16w0xf346,8w0xaf,16w0x92de,16w21742,16w206);
      (1w0,1w0,6w46,4w3,16w0x23a1): matched_wire_ready(2w0,16w0xeec3,16w0x23a1,8w0,16w0,16w54319,16w199);
      (1w0,1w1,6w46,4w3,16w0x23a1): matched_wire_ready(2w1,16w0x6ec3,16w0xeb28,8w0xaf,16w0x92de,16w19665,16w206);
      (1w0,1w0,6w46,4w4,16w0x12e6): matched_wire_ready(2w0,16w0xeec4,16w0x12e6,8w0,16w0,16w50037,16w199);
      (1w0,1w1,6w46,4w4,16w0x12e6): matched_wire_ready(2w1,16w0x6ec4,16w0xda6f,8w0xaf,16w0x92de,16w15385,16w206);
      (1w0,1w0,6w47,4w0,16w0x875e): matched_wire_ready(2w0,16w0xefc0,16w0x875e,8w0,16w0,16w14570,16w199);
      (1w0,1w1,6w47,4w0,16w0x875e): matched_wire_ready(2w1,16w0x6fc0,16w0x4fd7,8w0xb0,16w0x2520,16w17854,16w206);
      (1w0,1w0,6w47,4w1,16w0x9f30): matched_wire_ready(2w0,16w0xefc1,16w0x9f30,8w0,16w0,16w20669,16w199);
      (1w0,1w1,6w47,4w1,16w0x9f30): matched_wire_ready(2w1,16w0x6fc1,16w0x57b9,8w0xb0,16w0x2520,16w19873,16w206);
      (1w0,1w0,6w47,4w2,16w0xb782): matched_wire_ready(2w0,16w0xefc2,16w0xb782,8w0,16w0,16w26896,16w199);
      (1w0,1w1,6w47,4w2,16w0xb782): matched_wire_ready(2w1,16w0x6fc2,16w0x7f0b,8w0xb0,16w0x2520,16w29940,16w206);
      (1w0,1w0,6w47,4w3,16w0xafec): matched_wire_ready(2w0,16w0xefc3,16w0xafec,8w0,16w0,16w24955,16w199);
      (1w0,1w1,6w47,4w3,16w0xafec): matched_wire_ready(2w1,16w0x6fc3,16w0x6765,8w0xb0,16w0x2520,16w23887,16w206);
      (1w0,1w0,6w47,4w4,16w0x9eab): matched_wire_ready(2w0,16w0xefc4,16w0x9eab,8w0,16w0,16w20539,16w199);
      (1w0,1w1,6w47,4w4,16w0x9eab): matched_wire_ready(2w1,16w0x6fc4,16w0x5622,8w0xb0,16w0x2520,16w19469,16w206);
      (1w0,1w0,6w48,4w0,16w0x95a5): matched_wire_ready(2w0,16w0xf0c0,16w0x95a5,8w0,16w0,16w18481,16w199);
      (1w0,1w1,6w48,4w0,16w0x95a5): matched_wire_ready(2w1,16w0x70c0,16w0x5d2c,8w0xb1,16w0x3736,16w26409,16w206);
      (1w0,1w0,6w48,4w1,16w0x8dcb): matched_wire_ready(2w0,16w0xf0c1,16w0x8dcb,8w0,16w0,16w16472,16w199);
      (1w0,1w1,6w48,4w1,16w0x8dcb): matched_wire_ready(2w1,16w0x70c1,16w0x4542,8w0xb1,16w0x3736,16w20288,16w206);
      (1w0,1w0,6w48,4w2,16w0xa579): matched_wire_ready(2w0,16w0xf0c2,16w0xa579,8w0,16w0,16w22535,16w199);
      (1w0,1w1,6w48,4w2,16w0xa579): matched_wire_ready(2w1,16w0x70c2,16w0x6df0,8w0xb1,16w0x3736,16w30703,16w206);
      (1w0,1w0,6w48,4w3,16w0xbd17): matched_wire_ready(2w0,16w0xf0c3,16w0xbd17,8w0,16w0,16w28582,16w199);
      (1w0,1w1,6w48,4w3,16w0xbd17): matched_wire_ready(2w1,16w0x70c3,16w0x759e,8w0xb1,16w0x3736,16w32670,16w206);
      (1w0,1w0,6w48,4w4,16w0x8c50): matched_wire_ready(2w0,16w0xf0c4,16w0x8c50,8w0,16w0,16w16096,16w199);
      (1w0,1w1,6w48,4w4,16w0x8c50): matched_wire_ready(2w1,16w0x70c4,16w0x44d9,8w0xb1,16w0x3736,16w20186,16w206);
      (1w0,1w0,6w49,4w0,16w0x19e8): matched_wire_ready(2w0,16w0xf1c0,16w0x19e8,8w0,16w0,16w52595,16w199);
      (1w0,1w1,6w49,4w0,16w0x19e8): matched_wire_ready(2w1,16w0x71c0,16w0xd161,8w0xb2,16w0x010c,16w42804,16w206);
      (1w0,1w0,6w49,4w1,16w0x0186): matched_wire_ready(2w0,16w0xf1c1,16w0x0186,8w0,16w0,16w46354,16w199);
      (1w0,1w1,6w49,4w1,16w0x0186): matched_wire_ready(2w1,16w0x71c1,16w0xc90f,8w0xb2,16w0x010c,16w40675,16w206);
      (1w0,1w0,6w49,4w2,16w0x2934): matched_wire_ready(2w0,16w0xf1c2,16w0x2934,8w0,16w0,16w56513,16w199);
      (1w0,1w1,6w49,4w2,16w0x2934): matched_wire_ready(2w1,16w0x71c2,16w0xe1bd,8w0xb2,16w0x010c,16w46994,16w206);
      (1w0,1w0,6w49,4w3,16w0x315a): matched_wire_ready(2w0,16w0xf1c3,16w0x315a,8w0,16w0,16w58600,16w199);
      (1w0,1w1,6w49,4w3,16w0x315a): matched_wire_ready(2w1,16w0x71c3,16w0xf9d3,8w0xb2,16w0x010c,16w53161,16w206);
      (1w0,1w0,6w49,4w4,16w0x001d): matched_wire_ready(2w0,16w0xf1c4,16w0x001d,8w0,16w0,16w45996,16w199);
      (1w0,1w1,6w49,4w4,16w0x001d): matched_wire_ready(2w1,16w0x71c4,16w0xc894,8w0xb2,16w0x010c,16w40555,16w206);
      (1w0,1w0,6w50,4w0,16w0x8d3e): matched_wire_ready(2w0,16w0xf2c0,16w0x8d3e,8w0,16w0,16w16842,16w199);
      (1w0,1w1,6w50,4w0,16w0x8d3e): matched_wire_ready(2w1,16w0x72c0,16w0x45b7,8w0xb3,16w0x131a,16w12184,16w206);
      (1w0,1w0,6w50,4w1,16w0x9550): matched_wire_ready(2w0,16w0xf2c1,16w0x9550,8w0,16w0,16w18909,16w199);
      (1w0,1w1,6w50,4w1,16w0x9550): matched_wire_ready(2w1,16w0x72c1,16w0x5dd9,8w0xb3,16w0x131a,16w18363,16w206);
      (1w0,1w0,6w50,4w2,16w0xbde2): matched_wire_ready(2w0,16w0xf2c2,16w0xbde2,8w0,16w0,16w29296,16w199);
      (1w0,1w1,6w50,4w2,16w0xbde2): matched_wire_ready(2w1,16w0x72c2,16w0x756b,8w0xb3,16w0x131a,16w24398,16w206);
      (1w0,1w0,6w50,4w3,16w0xa58c): matched_wire_ready(2w0,16w0xf2c3,16w0xa58c,8w0,16w0,16w23067,16w199);
      (1w0,1w1,6w50,4w3,16w0xa58c): matched_wire_ready(2w1,16w0x72c3,16w0x6d05,8w0xb3,16w0x131a,16w22249,16w206);
      (1w0,1w0,6w50,4w4,16w0x94cb): matched_wire_ready(2w0,16w0xf2c4,16w0x94cb,8w0,16w0,16w18779,16w199);
      (1w0,1w1,6w50,4w4,16w0x94cb): matched_wire_ready(2w1,16w0x72c4,16w0x5c42,8w0xb3,16w0x131a,16w17959,16w206);
      (1w0,1w0,6w51,4w0,16w0x0173): matched_wire_ready(2w0,16w0xf3c0,16w0x0173,8w0,16w0,16w46846,16w199);
      (1w0,1w1,6w51,4w0,16w0x0173): matched_wire_ready(2w1,16w0x73c0,16w0xc9fa,8w0xb4,16w0x6d78,16w4154,16w206);
      (1w0,1w0,6w51,4w1,16w0x191d): matched_wire_ready(2w0,16w0xf3c1,16w0x191d,8w0,16w0,16w52905,16w199);
      (1w0,1w1,6w51,4w1,16w0x191d): matched_wire_ready(2w1,16w0x73c1,16w0xd194,8w0xb4,16w0x6d78,16w6101,16w206);
      (1w0,1w0,6w51,4w2,16w0x31af): matched_wire_ready(2w0,16w0xf3c2,16w0x31af,8w0,16w0,16w59196,16w199);
      (1w0,1w1,6w51,4w2,16w0x31af): matched_wire_ready(2w1,16w0x73c2,16w0xf926,8w0xb4,16w0x6d78,16w16232,16w206);
      (1w0,1w0,6w51,4w3,16w0x29c1): matched_wire_ready(2w0,16w0xf3c3,16w0x29c1,8w0,16w0,16w57167,16w199);
      (1w0,1w1,6w51,4w3,16w0x29c1): matched_wire_ready(2w1,16w0x73c3,16w0xe148,8w0xb4,16w0x6d78,16w10123,16w206);
      (1w0,1w0,6w51,4w4,16w0x1886): matched_wire_ready(2w0,16w0xf3c4,16w0x1886,8w0,16w0,16w52757,16w199);
      (1w0,1w1,6w51,4w4,16w0x1886): matched_wire_ready(2w1,16w0x73c4,16w0xd00f,8w0xb4,16w0x6d78,16w5715,16w206);
      (1w0,1w0,6w52,4w0,16w0xdcde): matched_wire_ready(2w0,16w0xf4c0,16w0xdcde,8w0,16w0,16w37738,16w199);
      (1w0,1w1,6w52,4w0,16w0xdcde): matched_wire_ready(2w1,16w0x74c0,16w0x1457,8w0xb5,16w0x7f6e,16w28300,16w206);
      (1w0,1w0,6w52,4w1,16w0xc4b0): matched_wire_ready(2w0,16w0xf4c1,16w0xc4b0,8w0,16w0,16w31549,16w199);
      (1w0,1w1,6w52,4w1,16w0xc4b0): matched_wire_ready(2w1,16w0x74c1,16w0x0c39,8w0xb5,16w0x7f6e,16w26223,16w206);
      (1w0,1w0,6w52,4w2,16w0xec02): matched_wire_ready(2w0,16w0xf4c2,16w0xec02,8w0,16w0,16w41616,16w199);
      (1w0,1w1,6w52,4w2,16w0xec02): matched_wire_ready(2w1,16w0x74c2,16w0x248b,8w0xb5,16w0x7f6e,16w32450,16w206);
      (1w0,1w0,6w52,4w3,16w0xf46c): matched_wire_ready(2w0,16w0xf4c3,16w0xf46c,8w0,16w0,16w43771,16w199);
      (1w0,1w1,6w52,4w3,16w0xf46c): matched_wire_ready(2w1,16w0x74c3,16w0x3ce5,8w0xb5,16w0x7f6e,16w38685,16w206);
      (1w0,1w0,6w52,4w4,16w0xc52b): matched_wire_ready(2w0,16w0xf4c4,16w0xc52b,8w0,16w0,16w31675,16w199);
      (1w0,1w1,6w52,4w4,16w0xc52b): matched_wire_ready(2w1,16w0x74c4,16w0x0da2,8w0xb5,16w0x7f6e,16w26587,16w206);
      (1w0,1w0,6w53,4w0,16w0x5093): matched_wire_ready(2w0,16w0xf5c0,16w0x5093,8w0,16w0,16w2079,16w199);
      (1w0,1w1,6w53,4w0,16w0x5093): matched_wire_ready(2w1,16w0x75c0,16w0x981a,8w0xb6,16w0x4954,16w48693,16w206);
      (1w0,1w0,6w53,4w1,16w0x48fd): matched_wire_ready(2w0,16w0xf5c1,16w0x48fd,8w0,16w0,16w138,16w199);
      (1w0,1w1,6w53,4w1,16w0x48fd): matched_wire_ready(2w1,16w0x75c1,16w0x8074,8w0xb6,16w0x4954,16w42640,16w206);
      (1w0,1w0,6w53,4w2,16w0x604f): matched_wire_ready(2w0,16w0xf5c2,16w0x604f,8w0,16w0,16w6109,16w199);
      (1w0,1w1,6w53,4w2,16w0x604f): matched_wire_ready(2w1,16w0x75c2,16w0xa8c6,8w0xb6,16w0x4954,16w52963,16w206);
      (1w0,1w0,6w53,4w3,16w0x7821): matched_wire_ready(2w0,16w0xf5c3,16w0x7821,8w0,16w0,16w12208,16w199);
      (1w0,1w1,6w53,4w3,16w0x7821): matched_wire_ready(2w1,16w0x75c3,16w0xb0a8,8w0xb6,16w0x4954,16w54982,16w206);
      (1w0,1w0,6w53,4w4,16w0x4966): matched_wire_ready(2w0,16w0xf5c4,16w0x4966,8w0,16w0,16w246,16w199);
      (1w0,1w1,6w53,4w4,16w0x4966): matched_wire_ready(2w1,16w0x75c4,16w0x81ef,8w0xb6,16w0x4954,16w43022,16w206);
      (1w0,1w0,6w54,4w0,16w0xc445): matched_wire_ready(2w0,16w0xf6c0,16w0xc445,8w0,16w0,16w31953,16w199);
      (1w0,1w1,6w54,4w0,16w0xc445): matched_wire_ready(2w1,16w0x76c0,16w0x0ccc,8w0xb7,16w0x5b42,16w18133,16w206);
      (1w0,1w0,6w54,4w1,16w0xdc2b): matched_wire_ready(2w0,16w0xf6c1,16w0xdc2b,8w0,16w0,16w38072,16w199);
      (1w0,1w1,6w54,4w1,16w0xdc2b): matched_wire_ready(2w1,16w0x76c1,16w0x14a2,8w0xb7,16w0x5b42,16w20140,16w206);
      (1w0,1w0,6w54,4w2,16w0xf499): matched_wire_ready(2w0,16w0xf6c2,16w0xf499,8w0,16w0,16w44327,16w199);
      (1w0,1w1,6w54,4w2,16w0xf499): matched_wire_ready(2w1,16w0x76c2,16w0x3c10,8w0xb7,16w0x5b42,16w30235,16w206);
      (1w0,1w0,6w54,4w3,16w0xecf7): matched_wire_ready(2w0,16w0xf6c3,16w0xecf7,8w0,16w0,16w42374,16w199);
      (1w0,1w1,6w54,4w3,16w0xecf7): matched_wire_ready(2w1,16w0x76c3,16w0x247e,8w0xb7,16w0x5b42,16w24202,16w206);
      (1w0,1w0,6w54,4w4,16w0xddb0): matched_wire_ready(2w0,16w0xf6c4,16w0xddb0,8w0,16w0,16w38464,16w199);
      (1w0,1w1,6w54,4w4,16w0xddb0): matched_wire_ready(2w1,16w0x76c4,16w0x1539,8w0xb7,16w0x5b42,16w20294,16w206);
      (1w0,1w0,6w55,4w0,16w0x4808): matched_wire_ready(2w0,16w0xf7c0,16w0x4808,8w0,16w0,16w404,16w199);
      (1w0,1w1,6w55,4w0,16w0x4808): matched_wire_ready(2w1,16w0x77c0,16w0x8081,8w0xb8,16w0xb590,16w5849,16w206);
      (1w0,1w0,6w55,4w1,16w0x5066): matched_wire_ready(2w0,16w0xf7c1,16w0x5066,8w0,16w0,16w2547,16w199);
      (1w0,1w1,6w55,4w1,16w0x5066): matched_wire_ready(2w1,16w0x77c1,16w0x98ef,8w0xb8,16w0xb590,16w12104,16w206);
      (1w0,1w0,6w55,4w2,16w0x78d4): matched_wire_ready(2w0,16w0xf7c2,16w0x78d4,8w0,16w0,16w12898,16w199);
      (1w0,1w1,6w55,4w2,16w0x78d4): matched_wire_ready(2w1,16w0x77c2,16w0xb05d,8w0xb8,16w0xb590,16w18103,16w206);
      (1w0,1w0,6w55,4w3,16w0x60ba): matched_wire_ready(2w0,16w0xf7c3,16w0x60ba,8w0,16w0,16w6729,16w199);
      (1w0,1w1,6w55,4w3,16w0x60ba): matched_wire_ready(2w1,16w0x77c3,16w0xa833,8w0xb8,16w0xb590,16w16014,16w206);
      (1w0,1w0,6w55,4w4,16w0x51fd): matched_wire_ready(2w0,16w0xf7c4,16w0x51fd,8w0,16w0,16w2957,16w199);
      (1w0,1w1,6w55,4w4,16w0x51fd): matched_wire_ready(2w1,16w0x77c4,16w0x9974,8w0xb8,16w0xb590,16w12240,16w206);
      (1w0,1w0,6w56,4w0,16w0x0753): matched_wire_ready(2w0,16w0xf8c0,16w0x0753,8w0,16w0,16w49630,16w199);
      (1w0,1w1,6w56,4w0,16w0x0753): matched_wire_ready(2w1,16w0x78c0,16w0xcfda,8w0xb9,16w0xa786,16w23080,16w206);
      (1w0,1w0,6w56,4w1,16w0x1f3d): matched_wire_ready(2w0,16w0xf8c1,16w0x1f3d,8w0,16w0,16w55753,16w199);
      (1w0,1w1,6w56,4w1,16w0x1f3d): matched_wire_ready(2w1,16w0x78c1,16w0xd7b4,8w0xb9,16w0xa786,16w25091,16w206);
      (1w0,1w0,6w56,4w2,16w0x378f): matched_wire_ready(2w0,16w0xf8c2,16w0x378f,8w0,16w0,16w61980,16w199);
      (1w0,1w1,6w56,4w2,16w0x378f): matched_wire_ready(2w1,16w0x78c2,16w0xff06,8w0xb9,16w0xa786,16w35158,16w206);
      (1w0,1w0,6w56,4w3,16w0x2fe1): matched_wire_ready(2w0,16w0xf8c3,16w0x2fe1,8w0,16w0,16w60015,16w199);
      (1w0,1w1,6w56,4w3,16w0x2fe1): matched_wire_ready(2w1,16w0x78c3,16w0xe768,8w0xb9,16w0xa786,16w29113,16w206);
      (1w0,1w0,6w56,4w4,16w0x1ea6): matched_wire_ready(2w0,16w0xf8c4,16w0x1ea6,8w0,16w0,16w55605,16w199);
      (1w0,1w1,6w56,4w4,16w0x1ea6): matched_wire_ready(2w1,16w0x78c4,16w0xd62f,8w0xb9,16w0xa786,16w24705,16w206);
      (1w0,1w0,6w57,4w0,16w0x8b1e): matched_wire_ready(2w0,16w0xf9c0,16w0x8b1e,8w0,16w0,16w18090,16w199);
      (1w0,1w1,6w57,4w0,16w0x8b1e): matched_wire_ready(2w1,16w0x79c0,16w0x4397,8w0xba,16w0x91bc,16w47642,16w206);
      (1w0,1w0,6w57,4w1,16w0x9370): matched_wire_ready(2w0,16w0xf9c1,16w0x9370,8w0,16w0,16w20221,16w199);
      (1w0,1w1,6w57,4w1,16w0x9370): matched_wire_ready(2w1,16w0x79c1,16w0x5bf9,8w0xba,16w0x91bc,16w53885,16w206);
      (1w0,1w0,6w57,4w2,16w0xbbc2): matched_wire_ready(2w0,16w0xf9c2,16w0xbbc2,8w0,16w0,16w30544,16w199);
      (1w0,1w1,6w57,4w2,16w0xbbc2): matched_wire_ready(2w1,16w0x79c2,16w0x734b,8w0xba,16w0x91bc,16w59856,16w206);
      (1w0,1w0,6w57,4w3,16w0xa3ac): matched_wire_ready(2w0,16w0xf9c3,16w0xa3ac,8w0,16w0,16w24379,16w199);
      (1w0,1w1,6w57,4w3,16w0xa3ac): matched_wire_ready(2w1,16w0x79c3,16w0x6b25,8w0xba,16w0x91bc,16w57771,16w206);
      (1w0,1w0,6w57,4w4,16w0x92eb): matched_wire_ready(2w0,16w0xf9c4,16w0x92eb,8w0,16w0,16w20091,16w199);
      (1w0,1w1,6w57,4w4,16w0x92eb): matched_wire_ready(2w1,16w0x79c4,16w0x5a62,8w0xba,16w0x91bc,16w53481,16w206);
      (1w0,1w0,6w58,4w0,16w0x1fc8): matched_wire_ready(2w0,16w0xfac0,16w0x1fc8,8w0,16w0,16w56403,16w199);
      (1w0,1w1,6w58,4w0,16w0x1fc8): matched_wire_ready(2w1,16w0x7ac0,16w0xd741,8w0xbb,16w0x83aa,16w16819,16w206);
      (1w0,1w0,6w58,4w1,16w0x07a6): matched_wire_ready(2w0,16w0xfac1,16w0x07a6,8w0,16w0,16w50226,16w199);
      (1w0,1w1,6w58,4w1,16w0x07a6): matched_wire_ready(2w1,16w0x7ac1,16w0xcf2f,8w0xbb,16w0x83aa,16w14754,16w206);
      (1w0,1w0,6w58,4w2,16w0x2f14): matched_wire_ready(2w0,16w0xfac2,16w0x2f14,8w0,16w0,16w60321,16w199);
      (1w0,1w1,6w58,4w2,16w0x2f14): matched_wire_ready(2w1,16w0x7ac2,16w0xe79d,8w0xbb,16w0x83aa,16w21009,16w206);
      (1w0,1w0,6w58,4w3,16w0x377a): matched_wire_ready(2w0,16w0xfac3,16w0x377a,8w0,16w0,16w62472,16w199);
      (1w0,1w1,6w58,4w3,16w0x377a): matched_wire_ready(2w1,16w0x7ac3,16w0xfff3,8w0xbb,16w0x83aa,16w27240,16w206);
      (1w0,1w0,6w58,4w4,16w0x063d): matched_wire_ready(2w0,16w0xfac4,16w0x063d,8w0,16w0,16w49868,16w199);
      (1w0,1w1,6w58,4w4,16w0x063d): matched_wire_ready(2w1,16w0x7ac4,16w0xceb4,8w0xbb,16w0x83aa,16w14634,16w206);
      (1w0,1w0,6w59,4w0,16w0x9385): matched_wire_ready(2w0,16w0xfbc0,16w0x9385,8w0,16w0,16w20753,16w199);
      (1w0,1w1,6w59,4w0,16w0x9385): matched_wire_ready(2w1,16w0x7bc0,16w0x5b0c,8w0xbc,16w0xfdc8,16w16796,16w206);
      (1w0,1w0,6w59,4w1,16w0x8beb): matched_wire_ready(2w0,16w0xfbc1,16w0x8beb,8w0,16w0,16w18808,16w199);
      (1w0,1w1,6w59,4w1,16w0x8beb): matched_wire_ready(2w1,16w0x7bc1,16w0x4362,8w0xbc,16w0xfdc8,16w10739,16w206);
      (1w0,1w0,6w59,4w2,16w0xa359): matched_wire_ready(2w0,16w0xfbc2,16w0xa359,8w0,16w0,16w24807,16w199);
      (1w0,1w1,6w59,4w2,16w0xa359): matched_wire_ready(2w1,16w0x7bc2,16w0x6bd0,8w0xbc,16w0xfdc8,16w21090,16w206);
      (1w0,1w0,6w59,4w3,16w0xbb37): matched_wire_ready(2w0,16w0xfbc3,16w0xbb37,8w0,16w0,16w30918,16w199);
      (1w0,1w1,6w59,4w3,16w0xbb37): matched_wire_ready(2w1,16w0x7bc3,16w0x73be,8w0xbc,16w0xfdc8,16w23121,16w206);
      (1w0,1w0,6w59,4w4,16w0x8a70): matched_wire_ready(2w0,16w0xfbc4,16w0x8a70,8w0,16w0,16w18432,16w199);
      (1w0,1w1,6w59,4w4,16w0x8a70): matched_wire_ready(2w1,16w0x7bc4,16w0x42f9,8w0xbc,16w0xfdc8,16w10637,16w206);
      (1w0,1w0,6w60,4w0,16w0x4e28): matched_wire_ready(2w0,16w0xfcc0,16w0x4e28,8w0,16w0,16w3252,16w199);
      (1w0,1w1,6w60,4w0,16w0x4e28): matched_wire_ready(2w1,16w0x7cc0,16w0x86a1,8w0xbd,16w0xefde,16w24903,16w206);
      (1w0,1w0,6w60,4w1,16w0x5646): matched_wire_ready(2w0,16w0xfcc1,16w0x5646,8w0,16w0,16w5331,16w199);
      (1w0,1w1,6w60,4w1,16w0x5646): matched_wire_ready(2w1,16w0x7cc1,16w0x9ecf,8w0xbd,16w0xefde,16w31094,16w206);
      (1w0,1w0,6w60,4w2,16w0x7ef4): matched_wire_ready(2w0,16w0xfcc2,16w0x7ef4,8w0,16w0,16w15746,16w199);
      (1w0,1w1,6w60,4w2,16w0x7ef4): matched_wire_ready(2w1,16w0x7cc2,16w0xb67d,8w0xbd,16w0xefde,16w37157,16w206);
      (1w0,1w0,6w60,4w3,16w0x669a): matched_wire_ready(2w0,16w0xfcc3,16w0x669a,8w0,16w0,16w9513,16w199);
      (1w0,1w1,6w60,4w3,16w0x669a): matched_wire_ready(2w1,16w0x7cc3,16w0xae13,8w0xbd,16w0xefde,16w35004,16w206);
      (1w0,1w0,6w60,4w4,16w0x57dd): matched_wire_ready(2w0,16w0xfcc4,16w0x57dd,8w0,16w0,16w5741,16w199);
      (1w0,1w1,6w60,4w4,16w0x57dd): matched_wire_ready(2w1,16w0x7cc4,16w0x9f54,8w0xbd,16w0xefde,16w31230,16w206);
      (1w0,1w0,6w61,4w0,16w0xc265): matched_wire_ready(2w0,16w0xfdc0,16w0xc265,8w0,16w0,16w33265,16w199);
      (1w0,1w1,6w61,4w0,16w0xc265): matched_wire_ready(2w1,16w0x7dc0,16w0x0aec,8w0xbe,16w0xd9e4,16w53655,16w206);
      (1w0,1w0,6w61,4w1,16w0xda0b): matched_wire_ready(2w0,16w0xfdc1,16w0xda0b,8w0,16w0,16w39320,16w199);
      (1w0,1w1,6w61,4w1,16w0xda0b): matched_wire_ready(2w1,16w0x7dc1,16w0x1282,8w0xbe,16w0xd9e4,16w55598,16w206);
      (1w0,1w0,6w61,4w2,16w0xf2b9): matched_wire_ready(2w0,16w0xfdc2,16w0xf2b9,8w0,16w0,16w45639,16w199);
      (1w0,1w1,6w61,4w2,16w0xf2b9): matched_wire_ready(2w1,16w0x7dc2,16w0x3a30,8w0xbe,16w0xd9e4,16w222,16w206);
      (1w0,1w0,6w61,4w3,16w0xead7): matched_wire_ready(2w0,16w0xfdc3,16w0xead7,8w0,16w0,16w43622,16w199);
      (1w0,1w1,6w61,4w3,16w0xead7): matched_wire_ready(2w1,16w0x7dc3,16w0x225e,8w0xbe,16w0xd9e4,16w59660,16w206);
      (1w0,1w0,6w61,4w4,16w0xdb90): matched_wire_ready(2w0,16w0xfdc4,16w0xdb90,8w0,16w0,16w39712,16w199);
      (1w0,1w1,6w61,4w4,16w0xdb90): matched_wire_ready(2w1,16w0x7dc4,16w0x1319,8w0xbe,16w0xd9e4,16w55752,16w206);
      (1w0,1w0,6w62,4w0,16w0x56b3): matched_wire_ready(2w0,16w0xfec0,16w0x56b3,8w0,16w0,16w5951,16w199);
      (1w0,1w1,6w62,4w0,16w0x56b3): matched_wire_ready(2w1,16w0x7ec0,16w0x9e3a,8w0xbf,16w0xcbf2,16w22772,16w206);
      (1w0,1w0,6w62,4w1,16w0x4edd): matched_wire_ready(2w0,16w0xfec1,16w0x4edd,8w0,16w0,16w3946,16w199);
      (1w0,1w1,6w62,4w1,16w0x4edd): matched_wire_ready(2w1,16w0x7ec1,16w0x8654,8w0xbf,16w0xcbf2,16w16655,16w206);
      (1w0,1w0,6w62,4w2,16w0x666f): matched_wire_ready(2w0,16w0xfec2,16w0x666f,8w0,16w0,16w9981,16w199);
      (1w0,1w1,6w62,4w2,16w0x666f): matched_wire_ready(2w1,16w0x7ec2,16w0xaee6,8w0xbf,16w0xcbf2,16w27042,16w206);
      (1w0,1w0,6w62,4w3,16w0x7e01): matched_wire_ready(2w0,16w0xfec3,16w0x7e01,8w0,16w0,16w16016,16w199);
      (1w0,1w1,6w62,4w3,16w0x7e01): matched_wire_ready(2w1,16w0x7ec3,16w0xb688,8w0xbf,16w0xcbf2,16w28997,16w206);
      (1w0,1w0,6w62,4w4,16w0x4f46): matched_wire_ready(2w0,16w0xfec4,16w0x4f46,8w0,16w0,16w4054,16w199);
      (1w0,1w1,6w62,4w4,16w0x4f46): matched_wire_ready(2w1,16w0x7ec4,16w0x87cf,8w0xbf,16w0xcbf2,16w17037,16w206);
      (1w0,1w0,6w63,4w0,16w0xdafe): matched_wire_ready(2w0,16w0xffc0,16w0xdafe,8w0,16w0,16w40074,16w199);
      (1w0,1w1,6w63,4w0,16w0xdafe): matched_wire_ready(2w1,16w0x7fc0,16w0x1277,8w0x80,16w0xce54,16w37266,16w206);
      (1w0,1w0,6w63,4w1,16w0xc290): matched_wire_ready(2w0,16w0xffc1,16w0xc290,8w0,16w0,16w33821,16w199);
      (1w0,1w1,6w63,4w1,16w0xc290): matched_wire_ready(2w1,16w0x7fc1,16w0x0a19,8w0x80,16w0xce54,16w35125,16w206);
      (1w0,1w0,6w63,4w2,16w0xea22): matched_wire_ready(2w0,16w0xffc2,16w0xea22,8w0,16w0,16w43952,16w199);
      (1w0,1w1,6w63,4w2,16w0xea22): matched_wire_ready(2w1,16w0x7fc2,16w0x22ab,8w0x80,16w0xce54,16w41416,16w206);
      (1w0,1w0,6w63,4w3,16w0xf24c): matched_wire_ready(2w0,16w0xffc3,16w0xf24c,8w0,16w0,16w46043,16w199);
      (1w0,1w1,6w63,4w3,16w0xf24c): matched_wire_ready(2w1,16w0x7fc3,16w0x3ac5,8w0x80,16w0xce54,16w47587,16w206);
      (1w0,1w0,6w63,4w4,16w0xc30b): matched_wire_ready(2w0,16w0xffc4,16w0xc30b,8w0,16w0,16w33947,16w199);
      (1w0,1w1,6w63,4w4,16w0xc30b): matched_wire_ready(2w1,16w0x7fc4,16w0x0b82,8w0x80,16w0xce54,16w35489,16w206);
      (1w1,1w0,6w0,4w0,16w0x0b08): matched_wire_ready(2w2,16w0xc0c0,16w0x0b08,8w0,16w0,16w55445,16w199);
      (1w1,1w1,6w0,4w0,16w0x0b08): matched_wire_ready(2w3,16w0x40c0,16w0x073f,8w0x81,16w0xb2e3,16w45421,16w206);
      (1w1,1w0,6w0,4w1,16w0x1366): matched_wire_ready(2w2,16w0xc0c1,16w0x1366,8w0,16w0,16w57588,16w199);
      (1w1,1w1,6w0,4w1,16w0x1366): matched_wire_ready(2w3,16w0x40c1,16w0x1f51,8w0x81,16w0xb2e3,16w51584,16w206);
      (1w1,1w0,6w0,4w2,16w0x3bd4): matched_wire_ready(2w2,16w0xc0c2,16w0x3bd4,8w0,16w0,16w2404,16w199);
      (1w1,1w1,6w0,4w2,16w0x3bd4): matched_wire_ready(2w3,16w0x40c2,16w0x37e3,8w0x81,16w0xb2e3,16w57875,16w206);
      (1w1,1w0,6w0,4w3,16w0x23ba): matched_wire_ready(2w2,16w0xc0c3,16w0x23ba,8w0,16w0,16w61770,16w199);
      (1w1,1w1,6w0,4w3,16w0x23ba): matched_wire_ready(2w3,16w0x40c3,16w0x2f8d,8w0x81,16w0xb2e3,16w55742,16w206);
      (1w1,1w0,6w0,4w4,16w0x12fd): matched_wire_ready(2w2,16w0xc0c4,16w0x12fd,8w0,16w0,16w57486,16w199);
      (1w1,1w1,6w0,4w4,16w0x12fd): matched_wire_ready(2w3,16w0x40c4,16w0x1eca,8w0x81,16w0xb2e3,16w51452,16w206);
      (1w1,1w0,6w1,4w0,16w0x8745): matched_wire_ready(2w2,16w0xc1c0,16w0x8745,8w0,16w0,16w21971,16w199);
      (1w1,1w1,6w1,4w0,16w0x8745): matched_wire_ready(2w3,16w0x41c0,16w0x8b72,8w0x82,16w0x84d9,16w2455,16w206);
      (1w1,1w0,6w1,4w1,16w0x9f2b): matched_wire_ready(2w2,16w0xc1c1,16w0x9f2b,8w0,16w0,16w28090,16w199);
      (1w1,1w1,6w1,4w1,16w0x9f2b): matched_wire_ready(2w3,16w0x41c1,16w0x931c,8w0x82,16w0x84d9,16w4418,16w206);
      (1w1,1w0,6w1,4w2,16w0xb799): matched_wire_ready(2w2,16w0xc1c2,16w0xb799,8w0,16w0,16w34345,16w199);
      (1w1,1w1,6w1,4w2,16w0xb799): matched_wire_ready(2w3,16w0x41c2,16w0xbbae,8w0x82,16w0x84d9,16w14805,16w206);
      (1w1,1w0,6w1,4w3,16w0xaff7): matched_wire_ready(2w2,16w0xc1c3,16w0xaff7,8w0,16w0,16w32392,16w199);
      (1w1,1w1,6w1,4w3,16w0xaff7): matched_wire_ready(2w3,16w0x41c3,16w0xa3c0,8w0x82,16w0x84d9,16w8680,16w206);
      (1w1,1w0,6w1,4w4,16w0x9eb0): matched_wire_ready(2w2,16w0xc1c4,16w0x9eb0,8w0,16w0,16w27970,16w199);
      (1w1,1w1,6w1,4w4,16w0x9eb0): matched_wire_ready(2w3,16w0x41c4,16w0x9287,8w0x82,16w0x84d9,16w4272,16w206);
      (1w1,1w0,6w2,4w0,16w0x1393): matched_wire_ready(2w2,16w0xc2c0,16w0x1393,8w0,16w0,16w58144,16w199);
      (1w1,1w1,6w2,4w0,16w0x1393): matched_wire_ready(2w3,16w0x42c0,16w0x1fa4,8w0x83,16w0x96cf,16w45502,16w206);
      (1w1,1w0,6w2,4w1,16w0x0bfd): matched_wire_ready(2w2,16w0xc2c1,16w0x0bfd,8w0,16w0,16w56203,16w199);
      (1w1,1w1,6w2,4w1,16w0x0bfd): matched_wire_ready(2w3,16w0x42c1,16w0x07ca,8w0x83,16w0x96cf,16w39397,16w206);
      (1w1,1w0,6w2,4w2,16w0x234f): matched_wire_ready(2w2,16w0xc2c2,16w0x234f,8w0,16w0,16w62174,16w199);
      (1w1,1w1,6w2,4w2,16w0x234f): matched_wire_ready(2w3,16w0x42c2,16w0x2f78,8w0x83,16w0x96cf,16w49556,16w206);
      (1w1,1w0,6w2,4w3,16w0x3b21): matched_wire_ready(2w2,16w0xc2c3,16w0x3b21,8w0,16w0,16w2738,16w199);
      (1w1,1w1,6w2,4w3,16w0x3b21): matched_wire_ready(2w3,16w0x42c3,16w0x3716,8w0x83,16w0x96cf,16w51507,16w206);
      (1w1,1w0,6w2,4w4,16w0x0a66): matched_wire_ready(2w2,16w0xc2c4,16w0x0a66,8w0,16w0,16w55799,16w199);
      (1w1,1w1,6w2,4w4,16w0x0a66): matched_wire_ready(2w3,16w0x42c4,16w0x0651,8w0x83,16w0x96cf,16w39023,16w206);
      (1w1,1w0,6w3,4w0,16w0x9fde): matched_wire_ready(2w2,16w0xc3c0,16w0x9fde,8w0,16w0,16w28780,16w199);
      (1w1,1w1,6w3,4w0,16w0x9fde): matched_wire_ready(2w3,16w0x43c0,16w0x93e9,8w0x84,16w0xe8ad,16w31202,16w206);
      (1w1,1w0,6w3,4w1,16w0x87b0): matched_wire_ready(2w2,16w0xc3c1,16w0x87b0,8w0,16w0,16w22591,16w199);
      (1w1,1w1,6w3,4w1,16w0x87b0): matched_wire_ready(2w3,16w0x43c1,16w0x8b87,8w0x84,16w0xe8ad,16w29057,16w206);
      (1w1,1w0,6w3,4w2,16w0xaf02): matched_wire_ready(2w2,16w0xc3c2,16w0xaf02,8w0,16w0,16w32658,16w199);
      (1w1,1w1,6w3,4w2,16w0xaf02): matched_wire_ready(2w3,16w0x43c2,16w0xa335,8w0x84,16w0xe8ad,16w35120,16w206);
      (1w1,1w0,6w3,4w3,16w0xb76c): matched_wire_ready(2w2,16w0xc3c3,16w0xb76c,8w0,16w0,16w34813,16w199);
      (1w1,1w1,6w3,4w3,16w0xb76c): matched_wire_ready(2w3,16w0x43c3,16w0xbb5b,8w0x84,16w0xe8ad,16w41303,16w206);
      (1w1,1w0,6w3,4w4,16w0x862b): matched_wire_ready(2w2,16w0xc3c4,16w0x862b,8w0,16w0,16w22205,16w199);
      (1w1,1w1,6w3,4w4,16w0x862b): matched_wire_ready(2w3,16w0x43c4,16w0x8a1c,8w0x84,16w0xe8ad,16w28697,16w206);
      (1w1,1w0,6w4,4w0,16w0x4273): matched_wire_ready(2w2,16w0xc4c0,16w0x4273,8w0,16w0,16w5121,16w199);
      (1w1,1w1,6w4,4w0,16w0x4273): matched_wire_ready(2w3,16w0x44c0,16w0x4e44,8w0x85,16w0xfabb,16w18507,16w206);
      (1w1,1w0,6w4,4w1,16w0x5a1d): matched_wire_ready(2w2,16w0xc4c1,16w0x5a1d,8w0,16w0,16w11180,16w199);
      (1w1,1w1,6w4,4w1,16w0x5a1d): matched_wire_ready(2w3,16w0x44c1,16w0x562a,8w0x85,16w0xfabb,16w20530,16w206);
      (1w1,1w0,6w4,4w2,16w0x72af): matched_wire_ready(2w2,16w0xc4c2,16w0x72af,8w0,16w0,16w17471,16w199);
      (1w1,1w1,6w4,4w2,16w0x72af): matched_wire_ready(2w3,16w0x44c2,16w0x7e98,8w0x85,16w0xfabb,16w30881,16w206);
      (1w1,1w0,6w4,4w3,16w0x6ac1): matched_wire_ready(2w2,16w0xc4c3,16w0x6ac1,8w0,16w0,16w15442,16w199);
      (1w1,1w1,6w4,4w3,16w0x6ac1): matched_wire_ready(2w3,16w0x44c3,16w0x66f6,8w0x85,16w0xfabb,16w24832,16w206);
      (1w1,1w0,6w4,4w4,16w0x5b86): matched_wire_ready(2w2,16w0xc4c4,16w0x5b86,8w0,16w0,16w11544,16w199);
      (1w1,1w1,6w4,4w4,16w0x5b86): matched_wire_ready(2w3,16w0x44c4,16w0x57b1,8w0x85,16w0xfabb,16w20924,16w206);
      (1w1,1w0,6w5,4w0,16w0xce3e): matched_wire_ready(2w2,16w0xc5c0,16w0xce3e,8w0,16w0,16w41164,16w199);
      (1w1,1w1,6w5,4w0,16w0xce3e): matched_wire_ready(2w3,16w0x45c0,16w0xc209,8w0x86,16w0xcc81,16w36822,16w206);
      (1w1,1w0,6w5,4w1,16w0xd650): matched_wire_ready(2w2,16w0xc5c1,16w0xd650,8w0,16w0,16w43231,16w199);
      (1w1,1w1,6w5,4w1,16w0xd650): matched_wire_ready(2w3,16w0x45c1,16w0xda67,8w0x86,16w0xcc81,16w43061,16w206);
      (1w1,1w0,6w5,4w2,16w0xfee2): matched_wire_ready(2w2,16w0xc5c2,16w0xfee2,8w0,16w0,16w53618,16w199);
      (1w1,1w1,6w5,4w2,16w0xfee2): matched_wire_ready(2w3,16w0x45c2,16w0xf2d5,8w0x86,16w0xcc81,16w49316,16w206);
      (1w1,1w0,6w5,4w3,16w0xe68c): matched_wire_ready(2w2,16w0xc5c3,16w0xe68c,8w0,16w0,16w47389,16w199);
      (1w1,1w1,6w5,4w3,16w0xe68c): matched_wire_ready(2w3,16w0x45c3,16w0xeabb,8w0x86,16w0xcc81,16w47243,16w206);
      (1w1,1w0,6w5,4w4,16w0xd7cb): matched_wire_ready(2w2,16w0xc5c4,16w0xd7cb,8w0,16w0,16w43613,16w199);
      (1w1,1w1,6w5,4w4,16w0xd7cb): matched_wire_ready(2w3,16w0x45c4,16w0xdbfc,8w0x86,16w0xcc81,16w43469,16w206);
      (1w1,1w0,6w6,4w0,16w0x5ae8): matched_wire_ready(2w2,16w0xc6c0,16w0x5ae8,8w0,16w0,16w11894,16w199);
      (1w1,1w1,6w6,4w0,16w0x5ae8): matched_wire_ready(2w3,16w0x46c0,16w0x56df,8w0x87,16w0xde97,16w14530,16w206);
      (1w1,1w0,6w6,4w1,16w0x4286): matched_wire_ready(2w2,16w0xc6c1,16w0x4286,8w0,16w0,16w5653,16w199);
      (1w1,1w1,6w6,4w1,16w0x4286): matched_wire_ready(2w3,16w0x46c1,16w0x4eb1,8w0x87,16w0xde97,16w12437,16w206);
      (1w1,1w0,6w6,4w2,16w0x6a34): matched_wire_ready(2w2,16w0xc6c2,16w0x6a34,8w0,16w0,16w15812,16w199);
      (1w1,1w1,6w6,4w2,16w0x6a34): matched_wire_ready(2w3,16w0x46c2,16w0x6603,8w0x87,16w0xde97,16w18408,16w206);
      (1w1,1w0,6w6,4w3,16w0x725a): matched_wire_ready(2w2,16w0xc6c3,16w0x725a,8w0,16w0,16w17899,16w199);
      (1w1,1w1,6w6,4w3,16w0x725a): matched_wire_ready(2w3,16w0x46c3,16w0x7e6d,8w0x87,16w0xde97,16w24659,16w206);
      (1w1,1w0,6w6,4w4,16w0x431d): matched_wire_ready(2w2,16w0xc6c4,16w0x431d,8w0,16w0,16w5807,16w199);
      (1w1,1w1,6w6,4w4,16w0x431d): matched_wire_ready(2w3,16w0x46c4,16w0x4f2a,8w0x87,16w0xde97,16w12561,16w206);
      (1w1,1w0,6w7,4w0,16w0xd6a5): matched_wire_ready(2w2,16w0xc7c0,16w0xd6a5,8w0,16w0,16w43827,16w199);
      (1w1,1w1,6w7,4w0,16w0xd6a5): matched_wire_ready(2w3,16w0x47c0,16w0xda92,8w0x88,16w0x3045,16w4131,16w206);
      (1w1,1w0,6w7,4w1,16w0xcecb): matched_wire_ready(2w2,16w0xc7c1,16w0xcecb,8w0,16w0,16w41818,16w199);
      (1w1,1w1,6w7,4w1,16w0xcecb): matched_wire_ready(2w3,16w0x47c1,16w0xc2fc,8w0x88,16w0x3045,16w63629,16w206);
      (1w1,1w0,6w7,4w2,16w0xe679): matched_wire_ready(2w2,16w0xc7c2,16w0xe679,8w0,16w0,16w47881,16w199);
      (1w1,1w1,6w7,4w2,16w0xe679): matched_wire_ready(2w3,16w0x47c2,16w0xea4e,8w0x88,16w0x3045,16w8161,16w206);
      (1w1,1w0,6w7,4w3,16w0xfe17): matched_wire_ready(2w2,16w0xc7c3,16w0xfe17,8w0,16w0,16w53928,16w199);
      (1w1,1w1,6w7,4w3,16w0xfe17): matched_wire_ready(2w3,16w0x47c3,16w0xf220,8w0x88,16w0x3045,16w10164,16w206);
      (1w1,1w0,6w7,4w4,16w0xcf50): matched_wire_ready(2w2,16w0xc7c4,16w0xcf50,8w0,16w0,16w41954,16w199);
      (1w1,1w1,6w7,4w4,16w0xcf50): matched_wire_ready(2w3,16w0x47c4,16w0xc367,8w0x88,16w0x3045,16w63739,16w206);
      (1w1,1w0,6w8,4w0,16w0x99fe): matched_wire_ready(2w2,16w0xc8c0,16w0x99fe,8w0,16w0,16w28556,16w199);
      (1w1,1w1,6w8,4w0,16w0x99fe): matched_wire_ready(2w3,16w0x48c0,16w0x95c9,8w0x89,16w0x2253,16w48999,16w206);
      (1w1,1w0,6w8,4w1,16w0x8190): matched_wire_ready(2w2,16w0xc8c1,16w0x8190,8w0,16w0,16w22303,16w199);
      (1w1,1w1,6w8,4w1,16w0x8190): matched_wire_ready(2w3,16w0x48c1,16w0x8da7,8w0x89,16w0x2253,16w46918,16w206);
      (1w1,1w0,6w8,4w2,16w0xa922): matched_wire_ready(2w2,16w0xc8c2,16w0xa922,8w0,16w0,16w32434,16w199);
      (1w1,1w1,6w8,4w2,16w0xa922): matched_wire_ready(2w3,16w0x48c2,16w0xa515,8w0x89,16w0x2253,16w52917,16w206);
      (1w1,1w0,6w8,4w3,16w0xb14c): matched_wire_ready(2w2,16w0xc8c3,16w0xb14c,8w0,16w0,16w34525,16w199);
      (1w1,1w1,6w8,4w3,16w0xb14c): matched_wire_ready(2w3,16w0x48c3,16w0xbd7b,8w0x89,16w0x2253,16w59164,16w206);
      (1w1,1w0,6w8,4w4,16w0x800b): matched_wire_ready(2w2,16w0xc8c4,16w0x800b,8w0,16w0,16w21917,16w199);
      (1w1,1w1,6w8,4w4,16w0x800b): matched_wire_ready(2w3,16w0x48c4,16w0x8c3c,8w0x89,16w0x2253,16w46558,16w206);
      (1w1,1w0,6w9,4w0,16w0x15b3): matched_wire_ready(2w2,16w0xc9c0,16w0x15b3,8w0,16w0,16w60480,16w199);
      (1w1,1w1,6w9,4w0,16w0x15b3): matched_wire_ready(2w3,16w0x49c0,16w0x1984,8w0x8a,16w0x1469,16w14136,16w206);
      (1w1,1w0,6w9,4w1,16w0x0ddd): matched_wire_ready(2w2,16w0xc9c1,16w0x0ddd,8w0,16w0,16w58475,16w199);
      (1w1,1w1,6w9,4w1,16w0x0ddd): matched_wire_ready(2w3,16w0x49c1,16w0x01ea,8w0x8a,16w0x1469,16w8095,16w206);
      (1w1,1w0,6w9,4w2,16w0x256f): matched_wire_ready(2w2,16w0xc9c2,16w0x256f,8w0,16w0,16w64510,16w199);
      (1w1,1w1,6w9,4w2,16w0x256f): matched_wire_ready(2w3,16w0x49c2,16w0x2958,8w0x8a,16w0x1469,16w18190,16w206);
      (1w1,1w0,6w9,4w3,16w0x3d01): matched_wire_ready(2w2,16w0xc9c3,16w0x3d01,8w0,16w0,16w5010,16w199);
      (1w1,1w1,6w9,4w3,16w0x3d01): matched_wire_ready(2w3,16w0x49c3,16w0x3136,8w0x8a,16w0x1469,16w20205,16w206);
      (1w1,1w0,6w9,4w4,16w0x0c46): matched_wire_ready(2w2,16w0xc9c4,16w0x0c46,8w0,16w0,16w58071,16w199);
      (1w1,1w1,6w9,4w4,16w0x0c46): matched_wire_ready(2w3,16w0x49c4,16w0x0071,8w0x8a,16w0x1469,16w7721,16w206);
      (1w1,1w0,6w10,4w0,16w0x8165): matched_wire_ready(2w2,16w0xcac0,16w0x8165,8w0,16w0,16w22771,16w199);
      (1w1,1w1,6w10,4w0,16w0x8165): matched_wire_ready(2w3,16w0x4ac0,16w0x8d52,8w0x8b,16w0x067f,16w40732,16w206);
      (1w1,1w0,6w10,4w1,16w0x990b): matched_wire_ready(2w2,16w0xcac1,16w0x990b,8w0,16w0,16w28826,16w199);
      (1w1,1w1,6w10,4w1,16w0x990b): matched_wire_ready(2w3,16w0x4ac1,16w0x953c,8w0x8b,16w0x067f,16w42759,16w206);
      (1w1,1w0,6w10,4w2,16w0xb1b9): matched_wire_ready(2w2,16w0xcac2,16w0xb1b9,8w0,16w0,16w35145,16w199);
      (1w1,1w1,6w10,4w2,16w0xb1b9): matched_wire_ready(2w3,16w0x4ac2,16w0xbd8e,8w0x8b,16w0x067f,16w53082,16w206);
      (1w1,1w0,6w10,4w3,16w0xa9d7): matched_wire_ready(2w2,16w0xcac3,16w0xa9d7,8w0,16w0,16w33128,16w199);
      (1w1,1w1,6w10,4w3,16w0xa9d7): matched_wire_ready(2w3,16w0x4ac3,16w0xa5e0,8w0x8b,16w0x067f,16w47021,16w206);
      (1w1,1w0,6w10,4w4,16w0x9890): matched_wire_ready(2w2,16w0xcac4,16w0x9890,8w0,16w0,16w28706,16w199);
      (1w1,1w1,6w10,4w4,16w0x9890): matched_wire_ready(2w3,16w0x4ac4,16w0x94a7,8w0x8b,16w0x067f,16w42613,16w206);
      (1w1,1w0,6w11,4w0,16w0x0d28): matched_wire_ready(2w2,16w0xcbc0,16w0x0d28,8w0,16w0,16w58805,16w199);
      (1w1,1w1,6w11,4w0,16w0x0d28): matched_wire_ready(2w3,16w0x4bc0,16w0x011f,8w0x8c,16w0x781d,16w34439,16w206);
      (1w1,1w0,6w11,4w1,16w0x1546): matched_wire_ready(2w2,16w0xcbc1,16w0x1546,8w0,16w0,16w60884,16w199);
      (1w1,1w1,6w11,4w1,16w0x1546): matched_wire_ready(2w3,16w0x4bc1,16w0x1971,8w0x8c,16w0x781d,16w40666,16w206);
      (1w1,1w0,6w11,4w2,16w0x3df4): matched_wire_ready(2w2,16w0xcbc2,16w0x3df4,8w0,16w0,16w5764,16w199);
      (1w1,1w1,6w11,4w2,16w0x3df4): matched_wire_ready(2w3,16w0x4bc2,16w0x31c3,8w0x8c,16w0x781d,16w46893,16w206);
      (1w1,1w0,6w11,4w3,16w0x259a): matched_wire_ready(2w2,16w0xcbc3,16w0x259a,8w0,16w0,16w65066,16w199);
      (1w1,1w1,6w11,4w3,16w0x259a): matched_wire_ready(2w3,16w0x4bc3,16w0x29ad,8w0x8c,16w0x781d,16w44824,16w206);
      (1w1,1w0,6w11,4w4,16w0x14dd): matched_wire_ready(2w2,16w0xcbc4,16w0x14dd,8w0,16w0,16w60782,16w199);
      (1w1,1w1,6w11,4w4,16w0x14dd): matched_wire_ready(2w3,16w0x4bc4,16w0x18ea,8w0x8c,16w0x781d,16w40534,16w206);
      (1w1,1w0,6w12,4w0,16w0xd085): matched_wire_ready(2w2,16w0xccc0,16w0xd085,8w0,16w0,16w43539,16w199);
      (1w1,1w1,6w12,4w0,16w0xd085): matched_wire_ready(2w3,16w0x4cc0,16w0xdcb2,8w0x8d,16w0x6a0b,16w22025,16w206);
      (1w1,1w0,6w12,4w1,16w0xc8eb): matched_wire_ready(2w2,16w0xccc1,16w0xc8eb,8w0,16w0,16w41594,16w199);
      (1w1,1w1,6w12,4w1,16w0xc8eb): matched_wire_ready(2w3,16w0x4cc1,16w0xc4dc,8w0x8d,16w0x6a0b,16w15924,16w206);
      (1w1,1w0,6w12,4w2,16w0xe059): matched_wire_ready(2w2,16w0xccc2,16w0xe059,8w0,16w0,16w47593,16w199);
      (1w1,1w1,6w12,4w2,16w0xe059): matched_wire_ready(2w3,16w0x4cc2,16w0xec6e,8w0x8d,16w0x6a0b,16w26055,16w206);
      (1w1,1w0,6w12,4w3,16w0xf837): matched_wire_ready(2w2,16w0xccc3,16w0xf837,8w0,16w0,16w53704,16w199);
      (1w1,1w1,6w12,4w3,16w0xf837): matched_wire_ready(2w3,16w0x4cc3,16w0xf400,8w0x8d,16w0x6a0b,16w27994,16w206);
      (1w1,1w0,6w12,4w4,16w0xc970): matched_wire_ready(2w2,16w0xccc4,16w0xc970,8w0,16w0,16w41730,16w199);
      (1w1,1w1,6w12,4w4,16w0xc970): matched_wire_ready(2w3,16w0x4cc4,16w0xc547,8w0x8d,16w0x6a0b,16w16034,16w206);
      (1w1,1w0,6w13,4w0,16w0x5cc8): matched_wire_ready(2w2,16w0xcdc0,16w0x5cc8,8w0,16w0,16w14166,16w199);
      (1w1,1w1,6w13,4w0,16w0x5cc8): matched_wire_ready(2w3,16w0x4dc0,16w0x50ff,8w0x8e,16w0x5c31,16w48763,16w206);
      (1w1,1w0,6w13,4w1,16w0x44a6): matched_wire_ready(2w2,16w0xcdc1,16w0x44a6,8w0,16w0,16w7989,16w199);
      (1w1,1w1,6w13,4w1,16w0x44a6): matched_wire_ready(2w3,16w0x4dc1,16w0x4891,8w0x8e,16w0x5c31,16w46606,16w206);
      (1w1,1w0,6w13,4w2,16w0x6c14): matched_wire_ready(2w2,16w0xcdc2,16w0x6c14,8w0,16w0,16w18084,16w199);
      (1w1,1w1,6w13,4w2,16w0x6c14): matched_wire_ready(2w3,16w0x4dc2,16w0x6023,8w0x8e,16w0x5c31,16w52641,16w206);
      (1w1,1w0,6w13,4w3,16w0x747a): matched_wire_ready(2w2,16w0xcdc3,16w0x747a,8w0,16w0,16w20235,16w199);
      (1w1,1w1,6w13,4w3,16w0x747a): matched_wire_ready(2w3,16w0x4dc3,16w0x784d,8w0x8e,16w0x5c31,16w58828,16w206);
      (1w1,1w0,6w13,4w4,16w0x453d): matched_wire_ready(2w2,16w0xcdc4,16w0x453d,8w0,16w0,16w8143,16w199);
      (1w1,1w1,6w13,4w4,16w0x453d): matched_wire_ready(2w3,16w0x4dc4,16w0x490a,8w0x8e,16w0x5c31,16w46730,16w206);
      (1w1,1w0,6w14,4w0,16w0xc81e): matched_wire_ready(2w2,16w0xcec0,16w0xc81e,8w0,16w0,16w41900,16w199);
      (1w1,1w1,6w14,4w0,16w0xc81e): matched_wire_ready(2w3,16w0x4ec0,16w0xc429,8w0x8f,16w0x4e27,16w9628,16w206);
      (1w1,1w0,6w14,4w1,16w0xd070): matched_wire_ready(2w2,16w0xcec1,16w0xd070,8w0,16w0,16w44031,16w199);
      (1w1,1w1,6w14,4w1,16w0xd070): matched_wire_ready(2w3,16w0x4ec1,16w0xdc47,8w0x8f,16w0x4e27,16w15803,16w206);
      (1w1,1w0,6w14,4w2,16w0xf8c2): matched_wire_ready(2w2,16w0xcec2,16w0xf8c2,8w0,16w0,16w54354,16w199);
      (1w1,1w1,6w14,4w2,16w0xf8c2): matched_wire_ready(2w3,16w0x4ec2,16w0xf4f5,8w0x8f,16w0x4e27,16w22122,16w206);
      (1w1,1w0,6w14,4w3,16w0xe0ac): matched_wire_ready(2w2,16w0xcec3,16w0xe0ac,8w0,16w0,16w48189,16w199);
      (1w1,1w1,6w14,4w3,16w0xe0ac): matched_wire_ready(2w3,16w0x4ec3,16w0xec9b,8w0x8f,16w0x4e27,16w19985,16w206);
      (1w1,1w0,6w14,4w4,16w0xd1eb): matched_wire_ready(2w2,16w0xcec4,16w0xd1eb,8w0,16w0,16w44413,16w199);
      (1w1,1w1,6w14,4w4,16w0xd1eb): matched_wire_ready(2w3,16w0x4ec4,16w0xdddc,8w0x8f,16w0x4e27,16w16211,16w206);
      (1w1,1w0,6w15,4w0,16w0x4453): matched_wire_ready(2w2,16w0xcfc0,16w0x4453,8w0,16w0,16w8417,16w199);
      (1w1,1w1,6w15,4w0,16w0x4453): matched_wire_ready(2w3,16w0x4fc0,16w0x4864,8w0x90,16w0xf9d9,16w22409,16w206);
      (1w1,1w0,6w15,4w1,16w0x5c3d): matched_wire_ready(2w2,16w0xcfc1,16w0x5c3d,8w0,16w0,16w14540,16w199);
      (1w1,1w1,6w15,4w1,16w0x5c3d): matched_wire_ready(2w3,16w0x4fc1,16w0x500a,8w0x90,16w0xf9d9,16w24368,16w206);
      (1w1,1w0,6w15,4w2,16w0x748f): matched_wire_ready(2w2,16w0xcfc2,16w0x748f,8w0,16w0,16w20767,16w199);
      (1w1,1w1,6w15,4w2,16w0x748f): matched_wire_ready(2w3,16w0x4fc2,16w0x78b8,8w0x90,16w0xf9d9,16w34783,16w206);
      (1w1,1w0,6w15,4w3,16w0x6ce1): matched_wire_ready(2w2,16w0xcfc3,16w0x6ce1,8w0,16w0,16w18802,16w199);
      (1w1,1w1,6w15,4w3,16w0x6ce1): matched_wire_ready(2w3,16w0x4fc3,16w0x60d6,8w0x90,16w0xf9d9,16w28670,16w206);
      (1w1,1w0,6w15,4w4,16w0x5da6): matched_wire_ready(2w2,16w0xcfc4,16w0x5da6,8w0,16w0,16w14904,16w199);
      (1w1,1w1,6w15,4w4,16w0x5da6): matched_wire_ready(2w3,16w0x4fc4,16w0x5191,8w0x90,16w0xf9d9,16w24762,16w206);
      (1w1,1w0,6w16,4w0,16w0x56a8): matched_wire_ready(2w2,16w0xd0c0,16w0x56a8,8w0,16w0,16w13366,16w199);
      (1w1,1w1,6w16,4w0,16w0x56a8): matched_wire_ready(2w3,16w0x50c0,16w0x5a9f,8w0x91,16w0xebcf,16w23994,16w206);
      (1w1,1w0,6w16,4w1,16w0x4ec6): matched_wire_ready(2w2,16w0xd0c1,16w0x4ec6,8w0,16w0,16w11349,16w199);
      (1w1,1w1,6w16,4w1,16w0x4ec6): matched_wire_ready(2w3,16w0x50c1,16w0x42f1,8w0x91,16w0xebcf,16w17933,16w206);
      (1w1,1w0,6w16,4w2,16w0x6674): matched_wire_ready(2w2,16w0xd0c2,16w0x6674,8w0,16w0,16w17412,16w199);
      (1w1,1w1,6w16,4w2,16w0x6674): matched_wire_ready(2w3,16w0x50c2,16w0x6a43,8w0x91,16w0xebcf,16w28000,16w206);
      (1w1,1w0,6w16,4w3,16w0x7e1a): matched_wire_ready(2w2,16w0xd0c3,16w0x7e1a,8w0,16w0,16w23467,16w199);
      (1w1,1w1,6w16,4w3,16w0x7e1a): matched_wire_ready(2w3,16w0x50c3,16w0x722d,8w0x91,16w0xebcf,16w30027,16w206);
      (1w1,1w0,6w16,4w4,16w0x4f5d): matched_wire_ready(2w2,16w0xd0c4,16w0x4f5d,8w0,16w0,16w11503,16w199);
      (1w1,1w1,6w16,4w4,16w0x4f5d): matched_wire_ready(2w3,16w0x50c4,16w0x436a,8w0x91,16w0xebcf,16w18057,16w206);
      (1w1,1w0,6w17,4w0,16w0xdae5): matched_wire_ready(2w2,16w0xd1c0,16w0xdae5,8w0,16w0,16w47475,16w199);
      (1w1,1w1,6w17,4w0,16w0xdae5): matched_wire_ready(2w3,16w0x51c0,16w0xd6d2,8w0x92,16w0xddf5,16w52755,16w206);
      (1w1,1w0,6w17,4w1,16w0xc28b): matched_wire_ready(2w2,16w0xd1c1,16w0xc28b,8w0,16w0,16w41242,16w199);
      (1w1,1w1,6w17,4w1,16w0xc28b): matched_wire_ready(2w3,16w0x51c1,16w0xcebc,8w0x92,16w0xddf5,16w50686,16w206);
      (1w1,1w0,6w17,4w2,16w0xea39): matched_wire_ready(2w2,16w0xd1c2,16w0xea39,8w0,16w0,16w51401,16w199);
      (1w1,1w1,6w17,4w2,16w0xea39): matched_wire_ready(2w3,16w0x51c2,16w0xe60e,8w0x92,16w0xddf5,16w56657,16w206);
      (1w1,1w0,6w17,4w3,16w0xf257): matched_wire_ready(2w2,16w0xd1c3,16w0xf257,8w0,16w0,16w53480,16w199);
      (1w1,1w1,6w17,4w3,16w0xf257): matched_wire_ready(2w3,16w0x51c3,16w0xfe60,8w0x92,16w0xddf5,16w62884,16w206);
      (1w1,1w0,6w17,4w4,16w0xc310): matched_wire_ready(2w2,16w0xd1c4,16w0xc310,8w0,16w0,16w41378,16w199);
      (1w1,1w1,6w17,4w4,16w0xc310): matched_wire_ready(2w3,16w0x51c4,16w0xcf27,8w0x92,16w0xddf5,16w50796,16w206);
      (1w1,1w0,6w18,4w0,16w0x4e33): matched_wire_ready(2w2,16w0xd2c0,16w0x4e33,8w0,16w0,16w11713,16w199);
      (1w1,1w1,6w18,4w0,16w0x4e33): matched_wire_ready(2w3,16w0x52c0,16w0x4204,8w0x93,16w0xcfe3,16w11571,16w206);
      (1w1,1w0,6w18,4w1,16w0x565d): matched_wire_ready(2w2,16w0xd2c1,16w0x565d,8w0,16w0,16w13804,16w199);
      (1w1,1w1,6w18,4w1,16w0x565d): matched_wire_ready(2w3,16w0x52c1,16w0x5a6a,8w0x93,16w0xcfe3,16w17818,16w206);
      (1w1,1w0,6w18,4w2,16w0x7eef): matched_wire_ready(2w2,16w0xd2c2,16w0x7eef,8w0,16w0,16w24191,16w199);
      (1w1,1w1,6w18,4w2,16w0x7eef): matched_wire_ready(2w3,16w0x52c2,16w0x72d8,8w0x93,16w0xcfe3,16w24073,16w206);
      (1w1,1w0,6w18,4w3,16w0x6681): matched_wire_ready(2w2,16w0xd2c3,16w0x6681,8w0,16w0,16w17938,16w199);
      (1w1,1w1,6w18,4w3,16w0x6681): matched_wire_ready(2w3,16w0x52c3,16w0x6ab6,8w0x93,16w0xcfe3,16w21992,16w206);
      (1w1,1w0,6w18,4w4,16w0x57c6): matched_wire_ready(2w2,16w0xd2c4,16w0x57c6,8w0,16w0,16w14168,16w199);
      (1w1,1w1,6w18,4w4,16w0x57c6): matched_wire_ready(2w3,16w0x52c4,16w0x5bf1,8w0x93,16w0xcfe3,16w18212,16w206);
      (1w1,1w0,6w19,4w0,16w0xc27e): matched_wire_ready(2w2,16w0xd3c0,16w0xc27e,8w0,16w0,16w41740,16w199);
      (1w1,1w1,6w19,4w0,16w0xc27e): matched_wire_ready(2w3,16w0x53c0,16w0xce49,8w0x94,16w0xb181,16w40214,16w206);
      (1w1,1w0,6w19,4w1,16w0xda10): matched_wire_ready(2w2,16w0xd3c1,16w0xda10,8w0,16w0,16w47775,16w199);
      (1w1,1w1,6w19,4w1,16w0xda10): matched_wire_ready(2w3,16w0x53c1,16w0xd627,8w0x94,16w0xb181,16w42229,16w206);
      (1w1,1w0,6w19,4w2,16w0xf2a2): matched_wire_ready(2w2,16w0xd3c2,16w0xf2a2,8w0,16w0,16w54066,16w199);
      (1w1,1w1,6w19,4w2,16w0xf2a2): matched_wire_ready(2w3,16w0x53c2,16w0xfe95,8w0x94,16w0xb181,16w52580,16w206);
      (1w1,1w0,6w19,4w3,16w0xeacc): matched_wire_ready(2w2,16w0xd3c3,16w0xeacc,8w0,16w0,16w52061,16w199);
      (1w1,1w1,6w19,4w3,16w0xeacc): matched_wire_ready(2w3,16w0x53c3,16w0xe6fb,8w0x94,16w0xb181,16w46539,16w206);
      (1w1,1w0,6w19,4w4,16w0xdb8b): matched_wire_ready(2w2,16w0xd3c4,16w0xdb8b,8w0,16w0,16w48157,16w199);
      (1w1,1w1,6w19,4w4,16w0xdb8b): matched_wire_ready(2w3,16w0x53c4,16w0xd7bc,8w0x94,16w0xb181,16w42637,16w206);
      (1w1,1w0,6w20,4w0,16w0x1fd3): matched_wire_ready(2w2,16w0xd4c0,16w0x1fd3,8w0,16w0,16w353,16w199);
      (1w1,1w1,6w20,4w0,16w0x1fd3): matched_wire_ready(2w3,16w0x54c0,16w0x13e4,8w0x95,16w0xa397,16w54982,16w206);
      (1w1,1w0,6w20,4w1,16w0x07bd): matched_wire_ready(2w2,16w0xd4c1,16w0x07bd,8w0,16w0,16w59723,16w199);
      (1w1,1w1,6w20,4w1,16w0x07bd): matched_wire_ready(2w3,16w0x54c1,16w0x0b8a,8w0x95,16w0xa397,16w52845,16w206);
      (1w1,1w0,6w20,4w2,16w0x2f0f): matched_wire_ready(2w2,16w0xd4c2,16w0x2f0f,8w0,16w0,16w4255,16w199);
      (1w1,1w1,6w20,4w2,16w0x2f0f): matched_wire_ready(2w3,16w0x54c2,16w0x2338,8w0x95,16w0xa397,16w58908,16w206);
      (1w1,1w0,6w20,4w3,16w0x3761): matched_wire_ready(2w2,16w0xd4c3,16w0x3761,8w0,16w0,16w6386,16w199);
      (1w1,1w1,6w20,4w3,16w0x3761): matched_wire_ready(2w3,16w0x54c3,16w0x3b56,8w0x95,16w0xa397,16w65083,16w206);
      (1w1,1w0,6w20,4w4,16w0x0626): matched_wire_ready(2w2,16w0xd4c4,16w0x0626,8w0,16w0,16w59319,16w199);
      (1w1,1w1,6w20,4w4,16w0x0626): matched_wire_ready(2w3,16w0x54c4,16w0x0a11,8w0x95,16w0xa397,16w52471,16w206);
      (1w1,1w0,6w21,4w0,16w0x939e): matched_wire_ready(2w2,16w0xd5c0,16w0x939e,8w0,16w0,16w30252,16w199);
      (1w1,1w1,6w21,4w0,16w0x939e): matched_wire_ready(2w3,16w0x55c0,16w0x9fa9,8w0x96,16w0x95ad,16w22178,16w206);
      (1w1,1w0,6w21,4w1,16w0x8bf0): matched_wire_ready(2w2,16w0xd5c1,16w0x8bf0,8w0,16w0,16w28287,16w199);
      (1w1,1w1,6w21,4w1,16w0x8bf0): matched_wire_ready(2w3,16w0x55c1,16w0x87c7,8w0x96,16w0x95ad,16w16065,16w206);
      (1w1,1w0,6w21,4w2,16w0xa342): matched_wire_ready(2w2,16w0xd5c2,16w0xa342,8w0,16w0,16w34258,16w199);
      (1w1,1w1,6w21,4w2,16w0xa342): matched_wire_ready(2w3,16w0x55c2,16w0xaf75,8w0x96,16w0x95ad,16w26224,16w206);
      (1w1,1w0,6w21,4w3,16w0xbb2c): matched_wire_ready(2w2,16w0xd5c3,16w0xbb2c,8w0,16w0,16w40381,16w199);
      (1w1,1w1,6w21,4w3,16w0xbb2c): matched_wire_ready(2w3,16w0x55c3,16w0xb71b,8w0x96,16w0x95ad,16w28183,16w206);
      (1w1,1w0,6w21,4w4,16w0x8a6b): matched_wire_ready(2w2,16w0xd5c4,16w0x8a6b,8w0,16w0,16w27901,16w199);
      (1w1,1w1,6w21,4w4,16w0x8a6b): matched_wire_ready(2w3,16w0x55c4,16w0x865c,8w0x96,16w0x95ad,16w15705,16w206);
      (1w1,1w0,6w22,4w0,16w0x0748): matched_wire_ready(2w2,16w0xd6c0,16w0x0748,8w0,16w0,16w60117,16w199);
      (1w1,1w1,6w22,4w0,16w0x0748): matched_wire_ready(2w3,16w0x56c0,16w0x0b7f,8w0x97,16w0x87bb,16w46725,16w206);
      (1w1,1w0,6w22,4w1,16w0x1f26): matched_wire_ready(2w2,16w0xd6c1,16w0x1f26,8w0,16w0,16w693,16w199);
      (1w1,1w1,6w22,4w1,16w0x1f26): matched_wire_ready(2w3,16w0x56c1,16w0x1311,8w0x97,16w0x87bb,16w48664,16w206);
      (1w1,1w0,6w22,4w2,16w0x3794): matched_wire_ready(2w2,16w0xd6c2,16w0x3794,8w0,16w0,16w6948,16w199);
      (1w1,1w1,6w22,4w2,16w0x3794): matched_wire_ready(2w3,16w0x56c2,16w0x3ba3,8w0x97,16w0x87bb,16w59051,16w206);
      (1w1,1w0,6w22,4w3,16w0x2ffa): matched_wire_ready(2w2,16w0xd6c3,16w0x2ffa,8w0,16w0,16w5003,16w199);
      (1w1,1w1,6w22,4w3,16w0x2ffa): matched_wire_ready(2w3,16w0x56c3,16w0x23cd,8w0x97,16w0x87bb,16w52950,16w206);
      (1w1,1w0,6w22,4w4,16w0x1ebd): matched_wire_ready(2w2,16w0xd6c4,16w0x1ebd,8w0,16w0,16w591,16w199);
      (1w1,1w1,6w22,4w4,16w0x1ebd): matched_wire_ready(2w3,16w0x56c4,16w0x128a,8w0x97,16w0x87bb,16w48532,16w206);
      (1w1,1w0,6w23,4w0,16w0x8b05): matched_wire_ready(2w2,16w0xd7c0,16w0x8b05,8w0,16w0,16w28563,16w199);
      (1w1,1w1,6w23,4w0,16w0x8b05): matched_wire_ready(2w3,16w0x57c0,16w0x8732,8w0x98,16w0x6969,16w5607,16w206);
      (1w1,1w0,6w23,4w1,16w0x936b): matched_wire_ready(2w2,16w0xd7c1,16w0x936b,8w0,16w0,16w30714,16w199);
      (1w1,1w1,6w23,4w1,16w0x936b): matched_wire_ready(2w3,16w0x57c1,16w0x9f5c,8w0x98,16w0x6969,16w11794,16w206);
      (1w1,1w0,6w23,4w2,16w0xbbd9): matched_wire_ready(2w2,16w0xd7c2,16w0xbbd9,8w0,16w0,16w41065,16w199);
      (1w1,1w1,6w23,4w2,16w0xbbd9): matched_wire_ready(2w3,16w0x57c2,16w0xb7ee,8w0x98,16w0x6969,16w18085,16w206);
      (1w1,1w0,6w23,4w3,16w0xa3b7): matched_wire_ready(2w2,16w0xd7c3,16w0xa3b7,8w0,16w0,16w34888,16w199);
      (1w1,1w1,6w23,4w3,16w0xa3b7): matched_wire_ready(2w3,16w0x57c3,16w0xaf80,8w0x98,16w0x6969,16w15928,16w206);
      (1w1,1w0,6w23,4w4,16w0x92f0): matched_wire_ready(2w2,16w0xd7c4,16w0x92f0,8w0,16w0,16w30594,16w199);
      (1w1,1w1,6w23,4w4,16w0x92f0): matched_wire_ready(2w3,16w0x57c4,16w0x9ec7,8w0x98,16w0x6969,16w11648,16w206);
      (1w1,1w0,6w24,4w0,16w0xc45e): matched_wire_ready(2w2,16w0xd8c0,16w0xc45e,8w0,16w0,16w43500,16w199);
      (1w1,1w1,6w24,4w0,16w0xc45e): matched_wire_ready(2w3,16w0x58c0,16w0xc869,8w0x99,16w0x7b7f,16w27444,16w206);
      (1w1,1w0,6w24,4w1,16w0xdc30): matched_wire_ready(2w2,16w0xd8c1,16w0xdc30,8w0,16w0,16w49599,16w199);
      (1w1,1w1,6w24,4w1,16w0xdc30): matched_wire_ready(2w3,16w0x58c1,16w0xd007,8w0x99,16w0x7b7f,16w29395,16w206);
      (1w1,1w0,6w24,4w2,16w0xf482): matched_wire_ready(2w2,16w0xd8c2,16w0xf482,8w0,16w0,16w55826,16w199);
      (1w1,1w1,6w24,4w2,16w0xf482): matched_wire_ready(2w3,16w0x58c2,16w0xf8b5,8w0x99,16w0x7b7f,16w39810,16w206);
      (1w1,1w0,6w24,4w3,16w0xecec): matched_wire_ready(2w2,16w0xd8c3,16w0xecec,8w0,16w0,16w53885,16w199);
      (1w1,1w1,6w24,4w3,16w0xecec): matched_wire_ready(2w3,16w0x58c3,16w0xe0db,8w0x99,16w0x7b7f,16w33705,16w206);
      (1w1,1w0,6w24,4w4,16w0xddab): matched_wire_ready(2w2,16w0xd8c4,16w0xddab,8w0,16w0,16w49981,16w199);
      (1w1,1w1,6w24,4w4,16w0xddab): matched_wire_ready(2w3,16w0x58c4,16w0xd19c,8w0x99,16w0x7b7f,16w29803,16w206);
      (1w1,1w0,6w25,4w0,16w0x4813): matched_wire_ready(2w2,16w0xd9c0,16w0x4813,8w0,16w0,16w11937,16w199);
      (1w1,1w1,6w25,4w0,16w0x4813): matched_wire_ready(2w3,16w0x59c0,16w0x4424,8w0x9a,16w0x4d45,16w47796,16w206);
      (1w1,1w0,6w25,4w1,16w0x507d): matched_wire_ready(2w2,16w0xd9c1,16w0x507d,8w0,16w0,16w14092,16w199);
      (1w1,1w1,6w25,4w1,16w0x507d): matched_wire_ready(2w3,16w0x59c1,16w0x5c4a,8w0x9a,16w0x4d45,16w53979,16w206);
      (1w1,1w0,6w25,4w2,16w0x78cf): matched_wire_ready(2w2,16w0xd9c2,16w0x78cf,8w0,16w0,16w24415,16w199);
      (1w1,1w1,6w25,4w2,16w0x78cf): matched_wire_ready(2w3,16w0x59c2,16w0x74f8,8w0x9a,16w0x4d45,16w60298,16w206);
      (1w1,1w0,6w25,4w3,16w0x60a1): matched_wire_ready(2w2,16w0xd9c3,16w0x60a1,8w0,16w0,16w18226,16w199);
      (1w1,1w1,6w25,4w3,16w0x60a1): matched_wire_ready(2w3,16w0x59c3,16w0x6c96,8w0x9a,16w0x4d45,16w58153,16w206);
      (1w1,1w0,6w25,4w4,16w0x51e6): matched_wire_ready(2w2,16w0xd9c4,16w0x51e6,8w0,16w0,16w14456,16w199);
      (1w1,1w1,6w25,4w4,16w0x51e6): matched_wire_ready(2w3,16w0x59c4,16w0x5dd1,8w0x9a,16w0x4d45,16w54373,16w206);
      (1w1,1w0,6w26,4w0,16w0xdcc5): matched_wire_ready(2w2,16w0xdac0,16w0xdcc5,8w0,16w0,16w50259,16w199);
      (1w1,1w1,6w26,4w0,16w0xdcc5): matched_wire_ready(2w3,16w0x5ac0,16w0xd0f2,8w0x9b,16w0x5f53,16w23441,16w206);
      (1w1,1w0,6w26,4w1,16w0xc4ab): matched_wire_ready(2w2,16w0xdac1,16w0xc4ab,8w0,16w0,16w44090,16w199);
      (1w1,1w1,6w26,4w1,16w0xc4ab): matched_wire_ready(2w3,16w0x5ac1,16w0xc89c,8w0x9b,16w0x5f53,16w21308,16w206);
      (1w1,1w0,6w26,4w2,16w0xec19): matched_wire_ready(2w2,16w0xdac2,16w0xec19,8w0,16w0,16w54185,16w199);
      (1w1,1w1,6w26,4w2,16w0xec19): matched_wire_ready(2w3,16w0x5ac2,16w0xe02e,8w0x9b,16w0x5f53,16w27343,16w206);
      (1w1,1w0,6w26,4w3,16w0xf477): matched_wire_ready(2w2,16w0xdac3,16w0xf477,8w0,16w0,16w56328,16w199);
      (1w1,1w1,6w26,4w3,16w0xf477): matched_wire_ready(2w3,16w0x5ac3,16w0xf840,8w0x9b,16w0x5f53,16w33506,16w206);
      (1w1,1w0,6w26,4w4,16w0xc530): matched_wire_ready(2w2,16w0xdac4,16w0xc530,8w0,16w0,16w44226,16w199);
      (1w1,1w1,6w26,4w4,16w0xc530): matched_wire_ready(2w3,16w0x5ac4,16w0xc907,8w0x9b,16w0x5f53,16w21418,16w206);
      (1w1,1w0,6w27,4w0,16w0x5088): matched_wire_ready(2w2,16w0xdbc0,16w0x5088,8w0,16w0,16w14614,16w199);
      (1w1,1w1,6w27,4w0,16w0x5088): matched_wire_ready(2w3,16w0x5bc0,16w0x5cbf,8w0x9c,16w0x2131,16w43835,16w206);
      (1w1,1w0,6w27,4w1,16w0x48e6): matched_wire_ready(2w2,16w0xdbc1,16w0x48e6,8w0,16w0,16w12661,16w199);
      (1w1,1w1,6w27,4w1,16w0x48e6): matched_wire_ready(2w3,16w0x5bc1,16w0x44d1,8w0x9c,16w0x2131,16w37710,16w206);
      (1w1,1w0,6w27,4w2,16w0x6054): matched_wire_ready(2w2,16w0xdbc2,16w0x6054,8w0,16w0,16w18660,16w199);
      (1w1,1w1,6w27,4w2,16w0x6054): matched_wire_ready(2w3,16w0x5bc2,16w0x6c63,8w0x9c,16w0x2131,16w47841,16w206);
      (1w1,1w0,6w27,4w3,16w0x783a): matched_wire_ready(2w2,16w0xdbc3,16w0x783a,8w0,16w0,16w24779,16w199);
      (1w1,1w1,6w27,4w3,16w0x783a): matched_wire_ready(2w3,16w0x5bc3,16w0x740d,8w0x9c,16w0x2131,16w49804,16w206);
      (1w1,1w0,6w27,4w4,16w0x497d): matched_wire_ready(2w2,16w0xdbc4,16w0x497d,8w0,16w0,16w12815,16w199);
      (1w1,1w1,6w27,4w4,16w0x497d): matched_wire_ready(2w3,16w0x5bc4,16w0x454a,8w0x9c,16w0x2131,16w37834,16w206);
      (1w1,1w0,6w28,4w0,16w0x8d25): matched_wire_ready(2w2,16w0xdcc0,16w0x8d25,8w0,16w0,16w30387,16w199);
      (1w1,1w1,6w28,4w0,16w0x8d25): matched_wire_ready(2w3,16w0x5cc0,16w0x8112,8w0x9d,16w0x3327,16w58244,16w206);
      (1w1,1w0,6w28,4w1,16w0x954b): matched_wire_ready(2w2,16w0xdcc1,16w0x954b,8w0,16w0,16w32474,16w199);
      (1w1,1w1,6w28,4w1,16w0x954b): matched_wire_ready(2w3,16w0x5cc1,16w0x997c,8w0x9d,16w0x3327,16w64495,16w206);
      (1w1,1w0,6w28,4w2,16w0xbdf9): matched_wire_ready(2w2,16w0xdcc2,16w0xbdf9,8w0,16w0,16w42889,16w199);
      (1w1,1w1,6w28,4w2,16w0xbdf9): matched_wire_ready(2w3,16w0x5cc2,16w0xb1ce,8w0x9d,16w0x3327,16w5187,16w206);
      (1w1,1w0,6w28,4w3,16w0xa597): matched_wire_ready(2w2,16w0xdcc3,16w0xa597,8w0,16w0,16w36648,16w199);
      (1w1,1w1,6w28,4w3,16w0xa597): matched_wire_ready(2w3,16w0x5cc3,16w0xa9a0,8w0x9d,16w0x3327,16w3094,16w206);
      (1w1,1w0,6w28,4w4,16w0x94d0): matched_wire_ready(2w2,16w0xdcc4,16w0x94d0,8w0,16w0,16w32354,16w199);
      (1w1,1w1,6w28,4w4,16w0x94d0): matched_wire_ready(2w3,16w0x5cc4,16w0x98e7,8w0x9d,16w0x3327,16w64349,16w206);
      (1w1,1w0,6w29,4w0,16w0x0168): matched_wire_ready(2w2,16w0xddc0,16w0x0168,8w0,16w0,16w60405,16w199);
      (1w1,1w1,6w29,4w0,16w0x0168): matched_wire_ready(2w3,16w0x5dc0,16w0x0d5f,8w0x9e,16w0x051d,16w17351,16w206);
      (1w1,1w0,6w29,4w1,16w0x1906): matched_wire_ready(2w2,16w0xddc1,16w0x1906,8w0,16w0,16w917,16w199);
      (1w1,1w1,6w29,4w1,16w0x1906): matched_wire_ready(2w3,16w0x5dc1,16w0x1531,8w0x9e,16w0x051d,16w19354,16w206);
      (1w1,1w0,6w29,4w2,16w0x31b4): matched_wire_ready(2w2,16w0xddc2,16w0x31b4,8w0,16w0,16w7236,16w199);
      (1w1,1w1,6w29,4w2,16w0x31b4): matched_wire_ready(2w3,16w0x5dc2,16w0x3d83,8w0x9e,16w0x051d,16w29677,16w206);
      (1w1,1w0,6w29,4w3,16w0x29da): matched_wire_ready(2w2,16w0xddc3,16w0x29da,8w0,16w0,16w5227,16w199);
      (1w1,1w1,6w29,4w3,16w0x29da): matched_wire_ready(2w3,16w0x5dc3,16w0x25ed,8w0x9e,16w0x051d,16w23640,16w206);
      (1w1,1w0,6w29,4w4,16w0x189d): matched_wire_ready(2w2,16w0xddc4,16w0x189d,8w0,16w0,16w815,16w199);
      (1w1,1w1,6w29,4w4,16w0x189d): matched_wire_ready(2w3,16w0x5dc4,16w0x14aa,8w0x9e,16w0x051d,16w19222,16w206);
      (1w1,1w0,6w30,4w0,16w0x95be): matched_wire_ready(2w2,16w0xdec0,16w0x95be,8w0,16w0,16w33100,16w199);
      (1w1,1w1,6w30,4w0,16w0x95be): matched_wire_ready(2w3,16w0x5ec0,16w0x9989,8w0x9f,16w0x170b,16w58335,16w206);
      (1w1,1w0,6w30,4w1,16w0x8dd0): matched_wire_ready(2w2,16w0xdec1,16w0x8dd0,8w0,16w0,16w31071,16w199);
      (1w1,1w1,6w30,4w1,16w0x8dd0): matched_wire_ready(2w3,16w0x5ec1,16w0x81e7,8w0x9f,16w0x170b,16w52286,16w206);
      (1w1,1w0,6w30,4w2,16w0xa562): matched_wire_ready(2w2,16w0xdec2,16w0xa562,8w0,16w0,16w37106,16w199);
      (1w1,1w1,6w30,4w2,16w0xa562): matched_wire_ready(2w3,16w0x5ec2,16w0xa955,8w0x9f,16w0x170b,16w62381,16w206);
      (1w1,1w0,6w30,4w3,16w0xbd0c): matched_wire_ready(2w2,16w0xdec3,16w0xbd0c,8w0,16w0,16w43165,16w199);
      (1w1,1w1,6w30,4w3,16w0xbd0c): matched_wire_ready(2w3,16w0x5ec3,16w0xb13b,8w0x9f,16w0x170b,16w64404,16w206);
      (1w1,1w0,6w30,4w4,16w0x8c4b): matched_wire_ready(2w2,16w0xdec4,16w0x8c4b,8w0,16w0,16w30685,16w199);
      (1w1,1w1,6w30,4w4,16w0x8c4b): matched_wire_ready(2w3,16w0x5ec4,16w0x807c,8w0x9f,16w0x170b,16w51926,16w206);
      (1w1,1w0,6w31,4w0,16w0x19f3): matched_wire_ready(2w2,16w0xdfc0,16w0x19f3,8w0,16w0,16w1665,16w199);
      (1w1,1w1,6w31,4w0,16w0x19f3): matched_wire_ready(2w3,16w0x5fc0,16w0x15c4,8w0xa0,16w0x12ad,16w23996,16w206);
      (1w1,1w0,6w31,4w1,16w0x019d): matched_wire_ready(2w2,16w0xdfc1,16w0x019d,8w0,16w0,16w60971,16w199);
      (1w1,1w1,6w31,4w1,16w0x019d): matched_wire_ready(2w3,16w0x5fc1,16w0x0daa,8w0xa0,16w0x12ad,16w21923,16w206);
      (1w1,1w0,6w31,4w2,16w0x292f): matched_wire_ready(2w2,16w0xdfc2,16w0x292f,8w0,16w0,16w5567,16w199);
      (1w1,1w1,6w31,4w2,16w0x292f): matched_wire_ready(2w3,16w0x5fc2,16w0x2518,8w0xa0,16w0x12ad,16w27922,16w206);
      (1w1,1w0,6w31,4w3,16w0x3141): matched_wire_ready(2w2,16w0xdfc3,16w0x3141,8w0,16w0,16w7634,16w199);
      (1w1,1w1,6w31,4w3,16w0x3141): matched_wire_ready(2w3,16w0x5fc3,16w0x3d76,8w0xa0,16w0x12ad,16w34161,16w206);
      (1w1,1w0,6w31,4w4,16w0x0006): matched_wire_ready(2w2,16w0xdfc4,16w0x0006,8w0,16w0,16w60567,16w199);
      (1w1,1w1,6w31,4w4,16w0x0006): matched_wire_ready(2w3,16w0x5fc4,16w0x0c31,8w0xa0,16w0x12ad,16w21549,16w206);
      (1w1,1w0,6w32,4w0,16w0xc805): matched_wire_ready(2w2,16w0xe0c0,16w0xc805,8w0,16w0,16w46483,16w199);
      (1w1,1w1,6w32,4w0,16w0xc805): matched_wire_ready(2w3,16w0x60c0,16w0xc432,8w0xa1,16w0x00bb,16w64568,16w206);
      (1w1,1w0,6w32,4w1,16w0xd06b): matched_wire_ready(2w2,16w0xe0c1,16w0xd06b,8w0,16w0,16w48634,16w199);
      (1w1,1w1,6w32,4w1,16w0xd06b): matched_wire_ready(2w3,16w0x60c1,16w0xdc5c,8w0xa1,16w0x00bb,16w5220,16w206);
      (1w1,1w0,6w32,4w2,16w0xf8d9): matched_wire_ready(2w2,16w0xe0c2,16w0xf8d9,8w0,16w0,16w58985,16w199);
      (1w1,1w1,6w32,4w2,16w0xf8d9): matched_wire_ready(2w3,16w0x60c2,16w0xf4ee,8w0xa1,16w0x00bb,16w11511,16w206);
      (1w1,1w0,6w32,4w3,16w0xe0b7): matched_wire_ready(2w2,16w0xe0c3,16w0xe0b7,8w0,16w0,16w52808,16w199);
      (1w1,1w1,6w32,4w3,16w0xe0b7): matched_wire_ready(2w3,16w0x60c3,16w0xec80,8w0xa1,16w0x00bb,16w9354,16w206);
      (1w1,1w0,6w32,4w4,16w0xd1f0): matched_wire_ready(2w2,16w0xe0c4,16w0xd1f0,8w0,16w0,16w49026,16w199);
      (1w1,1w1,6w32,4w4,16w0xd1f0): matched_wire_ready(2w3,16w0x60c4,16w0xddc7,8w0xa1,16w0x00bb,16w5586,16w206);
      (1w1,1w0,6w33,4w0,16w0x4448): matched_wire_ready(2w2,16w0xe1c0,16w0x4448,8w0,16w0,16w13014,16w199);
      (1w1,1w1,6w33,4w0,16w0x4448): matched_wire_ready(2w3,16w0x61c0,16w0x487f,8w0xa2,16w0x3681,16w47179,16w206);
      (1w1,1w0,6w33,4w1,16w0x5c26): matched_wire_ready(2w2,16w0xe1c1,16w0x5c26,8w0,16w0,16w19125,16w199);
      (1w1,1w1,6w33,4w1,16w0x5c26): matched_wire_ready(2w3,16w0x61c1,16w0x5011,8w0xa2,16w0x3681,16w49118,16w206);
      (1w1,1w0,6w33,4w2,16w0x7494): matched_wire_ready(2w2,16w0xe1c2,16w0x7494,8w0,16w0,16w25380,16w199);
      (1w1,1w1,6w33,4w2,16w0x7494): matched_wire_ready(2w3,16w0x61c2,16w0x78a3,8w0xa2,16w0x3681,16w59505,16w206);
      (1w1,1w0,6w33,4w3,16w0x6cfa): matched_wire_ready(2w2,16w0xe1c3,16w0x6cfa,8w0,16w0,16w23435,16w199);
      (1w1,1w1,6w33,4w3,16w0x6cfa): matched_wire_ready(2w3,16w0x61c3,16w0x60cd,8w0xa2,16w0x3681,16w53404,16w206);
      (1w1,1w0,6w33,4w4,16w0x5dbd): matched_wire_ready(2w2,16w0xe1c4,16w0x5dbd,8w0,16w0,16w19535,16w199);
      (1w1,1w1,6w33,4w4,16w0x5dbd): matched_wire_ready(2w3,16w0x61c4,16w0x518a,8w0xa2,16w0x3681,16w49498,16w206);
      (1w1,1w0,6w34,4w0,16w0xd09e): matched_wire_ready(2w2,16w0xe2c0,16w0xd09e,8w0,16w0,16w49196,16w199);
      (1w1,1w1,6w34,4w0,16w0xd09e): matched_wire_ready(2w3,16w0x62c0,16w0xdca9,8w0xa3,16w0x2497,16w15500,16w206);
      (1w1,1w0,6w34,4w1,16w0xc8f0): matched_wire_ready(2w2,16w0xe2c1,16w0xc8f0,8w0,16w0,16w47231,16w199);
      (1w1,1w1,6w34,4w1,16w0xc8f0): matched_wire_ready(2w3,16w0x62c1,16w0xc4c7,8w0xa3,16w0x2497,16w9387,16w206);
      (1w1,1w0,6w34,4w2,16w0xe042): matched_wire_ready(2w2,16w0xe2c2,16w0xe042,8w0,16w0,16w53202,16w199);
      (1w1,1w1,6w34,4w2,16w0xe042): matched_wire_ready(2w3,16w0x62c2,16w0xec75,8w0xa3,16w0x2497,16w19546,16w206);
      (1w1,1w0,6w34,4w3,16w0xf82c): matched_wire_ready(2w2,16w0xe2c3,16w0xf82c,8w0,16w0,16w59325,16w199);
      (1w1,1w1,6w34,4w3,16w0xf82c): matched_wire_ready(2w3,16w0x62c3,16w0xf41b,8w0xa3,16w0x2497,16w21505,16w206);
      (1w1,1w0,6w34,4w4,16w0xc96b): matched_wire_ready(2w2,16w0xe2c4,16w0xc96b,8w0,16w0,16w47357,16w199);
      (1w1,1w1,6w34,4w4,16w0xc96b): matched_wire_ready(2w3,16w0x62c4,16w0xc55c,8w0xa3,16w0x2497,16w9539,16w206);
      (1w1,1w0,6w35,4w0,16w0x5cd3): matched_wire_ready(2w2,16w0xe3c0,16w0x5cd3,8w0,16w0,16w19809,16w199);
      (1w1,1w1,6w35,4w0,16w0x5cd3): matched_wire_ready(2w3,16w0x63c0,16w0x50e4,8w0xa4,16w0x5af5,16w59684,16w206);
      (1w1,1w0,6w35,4w1,16w0x44bd): matched_wire_ready(2w2,16w0xe3c1,16w0x44bd,8w0,16w0,16w13644,16w199);
      (1w1,1w1,6w35,4w1,16w0x44bd): matched_wire_ready(2w3,16w0x63c1,16w0x488a,8w0xa4,16w0x5af5,16w57547,16w206);
      (1w1,1w0,6w35,4w2,16w0x6c0f): matched_wire_ready(2w2,16w0xe3c2,16w0x6c0f,8w0,16w0,16w23711,16w199);
      (1w1,1w1,6w35,4w2,16w0x6c0f): matched_wire_ready(2w3,16w0x63c2,16w0x6038,8w0xa4,16w0x5af5,16w63610,16w206);
      (1w1,1w0,6w35,4w3,16w0x7461): matched_wire_ready(2w2,16w0xe3c3,16w0x7461,8w0,16w0,16w25842,16w199);
      (1w1,1w1,6w35,4w3,16w0x7461): matched_wire_ready(2w3,16w0x63c3,16w0x7856,8w0xa4,16w0x5af5,16w4250,16w206);
      (1w1,1w0,6w35,4w4,16w0x4526): matched_wire_ready(2w2,16w0xe3c4,16w0x4526,8w0,16w0,16w13752,16w199);
      (1w1,1w1,6w35,4w4,16w0x4526): matched_wire_ready(2w3,16w0x63c4,16w0x4911,8w0xa4,16w0x5af5,16w57685,16w206);
      (1w1,1w0,6w36,4w0,16w0x817e): matched_wire_ready(2w2,16w0xe4c0,16w0x817e,8w0,16w0,16w29452,16w199);
      (1w1,1w1,6w36,4w0,16w0x817e): matched_wire_ready(2w3,16w0x64c0,16w0x8d49,8w0xa5,16w0x48e3,16w5496,16w206);
      (1w1,1w0,6w36,4w1,16w0x9910): matched_wire_ready(2w2,16w0xe4c1,16w0x9910,8w0,16w0,16w35487,16w199);
      (1w1,1w1,6w36,4w1,16w0x9910): matched_wire_ready(2w3,16w0x64c1,16w0x9527,8w0xa5,16w0x48e3,16w7511,16w206);
      (1w1,1w0,6w36,4w2,16w0xb1a2): matched_wire_ready(2w2,16w0xe4c2,16w0xb1a2,8w0,16w0,16w41778,16w199);
      (1w1,1w1,6w36,4w2,16w0xb1a2): matched_wire_ready(2w3,16w0x64c2,16w0xbd95,8w0xa5,16w0x48e3,16w17862,16w206);
      (1w1,1w0,6w36,4w3,16w0xa9cc): matched_wire_ready(2w2,16w0xe4c3,16w0xa9cc,8w0,16w0,16w39773,16w199);
      (1w1,1w1,6w36,4w3,16w0xa9cc): matched_wire_ready(2w3,16w0x64c3,16w0xa5fb,8w0xa5,16w0x48e3,16w11821,16w206);
      (1w1,1w0,6w36,4w4,16w0x988b): matched_wire_ready(2w2,16w0xe4c4,16w0x988b,8w0,16w0,16w35357,16w199);
      (1w1,1w1,6w36,4w4,16w0x988b): matched_wire_ready(2w3,16w0x64c4,16w0x94bc,8w0xa5,16w0x48e3,16w7407,16w206);
      (1w1,1w0,6w37,4w0,16w0x0d33): matched_wire_ready(2w2,16w0xe5c0,16w0x0d33,8w0,16w0,16w65472,16w199);
      (1w1,1w1,6w37,4w0,16w0x0d33): matched_wire_ready(2w3,16w0x65c0,16w0x0104,8w0xa6,16w0x7ed9,16w49448,16w206);
      (1w1,1w0,6w37,4w1,16w0x155d): matched_wire_ready(2w2,16w0xe5c1,16w0x155d,8w0,16w0,16w2028,16w199);
      (1w1,1w1,6w37,4w1,16w0x155d): matched_wire_ready(2w3,16w0x65c1,16w0x196a,8w0xa6,16w0x7ed9,16w55695,16w206);
      (1w1,1w0,6w37,4w2,16w0x3def): matched_wire_ready(2w2,16w0xe5c2,16w0x3def,8w0,16w0,16w12415,16w199);
      (1w1,1w1,6w37,4w2,16w0x3def): matched_wire_ready(2w3,16w0x65c2,16w0x31d8,8w0xa6,16w0x7ed9,16w61950,16w206);
      (1w1,1w0,6w37,4w3,16w0x2581): matched_wire_ready(2w2,16w0xe5c3,16w0x2581,8w0,16w0,16w6162,16w199);
      (1w1,1w1,6w37,4w3,16w0x2581): matched_wire_ready(2w3,16w0x65c3,16w0x29b6,8w0xa6,16w0x7ed9,16w59869,16w206);
      (1w1,1w0,6w37,4w4,16w0x14c6): matched_wire_ready(2w2,16w0xe5c4,16w0x14c6,8w0,16w0,16w1880,16w199);
      (1w1,1w1,6w37,4w4,16w0x14c6): matched_wire_ready(2w3,16w0x65c4,16w0x18f1,8w0xa6,16w0x7ed9,16w55577,16w206);
      (1w1,1w0,6w38,4w0,16w0x99e5): matched_wire_ready(2w2,16w0xe6c0,16w0x99e5,8w0,16w0,16w36211,16w199);
      (1w1,1w1,6w38,4w0,16w0x99e5): matched_wire_ready(2w3,16w0x66c0,16w0x95d2,8w0xa7,16w0x6ccf,16w17901,16w206);
      (1w1,1w0,6w38,4w1,16w0x818b): matched_wire_ready(2w2,16w0xe6c1,16w0x818b,8w0,16w0,16w29978,16w199);
      (1w1,1w1,6w38,4w1,16w0x818b): matched_wire_ready(2w3,16w0x66c1,16w0x8dbc,8w0xa7,16w0x6ccf,16w15832,16w206);
      (1w1,1w0,6w38,4w2,16w0xa939): matched_wire_ready(2w2,16w0xe6c2,16w0xa939,8w0,16w0,16w40137,16w199);
      (1w1,1w1,6w38,4w2,16w0xa939): matched_wire_ready(2w3,16w0x66c2,16w0xa50e,8w0xa7,16w0x6ccf,16w21803,16w206);
      (1w1,1w0,6w38,4w3,16w0xb157): matched_wire_ready(2w2,16w0xe6c3,16w0xb157,8w0,16w0,16w42216,16w199);
      (1w1,1w1,6w38,4w3,16w0xb157): matched_wire_ready(2w3,16w0x66c3,16w0xbd60,8w0xa7,16w0x6ccf,16w28030,16w206);
      (1w1,1w0,6w38,4w4,16w0x8010): matched_wire_ready(2w2,16w0xe6c4,16w0x8010,8w0,16w0,16w29602,16w199);
      (1w1,1w1,6w38,4w4,16w0x8010): matched_wire_ready(2w3,16w0x66c4,16w0x8c27,8w0xa7,16w0x6ccf,16w15430,16w206);
      (1w1,1w0,6w39,4w0,16w0x15a8): matched_wire_ready(2w2,16w0xe7c0,16w0x15a8,8w0,16w0,16w2614,16w199);
      (1w1,1w1,6w39,4w0,16w0x15a8): matched_wire_ready(2w3,16w0x67c0,16w0x199f,8w0xa8,16w0x821d,16w57607,16w206);
      (1w1,1w0,6w39,4w1,16w0x0dc6): matched_wire_ready(2w2,16w0xe7c1,16w0x0dc6,8w0,16w0,16w597,16w199);
      (1w1,1w1,6w39,4w1,16w0x0dc6): matched_wire_ready(2w3,16w0x67c1,16w0x01f1,8w0xa8,16w0x821d,16w51546,16w206);
      (1w1,1w0,6w39,4w2,16w0x2574): matched_wire_ready(2w2,16w0xe7c2,16w0x2574,8w0,16w0,16w6660,16w199);
      (1w1,1w1,6w39,4w2,16w0x2574): matched_wire_ready(2w3,16w0x67c2,16w0x2943,8w0xa8,16w0x821d,16w61613,16w206);
      (1w1,1w0,6w39,4w3,16w0x3d1a): matched_wire_ready(2w2,16w0xe7c3,16w0x3d1a,8w0,16w0,16w12715,16w199);
      (1w1,1w1,6w39,4w3,16w0x3d1a): matched_wire_ready(2w3,16w0x67c3,16w0x312d,8w0xa8,16w0x821d,16w63640,16w206);
      (1w1,1w0,6w39,4w4,16w0x0c5d): matched_wire_ready(2w2,16w0xe7c4,16w0x0c5d,8w0,16w0,16w239,16w199);
      (1w1,1w1,6w39,4w4,16w0x0c5d): matched_wire_ready(2w3,16w0x67c4,16w0x006a,8w0xa8,16w0x821d,16w51158,16w206);
      (1w1,1w0,6w40,4w0,16w0x5af3): matched_wire_ready(2w2,16w0xe8c0,16w0x5af3,8w0,16w0,16w20609,16w199);
      (1w1,1w1,6w40,4w0,16w0x5af3): matched_wire_ready(2w3,16w0x68c0,16w0x56c4,8w0xa9,16w0x900b,16w11803,16w206);
      (1w1,1w0,6w40,4w1,16w0x429d): matched_wire_ready(2w2,16w0xe8c1,16w0x429d,8w0,16w0,16w14380,16w199);
      (1w1,1w1,6w40,4w1,16w0x429d): matched_wire_ready(2w3,16w0x68c1,16w0x4eaa,8w0xa9,16w0x900b,16w9730,16w206);
      (1w1,1w0,6w40,4w2,16w0x6a2f): matched_wire_ready(2w2,16w0xe8c2,16w0x6a2f,8w0,16w0,16w24511,16w199);
      (1w1,1w1,6w40,4w2,16w0x6a2f): matched_wire_ready(2w3,16w0x68c2,16w0x6618,8w0xa9,16w0x900b,16w15729,16w206);
      (1w1,1w0,6w40,4w3,16w0x7241): matched_wire_ready(2w2,16w0xe8c3,16w0x7241,8w0,16w0,16w26578,16w199);
      (1w1,1w1,6w40,4w3,16w0x7241): matched_wire_ready(2w3,16w0x68c3,16w0x7e76,8w0xa9,16w0x900b,16w21968,16w206);
      (1w1,1w0,6w40,4w4,16w0x4306): matched_wire_ready(2w2,16w0xe8c4,16w0x4306,8w0,16w0,16w14488,16w199);
      (1w1,1w1,6w40,4w4,16w0x4306): matched_wire_ready(2w3,16w0x68c4,16w0x4f31,8w0xa9,16w0x900b,16w9868,16w206);
      (1w1,1w0,6w41,4w0,16w0xd6be): matched_wire_ready(2w2,16w0xe9c0,16w0xd6be,8w0,16w0,16w52556,16w199);
      (1w1,1w1,6w41,4w0,16w0xd6be): matched_wire_ready(2w3,16w0x69c0,16w0xda89,8w0xaa,16w0xa631,16w51718,16w206);
      (1w1,1w0,6w41,4w1,16w0xced0): matched_wire_ready(2w2,16w0xe9c1,16w0xced0,8w0,16w0,16w50527,16w199);
      (1w1,1w1,6w41,4w1,16w0xced0): matched_wire_ready(2w3,16w0x69c1,16w0xc2e7,8w0xaa,16w0xa631,16w45669,16w206);
      (1w1,1w0,6w41,4w2,16w0xe662): matched_wire_ready(2w2,16w0xe9c2,16w0xe662,8w0,16w0,16w56562,16w199);
      (1w1,1w1,6w41,4w2,16w0xe662): matched_wire_ready(2w3,16w0x69c2,16w0xea55,8w0xaa,16w0xa631,16w55764,16w206);
      (1w1,1w0,6w41,4w3,16w0xfe0c): matched_wire_ready(2w2,16w0xe9c3,16w0xfe0c,8w0,16w0,16w62621,16w199);
      (1w1,1w1,6w41,4w3,16w0xfe0c): matched_wire_ready(2w3,16w0x69c3,16w0xf23b,8w0xaa,16w0xa631,16w57787,16w206);
      (1w1,1w0,6w41,4w4,16w0xcf4b): matched_wire_ready(2w2,16w0xe9c4,16w0xcf4b,8w0,16w0,16w50653,16w199);
      (1w1,1w1,6w41,4w4,16w0xcf4b): matched_wire_ready(2w3,16w0x69c4,16w0xc37c,8w0xaa,16w0xa631,16w45821,16w206);
      (1w1,1w0,6w42,4w0,16w0x4268): matched_wire_ready(2w2,16w0xeac0,16w0x4268,8w0,16w0,16w14838,16w199);
      (1w1,1w1,6w42,4w0,16w0x4268): matched_wire_ready(2w3,16w0x6ac0,16w0x4e5f,8w0xab,16w0xb427,16w19922,16w206);
      (1w1,1w0,6w42,4w1,16w0x5a06): matched_wire_ready(2w2,16w0xeac1,16w0x5a06,8w0,16w0,16w20885,16w199);
      (1w1,1w1,6w42,4w1,16w0x5a06): matched_wire_ready(2w3,16w0x6ac1,16w0x5631,8w0xab,16w0xb427,16w21925,16w206);
      (1w1,1w0,6w42,4w2,16w0x72b4): matched_wire_ready(2w2,16w0xeac2,16w0x72b4,8w0,16w0,16w27204,16w199);
      (1w1,1w1,6w42,4w2,16w0x72b4): matched_wire_ready(2w3,16w0x6ac2,16w0x7e83,8w0xab,16w0xb427,16w32248,16w206);
      (1w1,1w0,6w42,4w3,16w0x6ada): matched_wire_ready(2w2,16w0xeac3,16w0x6ada,8w0,16w0,16w25195,16w199);
      (1w1,1w1,6w42,4w3,16w0x6ada): matched_wire_ready(2w3,16w0x6ac3,16w0x66ed,8w0xab,16w0xb427,16w26211,16w206);
      (1w1,1w0,6w42,4w4,16w0x5b9d): matched_wire_ready(2w2,16w0xeac4,16w0x5b9d,8w0,16w0,16w21295,16w199);
      (1w1,1w1,6w42,4w4,16w0x5b9d): matched_wire_ready(2w3,16w0x6ac4,16w0x57aa,8w0xab,16w0xb427,16w22305,16w206);
      (1w1,1w0,6w43,4w0,16w0xce25): matched_wire_ready(2w2,16w0xebc0,16w0xce25,8w0,16w0,16w50867,16w199);
      (1w1,1w1,6w43,4w0,16w0xce25): matched_wire_ready(2w3,16w0x6bc0,16w0xc212,8w0xac,16w0xca45,16w55715,16w206);
      (1w1,1w0,6w43,4w1,16w0xd64b): matched_wire_ready(2w2,16w0xebc1,16w0xd64b,8w0,16w0,16w52954,16w199);
      (1w1,1w1,6w43,4w1,16w0xd64b): matched_wire_ready(2w3,16w0x6bc1,16w0xda7c,8w0xac,16w0xca45,16w61966,16w206);
      (1w1,1w0,6w43,4w2,16w0xfef9): matched_wire_ready(2w2,16w0xebc2,16w0xfef9,8w0,16w0,16w63369,16w199);
      (1w1,1w1,6w43,4w2,16w0xfef9): matched_wire_ready(2w3,16w0x6bc2,16w0xf2ce,8w0xac,16w0xca45,16w2658,16w206);
      (1w1,1w0,6w43,4w3,16w0xe697): matched_wire_ready(2w2,16w0xebc3,16w0xe697,8w0,16w0,16w57128,16w199);
      (1w1,1w1,6w43,4w3,16w0xe697): matched_wire_ready(2w3,16w0x6bc3,16w0xeaa0,8w0xac,16w0xca45,16w565,16w206);
      (1w1,1w0,6w43,4w4,16w0xd7d0): matched_wire_ready(2w2,16w0xebc4,16w0xd7d0,8w0,16w0,16w53346,16w199);
      (1w1,1w1,6w43,4w4,16w0xd7d0): matched_wire_ready(2w3,16w0x6bc4,16w0xdbe7,8w0xac,16w0xca45,16w62332,16w206);
      (1w1,1w0,6w44,4w0,16w0x1388): matched_wire_ready(2w2,16w0xecc0,16w0x1388,8w0,16w0,16w3350,16w199);
      (1w1,1w1,6w44,4w0,16w0x1388): matched_wire_ready(2w3,16w0x6cc0,16w0x1fbf,8w0xad,16w0xd853,16w18270,16w206);
      (1w1,1w0,6w44,4w1,16w0x0be6): matched_wire_ready(2w2,16w0xecc1,16w0x0be6,8w0,16w0,16w1397,16w199);
      (1w1,1w1,6w44,4w1,16w0x0be6): matched_wire_ready(2w3,16w0x6cc1,16w0x07d1,8w0xad,16w0xd853,16w12145,16w206);
      (1w1,1w0,6w44,4w2,16w0x2354): matched_wire_ready(2w2,16w0xecc2,16w0x2354,8w0,16w0,16w7396,16w199);
      (1w1,1w1,6w44,4w2,16w0x2354): matched_wire_ready(2w3,16w0x6cc2,16w0x2f63,8w0xad,16w0xd853,16w22276,16w206);
      (1w1,1w0,6w44,4w3,16w0x3b3a): matched_wire_ready(2w2,16w0xecc3,16w0x3b3a,8w0,16w0,16w13515,16w199);
      (1w1,1w1,6w44,4w3,16w0x3b3a): matched_wire_ready(2w3,16w0x6cc3,16w0x370d,8w0xad,16w0xd853,16w24239,16w206);
      (1w1,1w0,6w44,4w4,16w0x0a7d): matched_wire_ready(2w2,16w0xecc4,16w0x0a7d,8w0,16w0,16w1039,16w199);
      (1w1,1w1,6w44,4w4,16w0x0a7d): matched_wire_ready(2w3,16w0x6cc4,16w0x064a,8w0xad,16w0xd853,16w11757,16w206);
      (1w1,1w0,6w45,4w0,16w0x9fc5): matched_wire_ready(2w2,16w0xedc0,16w0x9fc5,8w0,16w0,16w39507,16w199);
      (1w1,1w1,6w45,4w0,16w0x9fc5): matched_wire_ready(2w3,16w0x6dc0,16w0x93f2,8w0xae,16w0xee69,16w54183,16w206);
      (1w1,1w0,6w45,4w1,16w0x87ab): matched_wire_ready(2w2,16w0xedc1,16w0x87ab,8w0,16w0,16w33338,16w199);
      (1w1,1w1,6w45,4w1,16w0x87ab): matched_wire_ready(2w3,16w0x6dc1,16w0x8b9c,8w0xae,16w0xee69,16w52050,16w206);
      (1w1,1w0,6w45,4w2,16w0xaf19): matched_wire_ready(2w2,16w0xedc2,16w0xaf19,8w0,16w0,16w43433,16w199);
      (1w1,1w1,6w45,4w2,16w0xaf19): matched_wire_ready(2w3,16w0x6dc2,16w0xa32e,8w0xae,16w0xee69,16w58085,16w206);
      (1w1,1w0,6w45,4w3,16w0xb777): matched_wire_ready(2w2,16w0xedc3,16w0xb777,8w0,16w0,16w45576,16w199);
      (1w1,1w1,6w45,4w3,16w0xb777): matched_wire_ready(2w3,16w0x6dc3,16w0xbb40,8w0xae,16w0xee69,16w64248,16w206);
      (1w1,1w0,6w45,4w4,16w0x8630): matched_wire_ready(2w2,16w0xedc4,16w0x8630,8w0,16w0,16w32962,16w199);
      (1w1,1w1,6w45,4w4,16w0x8630): matched_wire_ready(2w3,16w0x6dc4,16w0x8a07,8w0xae,16w0xee69,16w51648,16w206);
      (1w1,1w0,6w46,4w0,16w0x0b13): matched_wire_ready(2w2,16w0xeec0,16w0x0b13,8w0,16w0,16w1697,16w199);
      (1w1,1w1,6w46,4w0,16w0x0b13): matched_wire_ready(2w3,16w0x6ec0,16w0x0724,8w0xaf,16w0xfc7f,16w22255,16w206);
      (1w1,1w0,6w46,4w1,16w0x137d): matched_wire_ready(2w2,16w0xeec1,16w0x137d,8w0,16w0,16w3852,16w199);
      (1w1,1w1,6w46,4w1,16w0x137d): matched_wire_ready(2w3,16w0x6ec1,16w0x1f4a,8w0xaf,16w0xfc7f,16w28438,16w206);
      (1w1,1w0,6w46,4w2,16w0x3bcf): matched_wire_ready(2w2,16w0xeec2,16w0x3bcf,8w0,16w0,16w14175,16w199);
      (1w1,1w1,6w46,4w2,16w0x3bcf): matched_wire_ready(2w3,16w0x6ec2,16w0x37f8,8w0xaf,16w0xfc7f,16w34757,16w206);
      (1w1,1w0,6w46,4w3,16w0x23a1): matched_wire_ready(2w2,16w0xeec3,16w0x23a1,8w0,16w0,16w7986,16w199);
      (1w1,1w1,6w46,4w3,16w0x23a1): matched_wire_ready(2w3,16w0x6ec3,16w0x2f96,8w0xaf,16w0xfc7f,16w32612,16w206);
      (1w1,1w0,6w46,4w4,16w0x12e6): matched_wire_ready(2w2,16w0xeec4,16w0x12e6,8w0,16w0,16w3704,16w199);
      (1w1,1w1,6w46,4w4,16w0x12e6): matched_wire_ready(2w3,16w0x6ec4,16w0x1ed1,8w0xaf,16w0xfc7f,16w28320,16w206);
      (1w1,1w0,6w47,4w0,16w0x875e): matched_wire_ready(2w2,16w0xefc0,16w0x875e,8w0,16w0,16w33772,16w199);
      (1w1,1w1,6w47,4w0,16w0x875e): matched_wire_ready(2w3,16w0x6fc0,16w0x8b69,8w0xb0,16w0x4b81,16w11318,16w206);
      (1w1,1w0,6w47,4w1,16w0x9f30): matched_wire_ready(2w2,16w0xefc1,16w0x9f30,8w0,16w0,16w39871,16w199);
      (1w1,1w1,6w47,4w1,16w0x9f30): matched_wire_ready(2w3,16w0x6fc1,16w0x9307,8w0xb0,16w0x4b81,16w13269,16w206);
      (1w1,1w0,6w47,4w2,16w0xb782): matched_wire_ready(2w2,16w0xefc2,16w0xb782,8w0,16w0,16w46098,16w199);
      (1w1,1w1,6w47,4w2,16w0xb782): matched_wire_ready(2w3,16w0x6fc2,16w0xbbb5,8w0xb0,16w0x4b81,16w23684,16w206);
      (1w1,1w0,6w47,4w3,16w0xafec): matched_wire_ready(2w2,16w0xefc3,16w0xafec,8w0,16w0,16w44157,16w199);
      (1w1,1w1,6w47,4w3,16w0xafec): matched_wire_ready(2w3,16w0x6fc3,16w0xa3db,8w0xb0,16w0x4b81,16w17579,16w206);
      (1w1,1w0,6w47,4w4,16w0x9eab): matched_wire_ready(2w2,16w0xefc4,16w0x9eab,8w0,16w0,16w39741,16w199);
      (1w1,1w1,6w47,4w4,16w0x9eab): matched_wire_ready(2w3,16w0x6fc4,16w0x929c,8w0xb0,16w0x4b81,16w13165,16w206);
      (1w1,1w0,6w48,4w0,16w0x95a5): matched_wire_ready(2w2,16w0xf0c0,16w0x95a5,8w0,16w0,16w37683,16w199);
      (1w1,1w1,6w48,4w0,16w0x95a5): matched_wire_ready(2w3,16w0x70c0,16w0x9992,8w0xb1,16w0x5997,16w19061,16w206);
      (1w1,1w0,6w48,4w1,16w0x8dcb): matched_wire_ready(2w2,16w0xf0c1,16w0x8dcb,8w0,16w0,16w35674,16w199);
      (1w1,1w1,6w48,4w1,16w0x8dcb): matched_wire_ready(2w3,16w0x70c1,16w0x81fc,8w0xb1,16w0x5997,16w13024,16w206);
      (1w1,1w0,6w48,4w2,16w0xa579): matched_wire_ready(2w2,16w0xf0c2,16w0xa579,8w0,16w0,16w41737,16w199);
      (1w1,1w1,6w48,4w2,16w0xa579): matched_wire_ready(2w3,16w0x70c2,16w0xa94e,8w0xb1,16w0x5997,16w23091,16w206);
      (1w1,1w0,6w48,4w3,16w0xbd17): matched_wire_ready(2w2,16w0xf0c3,16w0xbd17,8w0,16w0,16w47784,16w199);
      (1w1,1w1,6w48,4w3,16w0xbd17): matched_wire_ready(2w3,16w0x70c3,16w0xb120,8w0xb1,16w0x5997,16w25094,16w206);
      (1w1,1w0,6w48,4w4,16w0x8c50): matched_wire_ready(2w2,16w0xf0c4,16w0x8c50,8w0,16w0,16w35298,16w199);
      (1w1,1w1,6w48,4w4,16w0x8c50): matched_wire_ready(2w3,16w0x70c4,16w0x8067,8w0xb1,16w0x5997,16w12622,16w206);
      (1w1,1w0,6w49,4w0,16w0x19e8): matched_wire_ready(2w2,16w0xf1c0,16w0x19e8,8w0,16w0,16w6262,16w199);
      (1w1,1w1,6w49,4w0,16w0x19e8): matched_wire_ready(2w3,16w0x71c0,16w0x15df,8w0xb2,16w0x6fad,16w57047,16w206);
      (1w1,1w0,6w49,4w1,16w0x0186): matched_wire_ready(2w2,16w0xf1c1,16w0x0186,8w0,16w0,16w21,16w199);
      (1w1,1w1,6w49,4w1,16w0x0186): matched_wire_ready(2w3,16w0x71c1,16w0x0db1,8w0xb2,16w0x6fad,16w54954,16w206);
      (1w1,1w0,6w49,4w2,16w0x2934): matched_wire_ready(2w2,16w0xf1c2,16w0x2934,8w0,16w0,16w10180,16w199);
      (1w1,1w1,6w49,4w2,16w0x2934): matched_wire_ready(2w3,16w0x71c2,16w0x2503,8w0xb2,16w0x6fad,16w60925,16w206);
      (1w1,1w0,6w49,4w3,16w0x315a): matched_wire_ready(2w2,16w0xf1c3,16w0x315a,8w0,16w0,16w12267,16w199);
      (1w1,1w1,6w49,4w3,16w0x315a): matched_wire_ready(2w3,16w0x71c3,16w0x3d6d,8w0xb2,16w0x6fad,16w1641,16w206);
      (1w1,1w0,6w49,4w4,16w0x001d): matched_wire_ready(2w2,16w0xf1c4,16w0x001d,8w0,16w0,16w65198,16w199);
      (1w1,1w1,6w49,4w4,16w0x001d): matched_wire_ready(2w3,16w0x71c4,16w0x0c2a,8w0xb2,16w0x6fad,16w54566,16w206);
      (1w1,1w0,6w50,4w0,16w0x8d3e): matched_wire_ready(2w2,16w0xf2c0,16w0x8d3e,8w0,16w0,16w36044,16w199);
      (1w1,1w1,6w50,4w0,16w0x8d3e): matched_wire_ready(2w3,16w0x72c0,16w0x8109,8w0xb3,16w0x7dbb,16w23056,16w206);
      (1w1,1w0,6w50,4w1,16w0x9550): matched_wire_ready(2w2,16w0xf2c1,16w0x9550,8w0,16w0,16w38111,16w199);
      (1w1,1w1,6w50,4w1,16w0x9550): matched_wire_ready(2w3,16w0x72c1,16w0x9967,8w0xb3,16w0x7dbb,16w29295,16w206);
      (1w1,1w0,6w50,4w2,16w0xbde2): matched_wire_ready(2w2,16w0xf2c2,16w0xbde2,8w0,16w0,16w48498,16w199);
      (1w1,1w1,6w50,4w2,16w0xbde2): matched_wire_ready(2w3,16w0x72c2,16w0xb1d5,8w0xb3,16w0x7dbb,16w35550,16w206);
      (1w1,1w0,6w50,4w3,16w0xa58c): matched_wire_ready(2w2,16w0xf2c3,16w0xa58c,8w0,16w0,16w42269,16w199);
      (1w1,1w1,6w50,4w3,16w0xa58c): matched_wire_ready(2w3,16w0x72c3,16w0xa9bb,8w0xb3,16w0x7dbb,16w33477,16w206);
      (1w1,1w0,6w50,4w4,16w0x94cb): matched_wire_ready(2w2,16w0xf2c4,16w0x94cb,8w0,16w0,16w37981,16w199);
      (1w1,1w1,6w50,4w4,16w0x94cb): matched_wire_ready(2w3,16w0x72c4,16w0x98fc,8w0xb3,16w0x7dbb,16w29191,16w206);
      (1w1,1w0,6w51,4w0,16w0x0173): matched_wire_ready(2w2,16w0xf3c0,16w0x0173,8w0,16w0,16w513,16w199);
      (1w1,1w1,6w51,4w0,16w0x0173): matched_wire_ready(2w3,16w0x73c0,16w0x0d44,8w0xb4,16w0x03d9,16w28264,16w206);
      (1w1,1w0,6w51,4w1,16w0x191d): matched_wire_ready(2w2,16w0xf3c1,16w0x191d,8w0,16w0,16w6572,16w199);
      (1w1,1w1,6w51,4w1,16w0x191d): matched_wire_ready(2w3,16w0x73c1,16w0x152a,8w0xb4,16w0x03d9,16w30287,16w206);
      (1w1,1w0,6w51,4w2,16w0x31af): matched_wire_ready(2w2,16w0xf3c2,16w0x31af,8w0,16w0,16w12863,16w199);
      (1w1,1w1,6w51,4w2,16w0x31af): matched_wire_ready(2w3,16w0x73c2,16w0x3d98,8w0xb4,16w0x03d9,16w40638,16w206);
      (1w1,1w0,6w51,4w3,16w0x29c1): matched_wire_ready(2w2,16w0xf3c3,16w0x29c1,8w0,16w0,16w10834,16w199);
      (1w1,1w1,6w51,4w3,16w0x29c1): matched_wire_ready(2w3,16w0x73c3,16w0x25f6,8w0xb4,16w0x03d9,16w34589,16w206);
      (1w1,1w0,6w51,4w4,16w0x1886): matched_wire_ready(2w2,16w0xf3c4,16w0x1886,8w0,16w0,16w6424,16w199);
      (1w1,1w1,6w51,4w4,16w0x1886): matched_wire_ready(2w3,16w0x73c4,16w0x14b1,8w0xb4,16w0x03d9,16w30169,16w206);
      (1w1,1w0,6w52,4w0,16w0xdcde): matched_wire_ready(2w2,16w0xf4c0,16w0xdcde,8w0,16w0,16w56940,16w199);
      (1w1,1w1,6w52,4w0,16w0xdcde): matched_wire_ready(2w3,16w0x74c0,16w0xd0e9,8w0xb5,16w0x11cf,16w16900,16w206);
      (1w1,1w0,6w52,4w1,16w0xc4b0): matched_wire_ready(2w2,16w0xf4c1,16w0xc4b0,8w0,16w0,16w50751,16w199);
      (1w1,1w1,6w52,4w1,16w0xc4b0): matched_wire_ready(2w3,16w0x74c1,16w0xc887,8w0xb5,16w0x11cf,16w14755,16w206);
      (1w1,1w0,6w52,4w2,16w0xec02): matched_wire_ready(2w2,16w0xf4c2,16w0xec02,8w0,16w0,16w60818,16w199);
      (1w1,1w1,6w52,4w2,16w0xec02): matched_wire_ready(2w3,16w0x74c2,16w0xe035,8w0xb5,16w0x11cf,16w20818,16w206);
      (1w1,1w0,6w52,4w3,16w0xf46c): matched_wire_ready(2w2,16w0xf4c3,16w0xf46c,8w0,16w0,16w62973,16w199);
      (1w1,1w1,6w52,4w3,16w0xf46c): matched_wire_ready(2w3,16w0x74c3,16w0xf85b,8w0xb5,16w0x11cf,16w27001,16w206);
      (1w1,1w0,6w52,4w4,16w0xc52b): matched_wire_ready(2w2,16w0xf4c4,16w0xc52b,8w0,16w0,16w50877,16w199);
      (1w1,1w1,6w52,4w4,16w0xc52b): matched_wire_ready(2w3,16w0x74c4,16w0xc91c,8w0xb5,16w0x11cf,16w14907,16w206);
      (1w1,1w0,6w53,4w0,16w0x5093): matched_wire_ready(2w2,16w0xf5c0,16w0x5093,8w0,16w0,16w21281,16w199);
      (1w1,1w1,6w53,4w0,16w0x5093): matched_wire_ready(2w3,16w0x75c0,16w0x5ca4,8w0xb6,16w0x27f5,16w58852,16w206);
      (1w1,1w0,6w53,4w1,16w0x48fd): matched_wire_ready(2w2,16w0xf5c1,16w0x48fd,8w0,16w0,16w19340,16w199);
      (1w1,1w1,6w53,4w1,16w0x48fd): matched_wire_ready(2w3,16w0x75c1,16w0x44ca,8w0xb6,16w0x27f5,16w52747,16w206);
      (1w1,1w0,6w53,4w2,16w0x604f): matched_wire_ready(2w2,16w0xf5c2,16w0x604f,8w0,16w0,16w25311,16w199);
      (1w1,1w1,6w53,4w2,16w0x604f): matched_wire_ready(2w3,16w0x75c2,16w0x6c78,8w0xb6,16w0x27f5,16w62906,16w206);
      (1w1,1w0,6w53,4w3,16w0x7821): matched_wire_ready(2w2,16w0xf5c3,16w0x7821,8w0,16w0,16w31410,16w199);
      (1w1,1w1,6w53,4w3,16w0x7821): matched_wire_ready(2w3,16w0x75c3,16w0x7416,8w0xb6,16w0x27f5,16w64857,16w206);
      (1w1,1w0,6w53,4w4,16w0x4966): matched_wire_ready(2w2,16w0xf5c4,16w0x4966,8w0,16w0,16w19448,16w199);
      (1w1,1w1,6w53,4w4,16w0x4966): matched_wire_ready(2w3,16w0x75c4,16w0x4551,8w0xb6,16w0x27f5,16w52885,16w206);
      (1w1,1w0,6w54,4w0,16w0xc445): matched_wire_ready(2w2,16w0xf6c0,16w0xc445,8w0,16w0,16w51155,16w199);
      (1w1,1w1,6w54,4w0,16w0xc445): matched_wire_ready(2w3,16w0x76c0,16w0xc872,8w0xb7,16w0x35e3,16w24993,16w206);
      (1w1,1w0,6w54,4w1,16w0xdc2b): matched_wire_ready(2w2,16w0xf6c1,16w0xdc2b,8w0,16w0,16w57274,16w199);
      (1w1,1w1,6w54,4w1,16w0xdc2b): matched_wire_ready(2w3,16w0x76c1,16w0xd01c,8w0xb7,16w0x35e3,16w26956,16w206);
      (1w1,1w0,6w54,4w2,16w0xf499): matched_wire_ready(2w2,16w0xf6c2,16w0xf499,8w0,16w0,16w63529,16w199);
      (1w1,1w1,6w54,4w2,16w0xf499): matched_wire_ready(2w3,16w0x76c2,16w0xf8ae,8w0xb7,16w0x35e3,16w37343,16w206);
      (1w1,1w0,6w54,4w3,16w0xecf7): matched_wire_ready(2w2,16w0xf6c3,16w0xecf7,8w0,16w0,16w61576,16w199);
      (1w1,1w1,6w54,4w3,16w0xecf7): matched_wire_ready(2w3,16w0x76c3,16w0xe0c0,8w0xb7,16w0x35e3,16w31218,16w206);
      (1w1,1w0,6w54,4w4,16w0xddb0): matched_wire_ready(2w2,16w0xf6c4,16w0xddb0,8w0,16w0,16w57666,16w199);
      (1w1,1w1,6w54,4w4,16w0xddb0): matched_wire_ready(2w3,16w0x76c4,16w0xd187,8w0xb7,16w0x35e3,16w27322,16w206);
      (1w1,1w0,6w55,4w0,16w0x4808): matched_wire_ready(2w2,16w0xf7c0,16w0x4808,8w0,16w0,16w19606,16w199);
      (1w1,1w1,6w55,4w0,16w0x4808): matched_wire_ready(2w3,16w0x77c0,16w0x443f,8w0xb8,16w0xdb31,16w33980,16w206);
      (1w1,1w0,6w55,4w1,16w0x5066): matched_wire_ready(2w2,16w0xf7c1,16w0x5066,8w0,16w0,16w21749,16w199);
      (1w1,1w1,6w55,4w1,16w0x5066): matched_wire_ready(2w3,16w0x77c1,16w0x5c51,8w0xb8,16w0xdb31,16w40143,16w206);
      (1w1,1w0,6w55,4w2,16w0x78d4): matched_wire_ready(2w2,16w0xf7c2,16w0x78d4,8w0,16w0,16w32100,16w199);
      (1w1,1w1,6w55,4w2,16w0x78d4): matched_wire_ready(2w3,16w0x77c2,16w0x74e3,8w0xb8,16w0xdb31,16w46434,16w206);
      (1w1,1w0,6w55,4w3,16w0x60ba): matched_wire_ready(2w2,16w0xf7c3,16w0x60ba,8w0,16w0,16w25931,16w199);
      (1w1,1w1,6w55,4w3,16w0x60ba): matched_wire_ready(2w3,16w0x77c3,16w0x6c8d,8w0xb8,16w0xdb31,16w44301,16w206);
      (1w1,1w0,6w55,4w4,16w0x51fd): matched_wire_ready(2w2,16w0xf7c4,16w0x51fd,8w0,16w0,16w22159,16w199);
      (1w1,1w1,6w55,4w4,16w0x51fd): matched_wire_ready(2w3,16w0x77c4,16w0x5dca,8w0xb8,16w0xdb31,16w40523,16w206);
      (1w1,1w0,6w56,4w0,16w0x0753): matched_wire_ready(2w2,16w0xf8c0,16w0x0753,8w0,16w0,16w3297,16w199);
      (1w1,1w1,6w56,4w0,16w0x0753): matched_wire_ready(2w3,16w0x78c0,16w0x0b64,8w0xb9,16w0xc927,16w15319,16w206);
      (1w1,1w0,6w56,4w1,16w0x1f3d): matched_wire_ready(2w2,16w0xf8c1,16w0x1f3d,8w0,16w0,16w9420,16w199);
      (1w1,1w1,6w56,4w1,16w0x1f3d): matched_wire_ready(2w3,16w0x78c1,16w0x130a,8w0xb9,16w0xc927,16w17278,16w206);
      (1w1,1w0,6w56,4w2,16w0x378f): matched_wire_ready(2w2,16w0xf8c2,16w0x378f,8w0,16w0,16w15647,16w199);
      (1w1,1w1,6w56,4w2,16w0x378f): matched_wire_ready(2w3,16w0x78c2,16w0x3bb8,8w0xb9,16w0xc927,16w27693,16w206);
      (1w1,1w0,6w56,4w3,16w0x2fe1): matched_wire_ready(2w2,16w0xf8c3,16w0x2fe1,8w0,16w0,16w13682,16w199);
      (1w1,1w1,6w56,4w3,16w0x2fe1): matched_wire_ready(2w3,16w0x78c3,16w0x23d6,8w0xb9,16w0xc927,16w21580,16w206);
      (1w1,1w0,6w56,4w4,16w0x1ea6): matched_wire_ready(2w2,16w0xf8c4,16w0x1ea6,8w0,16w0,16w9272,16w199);
      (1w1,1w1,6w56,4w4,16w0x1ea6): matched_wire_ready(2w3,16w0x78c4,16w0x1291,8w0xb9,16w0xc927,16w17160,16w206);
      (1w1,1w0,6w57,4w0,16w0x8b1e): matched_wire_ready(2w2,16w0xf9c0,16w0x8b1e,8w0,16w0,16w37292,16w199);
      (1w1,1w1,6w57,4w0,16w0x8b1e): matched_wire_ready(2w3,16w0x79c0,16w0x8729,8w0xba,16w0xff1d,16w61330,16w206);
      (1w1,1w0,6w57,4w1,16w0x9370): matched_wire_ready(2w2,16w0xf9c1,16w0x9370,8w0,16w0,16w39423,16w199);
      (1w1,1w1,6w57,4w1,16w0x9370): matched_wire_ready(2w3,16w0x79c1,16w0x9f47,8w0xba,16w0xff1d,16w1970,16w206);
      (1w1,1w0,6w57,4w2,16w0xbbc2): matched_wire_ready(2w2,16w0xf9c2,16w0xbbc2,8w0,16w0,16w49746,16w199);
      (1w1,1w1,6w57,4w2,16w0xbbc2): matched_wire_ready(2w3,16w0x79c2,16w0xb7f5,8w0xba,16w0xff1d,16w8289,16w206);
      (1w1,1w0,6w57,4w3,16w0xa3ac): matched_wire_ready(2w2,16w0xf9c3,16w0xa3ac,8w0,16w0,16w43581,16w199);
      (1w1,1w1,6w57,4w3,16w0xa3ac): matched_wire_ready(2w3,16w0x79c3,16w0xaf9b,8w0xba,16w0xff1d,16w6152,16w206);
      (1w1,1w0,6w57,4w4,16w0x92eb): matched_wire_ready(2w2,16w0xf9c4,16w0x92eb,8w0,16w0,16w39293,16w199);
      (1w1,1w1,6w57,4w4,16w0x92eb): matched_wire_ready(2w3,16w0x79c4,16w0x9edc,8w0xba,16w0xff1d,16w1866,16w206);
      (1w1,1w0,6w58,4w0,16w0x1fc8): matched_wire_ready(2w2,16w0xfac0,16w0x1fc8,8w0,16w0,16w10070,16w199);
      (1w1,1w1,6w58,4w0,16w0x1fc8): matched_wire_ready(2w3,16w0x7ac0,16w0x13ff,8w0xbb,16w0xed0b,16w27734,16w206);
      (1w1,1w0,6w58,4w1,16w0x07a6): matched_wire_ready(2w2,16w0xfac1,16w0x07a6,8w0,16w0,16w3893,16w199);
      (1w1,1w1,6w58,4w1,16w0x07a6): matched_wire_ready(2w3,16w0x7ac1,16w0x0b91,8w0xbb,16w0xed0b,16w25577,16w206);
      (1w1,1w0,6w58,4w2,16w0x2f14): matched_wire_ready(2w2,16w0xfac2,16w0x2f14,8w0,16w0,16w13988,16w199);
      (1w1,1w1,6w58,4w2,16w0x2f14): matched_wire_ready(2w3,16w0x7ac2,16w0x2323,8w0xbb,16w0xed0b,16w31612,16w206);
      (1w1,1w0,6w58,4w3,16w0x377a): matched_wire_ready(2w2,16w0xfac3,16w0x377a,8w0,16w0,16w16139,16w199);
      (1w1,1w1,6w58,4w3,16w0x377a): matched_wire_ready(2w3,16w0x7ac3,16w0x3b4d,8w0xbb,16w0xed0b,16w37799,16w206);
      (1w1,1w0,6w58,4w4,16w0x063d): matched_wire_ready(2w2,16w0xfac4,16w0x063d,8w0,16w0,16w3535,16w199);
      (1w1,1w1,6w58,4w4,16w0x063d): matched_wire_ready(2w3,16w0x7ac4,16w0x0a0a,8w0xbb,16w0xed0b,16w25189,16w206);
      (1w1,1w0,6w59,4w0,16w0x9385): matched_wire_ready(2w2,16w0xfbc0,16w0x9385,8w0,16w0,16w39955,16w199);
      (1w1,1w1,6w59,4w0,16w0x9385): matched_wire_ready(2w3,16w0x7bc0,16w0x9fb2,8w0xbc,16w0x9369,16w41063,16w206);
      (1w1,1w0,6w59,4w1,16w0x8beb): matched_wire_ready(2w2,16w0xfbc1,16w0x8beb,8w0,16w0,16w38010,16w199);
      (1w1,1w1,6w59,4w1,16w0x8beb): matched_wire_ready(2w3,16w0x7bc1,16w0x87dc,8w0xbc,16w0x9369,16w34962,16w206);
      (1w1,1w0,6w59,4w2,16w0xa359): matched_wire_ready(2w2,16w0xfbc2,16w0xa359,8w0,16w0,16w44009,16w199);
      (1w1,1w1,6w59,4w2,16w0xa359): matched_wire_ready(2w3,16w0x7bc2,16w0xaf6e,8w0xbc,16w0x9369,16w45093,16w206);
      (1w1,1w0,6w59,4w3,16w0xbb37): matched_wire_ready(2w2,16w0xfbc3,16w0xbb37,8w0,16w0,16w50120,16w199);
      (1w1,1w1,6w59,4w3,16w0xbb37): matched_wire_ready(2w3,16w0x7bc3,16w0xb700,8w0xbc,16w0x9369,16w47032,16w206);
      (1w1,1w0,6w59,4w4,16w0x8a70): matched_wire_ready(2w2,16w0xfbc4,16w0x8a70,8w0,16w0,16w37634,16w199);
      (1w1,1w1,6w59,4w4,16w0x8a70): matched_wire_ready(2w3,16w0x7bc4,16w0x8647,8w0xbc,16w0x9369,16w34560,16w206);
      (1w1,1w0,6w60,4w0,16w0x4e28): matched_wire_ready(2w2,16w0xfcc0,16w0x4e28,8w0,16w0,16w22454,16w199);
      (1w1,1w1,6w60,4w0,16w0x4e28): matched_wire_ready(2w3,16w0x7cc0,16w0x421f,8w0xbd,16w0x817f,16w13034,16w206);
      (1w1,1w0,6w60,4w1,16w0x5646): matched_wire_ready(2w2,16w0xfcc1,16w0x5646,8w0,16w0,16w24533,16w199);
      (1w1,1w1,6w60,4w1,16w0x5646): matched_wire_ready(2w3,16w0x7cc1,16w0x5a71,8w0xbd,16w0x817f,16w19261,16w206);
      (1w1,1w0,6w60,4w2,16w0x7ef4): matched_wire_ready(2w2,16w0xfcc2,16w0x7ef4,8w0,16w0,16w34948,16w199);
      (1w1,1w1,6w60,4w2,16w0x7ef4): matched_wire_ready(2w3,16w0x7cc2,16w0x72c3,8w0xbd,16w0x817f,16w25488,16w206);
      (1w1,1w0,6w60,4w3,16w0x669a): matched_wire_ready(2w2,16w0xfcc3,16w0x669a,8w0,16w0,16w28715,16w199);
      (1w1,1w1,6w60,4w3,16w0x669a): matched_wire_ready(2w3,16w0x7cc3,16w0x6aad,8w0xbd,16w0x817f,16w23419,16w206);
      (1w1,1w0,6w60,4w4,16w0x57dd): matched_wire_ready(2w2,16w0xfcc4,16w0x57dd,8w0,16w0,16w24943,16w199);
      (1w1,1w1,6w60,4w4,16w0x57dd): matched_wire_ready(2w3,16w0x7cc4,16w0x5bea,8w0xbd,16w0x817f,16w19641,16w206);
      (1w1,1w0,6w61,4w0,16w0xc265): matched_wire_ready(2w2,16w0xfdc0,16w0xc265,8w0,16w0,16w52467,16w199);
      (1w1,1w1,6w61,4w0,16w0xc265): matched_wire_ready(2w3,16w0x7dc0,16w0xce52,8w0xbe,16w0xb745,16w63203,16w206);
      (1w1,1w0,6w61,4w1,16w0xda0b): matched_wire_ready(2w2,16w0xfdc1,16w0xda0b,8w0,16w0,16w58522,16w199);
      (1w1,1w1,6w61,4w1,16w0xda0b): matched_wire_ready(2w3,16w0x7dc1,16w0xd63c,8w0xbe,16w0xb745,16w65230,16w206);
      (1w1,1w0,6w61,4w2,16w0xf2b9): matched_wire_ready(2w2,16w0xfdc2,16w0xf2b9,8w0,16w0,16w64841,16w199);
      (1w1,1w1,6w61,4w2,16w0xf2b9): matched_wire_ready(2w3,16w0x7dc2,16w0xfe8e,8w0xbe,16w0xb745,16w10018,16w206);
      (1w1,1w0,6w61,4w3,16w0xead7): matched_wire_ready(2w2,16w0xfdc3,16w0xead7,8w0,16w0,16w62824,16w199);
      (1w1,1w1,6w61,4w3,16w0xead7): matched_wire_ready(2w3,16w0x7dc3,16w0xe6e0,8w0xbe,16w0xb745,16w3957,16w206);
      (1w1,1w0,6w61,4w4,16w0xdb90): matched_wire_ready(2w2,16w0xfdc4,16w0xdb90,8w0,16w0,16w58914,16w199);
      (1w1,1w1,6w61,4w4,16w0xdb90): matched_wire_ready(2w3,16w0x7dc4,16w0xd7a7,8w0xbe,16w0xb745,16w61,16w206);
      (1w1,1w0,6w62,4w0,16w0x56b3): matched_wire_ready(2w2,16w0xfec0,16w0x56b3,8w0,16w0,16w25153,16w199);
      (1w1,1w1,6w62,4w0,16w0x56b3): matched_wire_ready(2w3,16w0x7ec0,16w0x5a84,8w0xbf,16w0xa553,16w29475,16w206);
      (1w1,1w0,6w62,4w1,16w0x4edd): matched_wire_ready(2w2,16w0xfec1,16w0x4edd,8w0,16w0,16w23148,16w199);
      (1w1,1w1,6w62,4w1,16w0x4edd): matched_wire_ready(2w3,16w0x7ec1,16w0x42ea,8w0xbf,16w0xa553,16w23434,16w206);
      (1w1,1w0,6w62,4w2,16w0x666f): matched_wire_ready(2w2,16w0xfec2,16w0x666f,8w0,16w0,16w29183,16w199);
      (1w1,1w1,6w62,4w2,16w0x666f): matched_wire_ready(2w3,16w0x7ec2,16w0x6a58,8w0xbf,16w0xa553,16w33529,16w206);
      (1w1,1w0,6w62,4w3,16w0x7e01): matched_wire_ready(2w2,16w0xfec3,16w0x7e01,8w0,16w0,16w35218,16w199);
      (1w1,1w1,6w62,4w3,16w0x7e01): matched_wire_ready(2w3,16w0x7ec3,16w0x7236,8w0xbf,16w0xa553,16w35544,16w206);
      (1w1,1w0,6w62,4w4,16w0x4f46): matched_wire_ready(2w2,16w0xfec4,16w0x4f46,8w0,16w0,16w23256,16w199);
      (1w1,1w1,6w62,4w4,16w0x4f46): matched_wire_ready(2w3,16w0x7ec4,16w0x4371,8w0xbf,16w0xa553,16w23572,16w206);
      (1w1,1w0,6w63,4w0,16w0xdafe): matched_wire_ready(2w2,16w0xffc0,16w0xdafe,8w0,16w0,16w59276,16w199);
      (1w1,1w1,6w63,4w0,16w0xdafe): matched_wire_ready(2w3,16w0x7fc0,16w0xd6c9,8w0x80,16w0xa0f5,16w44298,16w206);
      (1w1,1w0,6w63,4w1,16w0xc290): matched_wire_ready(2w2,16w0xffc1,16w0xc290,8w0,16w0,16w53023,16w199);
      (1w1,1w1,6w63,4w1,16w0xc290): matched_wire_ready(2w3,16w0x7fc1,16w0xcea7,8w0x80,16w0xa0f5,16w42217,16w206);
      (1w1,1w0,6w63,4w2,16w0xea22): matched_wire_ready(2w2,16w0xffc2,16w0xea22,8w0,16w0,16w63154,16w199);
      (1w1,1w1,6w63,4w2,16w0xea22): matched_wire_ready(2w3,16w0x7fc2,16w0xe615,8w0x80,16w0xa0f5,16w48216,16w206);
      (1w1,1w0,6w63,4w3,16w0xf24c): matched_wire_ready(2w2,16w0xffc3,16w0xf24c,8w0,16w0,16w65245,16w199);
      (1w1,1w1,6w63,4w3,16w0xf24c): matched_wire_ready(2w3,16w0x7fc3,16w0xfe7b,8w0x80,16w0xa0f5,16w54463,16w206);
      (1w1,1w0,6w63,4w4,16w0xc30b): matched_wire_ready(2w2,16w0xffc4,16w0xc30b,8w0,16w0,16w53149,16w199);
      (1w1,1w1,6w63,4w4,16w0xc30b): matched_wire_ready(2w3,16w0x7fc4,16w0xcf3c,8w0x80,16w0xa0f5,16w42369,16w206);
    }
 }
 action matched_end_0() {
    hdr.keep[6].setValid();
    hdr.old_crc.setInvalid();
    hdr.tail2.setInvalid();
    hdr.tail14.setInvalid();
    hdr.ip.len = 16w219;
 }
 action matched_end_1() {
    hdr.keep[6].setValid();
    hdr.old_crc.setInvalid();
    hdr.tail2.setInvalid();
    hdr.tail14.setInvalid();
    hdr.ip.len = 16w226;
    hdr.matched_tail_fixed.setValid();
    hdr.matched_tail_fixed.link = 80w0x05640d4401000000218f;
    hdr.matched_tail_tp.setValid();
    hdr.matched_tail_crc.setValid();
 }
 action matched_end_2() {
    hdr.keep[6].setValid();
    hdr.old_crc.setInvalid();
    hdr.tail2.setInvalid();
    hdr.tail14.setInvalid();
    hdr.ip.len = 16w219;
 }
 action matched_end_3() {
    hdr.keep[6].setValid();
    hdr.old_crc.setInvalid();
    hdr.tail2.setInvalid();
    hdr.tail14.setInvalid();
    hdr.ip.len = 16w226;
    hdr.matched_tail_fixed.setValid();
    hdr.matched_tail_fixed.link = 80w0x05640d4401000000218f;
    hdr.matched_tail_tp.setValid();
    hdr.matched_tail_crc.setValid();
 }
 table matched_end {
    key = { md.output_code: exact; }
    actions = { matched_end_0; matched_end_1; matched_end_2; matched_end_3; NoAction; }
    size = 4; const default_action = NoAction();
    const entries = {
      2w0: matched_end_0();
      2w1: matched_end_1();
      2w2: matched_end_2();
      2w3: matched_end_3();
    }
 }

    apply {
        if (hdr.old_crc.isValid()) {
            read_matched_choice();
            if (hdr.dl.len == 8w115) { matched_native_751(); matched_check_0_0.apply(); matched_check_1_0.apply(); matched_check_2_0.apply(); matched_check_3_0.apply(); matched_check_4_0.apply(); }
            else { matched_native_787(); matched_check_0_1.apply(); matched_check_1_1.apply(); matched_check_2_1.apply(); matched_check_3_1.apply(); matched_check_4_1.apply(); }
            matched_admit.apply();
        }
        if (md.allowed==1 && md.match0==1 && md.match1==1 && md.match2==1 && md.match3==1 && md.match4==1) {
            matched_wire.apply();
        }
        if (md.matched_ok==1) {
            matched_bytes_0.apply();
            matched_bytes_12.apply();
            matched_bytes_28.apply();
            matched_bytes_46.apply();
            matched_bytes_64.apply();
            matched_bytes_82.apply();
            matched_bytes_100.apply();
            matched_bytes_118.apply();
            matched_bytes_136.apply();
            matched_bytes_154.apply();
            matched_bytes_165.apply();
            matched_end.apply();
        }
        if ((!hdr.ladder.isValid() || hdr.ladder.child == 0 || hdr.ladder.role == t_ROLE_RESP_HELD) &&
            (!hdr.tev.isValid() || hdr.tev.kind != t_KIND_RESPONSE || hdr.tev.stage == 0)) {
        ig_tm_md.bypass_egress = 0;
        ig_dprsr_md.mirror_type = t_MIRROR_TYPE_CLONE;
        md.clone_ses = t_NO_MIRROR_SESSION;
        // see t_NO_MIRROR_SESSION
        params.apply(); clock.apply(); held_offsets();
        lifetime_access.apply(); gen_access.apply();
        
        child_seen0_access.apply();  
        
        read_lgen_diff(); ack_completion_access.apply();
        commit_at_access.apply(); commit_generation_access.apply(); response_completion_access.apply();

        if (hdr.clone.isValid()) {   // a clone by content, not by arrival port (a token t_on 196 is not one)
            drop_clone();
        } else if (ig_intr_md.ingress_port == t_T_IN) {
            // Genuine retries never allocate a new response generation or emit a clone.

            // Register work first, each under a gateway of at most 40 bits; then one verdict. e_bad is
            // nonzero whenever the policy is off (epoch_access), so no child register is touched then.
            // The child is recorded before resp_done_reg is read (stage-ordering loop, b11): the child
            // registers' only other consumer is the ACK gate (read_seen<k> -> ack_completion_access and the ACK
            // roles' verdict rows), which tests only "some child seen in this generation", already true
            // once a response has been released in this generation.
            if (md.event_kind == t_KIND_RESPONSE && md.e_bad == 0 && md.enabled != 0) {
                md.dup_diff = md.seen0_diff;
            }
            // Its own gateway: resp_done_reg sits in a late stage (resp_done_try t_on the held response), and
            // bf-p4c places a gateway with the first table it guards, so sharing the mask's gateway held
            // everything after it back to that late stage (b36).
            tin_verdict.apply();
        } else if (md.token_ok == 1) {   // a generator token: right port (196 / model 0) AND expected format
            token_diffs();
            token_verdict.apply();
        } else if (ig_intr_md.ingress_port == t_HELD_RETURN) {


            // The ACK and response roles are exclusive,
            // ordered by the stage its first table needs: bf-p4c places each gateway with the first table
            // it guards, and a later gateway in the chain cannot precede an earlier one, so a late branch
            // first (read_resp_done) held every branch after it back to that stage (b36).
            // Only the response roles read the gap delta and the genuine-commit tag (a held ACK's commit pass
            // must not access ack_commit_at_reg twice, b25). Inside the chain, after the ACK-commit branch,
            // these reads land in the stage of the commit writes they share registers with (b37).

            held_verdict.apply();
        } else { drop_foreign(); }
    
        } else {
            ig_tm_md.bypass_egress = 0;
            ig_dprsr_md.drop_ctl = 1; ig_dprsr_md.mirror_type = t_MIRROR_TYPE_CLONE;
            md.clone_ses = t_NO_MIRROR_SESSION;
        }
    }
}

control t_IngressDeparser(packet_out pkt, inout t_header_t hdr, in t_metadata_t md,
                       in ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md) {
    // The no-argument Mirror instance uses the emitted mirror-type/session fields.
    // clone_mirror.emit below takes md.clone_ses and the explicit clone tag.
    Mirror() clone_mirror;
 Checksum() ip_new;
 Checksum() tcp_new;
    apply {
  if (md.matched_ok==1) {
   hdr.ip.checksum=ip_new.update({hdr.ip.version,hdr.ip.ihl,hdr.ip.tos,hdr.ip.len,hdr.ip.id,hdr.ip.flags,
                                  hdr.ip.frag,hdr.ip.ttl,hdr.ip.proto,hdr.ip.src,hdr.ip.dst});
   
     hdr.tcp.checksum=tcp_new.update({
       hdr.ip.src,hdr.ip.dst,8w0,hdr.ip.proto,md.matched_tcp_len,hdr.tcp.sport,hdr.tcp.dport,
       hdr.tcp.seq,hdr.tcp.ack,hdr.tcp.offset,hdr.tcp.reserved,hdr.tcp.flags,hdr.tcp.window,hdr.tcp.urgent,
       hdr.tso.a,hdr.tso.b,hdr.tso.c,md.payload_sum});
  }

        if (ig_dprsr_md.mirror_type == t_MIRROR_TYPE_CLONE) {
            clone_mirror.emit<t_clone_hdr_t>(md.clone_ses, { md.clone_tag });
        }
        pkt.emit(hdr);
    }
}




/* ==== pipe-1 egress: size preparation before T (READ prefix frame; SELECT/OPERATE two-frame reframe) ==== */

struct x_headers_t { t_tev_t tev; t_ethernet_t eth; x_ip_h ip; x_tcp_h tcp; x_ts12_h tso; x_dl_core_h dl; x_dl_addrs_h dl_addrs; x_crc_h link_crc; x_part_2_h seqs; }
struct x_meta_t { bit<1> conn_ok; bit<4> slot; bit<1> admitted; bit<8> draw; bit<8> candidate; bit<8> saved; }
parser x_EgParser(packet_in pkt, out x_headers_t hdr, out x_meta_t m, out egress_intrinsic_metadata_t eg) {
 state start { pkt.extract(eg); m.conn_ok=0; m.admitted=0; 
    transition select(eg.egress_port) { 9w180:tev; default:accept; } }
 state tev { pkt.extract(hdr.tev); transition select(hdr.tev.kind,hdr.tev.stage) {
    (8w11,8w0):eth; default:accept; } }
 state eth { pkt.extract(hdr.eth); transition select(hdr.eth.type){16w0x0800:ip;default:accept;} }
 state ip { pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.frag,hdr.ip.flags) {
   (4w4,4w5,8w6,13w0,3w0):tcp; (4w4,4w5,8w6,13w0,3w2):tcp; default:accept; } }
 state tcp { pkt.extract(hdr.tcp); transition select(hdr.tcp.offset,hdr.ip.len) {
            (4w8,16w186):x_ts; (4w8,16w192):x_ts; default:accept; } }
        state x_ts { pkt.extract(hdr.tso); transition x_dl; }
        state x_dl { pkt.extract(hdr.dl); transition x_dst; }
        state x_dst { pkt.extract(hdr.dl_addrs); transition x_crc; }
        state x_crc { pkt.extract(hdr.link_crc); transition x_seqs; }
        state x_seqs { pkt.extract(hdr.seqs); transition accept; }

}
control x_Egress(inout x_headers_t hdr, inout x_meta_t m, in egress_intrinsic_metadata_t eg,
           in egress_intrinsic_metadata_from_parser_t eg_prsr_md,
           inout egress_intrinsic_metadata_for_deparser_t eg_dprsr_md,
           inout egress_intrinsic_metadata_for_output_port_t eg_oport_md) {
 action p1_pad_ok() { m.conn_ok=1; }
 table p1_conn { key={hdr.ip.src:exact; hdr.ip.dst:exact; hdr.tcp.sport:exact; hdr.tcp.dport:exact;}
                 actions={p1_pad_ok;NoAction;} size=16;const default_action=NoAction();}
 Random<bit<8>>() matched_rng;
 Register<bit<8>, bit<4>>(16,0) matched_decisions;
 RegisterAction<bit<8>, bit<4>, bit<8>>(matched_decisions) remember = {
   void apply(inout bit<8> value, out bit<8> result) {
     if (value == 0) { value = m.candidate; }
     result = value;
   }
 };
 action matched_draw() { m.draw = matched_rng.get(); }
 action matched_mark() { m.candidate = 7w1 ++ m.draw[0:0]; }
 action matched_commit() { m.saved = remember.execute(m.slot); }
 action matched_slot(bit<4> slot) { m.slot = slot; m.admitted = 1; }
 action matched_mark_recipe() { hdr.tev.t0q = 31w128 ++ m.saved[0:0]; }
 table matched_slots {
    key = { hdr.ip.src: exact; hdr.tso.a: exact; hdr.dl.start: exact; hdr.dl.ctrl: exact; hdr.dl_addrs.dst: exact; hdr.dl_addrs.src: exact; hdr.dl.len: exact; hdr.ip.len: exact; hdr.seqs.data[15:14]: exact; hdr.seqs.data[7:0]: exact; }
    actions = { matched_slot; NoAction; }
    size = 10; const default_action = NoAction();
    const entries = {
      (32w0xc0a80a07,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w115,16w186,2w3,8w192): matched_slot(4w0);
      (32w0xc0a80a07,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w115,16w186,2w3,8w193): matched_slot(4w1);
      (32w0xc0a80a07,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w115,16w186,2w3,8w194): matched_slot(4w2);
      (32w0xc0a80a07,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w115,16w186,2w3,8w195): matched_slot(4w3);
      (32w0xc0a80a07,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w115,16w186,2w3,8w196): matched_slot(4w4);
      (32w0xc0a80a08,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w119,16w192,2w3,8w192): matched_slot(4w8);
      (32w0xc0a80a08,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w119,16w192,2w3,8w193): matched_slot(4w9);
      (32w0xc0a80a08,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w119,16w192,2w3,8w194): matched_slot(4w10);
      (32w0xc0a80a08,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w119,16w192,2w3,8w195): matched_slot(4w11);
      (32w0xc0a80a08,32w0x0101080a,16w0x0564,8w0x44,16w0x0100,16w0,8w119,16w192,2w3,8w196): matched_slot(4w12);
    }
 }

 apply {
    if (hdr.seqs.isValid()) { p1_conn.apply(); matched_slots.apply(); }
    if (m.conn_ok == 1 && m.admitted == 1) {
        matched_draw(); matched_mark(); matched_commit(); matched_mark_recipe();
    }
 }

}
control x_EgDeparser(packet_out pkt, inout x_headers_t hdr, in x_meta_t m, in egress_intrinsic_metadata_for_deparser_t md) {
 apply { pkt.emit(hdr); }
}
Pipeline(n_IgParser(), n_Ingress(), n_IgDeparser(), r_EgParser(), r_Egress(), r_EgDeparser()) p0;
Pipeline(t_IngressParser(), t_Ingress(), t_IngressDeparser(), x_EgParser(), x_Egress(), x_EgDeparser()) p1;
Switch(p0, p1) main;
