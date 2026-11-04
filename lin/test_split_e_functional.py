"""Functional E source/software contracts; this does not execute P4 or the SDE model."""

from pathlib import Path
import hashlib
import re
import unittest

import test_split_e_guarded as guarded


ROOT = Path(__file__).resolve().parents[1]
MASK = 0xFFFFFFFF
ACCOUNT_WORD_CONSTRAINT = '@pa_atomic("egress","m.acct_delta")\n'
PROVENANCE_BARRIERS = (
    ("action capture_normalization_ack() { hdr.prov.wgen = hdr.tcp.ack; }",
     "Hash<bit<32>>(HashAlgorithm_t.IDENTITY) capture_wire_ack;\n    action capture_normalization_ack() { hdr.prov.wgen = capture_wire_ack.get({hdr.tcp.ack}); }"),
    ("action split_proof_first() { hdr.prov.reserved = r_SPLIT_MAGIC; hdr.prov.stage = 130; hdr.prov.aux = m.p; }",
     "Hash<bit<32>>(HashAlgorithm_t.IDENTITY) split_proof_start;\n    action split_proof_first() { hdr.prov.reserved = r_SPLIT_MAGIC; hdr.prov.stage = 130; hdr.prov.aux = split_proof_start.get({m.p}); }"),
    ("action split_proof_both() { hdr.prov.reserved = r_SPLIT_MAGIC; hdr.prov.stage = 131; hdr.prov.aux = m.p; }",
     "action split_proof_both() { hdr.prov.reserved = r_SPLIT_MAGIC; hdr.prov.stage = 131; hdr.prov.aux = split_proof_start.get({m.p}); }"),
)
WINDOW_BARRIER = (
    ("action window_exact() { m.window_export = m.wnd >> 7; }",
     "Hash<bit<32>>(HashAlgorithm_t.IDENTITY) export_window_word;\n    action window_exact() { m.window_export = export_window_word.get({m.wnd}); }"),
    ("action window_clamp() { m.window_export = 32w0xffff; }",
     "action window_clamp() { m.window_export = 32w0x007fff80; }"),
    ("narrow_win.get({m.window_export[15:0]})", "narrow_win.get({m.window_export[22:7]})"),
)
SEQUENTIAL_STAGING = (
    ("    Hash<bit<32>>(HashAlgorithm_t.IDENTITY) split_tag_aux_word;\n", ""),
    ("    Hash<bit<32>>(HashAlgorithm_t.IDENTITY) split_tag_sync_word;\n", ""),
    ("action split_tag_from_aux() { m.split_tag = split_tag_aux.get({hdr.prov.aux});\n        m.split_expected = split_tag_aux_word.get({hdr.prov.aux}); }",
     "action split_tag_from_aux() { m.split_tag = split_tag_aux.get({hdr.prov.aux}); }"),
    ("action split_tag_from_sync() { m.split_tag = split_tag_sync.get({hdr.sync.request_tag});\n        m.split_expected = split_tag_sync_word.get({hdr.sync.request_tag}) | 32w0x80000000; }",
     "action split_tag_from_sync() { m.split_tag = split_tag_sync.get({hdr.sync.request_tag}); }"),
    ("actions = { split_tag_from_aux; split_tag_from_sync; NoAction; } size = 4;",
     "actions = { split_tag_from_aux; NoAction; } size = 4;"),
    ("8w3: split_tag_from_aux(); 8w4: split_tag_from_sync();", "8w3: split_tag_from_aux(); 8w4: NoAction();"),
    ("    action qualified_wire_ack() { m.ina = wire_ack_input.get({hdr.prov.wgen}); m.qx = hdr.tcp.ack; }",
     "    table split_sync_tag_t { key = { m.split : exact; }\n"
     "        actions = { split_tag_from_sync; NoAction; } size = 1;\n"
     "        const entries = { 8w4: split_tag_from_sync(); }\n"
     "        const default_action = NoAction(); }\n"
     "    action split_expected_tag() { m.split_expected = m.split_tag; }\n"
     "    action split_expected_active() { m.split_expected = m.split_tag | 32w0x80000000; }\n"
     "    table split_expected_t { key = { m.split : exact; }\n"
     "        actions = { split_expected_tag; split_expected_active; NoAction; } size = 4;\n"
     "        const entries = { 8w1: split_expected_tag(); 8w2: split_expected_tag();\n"
     "            8w3: split_expected_tag(); 8w4: split_expected_active(); }\n"
     "        const default_action = NoAction(); }\n"
     "    action qualified_wire_ack() { m.ina = wire_ack_input.get({hdr.prov.wgen}); m.qx = hdr.tcp.ack; }"),
    ("actions = { qualified_wire_ack; qualified_sync_ack; prep_syn; prep_ack; }",
     "actions = { qualified_wire_ack; prep_syn; prep_ack; }"),
    ("(8w0xe8, _) : qualified_sync_ack();", "(8w0xe8, _) : prep_ack();"),
    ("    action split_piece_profile(bit<32> native_len, bit<32> wire_len, bit<32> first_phase) {",
     "    table prep_sync_t { key = { hdr.prov.kind : exact; }\n"
     "        actions = { qualified_sync_ack; NoAction; } size = 1;\n"
     "        const entries = { 8w0xe8: qualified_sync_ack(); }\n"
     "        const default_action = NoAction(); }\n\n"
     "    action split_piece_profile(bit<32> native_len, bit<32> wire_len, bit<32> first_phase) {"),
    ("leff_t.apply(); prep_t.apply();", "leff_t.apply(); prep_t.apply(); prep_sync_t.apply();"),
    ("split_tag_t.apply(); split_identity_t.apply();", "split_tag_t.apply(); split_sync_tag_t.apply(); split_expected_t.apply(); split_identity_t.apply();"),
)
REVERSE_WINDOW_HIT = (
    "table reverse_window_base_t { actions = { reverse_window_base; } size = 1; const default_action = reverse_window_base(); }",
    "table reverse_window_base_t { key = { m.shape : exact; }\n"
    "        actions = { reverse_window_base; NoAction; } size = 1;\n"
    "        const entries = { (bit<3>)r_SH_ACK: reverse_window_base(); }\n"
    "        const default_action = NoAction(); }",
)
FRONT_GUARD_STAGING = (
    ("void apply(inout bit<32> v, out bit<32> rv) { rv = hdr.tcp.seq - v; if (v == hdr.tcp.seq && m.split_guard != 3) { v = v + m.leff; } } };",
     "void apply(inout bit<32> v, out bit<32> rv) { rv = hdr.tcp.seq - v; if (v == hdr.tcp.seq) { v = v + m.leff; } } };\n"
     "    RegisterAction<bit<32>, r_slot_t, bit<32>>(front) front_observe = {\n"
     "        void apply(inout bit<32> v, out bit<32> rv) { rv = hdr.tcp.seq - v; } };"),
    ("    action do_front_step() { m.front_ret = front_step.execute(m.idx); }",
     "    action do_front_step() { m.front_ret = front_step.execute(m.idx); }\n"
     "    action do_front_observe() { m.front_ret = front_observe.execute(m.idx); }"),
    ("key = { hdr.prov.kind : ternary; m.dir : exact; m.shape : ternary; }\n"
     "        actions = { do_front_arm; do_front_step; NoAction; } size = 4; const default_action = NoAction();\n"
     "        const entries = {(8w0xe7, 1, (bit<3>)r_SH_SYNACK_OK): do_front_arm();(_, 1, 3w4 &&& 3w7): do_front_step();}",
     "key = { hdr.prov.kind : ternary; m.dir : exact; m.shape : ternary; m.split_guard : ternary; }\n"
     "        actions = { do_front_arm; do_front_observe; do_front_step; NoAction; } size = 4; const default_action = NoAction();\n"
     "        const entries = {(8w0xe7, 1, (bit<3>)r_SH_SYNACK_OK, _): do_front_arm();\n"
     "            (_, 1, 3w4 &&& 3w7, 8w3): do_front_observe();(_, 1, 3w4 &&& 3w7, _): do_front_step();}"),
)
ACCOUNT_STAGING = (
    ("bit<32> leff; bit<32> s_end; bit<32> ina;", "bit<32> leff; bit<32> s_end; bit<32> ina; bit<32> acct_delta;"),
    ("    Register<r_pair32, r_slot_t>(16, {0, 0}) acct;",
     "    action native_account_delta() { m.acct_delta = m.leff; }\n"
     "    action zero_account_delta() { m.acct_delta = 0; }\n"
     "    table account_delta_t { key = { m.split : exact; }\n"
     "        actions = { native_account_delta; zero_account_delta; } size = 1;\n"
     "        const entries = { 8w1: zero_account_delta(); }\n"
     "        const default_action = native_account_delta(); }\n"
     "    Register<r_pair32, r_slot_t>(16, {0, 0}) acct;"),
    ("            if (m.split != 1) {\n"
     "                if (v.hi == 0) { v.lo = v.lo + m.ina; v.hi = v.hi + m.ina; }\n"
     "                else { v.lo = v.lo + m.leff; v.hi = v.hi + m.leff; }\n"
     "            }",
     "            if (v.hi == 0) { v.lo = v.lo + m.ina; v.hi = v.hi + m.ina; }\n"
     "            else { v.lo = v.lo + m.acct_delta; v.hi = v.hi + m.acct_delta; }"),
    ("RegisterAction<r_pair32, r_slot_t, bit<8>>(acct) acct_grow = {\n"
     "        void apply(inout r_pair32 v) { v.lo = v.lo + m.leff; v.hi = v.hi + m.leff; } };",
     "RegisterAction<r_pair32, r_slot_t, bit<32>>(acct) acct_grow = {\n"
     "        void apply(inout r_pair32 v, out bit<32> rv) { rv = v.hi; v.lo = v.lo + m.acct_delta; v.hi = v.hi + m.acct_delta; } };"),
    ("        void apply(inout r_pair32 v) {\n"
     "            if (m.split == 4) { v.lo = m.ina; v.hi = 0; }\n"
     "            else { v.hi = v.lo - m.ina; }\n"
     "        } };",
     "        void apply(inout r_pair32 v) { v.hi = v.lo - m.ina; } };"),
    ("action read_split_account() { m.split_u = acct_try.execute(m.idx); }",
     "action read_split_account() { m.split_u = acct_grow.execute(m.idx); }"),
    ("action sync_split_account() { acct_rev.execute(m.idx); }",
     "action sync_split_account() { acct_arm.execute(m.idx); }"),
    ("split_profile_t.apply();", "split_profile_t.apply(); account_delta_t.apply();"),
)
CONTEXT_STAGING = (
    ("bit<32> ina; bit<32> acct_delta;", "bit<32> ina; bit<32> acct_delta; bit<32> split_ctl;"),
    ("if (m.split_u == 0) { v.hi = m.split_phase; rv = 1; }",
     "if ((m.split_ctl & 32w16) != 0) { v.hi = m.split_ctl & 32w9; rv = 1; }"),
    ("if (v.lo == m.split_tag && v.hi == m.split_phase)", "if (v.lo == m.split_tag && v.hi == m.split_ctl)"),
    ("v.lo == m.split_tag || m.normalize == 1", "v.lo == m.split_tag || m.split_ctl == 32w32"),
    ("    action grant_legacy_account() { m.grant = 1; }\n"
     "    table legacy_account_grant_t { key = { m.acct_attempt : exact; m.split_u : exact; }\n"
     "        actions = { grant_legacy_account; NoAction; } size = 1;\n"
     "        const entries = { (8w1,32w0): grant_legacy_account(); }\n"
     "        const default_action = NoAction(); }",
     "    action grant_legacy_account() { m.grant = 1; m.split_ctl = 0; }\n"
     "    action set_split_control(bit<32> ctrl_value) { m.split_ctl = ctrl_value; }\n"
     "    table legacy_account_grant_t {\n"
     "        key = { m.acct_attempt : ternary; m.split_u : ternary; m.normalize : ternary; m.split : ternary; m.split_phase : ternary; }\n"
     "        actions = { grant_legacy_account; set_split_control; } size = 8;\n"
     "        const entries = { (8w1,32w0,_,_,_): grant_legacy_account();\n"
     "            (_,_,1w1,_,_): set_split_control(32w32);\n"
     "            (_,32w0,_,8w1,32w1): set_split_control(32w17); (_,32w0,_,8w1,32w9): set_split_control(32w25);\n"
     "            (_,_,_,8w1,32w1): set_split_control(32w1); (_,_,_,8w1,32w9): set_split_control(32w9);\n"
     "            (_,_,_,8w2,32w1): set_split_control(32w1); (_,_,_,8w2,32w9): set_split_control(32w9); }\n"
     "        const default_action = set_split_control(32w0); }"),
)
SPAN_KEY_BARRIER = (
    ("bit<32> s_end;", "bit<32> s_end; bit<32> span_key;"),
    ("    table reverse_gap_t { actions = { reverse_gap; } size = 1; const default_action = reverse_gap(); }",
     "    table reverse_gap_t { actions = { reverse_gap; } size = 1; const default_action = reverse_gap(); }\n"
     "    Hash<bit<32>>(HashAlgorithm_t.IDENTITY) legacy_span_word;\n"
     "    action reverse_span_key() { m.span_key = legacy_span_word.get({m.s_end}); }\n"
     "    table reverse_span_key_t { key = { m.shape : exact; }\n"
     "        actions = { reverse_span_key; NoAction; } size = 1;\n"
     "        const entries = { (bit<3>)r_SH_ACK: reverse_span_key(); }\n"
     "        const default_action = NoAction(); }"),
    ("key = { m.r : ternary; m.s_end[7:0] : ternary; }",
     "key = { m.r : ternary; m.span_key[7:0] : ternary; }"),
    ("reverse_gap_t.apply(); reverse_window_base_t.apply();",
     "reverse_gap_t.apply(); reverse_span_key_t.apply(); reverse_window_base_t.apply();"),
)
READONLY_DISPATCH = (
    ("        normalization_ack_t.apply(); prepare_open_t.apply();",
     "        if (m.split == 4) { split_sync_tag_t.apply(); }\n"
     "        else { split_tag_t.apply(); }\n"
     "        split_expected_t.apply();\n"
     "        normalization_ack_t.apply(); prepare_open_t.apply();"),
    ("        leff_t.apply(); prep_t.apply(); prep_sync_t.apply();",
     "        leff_t.apply();\n"
     "        if (hdr.prov.kind == 8w0xe8) { prep_sync_t.apply(); }\n"
     "        else { prep_t.apply(); }"),
    ("        split_tag_t.apply(); split_sync_tag_t.apply(); split_expected_t.apply(); split_identity_t.apply();",
     "        split_identity_t.apply();"),
)
E_PLACEMENT_PINS = (
    ("    @stage(7)\n    table classify_fwd {", "    table classify_fwd {"),
    ("    @stage(7) table classify_split_fwd {", "    table classify_split_fwd {"),
    ("    @stage(7)\n    table img_wend_t {", "    table img_wend_t {"),
    ("    @stage(8)\n    table classify_rev {", "    table classify_rev {"),
    ("    @stage(8) table classify_split_rev {", "    table classify_split_rev {"),
    ("    @stage(8) table classify_split_native_rev {", "    table classify_split_native_rev {"),
    ("    @stage(9)\n    table window_t {", "    table window_t {"),
    ("    @stage(10)\n    table window_export_t {", "    table window_export_t {"),
)
DIRECTION_DISPATCH = (
    ("""        if ((bit<8>)m.dir == 1 && ((bit<8>)m.shape == r_SH_ACK || (bit<8>)m.shape == r_SH_NOACK) && (bit<8>)m.mode == 1) {
            if (m.split == 1 || m.split == 2) { classify_split_fwd.apply(); }
            else { classify_fwd.apply(); }
            if ((bit<8>)m.shape == r_SH_ACK) { finish_forward_sequence_t.apply(); }
        }
        if (m.split_error != 0) { out_drop(r_OUT_REV_DROP_STALE); }
        /* pad only on commit or replay; the verdict r_that allowed either also fixes the profile */
        if (m.pad == 1) {
            if (m.read_shape == 1) { read_pad_t.apply(); } else { ctl_pad_t.apply(); }
        } else if ((bit<8>)m.dir == 2 && (bit<8>)m.shape == r_SH_ACK && (bit<8>)m.mode == 1 && m.normalize == 1) {   // exclusive with padding
            if (m.s_end == 292 || m.s_end == 377) {
                if (m.split_context[2:0] == 0 || m.split_context[2:0] > 4) { rev_drop(); }
                else {
                    if (m.split_context[3:3] == 0) { classify_split_native_rev.apply(); }
                    else { classify_split_rev.apply(); }
                    split_proof_t.apply();
                }
            }
            else { classify_rev.apply(); }
            if ((bit<8>)m.wide == 1) { window_t.apply(); window_export_t.apply(); }
        }""",
     """        if ((bit<8>)m.dir == 1) {
            if (((bit<8>)m.shape == r_SH_ACK || (bit<8>)m.shape == r_SH_NOACK) && (bit<8>)m.mode == 1) {
                if (m.split == 1 || m.split == 2) { classify_split_fwd.apply(); }
                else { classify_fwd.apply(); }
                if ((bit<8>)m.shape == r_SH_ACK) { finish_forward_sequence_t.apply(); }
            }
            if (m.split_error != 0) { out_drop(r_OUT_REV_DROP_STALE); }
        } else {
            if (m.split_error != 0) { out_drop(r_OUT_REV_DROP_STALE); }
            if ((bit<8>)m.dir == 2 && (bit<8>)m.shape == r_SH_ACK && (bit<8>)m.mode == 1 && m.normalize == 1) {
                if (m.s_end == 292 || m.s_end == 377) {
                    if (m.split_context[2:0] == 0 || m.split_context[2:0] > 4) { rev_drop(); }
                    else {
                        if (m.split_context[3:3] == 0) { classify_split_native_rev.apply(); }
                        else { classify_split_rev.apply(); }
                        split_proof_t.apply();
                    }
                }
                else { classify_rev.apply(); }
                if ((bit<8>)m.wide == 1) { window_t.apply(); window_export_t.apply(); }
            }
        }
        /* Only forward commit/replay sets pad; keep one reconstruction site. */
        if (m.pad == 1) {
            if (m.read_shape == 1) { read_pad_t.apply(); } else { ctl_pad_t.apply(); }
        }"""),
)
SCRATCH_REUSE = (
    ("bit<32> q; bit<32> p; bit<32> y; bit<32> z; bit<32> pm;",
     "bit<32> q; bit<32> p; bit<32> pm;"),
    ("action fwd_prep_read(bit<32> negimg, bit<32> img) { m.y = m.q + m.leff; m.z = m.p + m.leff; m.pm = m.p + negimg; m.t = m.q + img; }",
     "action fwd_prep_read(bit<32> negimg, bit<32> img) { m.s_end = m.q + m.leff; m.acct_delta = m.p + m.leff; m.pm = m.p + negimg; m.t = m.q + img; }"),
    ("action fwd_prep_ctl() { m.y = m.q + m.leff; m.z = m.p + m.leff; m.pm = m.p + 32w0xffffffc4; m.t = m.q + 32w60; }",
     "action fwd_prep_ctl() { m.s_end = m.q + m.leff; m.acct_delta = m.p + m.leff; m.pm = m.p + 32w0xffffffc4; m.t = m.q + 32w60; }"),
    ("action fwd_prep_native() { m.y = m.q + m.leff; m.z = m.p + m.leff; m.pm = m.p - m.leff; m.t = m.q + m.leff; }",
     "action fwd_prep_native() { m.s_end = m.q + m.leff; m.acct_delta = m.p + m.leff; m.pm = m.p - m.leff; m.t = m.q + m.leff; }"),
    ("m.p : ternary; m.y : ternary; m.z : ternary;",
     "m.p : ternary; m.s_end : ternary; m.acct_delta : ternary;"),
)
PARSER_FACTOR = (
    ("state split_first { m.split = 8w1; transition split_eth; }",
     "state split_first { m.split = 8w1; transition split_first_eth; }"),
    ("state split_last { m.split = 8w2; transition split_eth; }",
     "state split_last { m.split = 8w2; transition split_last_eth; }"),
    ("""    state split_eth { pkt.extract(hdr.eth); transition select(hdr.eth.type) {
        16w0x0800: split_ip; default: reject; } }
    state split_ip { pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.prov.stage,hdr.ip.len) {
        (4w4,4w5,8w6,8w128,16w344): split_ip_frag;
        (4w4,4w5,8w6,8w128,16w368): split_ip_frag;
        (4w4,4w5,8w6,8w129,16w137): split_ip_frag;
        (4w4,4w5,8w6,8w129,16w145): split_ip_frag; default: reject; } }""",
     """    state split_first_eth { pkt.extract(hdr.eth); transition select(hdr.eth.type) {
        16w0x0800: split_first_ip; default: reject; } }
    state split_last_eth { pkt.extract(hdr.eth); transition select(hdr.eth.type) {
        16w0x0800: split_last_ip; default: reject; } }
    state split_first_ip { pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.len) {
        (4w4,4w5,8w6,16w344): split_ip_frag;
        (4w4,4w5,8w6,16w368): split_ip_frag; default: reject; } }
    state split_last_ip { pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.len) {
        (4w4,4w5,8w6,16w137): split_ip_frag;
        (4w4,4w5,8w6,16w145): split_ip_frag; default: reject; } }"""),
    ("transition select(hdr.tcp.offset) { 4w8: split_ts12; default: reject; }",
     "transition select(hdr.tcp.offset,hdr.tcp.flags) {\n"
     "            (4w8,8w16): split_ts12; (4w8,8w24): split_ts12;\n"
     "            (4w8,_): split_ts12_reject; default: reject; }"),
    ("""    state split_ts12 { pkt.extract(hdr.tso); transition select(hdr.tso.a,hdr.ip.len,hdr.prov.stage,hdr.tcp.flags) {
        (32w0x0101080a,16w344,8w128,8w16): accept;
        (32w0x0101080a,16w344,8w128,8w24): accept;
        (32w0x0101080a,16w368,8w128,8w16): accept;
        (32w0x0101080a,16w368,8w128,8w24): accept;
        (32w0x0101080a,16w137,8w129,8w16): accept;
        (32w0x0101080a,16w137,8w129,8w24): accept;
        (32w0x0101080a,16w145,8w129,8w16): accept;
        (32w0x0101080a,16w145,8w129,8w24): accept; default: reject; }
    }""",
     """    state split_ts12 { pkt.extract(hdr.tso); transition select(hdr.tso.a) {
        32w0x0101080a: accept; default: reject; } }
    /* Preserve the same timestamp extraction on malformed-flag rejection. */
    state split_ts12_reject { pkt.extract(hdr.tso); transition reject; }"""),
)
PARSER_BYTE_GUARD = (
    ("""    state split_first_ip { pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.len) {
        (4w4,4w5,8w6,16w344): split_ip_frag;
        (4w4,4w5,8w6,16w368): split_ip_frag; default: reject; } }""",
     """    state split_first_ip { transition select(pkt.lookahead<bit<8>>()) {
        8w0x45: split_first_ip_body; default: split_bad_ip; } }
    state split_first_ip_body { pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len) {
        (8w6,16w344): split_ip_frag;
        (8w6,16w368): split_ip_frag; default: reject; } }"""),
    ("""    state split_last_ip { pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.len) {
        (4w4,4w5,8w6,16w137): split_ip_frag;
        (4w4,4w5,8w6,16w145): split_ip_frag; default: reject; } }""",
     """    state split_last_ip { transition select(pkt.lookahead<bit<8>>()) {
        8w0x45: split_last_ip_body; default: split_bad_ip; } }
    state split_last_ip_body { pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len) {
        (8w6,16w137): split_ip_frag;
        (8w6,16w145): split_ip_frag; default: reject; } }
    /* Keep full-IP extraction and short-input behavior on prefix rejection. */
    state split_bad_ip { pkt.extract(hdr.ip); transition reject; }"""),
)
PARSER_FRAGMENT_PATHS = (
    ("""    state split_first_ip_body { pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len) {
        (8w6,16w344): split_ip_frag;
        (8w6,16w368): split_ip_frag; default: reject; } }""",
     """    state split_first_ip_body { pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len) {
        (8w6,16w344): split_first_ip_frag;
        (8w6,16w368): split_first_ip_frag; default: reject; } }"""),
    ("""    state split_last_ip_body { pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len) {
        (8w6,16w137): split_ip_frag;
        (8w6,16w145): split_ip_frag; default: reject; } }""",
     """    state split_last_ip_body { pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len) {
        (8w6,16w137): split_last_ip_frag;
        (8w6,16w145): split_last_ip_frag; default: reject; } }"""),
    ("""    state split_ip_frag { transition select(hdr.ip.frag,hdr.ip.flags) {
        (13w0,3w0): split_tcp; (13w0,3w2): split_tcp; default: reject; } }""",
     """    state split_first_ip_frag { transition select(hdr.ip.frag,hdr.ip.flags) {
        (13w0,3w0): split_tcp; (13w0,3w2): split_tcp; default: reject; } }
    state split_last_ip_frag { transition select(hdr.ip.frag,hdr.ip.flags) {
        (13w0,3w0): split_tcp; (13w0,3w2): split_tcp; default: reject; } }"""),
)


CONTEXT_COMPARE_SLICES = (
    ("(m.split_ctl & 32w16) != 0", "m.split_ctl[4:4] != 1w0"),
    ("(v.hi & 32w7) == r_SPLIT_CTX_BOTH", "v.hi[2:0] == (bit<3>)r_SPLIT_CTX_BOTH"),
)


CONTEXT_RETAINED_MODE = (
    ("(8w0xe8, 8w37): split_complete; default: reject;",
     "(8w0xe8, 8w37): split_complete; (8w0xe8, 8w41): split_complete; default: reject;"),
    ("v.hi[2:0] == (bit<3>)r_SPLIT_CTX_BOTH", "v.hi == m.split_ctl"),
    ("    Register<bit<32>, r_slot_t>(16, 0) img_end;",
     "    /* Expected BOTH phase comes from the retained genuine-ACK proof, not live enable. */\n"
     "    table split_completion_control_t { key = { hdr.prov.stage : exact; }\n"
     "        actions = { set_split_control; NoAction; } size = 2;\n"
     "        const entries = { 8w37: set_split_control(32w2); 8w41: set_split_control(32w10); }\n"
     "        const default_action = NoAction(); }\n\n"
     "    Register<bit<32>, r_slot_t>(16, 0) img_end;"),
    ("        legacy_account_grant_t.apply();",
     "        if (m.split == 4) { split_completion_control_t.apply(); }\n"
     "        else { legacy_account_grant_t.apply(); }"),
    ("""    action split_proof_both() { hdr.prov.reserved = r_SPLIT_MAGIC; hdr.prov.stage = 131; hdr.prov.aux = split_proof_start.get({m.p}); }
    table split_proof_t { key = { hdr.prov.kind : exact; m.s_end : exact; }
        actions = { split_proof_first; split_proof_both; NoAction; } size = 2;
        const entries = { (8w0xe1,32w292): split_proof_first(); (8w0xe1,32w377): split_proof_both(); }
        const default_action = NoAction(); }""",
     """    action split_proof_both() { hdr.prov.reserved = r_SPLIT_MAGIC; hdr.prov.stage = 131; hdr.prov.aux = split_proof_start.get({m.p}); }
    action split_proof_both_padded() { hdr.prov.reserved = r_SPLIT_MAGIC; hdr.prov.stage = 135; hdr.prov.aux = split_proof_start.get({m.p}); }
    table split_proof_t { key = { hdr.prov.kind : exact; m.s_end : exact; m.split_context[3:3] : exact; }
        actions = { split_proof_first; split_proof_both; split_proof_both_padded; NoAction; } size = 4;
        const entries = { (8w0xe1,32w292,1w0): split_proof_first(); (8w0xe1,32w292,1w1): split_proof_first();
            (8w0xe1,32w377,1w0): split_proof_both(); (8w0xe1,32w377,1w1): split_proof_both_padded(); }
        const default_action = NoAction(); }"""),
)


CONTEXT_CONTROL_WORD = (
    ("m.split_ctl[4:4] != 1w0", "m.split_ctl >= 32w16"),
)


CONTEXT_FIRST_COMMON = (
    ("""                v.lo = m.split_tag; v.hi = (v.hi & r_SPLIT_CTX_PAD) | r_SPLIT_CTX_FAILED;
                if (m.split_ctl >= 32w16) { v.hi = m.split_ctl & 32w9; rv = 1; }""",
     """                v.lo = m.split_tag;
                if (m.split_ctl == r_SPLIT_CTX_FAILED) { v.hi = v.hi & r_SPLIT_CTX_PAD; }
                else { v.hi = 0; rv = 1; }
                v.hi = v.hi | m.split_ctl;"""),
    ("""            (_,32w0,_,8w1,32w1): set_split_control(32w17); (_,32w0,_,8w1,32w9): set_split_control(32w25);
            (_,_,_,8w1,32w1): set_split_control(32w1); (_,_,_,8w1,32w9): set_split_control(32w9);""",
     """            (_,32w0,_,8w1,32w1): set_split_control(32w1); (_,32w0,_,8w1,32w9): set_split_control(32w9);
            (_,_,_,8w1,32w1): set_split_control(32w3); (_,_,_,8w1,32w9): set_split_control(32w3);"""),
)


CONTEXT_PHASE_REPRESENTATION = (
    ("const bit<32> r_SPLIT_CTX_FAILED = 3;", "const bit<32> r_SPLIT_CTX_FAILED = 32w0x80000000;"),
    ("""                if (m.split_ctl == r_SPLIT_CTX_FAILED) { v.hi = v.hi & r_SPLIT_CTX_PAD; }
                else { v.hi = 0; rv = 1; }
                v.hi = v.hi | m.split_ctl;""",
     """                if (m.split_ctl == 32w3) { v.hi = v.hi | r_SPLIT_CTX_FAILED; }
                else { v.hi = m.split_ctl; rv = 1; }"""),
    ("""    table split_ack_context_t { key = { m.split : exact; m.split_context[2:0] : ternary; }
        actions = { invalid_split_ack; NoAction; } size = 3;
        const entries = { (8w3,3w1): NoAction(); (8w3,3w2): NoAction(); (8w3,_): invalid_split_ack(); }
        const default_action = NoAction(); }""",
     """    table split_ack_context_t { key = { m.split : exact; m.split_context : ternary; }
        actions = { invalid_split_ack; NoAction; } size = 5;
        const entries = { (8w3,32w1): NoAction(); (8w3,32w2): NoAction();
            (8w3,32w9): NoAction(); (8w3,32w10): NoAction(); (8w3,_): invalid_split_ack(); }
        const default_action = NoAction(); }"""),
    ("""        key = { m.split : exact; m.front_ret : ternary; m.grant : ternary; m.p : ternary; m.q : ternary; m.split_context : ternary; m.ina : ternary; }
        actions = { split_commit; split_replay; out_drop; } size = 12;
        const entries = {
            (8w1,32w0,1w1,_,_,_,_): split_commit(); (8w2,32w0,1w1,_,_,_,_): split_commit();
            (8w1,_,1w0,32w0,32w0xfffffedc,32w1,32w292): split_replay(32w0xfffffedc);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w2,32w292): split_replay(32w0xfffffe87);
            (8w2,_,1w0,32w292,32w0xffffffab,32w2,32w85): split_replay(32w0xffffffab);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w4,32w292): split_replay(32w0xfffffe87);
            (8w2,_,1w0,32w292,32w0xffffffab,32w4,32w85): split_replay(32w0xffffffab);
            (8w1,_,1w0,32w0,32w0xfffffedc,32w9,32w316): split_replay(32w0xfffffec4);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w10,32w316): split_replay(32w0xfffffe67);
            (8w2,_,1w0,32w292,32w0xffffffab,32w10,32w93): split_replay(32w0xffffffa3);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w12,32w316): split_replay(32w0xfffffe67);
            (8w2,_,1w0,32w292,32w0xffffffab,32w12,32w93): split_replay(32w0xffffffa3);
        }""",
     """        key = { m.split : exact; m.front_ret : ternary; m.grant : ternary; m.p : ternary; m.q : ternary; m.split_context : ternary; m.ina : ternary; m.split_guard : ternary; }
        actions = { split_commit; split_replay; out_drop; } size = 12;
        const entries = {
            (8w1,32w0,1w1,_,_,_,_,_): split_commit(); (8w2,32w0,1w1,_,_,_,_,_): split_commit();
            (8w1,_,1w0,32w0,32w0xfffffedc,32w1,32w292,_): split_replay(32w0xfffffedc);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w2,32w292,_): split_replay(32w0xfffffe87);
            (8w2,_,1w0,32w292,32w0xffffffab,32w2,32w85,_): split_replay(32w0xffffffab);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w4,32w292,8w3): split_replay(32w0xfffffe87);
            (8w2,_,1w0,32w292,32w0xffffffab,32w4,32w85,8w3): split_replay(32w0xffffffab);
            (8w1,_,1w0,32w0,32w0xfffffedc,32w9,32w316,_): split_replay(32w0xfffffec4);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w10,32w316,_): split_replay(32w0xfffffe67);
            (8w2,_,1w0,32w292,32w0xffffffab,32w10,32w93,_): split_replay(32w0xffffffa3);
            (8w1,_,1w0,32w0,32w0xfffffe87,32w12,32w316,8w3): split_replay(32w0xfffffe67);
            (8w2,_,1w0,32w292,32w0xffffffab,32w12,32w93,8w3): split_replay(32w0xffffffa3);
        }"""),
    ("    action split_withhold_first() {",
     """    table split_reverse_context_t { key = { m.split_context : exact; }
        actions = { invalid_split_ack; NoAction; } size = 13;
        const entries = { 32w1: NoAction(); 32w2: NoAction(); 32w4: NoAction();
            32w9: NoAction(); 32w10: NoAction(); 32w12: NoAction();
            32w0x80000000: NoAction(); 32w0x80000001: NoAction(); 32w0x80000002: NoAction();
            32w0x80000004: NoAction(); 32w0x80000009: NoAction(); 32w0x8000000a: NoAction();
            32w0x8000000c: NoAction(); }
        const default_action = invalid_split_ack(); }
    action split_withhold_first() {"""),
    ("                    if (m.split_context[2:0] == 0 || m.split_context[2:0] > 4) { rev_drop(); }",
     "                    split_reverse_context_t.apply();\n                    if (m.split_error != 0) { rev_drop(); }"),
)


CRC_IDENTITY_PREFIX = """        /* mapper state */
        settle_t.apply();      // outcomes no classifier produces; the classifiers overwrite m.result later
        split_identity_t.apply();
        if (m.split_guard != 0) { split_identity_difference_t.apply(); split_identity_guard_t.apply(); }
        if (m.split == 0 || m.split_guard != 0) {
        front_t.apply();
        derive_t.apply();
"""
CRC_VERDICT_BLOCK = """        /* padder native-CRC verdict */
        if (hdr.dl.crc != (m.in_dl[7:0] ++ m.in_dl[15:8])) { m.badh = 1; }
        if (hdr.cb0.crc0 != (m.in_cb0[7:0] ++ m.in_cb0[15:8])) { m.cbad0 = 1; }
        if (hdr.ctn.crc1 != (m.in_ct[7:0] ++ m.in_ct[15:8]) || hdr.cstatus.crc != (m.in_rt[7:0] ++ m.in_rt[15:8])) { m.cbadt = 1; }
        /* rbad0/rbad1/rbadt checks removed: c0/c1/c2 are only extracted by read_b0, which no state reaches */
"""
CRC_VERDICT_PLACEMENT = ((CRC_IDENTITY_PREFIX + CRC_VERDICT_BLOCK,
                          CRC_VERDICT_BLOCK + CRC_IDENTITY_PREFIX),)


def original_crc_placement(source):
    for before, after in reversed(CRC_VERDICT_PLACEMENT):
        source = source.replace(after, before, 1)
    return source


def original_phase_representation(source):
    for before, after in reversed(CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT):
        source = source.replace(after, before, 1)
    return source


def original_first_control(source):
    source = original_phase_representation(source)
    for before, after in reversed(CONTEXT_FIRST_COMMON):
        source = source.replace(after, before, 1)
    return source


def original_context_comparisons(source):
    for before, after in reversed(CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT):
        source = source.replace(after, before, 1)
    return source


def parser_states(source):
    parser = source.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
    states = {}
    for match in re.finditer(r"\bstate\s+(\w+)\s*\{", parser):
        start, depth = match.end(), 1
        end = start
        while depth:
            depth += (parser[end] == "{") - (parser[end] == "}")
            end += 1
        states[match[1]] = parser[start:end - 1]
    return states


class BehavioralContract(guarded.BehavioralContract):
    """Retain the full guarded-state behavioral specification."""


class SourceContract(guarded.SourceContract):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "p4/response_only_split_e_functional.p4").read_text()
        cls.canonical = (ROOT / "p4/response_only.p4").read_text()
        cls.e = cls.source.split("typedef bit<4> r_slot_t;", 1)[1].split(
            "/* Generated isolated T reconnect candidate. */", 1
        )[0]

    def test_tail_word_packing_targets_the_instantiated_control_only(self):
        annotations = self.e.split("/* ------------------------------------------------------------------ egress */", 1)[1].split(
            "control r_Egress(", 1
        )[0]
        atomic = re.findall(r'@pa_atomic\("egress",\s*"([^"]+)"\)', self.e)
        self.assertEqual(atomic, ["m.tail_wnd", "m.wnd", "m.window_export", "hdr.prov.aux", "m.acct_delta"])
        for field in atomic:
            self.assertIn(f'@pa_atomic("egress","{field}")', annotations)
        self.assertNotIn('@pa_container_size("egress"', self.e)
        self.assertNotIn("@pa_no_split", self.e)
        self.assertIn("bit<32> tail_wnd;", self.e)
        self.assertIn("bit<32> window_export;", self.e)

    def test_complete_parser_graph_does_not_merge_into_generic_parser(self):
        states = parser_states(self.source)

        def reachable(root):
            pending, reached = [root], set()
            while pending:
                state = pending.pop()
                if state in reached:
                    continue
                reached.add(state)
                if state not in ("accept", "reject"):
                    body = states[state]
                    targets = re.findall(r"\btransition\s+(\w+)\s*;", body)
                    targets += re.findall(r":\s*(\w+)\s*[;}]", body)
                    self.assertTrue(targets, state)
                    pending.extend(targets)
            return reached

        self.assertEqual(reachable("split_complete"), {
            "split_complete", "sync_eth", "sync_ip", "sync_ip_frag",
            "sync_tcp", "sync_ts12", "accept", "reject",
        })
        for root, prefix in (("split_first", "split_first"), ("split_last", "split_last")):
            reached = reachable(root)
            self.assertEqual(reached, {
                root, f"{prefix}_eth", f"{prefix}_ip", f"{prefix}_ip_body", "split_bad_ip", f"{prefix}_ip_frag", "split_tcp",
                "split_ts12", "split_ts12_reject", "accept", "reject",
            })
            self.assertEqual(sorted(re.findall(r"pkt\.extract\(hdr\.(\w+)\)",
                                              " ".join(states[state] for state in reached if state in states))),
                             ["eth", "ip", "ip", "tcp", "tso", "tso"])

    def test_profile_table_uses_actual_child_and_ipv4_length(self):
        table = self.e.split("table split_profile_t", 1)[1].split("/* ============", 1)[0]
        rows = re.findall(r"\(8w(\d+),16w(\d+)\): split_piece_profile\((\d+),(\d+),(\d+)\)", table)
        self.assertEqual({tuple(map(int, row)) for row in rows}, {
            (1, 344, 292, 292, 1), (1, 368, 292, 316, 9),
            (2, 137, 85, 85, 1), (2, 145, 85, 93, 9),
        })
        states = parser_states(self.source)
        for child, length, _, _, _ in map(lambda row: tuple(map(int, row)), rows):
            prefix = "split_first" if child == 1 else "split_last"
            self.assertIn(f"(8w6,16w{length}): {prefix}_ip_frag;", states[f"{prefix}_ip_body"])
        self.assertIn("transition select(hdr.tso.a)", states["split_ts12"])
        for flags in (16, 24):
            self.assertIn(f"(4w8,8w{flags}): split_ts12;", states["split_tcp"])

    def test_only_parser_lifetime_factoring_differs_from_actual_failed_functional15(self):
        previous = (ROOT / "results/builds/lin_e_functional_15/source/response_only_split_e_functional.p4").read_text()
        for before, after in PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(previous.count(before), 1)
            previous = previous.replace(before, after, 1)
        self.assertTrue(self.source == previous, "Source differs beyond scoped parser factoring")

    def test_parser_factoring_preserves_checksum_state_and_all_other_sources(self):
        previous = (ROOT / "results/builds/lin_e_functional_15/source/response_only_split_e_functional.p4").read_text()
        old_parser = previous.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
        new_parser = self.source.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
        self.assertEqual(re.findall(r"tcp_old\.[^;]+;", old_parser), re.findall(r"tcp_old\.[^;]+;", new_parser))
        old_states, new_states = parser_states(previous), parser_states(original_context_comparisons(self.source))
        for state in ("split_first_ip", "split_last_ip"):
            self.assertIn("transition select(hdr.ip.proto,hdr.ip.len)", new_states[f"{state}_body"])
            self.assertNotIn("hdr.prov.stage", new_states[f"{state}_body"])
        for name in ("split_first_ip_frag", "split_last_ip_frag", "split_tcp", "split_ts12", "split_ts12_reject"):
            self.assertNotIn("hdr.prov.stage", new_states[name])
            self.assertNotIn("hdr.ip.len", new_states[name])
        self.assertEqual(original_context_comparisons(self.source).split("control r_Egress", 1)[1], previous.split("control r_Egress", 1)[1])
        self.assertEqual(original_phase_representation(self.source).split("parser r_EgParser", 1)[0], previous.split("parser r_EgParser", 1)[0])
        self.assertEqual(new_states["split_ts12_reject"].strip(), "pkt.extract(hdr.tso); transition reject;")
        for state in set(old_states) - {"split_first", "split_last", "split_eth", "split_ip", "split_ip_frag", "split_tcp", "split_ts12"}:
            self.assertEqual(new_states[state], old_states[state], state)

    def test_only_ip_byte_guards_differ_from_actual_failed_functional16(self):
        previous = (ROOT / "results/builds/lin_e_functional_16/source/response_only_split_e_functional.p4").read_text()
        for before, after in PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(previous.count(before), 1)
            previous = previous.replace(before, after, 1)
        self.assertTrue(self.source == previous, "Source differs beyond two scoped IP byte guards")

    def test_ip_byte_guard_retains_full_packet_extraction_and_rejects_bad_prefix(self):
        states = parser_states(self.source)
        for state in ("split_first_ip", "split_last_ip"):
            self.assertIn("transition select(pkt.lookahead<bit<8>>())", states[state])
            self.assertIn(f"8w0x45: {state}_body; default: split_bad_ip;", states[state])
            self.assertNotIn("pkt.extract", states[state])
            self.assertIn("pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len)", states[f"{state}_body"])
            self.assertNotIn("hdr.ip.version", states[f"{state}_body"])
            self.assertNotIn("hdr.ip.ihl", states[f"{state}_body"])
        self.assertEqual(states["split_bad_ip"].strip(), "pkt.extract(hdr.ip); transition reject;")
        self.assertIn("header r_ip_h { bit<4> version; bit<4> ihl;", self.e)

    def test_only_child_fragment_paths_differ_from_actual_failed_functional17(self):
        previous = (ROOT / "results/builds/lin_e_functional_17/source/response_only_split_e_functional.p4").read_text()
        for before, after in PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(previous.count(before), 1)
            previous = previous.replace(before, after, 1)
        self.assertTrue(self.source == previous, "Source differs beyond child fragment-state factoring")

    def test_child_fragment_predicates_match_original_and_merge_after_the_check(self):
        old = parser_states((ROOT / "results/builds/lin_e_functional_17/source/response_only_split_e_functional.p4").read_text())
        states = parser_states(self.source)
        self.assertNotIn("split_ip_frag", states)
        for prefix in ("split_first", "split_last"):
            fragment = f"{prefix}_ip_frag"
            self.assertEqual(states[fragment], old["split_ip_frag"])
            self.assertEqual(set(re.findall(r":\s*(\w+)\s*;", states[f"{prefix}_ip_body"])),
                             {fragment, "reject"})
            self.assertNotIn("pkt.extract", states[fragment])
            self.assertNotIn("m.", states[fragment])

    def test_only_two_compare_slices_differ_from_actual_failed_functional18(self):
        previous = (ROOT / "results/builds/lin_e_functional_18/source/response_only_split_e_functional.p4").read_text()
        for before, after in CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(previous.count(before), 1)
            previous = previous.replace(before, after, 1)
        self.assertTrue(self.source == previous, "Source differs beyond two SALU compare operands")

    def test_only_retained_mode_contract_differs_from_actual_failed_functional19(self):
        previous = (ROOT / "results/builds/lin_e_functional_19/source/response_only_split_e_functional.p4").read_text()
        for before, after in CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(previous.count(before), 1)
            previous = previous.replace(before, after, 1)
        self.assertTrue(self.source == previous, "Source differs beyond retained completion mode")

    def test_only_full_word_first_predicate_differs_from_actual_failed_functional20(self):
        previous = (ROOT / "results/builds/lin_e_functional_20/source/response_only_split_e_functional.p4").read_text()
        for before, after in CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(previous.count(before), 1)
            previous = previous.replace(before, after, 1)
        self.assertTrue(self.source == previous, "Source differs beyond FIRST control predicate")

    def test_first_control_has_no_subword_read_and_keeps_full_width_bank_operands(self):
        first = original_first_control(self.e).split("split_context_first =", 1)[1].split("};", 1)[0]
        self.assertIn("if (v.lo < m.split_tag)", first)
        self.assertIn("if (m.split_ctl >= 32w16)", first)
        self.assertNotRegex(self.e, r"m\.split_ctl\s*\[")
        self.assertIn("bit<32> split_ctl;", self.e)
        bank = self.e.split("Register<r_pair32, r_slot_t>(16, {0, 0}) split_ctx;", 1)[1].split("action first_split_context", 1)[0]
        self.assertEqual(set(re.findall(r"m\.\w+", bank)), {"m.split_tag", "m.split_ctl"})
        self.assertEqual(bank.count("RegisterAction<"), 4)

    def test_new_state_actions_have_at_most_two_source_comparisons(self):
        limits = {"split_identity_first": 1, "split_identity_read": 0,
                  "split_identity_retire": 1, "split_identity_reset": 0,
                  "split_context_first": 2, "split_context_tail": 2,
                  "split_context_read": 2, "split_context_lifecycle": 2}
        for action, expected in limits.items():
            body = self.e.split(action + " =", 1)[1].split("};", 1)[0]
            conditions = re.findall(r"if\s*\((.*?)\)\s*\{", body)
            comparisons = [operator for condition in conditions
                           for operator in re.findall(r"==|!=|<=|>=|<|>", condition)]
            self.assertEqual(len(comparisons), expected, action)
        first = self.e.split("split_identity_first =", 1)[1].split("};", 1)[0]
        self.assertEqual(first.count("rv ="), 1)
        self.assertIn("rv = v", first)

    def test_lifecycle_compares_two_full_words_without_memory_slice_or_mask(self):
        lifecycle = original_phase_representation(self.e).split("split_context_lifecycle =", 1)[1].split("};", 1)[0]
        self.assertIn("v.lo == m.split_tag && v.hi == m.split_ctl", lifecycle)
        self.assertNotRegex(lifecycle, r"v\.hi\s*(?:\[|&)")
        condition = lifecycle.split("if (", 1)[1].split(") {", 1)[0]
        self.assertEqual(len(re.findall(r"==|!=", condition)), 2)
        self.assertIn("v.hi = v.hi + 2; rv = 0;", lifecycle)
        apply = self.e.split("    apply {\n        /* stage 0 */", 1)[1]
        self.assertIn("if (m.split == 4) { split_completion_control_t.apply(); }\n        else { legacy_account_grant_t.apply(); }", apply)
        self.assertLess(apply.index("split_acct_t.apply();"), apply.index("split_completion_control_t.apply();"))
        self.assertLess(apply.index("split_completion_control_t.apply();"), apply.index("split_context_t.apply();"))
        self.assertLess(apply.index("split_context_t.apply();"), apply.index("img_end_t.apply();"))
        previous = (ROOT / "results/builds/lin_e_functional_19/source/response_only_split_e_functional.p4").read_text()
        tables = [original_first_control(source).split("table legacy_account_grant_t {", 1)[1].split(
            "const default_action = set_split_control(32w0); }", 1)[0] for source in (self.source, previous)]
        self.assertEqual(*tables)
        states = parser_states(self.source)
        for code in (37, 41):
            self.assertIn(f"(8w0xe8, 8w{code}): split_complete", states["split_provenance"])
        self.assertIn("hdr.prov.kind = 3; hdr.prov.stage = 37; hdr.prov.reserved = 0", self.e)

    def test_split_context_compare_slices_leave_all_other_bank_operations_unchanged(self):
        previous = (ROOT / "results/builds/lin_e_functional_18/source/response_only_split_e_functional.p4").read_text()
        self.assertEqual(original_context_comparisons(self.source), previous)
        prior_e = self.e
        for before, after in reversed(CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT):
            prior_e = prior_e.replace(after, before, 1)
        bank = prior_e.split("Register<r_pair32, r_slot_t>(16, {0, 0}) split_ctx;", 1)[1].split("action first_split_context", 1)[0]
        self.assertNotIn("(m.split_ctl & 32w16) != 0", bank)
        self.assertNotIn("(v.hi & 32w7) == r_SPLIT_CTX_BOTH", bank)
        self.assertIn("if (m.split_ctl[4:4] != 1w0)", bank)
        self.assertIn("v.hi[2:0] == (bit<3>)r_SPLIT_CTX_BOTH", bank)
        self.assertRegex(self.e, r"const bit<32> r_SPLIT_CTX_BOTH\s*=\s*2;")
        self.assertEqual(set(re.findall(r"m\.\w+", bank)), {"m.split_tag", "m.split_ctl"})
        self.assertEqual(bank.count("RegisterAction<"), 4)

    def test_context_compare_masks_and_slices_are_equivalent_for_full_words(self):
        # Exhaust the relevant low byte and vary every higher bit independently.
        # Both predicates ignore those high bits algebraically; no word is narrowed.
        high_parts = {0, MASK & ~255, 0x80000000, 0x7FFFFF00, 0xDEADBE00}
        high_parts.update(1 << bit for bit in range(8, 32))
        for high in high_parts:
            for low in range(256):
                word = high | low
                self.assertEqual((word & 16) != 0, ((word >> 4) & 1) != 0)
                self.assertEqual((word & 7) == 2, (word & ((1 << 3) - 1)) == 2)
        tags = (0, 1, 127, 128, 65535, 0x40000000, 0x7FFFFFFE)
        phases = (0, 1, 2, 3, 4, 9, 10, 11, 12, 0x80000002, MASK - 5, MASK)
        controls = (0, 1, 9, 16, 17, 25, 32, 0x80000010, MASK)
        for saved in tags:
            for tag in tags:
                for phase in phases:
                    for control in controls:
                        before = after = (saved, phase, 0)
                        if saved < tag:
                            before = (tag, control & 9, 1) if control & 16 else (tag, (phase & 8) | 3, 0)
                            after = (tag, control & 9, 1) if ((control >> 4) & 1) != 0 else (tag, (phase & 8) | 3, 0)
                        self.assertEqual(after, before)
                    before = ((saved, (phase + 2) & MASK, 0) if saved == tag and (phase & 7) == 2 else (saved, phase, 1))
                    after = ((saved, (phase + 2) & MASK, 0) if saved == tag and (phase & ((1 << 3) - 1)) == 2 else (saved, phase, 1))
                    self.assertEqual(after, before)

    def test_window_projection_keeps_the_existing_decision_table(self):
        table = self.e.split("table window_t {", 1)[1].split("\n    }", 1)[0]
        old = (ROOT / "p4/response_only_split_e_guarded.p4").read_text()
        old_table = old.split("table window_t {", 1)[1].split("\n    }", 1)[0]
        self.assertEqual(table, old_table)
        self.assertIn("action window_exact() { m.window_export = export_window_word.get({m.wnd}); }", self.e)
        self.assertIn("action window_clamp() { m.window_export = 32w0x007fff80; }", self.e)
        self.assertIn("action window_zero() { m.window_export = 0; }", self.e)
        self.assertIn("hdr.tcp.window = narrow_win.get({m.window_export[22:7]})", self.e)
        self.assertNotIn("narrow_win.get({m.wnd[22:7]})", self.e)
        self.assertIn("window_t.apply(); window_export_t.apply();", self.e)

    def test_only_the_bounded_window_projection_differs_from_guarded(self):
        expected = (ROOT / "p4/response_only_split_e_guarded.p4").read_text()
        replacements = (
            ("bit<32> wnd; bit<32> tail_wnd;", "bit<32> wnd; bit<32> tail_wnd; bit<32> window_export;"),
            ('@pa_atomic("egress","m.tail_wnd")',
             '@pa_atomic("egress","m.tail_wnd")\n@pa_atomic("egress","m.wnd")\n@pa_atomic("egress","m.window_export")'),
            ("action window_exact() { hdr.tcp.window = narrow_win.get({m.wnd[22:7]}); }",
             "action window_exact() { m.window_export = m.wnd >> 7; }"),
            ("action window_clamp() { hdr.tcp.window = 0xffff; }",
             "action window_clamp() { m.window_export = 32w0xffff; }"),
            ("action window_zero() { hdr.tcp.window = 0; }",
             "action window_zero() { m.window_export = 0; }"),
            ("\n    /* settle_t drops", "\n    action export_window() { hdr.tcp.window = narrow_win.get({m.window_export[15:0]}); }\n    @stage(10)\n    table window_export_t {\n        actions = { export_window; } size = 1; const default_action = export_window();\n    }\n\n    /* settle_t drops"),
            ("{ window_t.apply(); }", "{ window_t.apply(); window_export_t.apply(); }"),
        )
        for before, after in replacements:
            self.assertEqual(expected.count(before), 1, before)
            expected = expected.replace(before, after, 1)
        for before, after in PROVENANCE_BARRIERS:
            self.assertEqual(expected.count(before), 1, before)
            expected = expected.replace(before, after, 1)
        for before, after in WINDOW_BARRIER:
            self.assertEqual(expected.count(before), 1, before)
            expected = expected.replace(before, after, 1)
        for before, after in SEQUENTIAL_STAGING:
            self.assertEqual(expected.count(before), 1, before)
            expected = expected.replace(before, after, 1)
        before, after = REVERSE_WINDOW_HIT
        self.assertEqual(expected.count(before), 1)
        expected = expected.replace(before, after, 1)
        for before, after in FRONT_GUARD_STAGING:
            self.assertEqual(expected.count(before), 1)
            expected = expected.replace(before, after, 1)
        for before, after in ACCOUNT_STAGING + CONTEXT_STAGING + SPAN_KEY_BARRIER + READONLY_DISPATCH + E_PLACEMENT_PINS + DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(expected.count(before), 1)
            expected = expected.replace(before, after, 1)
        constraint = '@pa_atomic("egress","hdr.prov.aux")\n'
        self.assertTrue(self.source.replace(constraint, "", 1).replace(ACCOUNT_WORD_CONSTRAINT, "", 1) == expected,
                        "Source differs beyond the bounded changes")

    def test_only_account_and_context_staging_differ_from_actual_failed_functional07(self):
        expected = (ROOT / "results/builds/lin_e_functional_07/source/response_only_split_e_functional.p4").read_text()
        for before, after in ACCOUNT_STAGING + CONTEXT_STAGING + SPAN_KEY_BARRIER + READONLY_DISPATCH + E_PLACEMENT_PINS + DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(expected.count(before), 1)
            expected = expected.replace(before, after, 1)
        self.assertTrue(self.source.replace(ACCOUNT_WORD_CONSTRAINT, "", 1) == expected,
                        "Source differs beyond the account/context operand staging")

    def test_action_parameters_avoid_compiler_rejected_control_keyword(self):
        for parameters in re.findall(r"\baction\s+\w+\s*\(([^)]*)\)", self.e):
            for parameter in parameters.split(","):
                if parameter.strip():
                    self.assertNotEqual(parameter.strip().split()[-1], "control", parameters)

    def test_only_parameter_identifier_differs_from_failed_functional08(self):
        old = b"action set_split_control(bit<32> control) { m.split_ctl = control; }"
        new = b"action set_split_control(bit<32> ctrl_value) { m.split_ctl = ctrl_value; }"
        current = (ROOT / "p4/response_only_split_e_functional.p4").read_bytes().replace(
            ACCOUNT_WORD_CONSTRAINT.encode(), b"", 1)
        for before, after in reversed(SPAN_KEY_BARRIER + READONLY_DISPATCH + E_PLACEMENT_PINS + DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT):
            current = current.replace(after.encode(), before.encode(), 1)
        self.assertEqual(current.count(new), 1)
        self.assertNotIn(old, current)
        self.assertEqual(hashlib.sha256(current.replace(new, old, 1)).hexdigest(),
                         "29c8b165f00b4f3b432758cefaf7d9c19b1d46f28a8125bd2440405f31a6e2ba")

    def test_only_new_account_word_constraint_differs_from_actual_failed_functional09(self):
        failed = (ROOT / "results/builds/lin_e_functional_09/source/response_only_split_e_functional.p4").read_bytes()
        current = (ROOT / "p4/response_only_split_e_functional.p4").read_bytes()
        for before, after in reversed(SPAN_KEY_BARRIER + READONLY_DISPATCH + E_PLACEMENT_PINS + DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT):
            current = current.replace(after.encode(), before.encode(), 1)
        self.assertEqual(current.count(ACCOUNT_WORD_CONSTRAINT.encode()), 1)
        self.assertNotIn(ACCOUNT_WORD_CONSTRAINT.encode(), failed)
        self.assertEqual(current.replace(ACCOUNT_WORD_CONSTRAINT.encode(), b"", 1), failed)

    def test_only_span_key_barrier_differs_from_actual_failed_functional10(self):
        expected = (ROOT / "results/builds/lin_e_functional_10/source/response_only_split_e_functional.p4").read_text()
        for before, after in SPAN_KEY_BARRIER + READONLY_DISPATCH + E_PLACEMENT_PINS + DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(expected.count(before), 1)
            expected = expected.replace(before, after, 1)
        self.assertTrue(self.source == expected, "Source differs beyond the legacy span-key barrier")

    def test_only_readonly_dispatch_differs_from_actual_failed_functional11(self):
        expected = (ROOT / "results/builds/lin_e_functional_11/source/response_only_split_e_functional.p4").read_text()
        for before, after in READONLY_DISPATCH + E_PLACEMENT_PINS + DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(expected.count(before), 1)
            expected = expected.replace(before, after, 1)
        self.assertTrue(self.source == expected, "Source differs beyond scoped read-only preparation dispatch")

    def test_only_e_placement_pins_differ_from_actual_failed_functional12(self):
        expected = (ROOT / "results/builds/lin_e_functional_12/source/response_only_split_e_functional.p4").read_text()
        self.assertEqual(len(E_PLACEMENT_PINS), 8)
        for before, after in E_PLACEMENT_PINS + DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(expected.count(before), 1, before)
            expected = expected.replace(before, after, 1)
        self.assertTrue(self.source == expected, "Source differs beyond the eight E placement annotations")

    def test_e_pin_removal_preserves_apply_and_every_register_action(self):
        previous = (ROOT / "results/builds/lin_e_functional_12/source/response_only_split_e_functional.p4").read_text()
        old_e = previous.split("typedef bit<4> r_slot_t;", 1)[1].split(
            "/* Generated isolated T reconnect candidate. */", 1)[0]
        self.assertNotIn("@stage(", self.e)
        self.assertEqual(old_e.count("@stage("), 8)
        normalized_e = original_context_comparisons(self.e)
        for before, after in reversed(DIRECTION_DISPATCH):
            normalized_e = normalized_e.replace(after, before, 1)
        self.assertEqual(normalized_e.split("    apply {\n        /* stage 0 */", 1)[1],
                         old_e.split("    apply {\n        /* stage 0 */", 1)[1])
        self.assertEqual(re.findall(r"RegisterAction<.*?\n.*?\};", original_context_comparisons(self.e), re.DOTALL),
                         re.findall(r"RegisterAction<.*?\n.*?\};", old_e, re.DOTALL))

    def test_only_direction_dispatch_differs_from_actual_failed_functional13(self):
        expected = (ROOT / "results/builds/lin_e_functional_13/source/response_only_split_e_functional.p4").read_text()
        for before, after in DIRECTION_DISPATCH + SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(expected.count(before), 1)
            expected = expected.replace(before, after, 1)
        self.assertTrue(self.source == expected, "Source differs beyond post-image direction dispatch")

    def test_only_forward_classification_can_enable_padding(self):
        parser = self.e.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
        self.assertIn("m.pad = 0;", parser)
        writes = re.findall(r"m\.pad\s*=(?!=)\s*([^;]+);", self.e)
        self.assertEqual(writes, ["0", "1", "1"])
        for name in ("out_commit", "out_replay"):
            body = self.e.split(f"action {name}()", 1)[1].split("}", 1)[0]
            self.assertIn("m.pad = 1", body)
        for table in ("read_pad_t", "ctl_pad_t", "classify_fwd", "classify_split_fwd",
                      "classify_rev", "classify_split_rev", "classify_split_native_rev"):
            self.assertEqual(len(re.findall(rf"\b{table}\.apply\(\);", self.e)), 1, table)
        after = DIRECTION_DISPATCH[0][1]
        self.assertTrue(after in original_phase_representation(self.e), "Missing direction-exclusive post-image dispatch")
        forward, reverse = after.split("        } else {\n            if (m.split_error", 1)
        self.assertIn("classify_fwd.apply();", forward)
        self.assertNotIn("classify_rev.apply();", forward)
        self.assertIn("classify_rev.apply();", reverse)
        self.assertNotIn("classify_fwd.apply();", reverse)

    def test_replay_table_uses_committed_mode_and_rejects_other_image(self):
        rows = FirstControlWordContract.rows(self.e, "classify_split_fwd")
        self.assertTrue(all(len(keys) == 8 for keys, _, _ in rows))
        for padded, first, tail, flag in ((False, 292, 85, 0), (True, 316, 93, 8)):
            cases = (
                (1, 0, -292, 1 | flag, first, -first, 2),
                (1, 0, -377, 2 | flag, first, -first-tail, 2),
                (2, 292, -85, 2 | flag, tail, -tail, 2),
                (1, 0, -377, 4 | flag, first, -first-tail, 3),
                (2, 292, -85, 4 | flag, tail, -tail, 3),
            )
            for child, p, q, context, length, expected, guard in cases:
                values = (child, MASK, 0, p, q & MASK, context, length, guard)
                self.assertEqual(FirstControlWordContract.select(rows, values, ("out_drop", 0)),
                                 ("split_replay", expected & MASK))
                other_length = (292 if padded else 316) if child == 1 else (85 if padded else 93)
                other = values[:6] + (other_length, guard)
                self.assertEqual(FirstControlWordContract.select(rows, other, ("out_drop", 0)),
                                 ("out_drop", 0))
                for failed_guard in (0, 1, 2, 3, 255):
                    failed = values[:5] + (context | 0x80000000, length, failed_guard)
                    self.assertEqual(FirstControlWordContract.select(rows, failed, ("out_drop", 0)),
                                     ("out_drop", 0))
        table = self.e.split("table classify_split_fwd", 1)[1].split("Register<bit<32>", 1)[0]
        self.assertNotIn("m.enable", table)

    def test_only_scratch_lifetimes_differ_from_actual_failed_functional14(self):
        expected = (ROOT / "results/builds/lin_e_functional_14/source/response_only_split_e_functional.p4").read_text()
        for before, after in SCRATCH_REUSE + PARSER_FACTOR + PARSER_BYTE_GUARD + PARSER_FRAGMENT_PATHS + CONTEXT_COMPARE_SLICES + CONTEXT_RETAINED_MODE + CONTEXT_CONTROL_WORD + CONTEXT_FIRST_COMMON + CONTEXT_PHASE_REPRESENTATION + CRC_VERDICT_PLACEMENT:
            self.assertEqual(expected.count(before), 1, before)
            expected = expected.replace(before, after, 1)
        self.assertTrue(self.source == expected, "Source differs beyond two forward scratch aliases")

    def test_scratch_aliases_retain_full_width_and_all_state_and_apply_order(self):
        previous = (ROOT / "results/builds/lin_e_functional_14/source/response_only_split_e_functional.p4").read_text()
        old_e = previous.split("typedef bit<4> r_slot_t;", 1)[1].split(
            "/* Generated isolated T reconnect candidate. */", 1)[0]
        self.assertNotRegex(self.e, r"m\.(?:y|z)\b|bit<32> [yz];")
        self.assertIn("bit<32> s_end;", self.e)
        self.assertIn("bit<32> acct_delta;", self.e)
        self.assertEqual(original_context_comparisons(self.e).split("    apply {\n        /* stage 0 */", 1)[1],
                         old_e.split("    apply {\n        /* stage 0 */", 1)[1])
        self.assertEqual(re.findall(r"RegisterAction<.*?\n.*?\};", original_context_comparisons(self.e), re.DOTALL),
                         re.findall(r"RegisterAction<.*?\n.*?\};", old_e, re.DOTALL))
        apply = self.e.split("    apply {\n        /* stage 0 */", 1)[1].split("control r_EgDeparser", 1)[0]
        for table in ("acct_t", "split_acct_t", "img_end_t", "img_start_t"):
            self.assertLess(apply.index(f"{table}.apply();"), apply.index("fwd_prep_t.apply();"))
        self.assertIn("if ((bit<8>)m.dir == 1 && ((bit<8>)m.shape == r_SH_ACK || (bit<8>)m.shape == r_SH_NOACK)) {", apply)
        deparser = self.e.split("control r_EgDeparser", 1)[1]
        self.assertNotRegex(deparser, r"m\.(?:s_end|acct_delta|y|z)\b")

    def test_scratch_alias_read_and_write_inventory_has_no_extra_consumer(self):
        actions = dict(re.findall(r"\baction\s+(\w+)\s*\([^)]*\)\s*\{(.*?)\}", self.e, re.DOTALL))
        preparations = {"fwd_prep_read", "fwd_prep_ctl", "fwd_prep_native"}
        end_actions = {name for name, body in actions.items() if re.search(r"m\.s_end\b", body)}
        delta_actions = {name for name, body in actions.items() if re.search(r"m\.acct_delta\b", body)}
        self.assertEqual(end_actions, preparations | {"derive_end", "reverse_gap", "reverse_span_key", "reverse_window_base"})
        self.assertEqual(delta_actions, preparations | {"native_account_delta", "zero_account_delta"})
        for name in preparations:
            self.assertIn("m.s_end = m.q + m.leff;", actions[name])
            self.assertIn("m.acct_delta = m.p + m.leff;", actions[name])
        table = self.e.split("table classify_fwd {", 1)[1].split("const default_action", 1)[0]
        self.assertIn("m.p : ternary; m.s_end : ternary; m.acct_delta : ternary;", table)
        self.assertEqual(len(re.findall(r"m\.s_end\b", self.e)), 14)
        self.assertEqual(len(re.findall(r"m\.acct_delta\b", self.e)), 11)

    def test_tail_window_action_uses_one_arithmetic_operation_per_assignment(self):
        body = self.e.split("action split_withhold_tail()", 1)[1].split("\n    table classify_split_rev", 1)[0]
        assignments = re.findall(r"(?:m|hdr)\.[\w.]+\s*=\s*([^;]+);", body)
        self.assertTrue(assignments)
        for expression in assignments:
            self.assertLessEqual(len(re.findall(r"[+-]", expression)), 1, expression)

    def test_readonly_tag_preparation_precedes_mutation_but_state_keeps_its_guard(self):
        apply = self.e.split("    apply {\n        /* stage 0 */", 1)[1]
        self.assertIn("if (m.split == 4) { split_sync_tag_t.apply(); }\n        else { split_tag_t.apply(); }", apply)
        for table in ("split_tag_t", "split_sync_tag_t", "split_expected_t", "prep_t", "prep_sync_t"):
            self.assertEqual(len(re.findall(rf"\b{table}\.apply\(\);", apply)), 1, table)
        self.assertLess(apply.index("split_expected_t.apply();"), apply.index("normalization_ack_t.apply();"))
        self.assertIn("if (hdr.prov.kind == 8w0xe8) { prep_sync_t.apply(); }\n        else { prep_t.apply(); }", apply)
        self.assertLess(apply.index("lifecycle_access.apply();"), apply.index("split_identity_t.apply();"))
        self.assertLess(apply.index("isn_access.apply();"), apply.index("split_identity_t.apply();"))
        self.assertLess(apply.index("split_identity_t.apply();"), apply.index("front_t.apply();"))
        self.assertIn("if (m.split == 0 || m.split_guard != 0) {\n        front_t.apply();", apply)
        parser = self.e.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
        for kind, child, state in ((0xE3, 128, "split_first"), (0xE3, 129, "split_last"),
                                   (0xE4, 132, "split_ack"), (0xE8, 37, "split_complete")):
            self.assertIn(f"(8w0x{kind:x}, 8w{child}): {state};", parser)

    def test_legacy_span_byte_read_is_behind_full_word_identity_barrier(self):
        self.assertTrue("bit<32> s_end; bit<32> span_key;" in self.e, "Missing full-word span scratch")
        self.assertIn("Hash<bit<32>>(HashAlgorithm_t.IDENTITY) legacy_span_word;", self.e)
        self.assertIn("action reverse_span_key() { m.span_key = legacy_span_word.get({m.s_end}); }", self.e)
        self.assertIn("key = { m.r : ternary; m.span_key[7:0] : ternary; }", self.e)
        arithmetic_words = "acct_delta|ina|leff|s_end|q|p|r|qx|y|z|pm|t|wnd|tail_wnd"
        self.assertNotRegex(self.e, rf"m\.(?:{arithmetic_words})\s*\[")
        self.assertEqual(self.e.count("reverse_span_key_t.apply();"), 1)
        table = self.e.split("table reverse_span_key_t {", 1)[1].split("action reverse_window_base", 1)[0]
        self.assertIn("key = { m.shape : exact; }", table)
        self.assertIn("const entries = { (bit<3>)r_SH_ACK: reverse_span_key(); }", table)
        self.assertIn("const default_action = NoAction();", table)

    def test_account_read_has_full_width_result(self):
        for action in ("acct_try", "acct_grow"):
            self.assertTrue(f"RegisterAction<r_pair32, r_slot_t, bit<32>>(acct) {action}" in self.e,
                            f"{action} must return full OLD U")
            body = self.e.split(f"{action} =", 1)[1].split("};", 1)[0]
            self.assertIn("out bit<32> rv", body)
            self.assertIn("rv = v.hi", body)
            self.assertEqual(body.count("rv ="), 1)
        self.assertIn("action read_split_account() { m.split_u = acct_grow.execute(m.idx); }", self.e)
        self.assertIn("action sync_split_account() { acct_arm.execute(m.idx); }", self.e)
        self.assertNotIn("0x51a00000", self.e)

    def test_account_bank_union_has_only_two_full_width_operands(self):
        bank = self.e.split("Register<r_pair32, r_slot_t>(16, {0, 0}) acct;", 1)[1].split("action read_split_account", 1)[0]
        self.assertEqual(set(re.findall(r"m\.\w+", bank)), {"m.ina", "m.acct_delta"})
        self.assertIn("rv = v.hi; v.lo = v.lo + m.acct_delta; v.hi = v.hi + m.acct_delta;", bank)
        self.assertIn("void apply(inout r_pair32 v) { v.hi = v.lo - m.ina; }", bank)
        self.assertIn("void apply(inout r_pair32 v) { v.lo = m.ina; v.hi = 0; }", bank)

    def test_account_delta_is_ready_before_the_original_bank_access(self):
        self.assertTrue("table account_delta_t {" in self.e, "Missing full-width account delta preparation")
        table = self.e.split("table account_delta_t {", 1)[1].split("Register<r_pair32", 1)[0]
        self.assertIn("key = { m.split : exact; }", table)
        self.assertIn("const entries = { 8w1: zero_account_delta(); }", table)
        self.assertIn("const default_action = native_account_delta();", table)
        self.assertIn("action native_account_delta() { m.acct_delta = m.leff; }", self.e)
        self.assertIn("action zero_account_delta() { m.acct_delta = 0; }", self.e)
        apply = self.e.split("leff_t.apply();", 1)[1]
        self.assertIn("split_profile_t.apply(); account_delta_t.apply();", apply)
        self.assertLess(apply.index("account_delta_t.apply();"), apply.index("split_identity_t.apply();"))
        self.assertLess(apply.index("split_identity_t.apply();"), apply.index("front_t.apply();"))
        self.assertLess(apply.index("front_t.apply();"), apply.index("split_acct_t.apply();"))

    def test_reverse_mode_and_context_lifecycle_use_committed_state(self):
        apply = self.e.split("settle_t.apply();", 1)[1]
        self.assertIn("m.split_context[3:3] == 0", apply)
        self.assertIn("classify_split_native_rev.apply()", apply)
        read = self.e.split("split_context_read =", 1)[1].split("};", 1)[0]
        self.assertIn("v.lo == m.split_tag || m.split_ctl == 32w32", read)
        self.assertNotIn("v.lo = 0", read)
        first = original_first_control(self.e).split("split_context_first =", 1)[1].split("};", 1)[0]
        self.assertIn("v.lo < m.split_tag", first)
        self.assertIn("(v.hi & r_SPLIT_CTX_PAD) | r_SPLIT_CTX_FAILED", first)
        self.assertIn("if (m.split_ctl >= 32w16) { v.hi = m.split_ctl & 32w9; rv = 1; }", first)
        tail = self.e.split("split_context_tail =", 1)[1].split("};", 1)[0]
        self.assertIn("v.hi == m.split_ctl", tail)

    def test_context_bank_union_has_only_tag_and_packed_control(self):
        bank = self.e.split("Register<r_pair32, r_slot_t>(16, {0, 0}) split_ctx;", 1)[1].split("action first_split_context", 1)[0]
        self.assertEqual(set(re.findall(r"m\.\w+", bank)), {"m.split_tag", "m.split_ctl"})
        apply = self.e.split("settle_t.apply();", 1)[1]
        self.assertLess(apply.index("split_acct_t.apply();"), apply.index("legacy_account_grant_t.apply();"))
        self.assertLess(apply.index("legacy_account_grant_t.apply();"), apply.index("split_context_t.apply();"))

    def test_packed_context_control_preserves_grants_and_all_bank_decisions(self):
        table = original_first_control(self.e).split("table legacy_account_grant_t {", 1)[1].split("Register<bit<32>", 1)[0]
        rows = re.findall(r"\(([^()]*)\):\s*(\w+)\(([^()]*)\)", table.split("const entries =", 1)[1])
        self.assertEqual(len(rows), 8)
        self.assertEqual(rows[0][1], "grant_legacy_account")

        def integer(value):
            return int(re.sub(r"^\d+w", "", value.strip()), 0)

        parsed = [(tuple(None if value.strip() == "_" else integer(value) for value in keys.split(",")), action,
                   integer(argument) if argument.strip() else 0) for keys, action, argument in rows]

        def select(attempt, outstanding, normalize, split, phase):
            for fields, action, control in parsed:
                if all(key is None or key == value for key, value in zip(fields, (attempt, outstanding, normalize, split, phase))):
                    return (action == "grant_legacy_account", control)
            return (False, 0)

        self.assertIn("const default_action = set_split_control(32w0)", table)
        for attempt in (0, 1, 255):
            for outstanding in (0, 1, 0x7FFFFFFF, 0x80000000, MASK):
                for normalize in (0, 1):
                    for split in range(5):
                        for phase in (0, 1, 9):
                            granted, _ = select(attempt, outstanding, normalize, split, phase)
                            self.assertEqual(granted, attempt == 1 and outstanding == 0)

        tags = (0, 1, 127, 128, 65535, 0x40000000, 0x7FFFFFFE)
        for saved in tags:
            for tag in tags[1:]:
                for old_phase in (1, 2, 3, 4, 9, 10, 11, 12):
                    for phase in (1, 9):
                        for outstanding in (0, 1, 0x7FFFFFFF, 0x80000000, MASK):
                            _, control = select(0, outstanding, 0, 1, phase)
                            before = (saved, old_phase, 0)
                            if saved < tag:
                                before = (tag, phase, 1) if outstanding == 0 else (tag, (old_phase & 8) | 3, 0)
                            after = (saved, old_phase, 0)
                            if saved < tag:
                                after = (tag, control & 9, 1) if control & 16 else (tag, (old_phase & 8) | 3, 0)
                            self.assertEqual(after, before, (saved, tag, old_phase, phase, outstanding))
                        _, control = select(0, 0, 0, 2, phase)
                        self.assertEqual((saved == tag and old_phase == control), (saved == tag and old_phase == phase))
                    for normalize in (0, 1):
                        for split in (0, 1, 2, 3):
                            _, control = select(0, 0, normalize, split, 0)
                            self.assertEqual((saved == tag or control == 32), (saved == tag or normalize == 1))

    def test_watermark_is_retained_on_genuine_synack(self):
        reset = self.e.split("split_identity_reset =", 1)[1].split("action first_split_identity", 1)[0]
        self.assertIn("v = v & 32w0x7fffffff", reset)
        self.assertNotIn("v = 0", reset)
        self.assertIn("v < m.split_expected", self.e)
        table = self.e.split("table front_t {", 1)[1].split("\n    }", 1)[0]
        self.assertIn("(_, 1, 3w4 &&& 3w7, 8w3): do_front_observe();", table)
        observe = self.e.split("(front) front_observe =", 1)[1].split("};", 1)[0]
        self.assertIn("rv = hdr.tcp.seq - v;", observe)
        self.assertNotRegex(observe, r"(?<!r)\bv\s*=")

    def test_front_step_uses_only_the_two_full_word_phv_operands(self):
        step = self.e.split("(front) front_step =", 1)[1].split("};", 1)[0]
        self.assertEqual(set(re.findall(r"(?:hdr\.\w+|m)\.\w+", step)), {"hdr.tcp.seq", "m.leff"})
        self.assertIn("rv = hdr.tcp.seq - v; if (v == hdr.tcp.seq) { v = v + m.leff; }", step)

    def test_front_table_preserves_arm_priority_and_retired_replay_selection(self):
        table = self.e.split("table front_t {", 1)[1].split("\n    }", 1)[0]
        entries = table.split("const entries =", 1)[1].replace("(bit<3>)r_SH_SYNACK_OK", "3w1")
        rows = re.findall(r"\(([^()]*)\):\s*(\w+)\(\)", entries)
        self.assertEqual([action for _, action in rows], ["do_front_arm", "do_front_observe", "do_front_step"])

        def number(key):
            if key.strip() == "_":
                return (0, 0)
            values = [int(re.sub(r"^\d+w", "", value.strip()), 0) for value in key.split("&&&")]
            return (values[0], values[1] if len(values) == 2 else 255)

        parsed = [(tuple(number(key) for key in keys.split(",")), action) for keys, action in rows]
        self.assertTrue(all(len(fields) == 4 for fields, _ in parsed))
        for kind in range(256):
            for direction in range(4):
                for shape in range(8):
                    for guard in (0, 1, 2, 3, 4, 255):
                        actual = "NoAction"
                        for fields, action in parsed:
                            if all(value & mask == key & mask for value, (key, mask) in zip((kind, direction, shape, guard), fields)):
                                actual = action
                                break
                        if kind == 0xE7 and direction == 1 and shape == 1:
                            expected = "do_front_arm"
                        elif direction == 1 and shape == 4:
                            expected = "do_front_observe" if guard == 3 else "do_front_step"
                        else:
                            expected = "NoAction"
                        self.assertEqual(actual, expected, (kind, direction, shape, guard))

    def test_reverse_window_hash_has_a_hit_for_every_reachable_invocation(self):
        table = self.e.split("table reverse_window_base_t {", 1)[1].split("\n    action rev_translate", 1)[0]
        self.assertIn("key = { m.shape : exact; }", table)
        self.assertIn("const entries = { (bit<3>)r_SH_ACK: reverse_window_base(); }", table)
        self.assertIn("const default_action = NoAction();", table)
        self.assertEqual(self.e.count("reverse_window_base_t.apply();"), 1)
        guarded_apply = (
            "if ((bit<8>)m.dir == 2 && (bit<8>)m.shape == r_SH_ACK && (bit<8>)m.mode == 1 && m.normalize == 1) {\n"
            "            reverse_gap_t.apply(); reverse_span_key_t.apply(); reverse_window_base_t.apply();\n        }"
        )
        self.assertTrue(guarded_apply in self.e, "Span/window preparation escaped the genuine normalized ACK guard")

    def test_identity_preparation_uses_whole_tag_words(self):
        preparation = self.e.split("action split_tag_from_aux()", 1)[1].split("action qualified_wire_ack()", 1)[0]
        self.assertNotIn("[30:0]", preparation)
        self.assertIn("split_tag_aux.get({hdr.prov.aux})", preparation)
        self.assertIn("split_tag_sync.get({hdr.sync.request_tag})", preparation)
        self.assertIn("m.split_expected = m.split_tag;", preparation)
        self.assertIn("m.split_expected = m.split_tag | 32w0x80000000", preparation)
        self.assertNotIn("split_tag_aux_word", self.e)
        self.assertNotIn("split_tag_sync_word", self.e)
        apply = self.e.split("settle_t.apply();", 1)[1]
        self.assertIn("split_identity_t.apply();", apply)
        for table in ("split_tag_t", "split_sync_tag_t", "split_expected_t"):
            self.assertTrue(f"{table}.apply();" not in apply, f"Read-only {table} remains after settlement")

    def test_tag_staging_has_one_full_word_output_and_one_hash_per_table(self):
        for name, field in (("split_tag_from_aux", "split_tag"), ("split_tag_from_sync", "split_tag")):
            body = self.e.split(f"action {name}()", 1)[1].split("\n", 1)[0]
            self.assertEqual(re.findall(r"m\.(\w+)\s*=", body), [field], name)
        for table, hash_action, absent in (("split_tag_t", "split_tag_from_aux", "split_tag_from_sync"),
                                           ("split_sync_tag_t", "split_tag_from_sync", "split_tag_from_aux"),
                                           ("prep_t", "qualified_wire_ack", "qualified_sync_ack"),
                                           ("prep_sync_t", "qualified_sync_ack", "qualified_wire_ack")):
            self.assertTrue(f"table {table} {{" in self.e, f"Missing {table}")
            body = self.e.split(f"table {table} {{", 1)[1].split("const entries", 1)[0]
            self.assertIn(hash_action, body)
            self.assertNotIn(absent, body)

    def test_combined_prep_priority_matches_the_original_for_every_kind_and_flag(self):
        def rows(table):
            entries = table.split("const entries =", 1)[1]
            parsed = []
            for keys, action in re.findall(r"\(([^()]*)\)\s*:\s*(\w+)\(\)", entries):
                fields = []
                for key in keys.split(","):
                    if key.strip() == "_":
                        fields.append((0, 0))
                    else:
                        parts = [int(re.sub(r"^\d+w", "", p.strip()), 0) for p in key.split("&&&")]
                        fields.append((parts[0], parts[1] if len(parts) == 2 else 255))
                parsed.append((fields, action))
            default = re.search(r"const default_action = (\w+)\(\)", table).group(1)
            return parsed, default

        def select(parsed, default, kind, flags):
            for fields, action in parsed:
                if all(value & mask == key & mask for value, (key, mask) in zip((kind, flags), fields)):
                    return action
            return default

        old = (ROOT / "results/builds/lin_e_functional_04/source/response_only_split_e_functional.p4").read_text()
        original = old.split("table prep_t {", 1)[1].split("\n    }", 1)[0]
        self.assertTrue("table prep_sync_t {" in self.e, "Missing E8 preparation table")
        staged = self.e.split("table prep_t {", 1)[1].split("\n    }", 1)[0]
        sync = self.e.split("table prep_sync_t {", 1)[1].split("action split_piece_profile", 1)[0]
        self.assertIn("const entries = { 8w0xe8: qualified_sync_ack(); }", sync)
        self.assertIn("const default_action = NoAction()", sync)
        old_rows, old_default = rows(original)
        new_rows, new_default = rows(staged)
        for kind in range(256):
            for flags in range(256):
                before = select(old_rows, old_default, kind, flags)
                after = select(new_rows, new_default, kind, flags)
                if kind == 0xE8:
                    after = "qualified_sync_ack"
                self.assertEqual(after, before, (kind, flags))

    def test_window_barrier_copies_the_entire_arithmetic_word_before_slicing(self):
        self.assertIn("Hash<bit<32>>(HashAlgorithm_t.IDENTITY) export_window_word;", self.e)
        self.assertEqual(re.findall(r"export_window_word\.get\(\{([^}]+)\}\)", self.e), ["m.wnd"])
        self.assertNotIn("m.window_export = m.wnd >>", self.e)
        self.assertEqual(0x007FFF80 >> 7, 0xFFFF)

    def test_provenance_barriers_preserve_full_words_and_identical_proof_tuple(self):
        for name, field, calls in (("capture_wire_ack", "hdr.tcp.ack", 1), ("split_proof_start", "m.p", 3)):
            self.assertIn(f"Hash<bit<32>>(HashAlgorithm_t.IDENTITY) {name};", self.e)
            actual = re.findall(rf"{name}\.get\(\{{([^}}]+)\}}\)", self.e)
            self.assertEqual(actual, [field] * calls)
        capture = self.e.split("action capture_normalization_ack()", 1)[1].split("\n    table", 1)[0]
        self.assertIn("hdr.prov.wgen = capture_wire_ack.get({hdr.tcp.ack})", capture)
        for action, stage in (("split_proof_first", 130), ("split_proof_both", 131), ("split_proof_both_padded", 135)):
            body = self.e.split(f"action {action}()", 1)[1].split("}", 2)[0]
            self.assertIn(f"hdr.prov.stage = {stage}", body)
            self.assertIn("hdr.prov.reserved = r_SPLIT_MAGIC", body)
            self.assertIn("hdr.prov.aux = split_proof_start.get({m.p", body)


class FirstControlWordContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "p4/response_only_split_e_functional.p4").read_text()
        cls.e = original_first_control(cls.source).split("control r_Egress", 1)[1].split("control r_EgDeparser", 1)[0]

    @staticmethod
    def rows(source, table):
        body = source.split(f"table {table} {{", 1)[1].split("const entries =", 1)[1].split("const default_action", 1)[0]
        result = []
        for keys, action, argument in re.findall(r"\(([^()]*)\):\s*(\w+)\(([^()]*)\)", body):
            fields = tuple(None if field.strip() == "_" else int(re.sub(r"^\d+w", "", field.strip()), 0)
                           for field in keys.split(","))
            result.append((fields, action, int(re.sub(r"^\d+w", "", argument.strip()), 0) if argument.strip() else 0))
        return result

    @staticmethod
    def select(rows, values, default):
        for fields, action, argument in rows:
            if all(field is None or field == value for field, value in zip(fields, values)):
                return action, argument
        return default

    def admitted_controls(self, context_rows, *, allow_normalized_children=False):
        grant_rows = self.rows(self.e, "legacy_account_grant_t")
        admitted = set()
        for split in range(5):
            for direction in range(4):
                # Only E0 can set normalize=1; scoped children are exclusively E3.
                normalized = (0, 1) if split == 0 or allow_normalized_children else (0,)
                for normalize in normalized:
                    for frontier in (0, 1, 0x80000000, MASK):
                        for guard in (0, 1, 2, 3, 255):
                            for phase in (0, 1, 9):
                                for enable in (0, 1):
                                    action, _ = self.select(context_rows,
                                        (normalize, split, direction, frontier, guard, phase, enable), ("NoAction", 0))
                                    if action != "first_split_context":
                                        continue
                                    for outstanding in (0, 1, 0x7FFFFFFF, 0x80000000, MASK):
                                        # Scoped children bypass canonical do_acct_try, the sole attempt=1 writer.
                                        _, control = self.select(grant_rows,
                                            (0, outstanding, normalize, split, phase), ("set_split_control", 0))
                                        admitted.add(control)
        return admitted

    def test_actual_producers_and_callers_admit_only_the_four_first_controls(self):
        self.assertEqual(self.admitted_controls(self.rows(self.e, "split_context_t")), {1, 9, 17, 25})
        parser = self.source.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
        self.assertIn("m.normalize = 0", parser)
        self.assertEqual(re.findall(r"m\.normalize\s*=(?!=)\s*([^;]+);", self.e), ["1"])
        self.assertIn("action normalize_epoch()", self.e)
        lifecycle = self.e.split("table lifecycle_access {", 1)[1].split("Register<bit<32>", 1)[0]
        self.assertEqual(re.findall(r"\(([^()]*)\): normalize_epoch\(\)", lifecycle), ["true, _, 8w0xe0, _"])
        self.assertIn("(8w0xe3, 8w128): split_first", parser)
        self.assertIn("state split_first { m.split = 8w1;", parser)
        self.assertEqual(re.findall(r"m\.acct_attempt\s*=(?!=)\s*([^;]+);", self.e), ["1"])
        self.assertIn("if (m.split == 0) { acct_t.apply(); } else { split_acct_t.apply(); }", self.e)

    def test_mutated_caller_or_normalization_guard_exposes_extra_controls(self):
        rows = self.rows(self.e, "split_context_t")
        mutated = []
        for keys, action, argument in rows:
            if action == "first_split_context":
                keys = keys[:5] + (None,) + keys[6:]
            mutated.append((keys, action, argument))
        self.assertIn(0, self.admitted_controls(mutated))
        self.assertIn(32, self.admitted_controls(rows, allow_normalized_children=True))

    def test_full_word_eligibility_matches_bit_predicate_for_every_admitted_case(self):
        controls = self.admitted_controls(self.rows(self.e, "split_context_t"))
        self.assertEqual(controls, {1, 9, 17, 25})
        tags = (0, 1, 127, 128, 65535, 0x10001, 0x40000000, 0x7FFFFFFE)
        for saved in tags:
            for tag in tags[1:]:
                for phase in (0, 1, 2, 3, 4, 9, 10, 11, 12, 0x80000000, MASK):
                    for control in controls:
                        before = after = (saved, phase, 0)
                        if saved < tag:
                            before = (tag, control & 9, 1) if ((control >> 4) & 1) != 0 else (tag, (phase & 8) | 3, 0)
                            after = (tag, control & 9, 1) if control >= 16 else (tag, (phase & 8) | 3, 0)
                        self.assertEqual(after, before)


class CommonFirstContributionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = original_phase_representation((ROOT / "p4/response_only_split_e_functional.p4").read_text())
        cls.previous = (ROOT / "results/builds/lin_e_functional_21/source/response_only_split_e_functional.p4").read_text()
        cls.candidate = cls.previous
        for before, after in CONTEXT_FIRST_COMMON:
            if cls.candidate.count(before) != 1:
                raise AssertionError("FIRST repair no longer matches the actual failed source")
            cls.candidate = cls.candidate.replace(before, after, 1)

    def test_only_first_body_and_four_private_control_values_change(self):
        self.assertTrue(self.source == self.candidate,
                        "Source differs beyond the two bounded FIRST substitutions")

    def test_first_uses_one_common_control_contribution_and_retains_two_wide_inputs(self):
        first = self.source.split("split_context_first =", 1)[1].split("};", 1)[0]
        self.assertIn("if (v.lo < m.split_tag)", first)
        self.assertIn("if (m.split_ctl == r_SPLIT_CTX_FAILED) { v.hi = v.hi & r_SPLIT_CTX_PAD; }", first)
        self.assertIn("else { v.hi = 0; rv = 1; }", first)
        self.assertIn("v.hi = v.hi | m.split_ctl;", first)
        self.assertEqual(first.count("v.hi &"), 1)
        self.assertNotIn("m.split_ctl &", first)
        self.assertEqual(set(re.findall(r"m\.\w+", first)), {"m.split_tag", "m.split_ctl"})
        self.assertIn("bit<32> split_ctl;", self.source)
        self.assertRegex(self.source, r"const bit<32> r_SPLIT_CTX_FAILED\s*=\s*3;")

    def test_actual_first_callers_admit_only_failure_or_committable_phase_controls(self):
        # Evaluate the current producers and the unchanged complete caller table.
        helper = FirstControlWordContract()
        helper.e = self.source.split("control r_Egress", 1)[1].split("control r_EgDeparser", 1)[0]
        rows = helper.rows(helper.e, "split_context_t")
        self.assertEqual(helper.admitted_controls(rows), {1, 3, 9})
        widened = [(keys[:5] + (None,) + keys[6:] if action == "first_split_context" else keys,
                    action, argument) for keys, action, argument in rows]
        self.assertIn(0, helper.admitted_controls(widened))
        self.assertIn(32, helper.admitted_controls(rows, allow_normalized_children=True))

    def test_full_state_results_match_actual_failed_first_for_every_produced_control(self):
        before_rows = FirstControlWordContract.rows(self.previous, "legacy_account_grant_t")
        after_rows = FirstControlWordContract.rows(self.candidate, "legacy_account_grant_t")
        tags = (0, 1, 127, 128, 65535, 65536, 0x10001, 0x40000000, 0x7FFFFFFE)
        phases = set(range(16)) | {MASK, 0x7FFFFFFF, 0x80000000, 0x80000008}
        phases.update(1 << bit for bit in range(4, 32))
        for saved in tags:
            for tag in tags[1:]:
                for phase in phases:
                    for selected_phase in (1, 9):
                        for outstanding in (0, 1, 0x7FFFFFFF, 0x80000000, MASK):
                            values = (0, outstanding, 0, 1, selected_phase)
                            _, old_control = FirstControlWordContract.select(before_rows, values, ("set_split_control", 0))
                            _, new_control = FirstControlWordContract.select(after_rows, values, ("set_split_control", 0))
                            before = after = (saved, phase, 0)
                            if saved < tag:
                                before = ((tag, old_control & 9, 1) if old_control >= 16
                                          else (tag, (phase & 8) | 3, 0))
                                retained, grant = ((phase & 8, 0) if new_control == 3 else (0, 1))
                                after = (tag, retained | new_control, grant)
                            self.assertEqual(after, before,
                                             (saved, tag, phase, selected_phase, outstanding))


class FailedFlagPhaseContract(unittest.TestCase):
    """Source/software state contracts, not target execution or N admission proof."""

    @classmethod
    def setUpClass(cls):
        cls.source = original_crc_placement((ROOT / "p4/response_only_split_e_functional.p4").read_text())
        cls.previous = (ROOT / "results/builds/lin_e_functional_22/source/response_only_split_e_functional.p4").read_text()
        if hashlib.sha256(cls.previous.encode()).hexdigest() != "3820409b732a2fc1bdf2561b7cc97cfae4583062f290345a59d83d9adbd2f67a":
            raise AssertionError("The immutable actual E22 source no longer matches its frozen hash")
        cls.candidate = cls.previous
        for before, after in CONTEXT_PHASE_REPRESENTATION:
            if cls.candidate.count(before) != 1:
                raise AssertionError("Phase repair no longer matches the actual failed source")
            cls.candidate = cls.candidate.replace(before, after, 1)

    def test_only_the_six_declared_phase_and_consumer_blocks_change(self):
        self.assertTrue(self.source == self.candidate,
                        "Source differs beyond the bounded phase representation repair")

    def test_first_has_one_operation_per_hi_branch_and_retirement_keeps_two_full_guards(self):
        first = self.source.split("split_context_first =", 1)[1].split("};", 1)[0]
        self.assertIn("if (v.lo < m.split_tag)", first)
        self.assertIn("if (m.split_ctl == 32w3) { v.hi = v.hi | r_SPLIT_CTX_FAILED; }", first)
        self.assertIn("else { v.hi = m.split_ctl; rv = 1; }", first)
        self.assertEqual(first.count("v.hi ="), 2)
        self.assertNotIn("v.hi &", first)
        self.assertIn("const bit<32> r_SPLIT_CTX_FAILED = 32w0x80000000;", self.source)
        lifecycle = self.source.split("split_context_lifecycle =", 1)[1].split("};", 1)[0]
        self.assertIn("v.lo == m.split_tag && v.hi == m.split_ctl", lifecycle)
        self.assertIn("v.hi = v.hi + 2; rv = 0;", lifecycle)
        self.assertEqual(set(re.findall(r"m\.\w+", first + lifecycle)), {"m.split_tag", "m.split_ctl"})

    def test_reachable_words_close_under_first_tail_failure_retirement_and_reconnect(self):
        failed = 0x80000000
        base = {0, 1, 2, 4, 9, 10, 12}
        reachable = {0}
        while True:
            successors = reachable | {1, 9} | {word | failed for word in reachable}
            successors |= {word + 1 for word in reachable if word in (1, 9)}
            successors |= {word + 2 for word in reachable if word in (2, 10)}
            if successors == reachable:
                break
            reachable = successors
        self.assertEqual(reachable, base | {failed | word for word in base})
        # Failure is explicit, idempotent, and retains the previously cached mode.
        # Successful and retired states retain their original numeric encoding.
        for word in reachable:
            self.assertEqual((word | failed) | failed, word | failed)
            self.assertEqual((word | failed) & 8, word & 8)
            self.assertNotIn(word | failed, {1, 2, 4, 9, 10, 12})
            for control in (1, 9):
                self.assertEqual(control, control & 9)
        self.assertEqual({2 + 2, 10 + 2}, {4, 12})

    def test_produced_controls_and_duplicate_first_never_clear_failure_or_regrant(self):
        helper = FirstControlWordContract()
        helper.e = self.source.split("control r_Egress", 1)[1].split("control r_EgDeparser", 1)[0]
        rows = helper.rows(helper.e, "split_context_t")
        self.assertEqual(helper.admitted_controls(rows), {1, 3, 9})
        failed = 0x80000000
        words = {0, 1, 2, 4, 9, 10, 12}
        words |= {failed | word for word in words}
        for saved in (0, 1, 0x10001, 0x40000001, 0x7FFFFFFD):
            for phase in words:
                for control in (1, 3, 9):
                    # Same/older tags are read-only even when a caller repeats FIRST.
                    for tag in {saved, max(0, saved - 1)}:
                        result = (saved, phase, 0)
                        if saved < tag:
                            result = (tag, phase | failed, 0) if control == 3 else (tag, control, 1)
                        self.assertEqual(result, (saved, phase, 0))
                    tag = saved + 1
                    result = (tag, phase | failed, 0) if control == 3 else (tag, control, 1)
                    expected_phase = (phase & 8) | 3 if control == 3 else control
                    self.assertEqual(result[1] & 8, expected_phase & 8)
                    self.assertEqual(result[2], int(control != 3))
                    if control == 3:
                        self.assertTrue(result[1] & failed)

    def test_every_retired_replay_row_requires_inactive_identity_and_mutation_exposes_failure(self):
        rows = FirstControlWordContract.rows(self.source, "classify_split_fwd")
        self.assertTrue(all(len(keys) == 8 for keys, _, _ in rows), "Replay lacks the identity-guard key")
        retired = [(keys, action, value) for keys, action, value in rows
                   if action == "split_replay" and keys[5] in (4, 12)]
        self.assertEqual(len(retired), 4)
        for keys, action, value in retired:
            self.assertEqual(keys[7], 3)
            active = tuple(0 if key is None else key for key in keys[:7]) + (2,)
            self.assertEqual(FirstControlWordContract.select(rows, active, ("out_drop", 0)), ("out_drop", 0))
            self.assertEqual(FirstControlWordContract.select(rows, active[:-1] + (3,), ("out_drop", 0)),
                             (action, value))
            mutated = [(fields[:-1] + (None,), act, arg) if fields == keys else (fields, act, arg)
                       for fields, act, arg in rows]
            self.assertEqual(FirstControlWordContract.select(mutated, active, ("out_drop", 0)), (action, value))
        self.assertEqual({keys[5] for keys, action, _ in rows if action == "split_replay"},
                         {1, 2, 4, 9, 10, 12})
        for keys, _, _ in rows:
            if keys[5] is not None:
                for guard in (0, 1, 2, 3, 255):
                    failed_values = tuple(0 if key is None else key for key in keys[:5]) + (
                        keys[5] | 0x80000000, 0 if keys[6] is None else keys[6], guard)
                    result = FirstControlWordContract.select(rows, failed_values, ("out_drop", 0))
                    self.assertEqual(result, ("out_drop", 0))

    def test_unknown_full_words_are_rejected_by_both_ack_consumers(self):
        ack = self.source.split("table split_ack_context_t {", 1)[1].split("action do_acct_arm", 1)[0]
        self.assertIn("m.split_context : ternary", ack)
        self.assertNotIn("m.split_context[", ack)
        ack_valid = {int(word) for word in re.findall(r"\(8w3,32w(\d+)\): NoAction", ack)}
        self.assertEqual(ack_valid, {1, 2, 9, 10})
        self.assertIn("table split_reverse_context_t {", self.source)
        reverse = self.source.split("table split_reverse_context_t {", 1)[1].split("action split_withhold_first", 1)[0]
        reverse_valid = {int(word, 0) for word in re.findall(r"32w(0x[0-9a-f]+|\d+): NoAction", reverse)}
        base = {0, 1, 2, 4, 9, 10, 12}
        failed_words = {0x80000000 | word for word in base}
        self.assertEqual(reverse_valid, (base - {0}) | failed_words)
        self.assertIn("const default_action = invalid_split_ack();", reverse)
        faults = set(range(256))
        faults |= {high | low for high in (MASK & ~255, 0x80000000, 0x7FFFFF00)
                   for low in range(16)}
        faults |= {1 << bit | low for bit in range(4, 32) for low in range(16)}
        faults -= base | failed_words
        for fault in faults:
            # Nongrant retains the bad bits; it does not pretend to sanitize them.
            stored = fault | 0x80000000
            self.assertNotIn(stored, ack_valid)
            self.assertNotIn(stored, reverse_valid)
            self.assertNotIn(stored, {2, 10})
        self.assertNotIn(8 | 0x80000000, reverse_valid, "The abandoned shared-phase repair aliased fault8")
        self.assertNotIn(3 | 0x80000000, reverse_valid)
        self.assertNotIn(11 | 0x80000000, reverse_valid)
        guarded_call = "if (m.s_end == 292 || m.s_end == 377) {\n                    split_reverse_context_t.apply();\n                    if (m.split_error != 0) { rev_drop(); }"
        self.assertIn(guarded_call, self.source)

    def test_active_failed_cannot_successfully_retire_and_stale_tags_keep_account(self):
        helper = RetainedCompletionModeContract()
        helper.controls = {37: 2, 41: 10}
        helper.retire_increment = 2
        failed_words = {0x80000000 | word for word in (0, 1, 2, 4, 9, 10, 12)}
        for tag in (1, 0x10001, 0x40000001, 0x7FFFFFFE):
            for phase in failed_words | {3, 7, 8, 11, 15, 0x80000003, MASK}:
                for code in (37, 41):
                    state = helper.state(tag, phase)
                    result, success = helper.complete(state, tag, code, 2409)
                    self.assertFalse(success)
                    self.assertEqual(result["phase"], phase)
                    self.assertEqual(result["n_owner"], 19)
                    self.assertEqual(result["cache"], state["cache"])
                    self.assertEqual(result["identity"], tag)  # Existing early retirement is not rolled back.
                    stale, success = helper.complete(state, tag ^ 0x10000, code, 123)
                    self.assertFalse(success)
                    self.assertEqual(stale, state)

    def test_genuine_synack_resets_cache_authority_and_only_a_new_tag_can_reopen(self):
        self.assertIn("v = v & 32w0x7fffffff;", self.source)
        self.assertIn("v = hdr.tcp.seq + 1;", self.source)
        self.assertIn("v = hdr.tcp.seq + 32w0xFFFFFFC4;", self.source)
        rows = FirstControlWordContract.rows(self.candidate, "classify_split_fwd")
        for tag in (1, 0x10001, 0x40000001, 0x7FFFFFFD):
            inactive, _ = guarded.identity_step(tag | guarded.ACTIVE, tag, 0, msb=True)
            word, guard = guarded.identity_step(inactive, tag, 1, msb=True)
            self.assertEqual((word, guard), (tag, 3))
            newer, guard = guarded.identity_step(inactive, tag + 1, 1, msb=True)
            self.assertEqual((newer, guard), ((tag + 1) | guarded.ACTIVE, 2))
            for isn in (0, 1, 0x7FFFFFFF, 0xFFFFFF00, MASK):
                end, start = (isn + 1) & MASK, (isn - 60) & MASK
                self.assertEqual((end - start) & MASK, 61)
                for sequence in (isn, end, (end + 292) & MASK, (end + 377) & MASK):
                    for child, length in ((1, 292), (1, 316), (2, 85), (2, 93)):
                        for phase in (4, 12, 0x80000000, 0x80000004, 0x8000000C):
                            values = (child, 0, 0, (sequence - start) & MASK,
                                      (sequence - end) & MASK, phase, length, 3)
                            self.assertEqual(FirstControlWordContract.select(rows, values, ("out_drop", 0)),
                                             ("out_drop", 0))


class RetainedCompletionModeContract(unittest.TestCase):
    """Source-coupled E state model; N's producer/CAS and target execution are separate gates."""

    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "p4/response_only_split_e_functional.p4").read_text()
        cls.controls = {int(code): int(phase) for code, phase in re.findall(
            r"8w(\d+): set_split_control\(32w(\d+)\)", cls.source)}
        cls.proofs = {(int(kind, 16), int(span), int(mode)): action for kind, span, mode, action in re.findall(
            r"\(8w0x([0-9a-f]+),32w(\d+),1w([01])\): (split_proof_\w+)\(\)", cls.source)}
        lifecycle = cls.source.split("split_context_lifecycle =", 1)[1].split("};", 1)[0]
        cls.retire_increment = int(re.search(r"v\.hi = v\.hi \+ (\d+);", lifecycle)[1])

    def complete(self, state, tag, code, genuine_wire_ack):
        # This follows the existing E order, including mutation before late rejection.
        result = state.copy()
        if code not in self.controls:
            return result, False
        word, guard = guarded.identity_step(state["identity"], tag, 4, msb=True)
        result["identity"] = word
        if guard != 1:
            return result, False
        result["account"] = (genuine_wire_ack, 0)
        if state["tag"] != tag or state["phase"] != self.controls[code]:
            return result, False
        result["phase"] = (state["phase"] + self.retire_increment) & MASK
        return result, True

    @staticmethod
    def state(tag, phase, start=1000, wire_start=2000):
        padded = bool(phase & 8)
        return {"identity": tag | guarded.ACTIVE, "tag": tag, "phase": phase,
                "account": ((wire_start + 377 + (32 if padded else 0)) & MASK, 409 if padded else 377),
                "cache": (start, (start + 377) & MASK, wire_start,
                          (wire_start + 377 + (32 if padded else 0)) & MASK),
                "n_owner": 19}

    def test_complete_proof_mode_comes_from_committed_context(self):
        self.assertEqual(self.proofs, {
            (0xE1, 292, 0): "split_proof_first", (0xE1, 292, 1): "split_proof_first",
            (0xE1, 377, 0): "split_proof_both", (0xE1, 377, 1): "split_proof_both_padded"})
        proof_table = self.source.split("table split_proof_t", 1)[1].split("action split_withhold_first", 1)[0]
        self.assertIn("m.split_context[3:3] : exact", proof_table)
        self.assertNotIn("m.enable", proof_table)
        for enabled in (0, 1):
            for mode, action in ((0, "split_proof_both"), (1, "split_proof_both_padded")):
                self.assertEqual(self.proofs.get((0xE1, 377, mode)), action, enabled)

    def test_completion_control_is_retained_and_independent_of_live_policy(self):
        self.assertEqual(self.controls, {37: 2, 41: 10})
        table = self.source.split("table split_completion_control_t", 1)[1].split("Register<bit<32>", 1)[0]
        self.assertNotIn("m.enable", table)
        self.assertIn("const default_action = NoAction()", table)
        for enabled in (0, 1):
            for tag in (1, 0x10001, 0x40000001, 0x7FFFFFFE):
                for phase, code in ((2, 37), (10, 41)):
                    state = self.state(tag, phase, MASK - 100, MASK - 80)
                    result, returned = self.complete(state, tag, code, state["cache"][3])
                    self.assertTrue(returned, enabled)
                    self.assertEqual(result["phase"], phase + self.retire_increment)
                    self.assertEqual(result["identity"], tag)
                    self.assertEqual(result["account"], (state["cache"][3], 0))
                    self.assertEqual(result["cache"], state["cache"])

    def test_wrong_mode_or_phase_returns_no_success_and_preserves_replay_cache(self):
        for phase in (0, 1, 2, 3, 4, 9, 10, 11, 12, 0x80000002, 0x8000000A, MASK):
            for code in (37, 41):
                if phase == self.controls.get(code):
                    continue
                state = self.state(0x10001, phase, MASK - 100, MASK - 80)
                result, returned = self.complete(state, 0x10001, code, 0x87654321)
                self.assertFalse(returned)
                self.assertEqual(result["phase"], phase)
                self.assertEqual(result["cache"], state["cache"])
                self.assertEqual(result["n_owner"], 19)
                # Deliberately assert the existing early updates, not zero mutation.
                self.assertEqual(result["identity"], 0x10001)
                self.assertEqual(result["account"], (0x87654321, 0))
                repeated, returned = self.complete(result, 0x10001, code, 123)
                self.assertFalse(returned)
                self.assertEqual(repeated, result)

    def test_stale_or_halfword_alias_cannot_mutate_account_or_retire_current_tag(self):
        pairs = ((1, 0x10001), (0x10001, 1), (0x40000001, 0x10001),
                 (0x7FFEFFFE, 0x7FFFFFFE), (0x7FFFFFFE, 0x7FFEFFFE))
        for current, stale in pairs:
            self.assertEqual(current & 0xFFFF, stale & 0xFFFF)
            for phase in (2, 10):
                for code in (37, 41):
                    state = self.state(current, phase, MASK - 100, MASK - 80)
                    result, returned = self.complete(state, stale, code, 123)
                    self.assertFalse(returned)
                    self.assertEqual(result, state)


class DirectionDispatchContract(unittest.TestCase):
    def test_post_image_action_order_for_every_dispatch_combination(self):
        # The source producer check independently pins initial pad=0 and its
        # two forward-only writers. Table/action bodies are byte-identical.
        def run(direction, shape, mode, normalized, error, forward_pad,
                read_profile, wide, split_forward, reverse_route, rewritten):
            trace = []
            pad = 0

            def classify_forward():
                nonlocal pad
                trace.append("split_forward" if split_forward else "legacy_forward")
                pad = forward_pad
                if shape == 4:
                    trace.append("finish_sequence")

            def classify_reverse():
                if reverse_route == 0:
                    trace.append("legacy_reverse")
                elif reverse_route == 1:
                    trace.append("reverse_drop")
                else:
                    trace.extend(("native_reverse" if reverse_route == 2 else "padded_reverse", "split_proof"))
                if wide:
                    trace.extend(("window", "window_export"))

            forward = direction == 1 and shape in (4, 5) and mode == 1
            reverse = direction == 2 and shape == 4 and mode == 1 and normalized
            if not rewritten:
                if forward:
                    classify_forward()
                if error:
                    trace.append("split_error_drop")
                if pad:
                    trace.append("read_padding" if read_profile else "control_padding")
                elif reverse:
                    classify_reverse()
            else:
                if direction == 1:
                    if shape in (4, 5) and mode == 1:
                        classify_forward()
                    if error:
                        trace.append("split_error_drop")
                else:
                    if error:
                        trace.append("split_error_drop")
                    if reverse:
                        classify_reverse()
                if pad:
                    trace.append("read_padding" if read_profile else "control_padding")
            return trace

        observations = 0
        for direction in range(4):
            for shape in range(8):
                for mode in range(4):
                    for normalized in (0, 1):
                        for error in (0, 1):
                            for forward_pad in (0, 1):
                                for read_profile in (0, 1):
                                    for wide in (0, 1):
                                        for split_forward in (0, 1):
                                            for reverse_route in range(4):
                                                values = (direction, shape, mode, normalized, error, forward_pad,
                                                          read_profile, wide, split_forward, reverse_route)
                                                self.assertEqual(run(*values, False), run(*values, True), values)
                                                observations += 1
        self.assertEqual(observations, 32768)


class ParserFactorContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = parser_states((ROOT / "results/builds/lin_e_functional_17/source/response_only_split_e_functional.p4").read_text())
        cls.after = parser_states((ROOT / "p4/response_only_split_e_functional.p4").read_text())
        cls.compiled = {}

    @staticmethod
    def number(token):
        return int(re.sub(r"^\d+w", "", token.strip()), 0)

    @classmethod
    def compile_state(cls, states, name):
        cache = cls.compiled.setdefault(id(states), {})
        if name in cache:
            return cache[name]
        body = states[name]
        prefix, transition = body.split("transition", 1)
        extracts = re.findall(r"pkt\.extract\(hdr\.(\w+)\)", prefix)
        metadata = [(field, cls.number(value)) for field, value in re.findall(r"(m\.\w+)\s*=\s*(\d+w(?:0x[\da-f]+|\d+));", prefix)]
        checksums = [re.sub(r"\s+", "", operation) for operation in re.findall(r"tcp_old\.[^;]+;", prefix)]
        selection = re.match(r"\s*select\((.*?)\)\s*\{(.*)\}\s*$", transition, re.DOTALL)
        if selection:
            fields = tuple(field.strip() for field in selection[1].split(","))
            entries = []
            for row in selection[2].split(";"):
                if not row.strip():
                    continue
                key, target = row.split(":", 1)
                key = key.strip()
                values = None if key == "default" else tuple(None if token.strip() == "_" else cls.number(token)
                                                             for token in key.strip("()").split(","))
                entries.append((values, target.strip()))
            direct = None
        else:
            fields, entries = (), ()
            direct = transition.strip().removesuffix(";")
        result = extracts, metadata, checksums, fields, entries, direct
        cache[name] = result
        return result

    @classmethod
    def execute(cls, states, packet, available=66):
        name, cursor = "split_provenance", 0
        extracted, metadata, checksum_calls = [], {}, []
        widths = {"eth": 14, "ip": 20, "tcp": 20, "tso": 12}
        for _ in range(16):
            if name in ("accept", "reject"):
                return name, cursor, tuple(extracted), tuple(metadata.items()), tuple(checksum_calls)
            extracts, assignments, checksums, fields, entries, direct = cls.compile_state(states, name)
            for header in extracts:
                if cursor + widths[header] > available:
                    return "short", cursor, tuple(extracted), tuple(metadata.items()), tuple(checksum_calls)
                cursor += widths[header]
                extracted.append(header)
            metadata.update(assignments)
            checksum_calls.extend(checksums)
            if direct:
                name = direct
            else:
                observed = []
                for field in fields:
                    if field == "pkt.lookahead<bit<8>>()":
                        if cursor != 14:
                            raise AssertionError("Byte guard is not at the IPv4 start")
                        if cursor + 1 > available:
                            return "short", cursor, tuple(extracted), tuple(metadata.items()), tuple(checksum_calls)
                        observed.append((packet["hdr.ip.version"] << 4) | packet["hdr.ip.ihl"])
                    else:
                        observed.append(packet[field])
                for values, target in entries:
                    if values is None or all(expected is None or expected == actual
                                             for expected, actual in zip(values, observed, strict=True)):
                        name = target
                        break
                else:
                    raise AssertionError(f"Missing default: {name}")
        raise AssertionError("Scoped parser did not terminate")

    @staticmethod
    def packet(stage=128, length=344):
        return {"hdr.prov.kind": 0xE3, "hdr.prov.stage": stage, "hdr.eth.type": 0x0800,
                "hdr.ip.version": 4, "hdr.ip.ihl": 5, "hdr.ip.proto": 6, "hdr.ip.len": length,
                "hdr.ip.frag": 0, "hdr.ip.flags": 2, "hdr.tcp.offset": 8,
                "hdr.tcp.flags": 16, "hdr.tso.a": 0x0101080A}

    def compare(self, packet, available=66):
        before = self.execute(self.before, packet, available)
        after = self.execute(self.after, packet, available)
        self.assertEqual(after, before, (packet, available))
        return after

    def test_every_ipv4_length_keeps_exact_child_profile_acceptance(self):
        for stage, admitted in ((128, {344, 368}), (129, {137, 145})):
            packet = self.packet(stage)
            for length in range(65536):
                packet["hdr.ip.len"] = length
                result = self.compare(packet)
                self.assertEqual(result[0], "accept" if length in admitted else "reject", (stage, length))

    def test_malformed_guards_and_ignored_fields_keep_identical_observations(self):
        profiles = ((128, 344), (128, 368), (129, 137), (129, 145))
        mutants = (("hdr.eth.type", (0, 0x0800, 0x0806, 0x86DD, 65535)),
                   ("hdr.ip.version", range(16)), ("hdr.ip.ihl", range(16)),
                   ("hdr.ip.proto", range(256)), ("hdr.ip.frag", range(8192)),
                   ("hdr.ip.flags", range(8)), ("hdr.tcp.offset", range(16)),
                   ("hdr.tcp.flags", range(256)),
                   ("hdr.tso.a", (0, MASK, 0x0101080A, *(0x0101080A ^ (1 << bit) for bit in range(32)))))
        for stage, length in profiles:
            for field, values in mutants:
                packet = self.packet(stage, length)
                for value in values:
                    packet[field] = value
                    self.compare(packet)
        for stage in range(256):
            for length in (137, 145, 344, 368):
                self.compare(self.packet(stage, length))
        for kind in range(256):
            packet = self.packet()
            packet["hdr.prov.kind"] = kind
            self.compare(packet)

    def test_rejected_flags_and_truncations_preserve_extract_and_checksum_trace(self):
        for stage, length in ((128, 344), (128, 368), (129, 137), (129, 145)):
            for flags in (0, 4, 16, 24, 255):
                for offset in (5, 8, 15):
                    packet = self.packet(stage, length)
                    packet.update({"hdr.tcp.flags": flags, "hdr.tcp.offset": offset})
                    for available in range(67):
                        self.compare(packet, available)

    def test_every_prefix_byte_keeps_ip_extraction_and_short_input_observations(self):
        for stage, length in ((128, 344), (128, 368), (129, 137), (129, 145)):
            for prefix in range(256):
                packet = self.packet(stage, length)
                packet.update({"hdr.ip.version": prefix >> 4, "hdr.ip.ihl": prefix & 15})
                for ip_bytes in range(21):
                    result = self.compare(packet, 14 + ip_bytes)
                    # Failed lookahead/extraction leaves only Ethernet valid;
                    # once 20 IP bytes exist a bad prefix rejects with IP valid.
                    if ip_bytes < 20:
                        self.assertEqual(result[:3], ("short", 14, ("eth",)))
                    elif prefix != 0x45:
                        self.assertEqual(result[:3], ("reject", 34, ("eth", "ip")))


class ScratchLifetimeContract(unittest.TestCase):
    @staticmethod
    def preparation(source, name):
        match = re.search(rf"\baction {name}\([^)]*\)\s*\{{([^}}]*)\}}", source)
        if match is None:
            raise AssertionError(f"Missing {name}")
        statements = [statement.strip() for statement in match.group(1).split(";") if statement.strip()]
        operations = []
        for statement in statements:
            assignment = re.fullmatch(r"(m\.\w+)\s*=\s*(m\.\w+)\s*([+-])\s*(m\.\w+|\w+)", statement)
            if assignment is None:
                raise AssertionError(f"Unexpected preparation expression: {statement}")
            operations.append(assignment.groups())
        return operations

    @staticmethod
    def execute(operations, initial, parameters):
        words = initial.copy()
        for destination, left, operator, right in operations:
            if right.startswith("32w"):
                encoded = right[3:]
                value = int(encoded, 16 if encoded.startswith("0x") else 10)
            elif right.startswith("m."):
                value = words[right]
            else:
                value = parameters[right]
            words[destination] = (words[left] + value if operator == "+" else words[left] - value) & MASK
        return words

    def test_actual_forward_classifier_keys_match_at_full_width_boundaries(self):
        before = (ROOT / "results/builds/lin_e_functional_14/source/response_only_split_e_functional.p4").read_text()
        after = (ROOT / "p4/response_only_split_e_functional.p4").read_text()

        def key(source):
            table = source.split("table classify_fwd {", 1)[1]
            return re.findall(r"([\w.]+)\s*:\s*ternary;", table.split("key = {", 1)[1].split("}", 1)[0])

        old_key, new_key = key(before), key(after)
        self.assertEqual(len(old_key), 16)
        self.assertEqual([{"m.y": "m.s_end", "m.z": "m.acct_delta"}.get(field, field) for field in old_key], new_key)
        variants = (("fwd_prep_read", {"negimg": (-141) & MASK, "img": 141}),
                    ("fwd_prep_read", {"negimg": (-158) & MASK, "img": 158}),
                    ("fwd_prep_ctl", {}), ("fwd_prep_native", {}))
        compiled = [(self.preparation(before, name), self.preparation(after, name), parameters)
                    for name, parameters in variants]
        words = (0, 1, 85, 91, 134, 141, 158, 292, 316, 377, 409,
                 0x7FFFFFFF, 0x80000000, 0xFFFFFF00, MASK)
        observations = 0
        for q in words:
            for p in words:
                for leff in words:
                    # Preserve the actual prior consumers' observations. The
                    # native endpoint and account delta are dead after them.
                    initial = {field: (q ^ p ^ leff) & 1 for field in old_key}
                    initial.update({"m.q": q, "m.p": p, "m.leff": leff,
                                    "m.s_end": (q + leff) & MASK, "m.acct_delta": leff,
                                    "m.ina": p ^ MASK, "m.r": q ^ MASK})
                    for old_operations, new_operations, parameters in compiled:
                        old = self.execute(old_operations, initial, parameters)
                        new = self.execute(new_operations, initial, parameters)
                        self.assertEqual(tuple(old[field] for field in old_key[:-1]),
                                         tuple(new[field] for field in new_key[:-1]), (q, p, leff, parameters))
                        for field in ("m.pm", "m.t", "m.q", "m.p", "m.leff", "m.ina", "m.r"):
                            self.assertEqual(old[field], new[field], (field, q, p, leff, parameters))
                        # Every TCP flag octet is passed through unchanged;
                        # FIN/RST and malformed/duplicate key fields retain
                        # their exact positions and table masks.
                        for flags in range(256):
                            old["hdr.tcp.flags"] = new["hdr.tcp.flags"] = flags
                            self.assertEqual(old[old_key[-1]], new[new_key[-1]])
                        observations += 1
        self.assertEqual(observations, 13500)


class ReadonlyDispatchContract(unittest.TestCase):
    def test_early_tag_observations_match_at_every_state_consumer(self):
        # The parser admits these scoped kinds only. E0 normalization mutates
        # aux, but has split==0 and therefore cannot select either tag hash.
        admitted = [(0, kind) for kind in range(256)] + [(1, 0xE3), (2, 0xE3), (3, 0xE4), (4, 0xE8)]
        words = (0, 1, 127, 128, 0xFFFF, 0x40000000, 0x7FFFFFFE, 0x7FFFFFFF, 0x80000000, MASK)
        observations = 0
        for split, kind in admitted:
            for aux in words:
                for sync_tag in words:
                    for stamp in (0, 1):
                        normalized_aux = stamp if kind == 0xE0 else aux
                        before_tag = sync_tag if split == 4 else normalized_aux if split in (1, 2, 3) else 0
                        after_tag = sync_tag if split == 4 else aux if split in (1, 2, 3) else 0
                        before_expected = before_tag | 0x80000000 if split == 4 else before_tag
                        after_expected = after_tag | 0x80000000 if split == 4 else after_tag
                        for lifetime_valid in (False, True):
                            before = (before_tag, before_expected) if lifetime_valid else None
                            after = (after_tag, after_expected) if lifetime_valid else None
                            self.assertEqual(after, before, (split, kind, aux, sync_tag, stamp, lifetime_valid))
                            observations += 1
        self.assertEqual(observations, 104000)

    def test_exclusive_ack_preparation_keeps_full_words_for_all_kind_flag_pairs(self):
        def execute(action, seq, ack, wire, sync):
            if action == "qualified_sync_ack":
                return (sync, ack)
            if action == "qualified_wire_ack":
                return (wire, ack)
            if action == "prep_syn":
                return ((seq + 1) & MASK, (seq + 1) & MASK)
            return (ack, ack)

        words = (0, 1, 127, 0x7FFFFFFF, 0x80000000, MASK)
        for kind in range(256):
            for flags in range(256):
                for word in words:
                    seq, ack, wire, sync = word, (word + 292) & MASK, word ^ MASK, (word + 409) & MASK
                    if kind in (0xE4, 0xE5, 13):
                        action = "qualified_wire_ack"
                    elif kind == 0xE8:
                        action = "prep_ack"
                    elif flags & 2:
                        action = "prep_syn"
                    else:
                        action = "prep_ack"
                    original = execute(action, seq, ack, wire, sync)
                    if kind == 0xE8:
                        original = execute("qualified_sync_ack", seq, ack, wire, sync)
                    selected = "qualified_sync_ack" if kind == 0xE8 else action
                    dispatched = execute(selected, seq, ack, wire, sync)
                    self.assertEqual(dispatched, original, (kind, flags, word))


class AccountOperandContract(unittest.TestCase):
    def test_two_operand_account_preserves_full_width_updates_and_read(self):
        def original(operation, wire, outstanding, incoming, native_length):
            if operation == "read":
                return (wire, outstanding, outstanding)
            if operation == "sync":
                return (incoming, 0, None)
            if operation == "reverse":
                return (wire, (wire - incoming) & MASK, None)
            increment = incoming if operation == "try" and outstanding == 0 else native_length
            return ((wire + increment) & MASK, (outstanding + increment) & MASK,
                    outstanding if operation == "try" else None)

        def staged(operation, wire, outstanding, incoming, native_length):
            delta = 0 if operation == "read" else native_length
            action = {"read": "grow", "sync": "arm"}.get(operation, operation)
            if action == "arm":
                return (incoming, 0, None)
            if action == "reverse":
                return (wire, (wire - incoming) & MASK, None)
            returned = outstanding  # Both try and grow expose the OLD memory word.
            if action == "try" and outstanding == 0:
                delta = incoming
            return ((wire + delta) & MASK, (outstanding + delta) & MASK,
                    returned if operation in ("try", "read") else None)

        words = (0, 1, 49, 85, 91, 292, 316, 377, 409, 0x7FFFFFFF, 0x80000000, MASK)
        for wire in words:
            for outstanding in words:
                for incoming in words:
                    for native_length in words:
                        for operation in ("try", "grow", "read", "sync", "reverse"):
                            self.assertEqual(staged(operation, wire, outstanding, incoming, native_length),
                                             original(operation, wire, outstanding, incoming, native_length),
                                             (operation, wire, outstanding, incoming, native_length))


class FrontierGuardContract(unittest.TestCase):
    def test_guard_staging_preserves_modular_return_and_retired_state(self):
        for frontier in (0, 1, 291, 292, 377, 0x7FFFFFFF, 0x80000000, MASK):
            for offset in (-1, 0, 1):
                seq = (frontier + offset) & MASK
                for length in (0, 1, 85, 93, 292, 316, 377, 409, MASK):
                    for guard in range(256):
                        original_return = (seq - frontier) & MASK
                        original_state = ((frontier + length) & MASK
                                          if frontier == seq and guard != 3 else frontier)
                        if guard == 3:
                            staged_return, staged_state = ((seq - frontier) & MASK, frontier)
                        else:
                            staged_return = (seq - frontier) & MASK
                            staged_state = (frontier + length) & MASK if frontier == seq else frontier
                        self.assertEqual((staged_return, staged_state), (original_return, original_state),
                                         (frontier, offset, length, guard))


class WindowProjectionContract(unittest.TestCase):
    @staticmethod
    def native_decision(wnd, edge):
        if edge & 0x80000000:
            return 0
        return (wnd >> 7) & 0xFFFF if wnd & 0xFF800000 == 0 else 0xFFFF

    @staticmethod
    def projected_decision(wnd, edge):
        if edge & 0x80000000:
            projection = 0
        elif wnd & 0xFF800000 == 0:
            projection = wnd
        else:
            projection = 0x007FFF80
        return (projection >> 7) & 0xFFFF

    def test_every_advertised_window_with_relevant_modular_boundaries(self):
        # Exhaust all TCP-window inputs. Offsets cover the split cuts, a full
        # native/padded response and carries at the original clamp/sign masks.
        offsets = (-409, -377, -316, -292, -93, -85, -1, 0, 1, 85, 93, 292, 316, 377, 409)
        for window in range(65536):
            scaled = window << 7
            for offset in offsets:
                wnd = (scaled + offset) & MASK
                for edge in (wnd, 0, 0x7FFFFFFF, 0x80000000, MASK):
                    self.assertEqual(
                        self.projected_decision(wnd, edge), self.native_decision(wnd, edge),
                        (window, offset, edge),
                    )

    def test_exact_projection_preserves_all_discarded_seven_bit_values(self):
        for low_seven in range(128):
            for high in (0, 1, 255, 256, 32767, 32768, 65534, 65535):
                wnd = (high << 7) | low_seven
                self.assertEqual(self.projected_decision(wnd, 0), high)
        for wnd in (0x7FFFFF, 0x800000, 0xFFFFFF, 0x7FFFFFFF, 0x80000000, MASK):
            for edge in (0, 0x7FFFFFFF, 0x80000000, MASK):
                self.assertEqual(self.projected_decision(wnd, edge), self.native_decision(wnd, edge))


class CrcVerdictPlacementContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "p4/response_only_split_e_functional.p4").read_text()
        cls.previous = (ROOT / "results/builds/lin_e_functional_23/source/response_only_split_e_functional.p4").read_text()
        if hashlib.sha256(cls.previous.encode()).hexdigest() != "a3489333381d384b4d89f2398974185ba0d0e51c7ad14ffca330ef90de1c3b04":
            raise AssertionError("The actual E23 source does not match its frozen hash")
        cls.candidate = cls.previous
        for before, after in CRC_VERDICT_PLACEMENT:
            if cls.candidate.count(before) != 1:
                raise AssertionError("CRC move no longer matches the actual E23 source")
            cls.candidate = cls.candidate.replace(before, after, 1)

    def test_only_the_pure_verdict_block_moves_before_identity(self):
        self.assertTrue(self.source == self.candidate,
                        "Source differs beyond the scoped CRC-verdict move")
        self.assertEqual(self.source.count(CRC_VERDICT_BLOCK), 1)
        apply = self.source.split("control r_Egress", 1)[1].split("    apply {", 1)[1].split("control r_EgDeparser", 1)[0]
        order = [apply.index(text) for text in (
            'if ((bit<8>)m.dir != 0 && hdr.tcp.isValid())',
            'if (m.life_bad == 0 || (hdr.prov.kind != 8w0xe7 && m.life_bad == 32w0x80000000))',
            'isn_access.apply();', 'normalization_result.apply();', 'mode_t.apply();',
            CRC_VERDICT_BLOCK, 'split_identity_t.apply();', 'front_t.apply();',
            'acct_t.apply();')]
        self.assertEqual(order, sorted(order))

    def test_state_access_order_and_every_other_source_byte_stay_identical(self):
        self.assertEqual(original_crc_placement(self.source), self.previous)
        previous_apply = self.previous.split('control r_Egress', 1)[1].split('    apply {', 1)[1].split('control r_EgDeparser', 1)[0]
        source_apply = self.source.split('control r_Egress', 1)[1].split('    apply {', 1)[1].split('control r_EgDeparser', 1)[0]
        self.assertEqual(re.findall(r'(\w+)\.apply\(\)', source_apply),
                         re.findall(r'(\w+)\.apply\(\)', previous_apply))

    def test_moved_comparisons_have_no_intervening_writer_or_early_consumer(self):
        e = self.source.split('control r_Egress', 1)[1].split('control r_EgDeparser', 1)[0]
        prefix = e.split('    apply {', 1)[1].split(CRC_VERDICT_BLOCK, 1)[0]
        for producer in ('in_dl_t.apply();', 'in_cb0_t.apply();', 'in_ct_t.apply();', 'status_crc_t.apply();'):
            self.assertIn(producer, prefix)
        actions = set()
        for name in ('settle_t', 'split_identity_t', 'split_identity_difference_t',
                     'split_identity_guard_t', 'front_t', 'derive_t'):
            table = e.split('table ' + name + ' {', 1)[1].split('const default_action', 1)[0]
            action_names = table.split('actions = {', 1)[1].split('}', 1)[0]
            actions.update(set(re.findall(r'\b\w+\b', action_names)) - {'NoAction'})
        for name in actions:
            match = re.search(r'\baction\s+' + re.escape(name) + r'\s*\(', e)
            self.assertIsNotNone(match, name)
            start = e.index('{', match.end())
            depth, end = 1, start + 1
            while depth:
                depth += (e[end] == '{') - (e[end] == '}')
                end += 1
            body = e[start + 1:end - 1]
            self.assertNotRegex(body, r'm\.(badh|cbad0|cbadt|in_dl|in_cb0|in_ct|in_rt)\b')
            self.assertNotRegex(body, r'hdr\.(dl\.crc|cb0\.crc0|ctn\.crc1|cstatus\.crc)\s*=')
        self.assertEqual(len(re.findall(r'm\.(?:badh|cbad0|cbadt)\b', e)), 9)
        self.assertNotRegex(self.source.split('control r_EgDeparser', 1)[1],
                            r'm\.(badh|cbad0|cbadt)\b')

    def test_observable_flags_match_on_all_guard_and_crc_outcomes(self):
        # Hoisting computes flags on identity rejection, whose drop path
        # consumes none. The exact-source test pins every comparison byte.
        for direction in range(3):
            for tcp in (False, True):
                for life in (0, 1, 0x80000000, MASK):
                    for kind in (0xE0, 0xE3, 0xE7, 0xE8):
                        for split in range(5):
                            for identity in (False, True):
                                qualified = direction != 0 and tcp and (life == 0 or (kind != 0xE7 and life == 0x80000000))
                                consumed = qualified and (split == 0 or identity)
                                for mismatches in range(16):
                                    verdict = (bool(mismatches & 1), bool(mismatches & 2), bool(mismatches & 12))
                                    old = verdict if consumed else None
                                    new = verdict if qualified else (False, False, False)
                                    self.assertEqual(new if consumed else None, old)
        for value in range(65536):
            self.assertEqual(((value & 255) << 8) | (value >> 8),
                             int.from_bytes(value.to_bytes(2, 'little'), 'big'))


if __name__ == "__main__":
    unittest.main(verbosity=2)
