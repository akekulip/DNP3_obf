"""Source-table checks for the N ownership probe; these are not model tests."""
from pathlib import Path
import hashlib
import json
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "p4/response_only_split_n.p4").read_text()
BASELINE = (ROOT / "p4/response_only.p4").read_text()
sys.path.insert(0, str(ROOT / "scripts/model"))
from case4_padding import decode_frame


def block(source, marker):
    start = source.index(marker)
    opening = source.index("{", start)
    depth = 1
    cursor = opening + 1
    while depth:
        depth += (source[cursor] == "{") - (source[cursor] == "}")
        cursor += 1
    return source[start:cursor]


def entries(source, name):
    table = block(source, "table " + name + "{")
    body = block(table, "const entries")
    return [(tuple(x.strip() for x in keys.split(",")), action,
             tuple(x.strip() for x in args.split(",") if x.strip()))
            for keys, action, args in re.findall(
                r"\(([^()]*)\)\s*:\s*(\w+)\(([^()]*)\);", body)]


def number(token):
    if token in ("true", "false"):
        return int(token == "true")
    if token.isdecimal():
        return int(token)
    return int(re.fullmatch(r"\d+w(0x[0-9a-fA-F]+|\d+)", token)[1], 0)


def matches(token, value):
    if token == "_":
        return True
    if "&&&" in token:
        expected, mask = map(number, token.split("&&&"))
        return (value & mask) == (expected & mask)
    return value == number(token)


def lookup(name, values):
    table = block(SOURCE, "table " + name + "{")
    key = block(table, "key=")
    names = re.findall(r"([^;{}]+):(?:exact|ternary);", key)
    actual = [values.get(name.strip(), 0) for name in names]
    for patterns, action, args in entries(SOURCE, name):
        if len(patterns) != len(actual):
            raise AssertionError((name, len(patterns), len(actual)))
        if all(matches(pattern, value) for pattern, value in zip(patterns, actual)):
            return action, tuple(map(number, args))
    default = re.search(r"const default_action=(\w+)\(\);", table)
    return default[1] if default else None, ()


def event(phase=14, child=1, **overrides):
    values = {"m.kind": 11, "m.matched": 1, "m.observed": (phase << 16) | 5,
              "m.direction": 2, "m.split_shape": child, "m.split_tag": 73,
              "m.split_epoch_ok": 1, "m.split_protocol_ok": 1}
    values.update(overrides)
    return lookup("first_event", values)


def execute_pair_action(source, name, pair, inputs):
    """Interpret the small assignment/condition subset in the actual A SALU body.

    This checks source semantics only; it does not emulate compiler lowering.
    """
    action = block(source, ">>(pair_real_links_native_start) " + name + "=")
    body = block(action, "void apply(")
    body = body[body.index("{") + 1:-1]
    values = dict(inputs) | {"v.first": pair[0], "v.second": pair[1]}

    def value(token):
        token = token.strip()
        return values[token] if token in values else number(token)

    def condition(expression):
        if "||" in expression:
            return any(condition(part) for part in expression.split("||"))
        if "&&" in expression:
            return all(condition(part) for part in expression.split("&&"))
        left, operator, right = re.fullmatch(r"(.+?)(==|!=)(.+)", expression).groups()
        return (value(left) == value(right)) == (operator == "==")

    def assign(statement):
        left, right = statement.strip().rstrip(";").split("=", 1)
        values[left.strip()] = value(right)

    for conditional, assignments, statement in re.findall(
            r"if\(([^{}]+)\)\{([^{}]+)\}|([^{};]+;)", body):
        if statement:
            assign(statement)
        elif condition(conditional):
            for assignment in assignments.split(";"):
                if assignment.strip():
                    assign(assignment)
    return (values["v.first"], values["v.second"]), values["r"]


class SplitNSourceChecks(unittest.TestCase):
    def test_quick_allocator_probe_differs_only_by_the_documented_program_annotation(self):
        native = (ROOT / "p4/response_only_split_n.p4").read_bytes()
        tail = (ROOT / "p4/response_only_split_n_compact.p4").read_bytes()
        quick = (ROOT / "p4/response_only_split_n_quick.p4").read_bytes()
        self.assertEqual(hashlib.sha256(native).hexdigest(),
                         "4c1fe06b74f0507770158bc47fb915875ac8a21b3a453e8b182d85c0ace56dc4")
        self.assertEqual(hashlib.sha256(tail).hexdigest(),
                         "bac8b25c95608568162df55c1767d2b259ad95ad9698b60569472d88984f7734")
        pragma = b"@pa_quick_phv_alloc\n"
        self.assertEqual(quick.count(pragma), 1)
        self.assertIn(pragma + b"Switch(p0, p1) main;", quick)
        self.assertEqual(quick.replace(pragma, b"", 1), native)
        help_text = (ROOT / "evidence/compiler_pragmas_01.txt").read_text(encoding="utf-8")
        section = help_text[help_text.index("pa_quick_phv_alloc:"):]
        section = section[:section.index("--------------------------------------------------------------------------------")]
        self.assertIn("@pragma pa_quick_phv_alloc", section)
        self.assertIn("unsuccessful", section)

    def test_e6_pair_read_checks_native_start_and_full_tag_before_admission(self):
        for source_name in ("response_only_split_n.p4", "response_only_split_n_compact.p4"):
            source = (ROOT / "p4" / source_name).read_text()
            reader = block(source, ">>(pair_real_links_native_start) split_read_committed_a=")
            self.assertEqual(len(re.findall(r"==|!=", reader)), 2)
            for tag in (1, 73, 0x10049, 0x7ffffffe):
                for native_start in (0, 0xfffffef0):
                    pair = (tag, native_start)
                    for tag_delta, start_delta in ((0, 0), (1, 0), (0x10000, 0),
                                                   (0, 1), (1, 1)):
                        with self.subTest(source=source_name, tag=tag, start=native_start,
                                          tag_delta=tag_delta, start_delta=start_delta):
                            actual_pair, result = execute_pair_action(source, "split_read_committed_a",
                                pair, {"m.split_probe_start": (native_start + start_delta) & 0xffffffff,
                                       "hdr.expected_cell.expected_cell": tag ^ tag_delta})
                            self.assertEqual(actual_pair, pair)
                            self.assertEqual(result, tag if tag_delta == start_delta == 0 else 0)
            self.assertNotIn("split_committed_tag_diff", source)

    def test_shared_pair_writer_preserves_only_operates_existing_first_word(self):
        for source_name in ("response_only_split_n.p4", "response_only_split_n_compact.p4"):
            source = (ROOT / "p4" / source_name).read_text()
            for kind in (5, 7, 9):
                for original in ((0, 0), (0xdeadbeef, 0xfffffff0)):
                    inputs = {"m.kind": kind, "m.compare_real_links": 0x12345678,
                              "m.compare_native_start": 0x20}
                    with self.subTest(source=source_name, kind=kind, original=original):
                        pair, result = execute_pair_action(source, "write_real_links", original, inputs)
                        self.assertEqual(pair, (original[0] if kind == 7 else 0x12345678, 0x20))
                        self.assertEqual(result, 0)
            self.assertIn("write_real_links.execute", block(source, "action store_native_start()"))
            self.assertNotIn(">>(pair_real_links_native_start) write_native_start=", source)
            self.assertEqual(entries(source, "real_links_t"), entries(BASELINE, "real_links_t"))
            self.assertEqual(lookup("real_links_t", {
                "m.stage": 1, "m.kind": 7, "m.work_phase": 1,
                "m.epoch_diff": 0}), ("store_native_start", ()))

    def test_primary_integrity_fixture_uses_legacy_response_binding_after_tagged_request(self):
        """Decode real retained bytes, then follow the actual N const-table path.

        This does not execute SALUs or qualify the integrated T/E implementation.
        """
        fixture = json.loads((ROOT / "tests/fixtures/vectors/two_read_templates_relay.json").read_text())
        for variant, row in fixture["variants"].items():
            with self.subTest(variant=variant):
                integrity = row["classes"]["integrity"]
                request = bytes.fromhex(integrity["request"])
                native = bytes.fromhex(integrity["native"])
                request_head, request_user = decode_frame(request)
                response_head, response_user = decode_frame(native)
                self.assertEqual((len(request), len(native), integrity["expected_len"]),
                                 (27, 134, 158))
                req = {"hdr.dl.magic": int.from_bytes(request_head[:2], "big"),
                       "hdr.dl.len": request_head[2], "hdr.dl.ctrl": request_head[3],
                       "hdr.rd_req_full.tp[7:6]": request_user[0] >> 6,
                       "hdr.rd_req_full.app[7:4]": request_user[1] >> 4,
                       "hdr.rd_req_full.func": request_user[2]}
                for i in range(4):
                    req[f"hdr.rd_req_full.o{i + 1}"] = int.from_bytes(
                        request_user[3 + 3 * i:6 + 3 * i], "big")
                self.assertEqual(lookup("read_request_full_profile", req), ("eligible", ()))
                self.assertEqual(lookup("read_input_t", {
                    "m.packet_kind": 9, "hdr.rd_req_full.isValid()": 1,
                    "hdr.dl.len": request_head[2]}), ("read_request_full_input", ()))
                self.assertEqual(lookup("next_seq_t", {
                    "m.packet_kind": 9, "hdr.dl.len": request_head[2]}),
                    ("next_read_len", (len(request),)))
                phase1 = {"m.stage": 1, "m.kind": 9, "m.work_phase": 1,
                          "hdr.rd_req_full.isValid()": 1}
                self.assertEqual(lookup("owner_command", phase1), ("claim_read", ()))
                self.assertEqual(lookup("application_state_t", phase1), ("store_read_state", ()))
                for table, action in (("split_a_t", "split_write_a"),
                                      ("split_b_t", "split_write_b"),
                                      ("split_c_t", "split_write_c")):
                    self.assertEqual(lookup(table, phase1), (action, ()))
                self.assertEqual(lookup("owner_command", {
                    "m.stage": 2, "m.kind": 9, "m.work_phase": 2}), ("publish_read", ()))
                self.assertIn("m.desired=16w14++", block(SOURCE, "action publish_read()"))

                # The complete native profile is not split shape1/2. Its app sequence
                # must bind to the same saved full-READ identity, independent of TP seq.
                rsp = {"hdr.dl.magic": int.from_bytes(response_head[:2], "big"),
                       "hdr.dl.len": response_head[2], "hdr.dl.ctrl": response_head[3],
                       "hdr.first.w0[31:24]": response_user[0],
                       "hdr.first.w0[23:16]": response_user[1],
                       "hdr.first.w0[15:8]": response_user[2],
                       "hdr.first.w1[23:16]": response_user[5],
                       "hdr.first.w1[15:8]": response_user[6],
                       "hdr.first.w1[7:0]": response_user[7],
                       "hdr.first.w2[31:24]": response_user[8],
                       "hdr.first.w2[23:16]": response_user[9]}
                self.assertEqual(lookup("read_response_profile", rsp), ("eligible", ()))
                self.assertEqual(lookup("read_input_t", {
                    "m.packet_kind": 11, "hdr.dl.len": response_head[2]}),
                    ("read_response_input", (0x100,)))
                saved_app = 0x100 | (request_user[1] & 15)
                self.assertEqual(saved_app, 0x101)
                self.assertEqual(saved_app, 0x100 | (response_user[1] & 15))
                self.assertIn("v.read_identity==m.compare_read_app[15:0]", SOURCE)
                self.assertEqual(lookup("application_state_t", {
                    "m.stage": 0, "m.kind": 11, "m.work_phase": 4}),
                    ("compare_read_state", ()))
                self.assertEqual(event(14, 0, **{"hdr.dl.len": response_head[2]}),
                                 ("first_read_response", ()))
                self.assertEqual(lookup("next_seq_t", {
                    "m.packet_kind": 11, "hdr.dl.len": response_head[2]}),
                    ("next_read_len", (len(native),)))
                for stage, action in ((1, "claim_read_rsp"), (2, "publish_read_rsp")):
                    self.assertEqual(lookup("owner_command", {
                        "m.stage": stage, "m.kind": 11, "m.work_phase": stage}),
                        (action, ()))
                self.assertIn("m.desired=16w5++", block(SOURCE, "action publish_read_rsp()"))
                self.assertEqual(lookup("continuation_t", {
                    "m.kind": 11, "m.work_phase": 3}), ("emit_tev", (0x0b00,)))
                self.assertIn("hdr.t0.t0q=32w0", block(SOURCE, "action first_read_response()"))
                # Genuine relay ACK can precede the complete response or follow
                # its N admission. Neither case may be misread as a split child.
                ack = {"m.kind": 10, "m.direction": 2,
                       "m.diff_application": saved_app, "hdr.tcp.flags": 16,
                       "m.matched": 0, "m.client_diff": 0, "m.server_diff": 0}
                self.assertEqual(event(14, 0, **ack), ("first_split", (10,)))
                self.assertEqual(event(5, 0, **(ack | {
                    "m.client_diff": (-len(native)) & 0xffffffff})),
                    ("first_read_ack", ()))

    def test_full_request_gets_immutable_tag_in_every_existing_admission_phase(self):
        for phase in (4, 5, 10):
            with self.subTest(phase=phase):
                self.assertEqual(event(phase, 0, **{
                    "m.kind": 9, "m.direction": 1,
                    "hdr.rd_req_full.isValid()": 1}), ("first_full_read", ()))

    def test_first_then_last_and_last_then_first(self):
        for phase, child, kind in ((14, 1, 32), (17, 2, 35),
                                   (14, 2, 33), (18, 1, 34)):
            with self.subTest(phase=phase, child=child):
                self.assertEqual(event(phase, child), ("first_split", (kind,)))
        for kind, phase in ((32, 17), (33, 18), (34, 19), (35, 19)):
            values = {"m.stage": 2, "m.kind": kind, "m.work_phase": 2}
            self.assertEqual(lookup("owner_command", values),
                             ("split_publish", (phase,)))

    def test_replays_remain_owned_after_both_arrivals(self):
        for phase, child in ((17, 1), (18, 2), (19, 1), (19, 2)):
            self.assertEqual(event(phase, child), ("first_split", (36,)))
        for stage in (1, 2):
            self.assertEqual(lookup("owner_command", {
                "m.stage": stage, "m.kind": 36, "m.work_phase": stage}),
                ("NoAction", ()))

    def test_zero_tag_bad_epoch_and_bad_client_are_quarantined(self):
        for phase in (14, 17, 18, 19):
            for child in (1, 2):
                for bad in ("m.split_tag", "m.split_epoch_ok", "m.split_protocol_ok"):
                    self.assertEqual(event(phase, child, **{bad: 0}),
                                     ("first_split_reject", ()))

    def test_quarantine_carries_the_new_owner_into_the_next_work_pass(self):
        self.assertEqual(lookup("owner_command", {
            "m.stage": 1, "m.kind": 40, "m.work_phase": 1}),
            ("quarantine_abort", ()))
        self.assertEqual(lookup("continuation_t", {
            "m.stage": 1, "m.kind": 40, "m.work_phase": 1,
            "m.owner_op": 1, "m.owner_diff": 0}), ("carry_current", ()))

    def test_transport_and_application_identity_are_required(self):
        for phase, child in ((17, 2), (18, 1), (19, 1), (19, 2)):
            self.assertEqual(event(phase, child, **{"m.split_protocol_ok": 2}),
                             ("first_split_reject", ()))
        for phase in (14, 18, 19):
            self.assertEqual(event(phase, 1, **{"m.matched": 0}),
                             ("first_split_reject", ()))
        # Initial child's transport sequence is learned, not guessed from application bytes.
        self.assertEqual(event(14, 2, **{"m.split_protocol_ok": 2}),
                         ("first_split", (33,)))

    def test_full_request_duplicates_recover_the_saved_tag(self):
        values = {"m.kind": 9, "m.direction": 1, "m.split_shape": 0,
                  "hdr.rd_req_full.isValid()": 1, "m.client_diff": 0xffffffe5}
        for phase in (14, 17, 18, 19):
            self.assertEqual(event(phase, **values), ("first_split_request_dup", ()))
            for bad in ("m.split_tag", "m.split_epoch_ok", "m.split_protocol_ok"):
                self.assertEqual(event(phase, **(values | {bad: 0})),
                                 ("first_split_reject", ()))
        body = block(SOURCE, "action first_split_request_dup()")
        self.assertIn("hdr.t0.t0q=m.split_tag", body)

    def test_qualified_complete_ack_requires_both_and_exact_endpoint(self):
        ack = {"m.kind": 3, "m.direction": 1, "m.split_shape": 0,
               "m.split_ack_proof": 131, "m.split_ack_span": 377}
        self.assertEqual(event(19, **ack), ("first_split", (37,)))
        for phase in (17, 18):
            self.assertEqual(event(phase, **ack), ("first_split", (39,)))
        self.assertEqual(event(19, **(ack | {"m.split_ack_span": 1})),
                         ("first_split", (39,)))
        for bad in ("m.split_tag", "m.split_epoch_ok", "m.split_protocol_ok"):
            self.assertEqual(event(19, **(ack | {bad: 0})),
                             ("first_split_reject", ()))

    def test_no_retirement_before_e_account_sync(self):
        # This checkpoint deliberately retains phase19: E has no qualified sync return yet.
        for stage in (1, 2):
            self.assertEqual(lookup("owner_command", {
                "m.stage": stage, "m.kind": 37, "m.work_phase": stage}),
                ("NoAction", ()))
        self.assertIn("hdr.event.code=8w133", block(SOURCE, "action terminal_split_complete_ack()"))
        self.assertIn("hdr.event.code=8w132", block(SOURCE, "action terminal_split_ack()"))

    def test_tag_changes_field_only_after_genuine_ack_normalization(self):
        before = block(SOURCE, "action commit_before_t(")
        after = block(SOURCE, "action committed_full_read()")
        self.assertIn("hdr.work_generation.generation=hdr.origin.wire_ack", before)
        self.assertIn("hdr.expected_cell.expected_cell=hdr.t0.t0q", before)
        self.assertIn("hdr.work_generation.generation=hdr.expected_cell.expected_cell", after)
        self.assertIn("hdr.event.code=8w128", after)
        self.assertEqual(len(entries(SOURCE, "committed_t")), 4)
        self.assertEqual(len({e[0] for e in entries(SOURCE, "committed_t")}), 4)

    def test_tagged_read_ack_is_distinct_from_legacy_ack(self):
        values = {"m.kind": 10, "m.work_phase": 3, "m.owner_diff": 0}
        self.assertEqual(lookup("continuation_t", values), ("emit_tev", (0x0a00,)))
        self.assertEqual(lookup("continuation_t", values | {"hdr.t0.t0q": 73}),
                         ("emit_tagged_read_ack", ()))
        self.assertIn("emit_tev(16w0x0a80)", block(SOURCE, "action emit_tagged_read_ack()"))

    def test_tail_has_no_application_header_decode(self):
        rows = entries(SOURCE, "read_input_t")
        self.assertFalse(any(e[0][-1] == "8w0x46" for e in rows))
        self.assertIn("m.split_probe_start=hdr.tcp.seq-32w292", SOURCE)
        self.assertIn("if(v.second==m.split_probe_start||m.kind==8w10)", SOURCE)
        self.assertIn("if(v.first==m.split_probe_epoch)", SOURCE)
        self.assertIn("if(v.first==m.split_probe_client)", SOURCE)

    def test_legacy_const_rows_are_preserved(self):
        for name, extra in (("first_event", 7), ("continuation_t", 3),
                            ("owner_command", 0), ("application_state_t", 1)):
            rows = entries(SOURCE, name)
            cursor = 0
            for keys, action, args in entries(BASELINE, name):
                wanted = (keys + ("_",) * extra, action, args)
                while cursor < len(rows) and rows[cursor] != wanted:
                    cursor += 1
                self.assertLess(cursor, len(rows), (name, wanted))
                cursor += 1

    def test_other_controls_and_private_origin_layout_are_unchanged(self):
        marker = "/* Generated isolated E protected reconnect candidate. */"
        self.assertEqual(SOURCE[SOURCE.index(marker):], BASELINE[BASELINE.index(marker):])
        self.assertEqual(block(SOURCE, "header n_ack_origin_h"),
                         block(BASELINE, "header n_ack_origin_h"))
        self.assertNotIn("split_probe_request", SOURCE)

    def test_reused_sbo_banks_are_accessed_in_exclusive_branches(self):
        self.assertIn("real_links_t.apply();real_tcp_dst_t.apply();native_end_t.apply();\n"
                      "    }else if(m.packet_kind==8w9||m.packet_kind==8w11||"
                      "m.packet_kind==8w3||m.kind==8w10){split_a_t.apply();"
                      "split_b_t.apply();split_c_t.apply();}", SOURCE)
        self.assertIn("m.compare_real_links=hdr.work_generation.generation;"
                      "m.compare_native_start=hdr.tcp.ack", SOURCE)
        self.assertIn("m.compare_real_tcp_dst=hdr.envelope.epoch;"
                      "m.compare_real_tcp_ports=hdr.tcp.seq", SOURCE)

    def test_each_register_bank_has_at_most_four_action_definitions(self):
        n_source = SOURCE[:SOURCE.index("/* Generated isolated E protected reconnect candidate. */")]
        counts = {}
        for bank in re.findall(r"RegisterAction<[^\n]+?>>\((\w+)\) \w+=", n_source):
            counts[bank] = counts.get(bank, 0) + 1
        self.assertTrue(counts)
        for bank, count in counts.items():
            self.assertLessEqual(count, 4, (bank, count))

    def test_e6_guard_requires_current_owner_epoch_descriptor_and_nonzero_tag(self):
        values = {"m.port_valid": 1, "m.network_valid": 1, "m.profile": 1,
                  "m.hcrc": 0x993a, "m.tcrc": 0x993a,
                  "m.observed": (14 << 16) | 5, "m.split_tag": 73,
                  "m.split_epoch_ok": 1, "m.split_protocol_ok": 1, "m.matched": 1}
        self.assertEqual(lookup("committed_read_guard", values), ("committed_full_read", ()))
        for changes in ({"m.epoch_diff": 1}, {"m.split_tag": 0}, {"m.split_epoch_ok": 0},
                        {"m.split_protocol_ok": 0}, {"m.matched": 0},
                        {"m.observed": (19 << 16) | 5}):
            self.assertEqual(lookup("committed_read_guard", values | changes), ("deny", ()))
        # Native interval or full-tag mismatches are denied by the A SALU
        # before its result reaches the unchanged owner/epoch/application gate.
        for tag, start in ((73, 100), (74, 100), (73, 101)):
            _, result = execute_pair_action(SOURCE, "split_read_committed_a", (73, 100), {
                "m.split_probe_start": start, "hdr.expected_cell.expected_cell": tag})
            expected = "committed_full_read" if (tag, start) == (73, 100) else "deny"
            self.assertEqual(lookup("committed_read_guard", values | {"m.split_tag": result}),
                             (expected, ()))
        self.assertFalse(any(action == "committed_full_read"
                             for _, action, _ in entries(SOURCE, "committed_t")))

    def test_e6_uses_the_common_readonly_table_order_without_claiming_work(self):
        control = block(SOURCE, "control n_Ingress(")
        body = control[control.rindex(" apply{"):]
        order = ("read_input_t.apply()", "work.apply(m.work_op", "next_seq_t.apply()",
                 "epoch_t.apply()", "client_t.apply()", "server_t.apply()",
                 "sequence_diff.apply()", "split_probes()", "split_probe_t.apply()",
                 "split_write_inputs_t.apply()", "owner_command.apply()",
                 "owner_t.apply()", "split_a_t.apply()", "split_b_t.apply()",
                 "split_c_t.apply()", "application_state_t.apply()",
                 "committed_read_guard.apply()")
        cursor = -1
        for call in order:
            positions = [match.start() for match in re.finditer(
                r"(?<![\w.])" + re.escape(call), body)]
            self.assertEqual(len(positions), 1, call)
            self.assertGreater(positions[0], cursor, call)
            cursor = positions[0]
        inspect = block(SOURCE, "action inspect_committed_read()")
        self.assertIn("m.work_op=8w0", inspect)
        self.assertNotIn("allocate.execute", inspect)
        self.assertIn("m.committed==1w0&&", body)
        # A normalization return only reads the descriptors; a separate busy
        # work item must not cause a descriptor write or bypass the E6 checks.
        for work_phase in (1, 2, 3, 4):
            values = {"m.stage": 0, "m.kind": 9, "m.work_phase": work_phase,
                      "hdr.rd_req_full.isValid()": 1, "m.committed": 1}
            for table, action in (("split_a_t", "split_load_committed_a"),
                                  ("split_b_t", "split_load_request_b"),
                                  ("split_c_t", "split_load_c"),
                                  ("application_state_t", "compare_read_state")):
                self.assertEqual(lookup(table, values), (action, ()))

    def test_tag_allocator_does_not_wrap_or_reset_on_reconnect(self):
        allocator = block(SOURCE, "RegisterAction<bit<32>,bit<1>,bit<32>>(counter) allocate=")
        self.assertIn("if(v<32w0x7ffffffe)", allocator)
        self.assertIn("r=32w0", allocator)
        self.assertEqual(len(re.findall(r"RegisterAction<[^\n]+>>\(counter\)", SOURCE)), 1)

    def test_initial_child_reads_client_only_later_children_read_transport_too(self):
        values = {"m.stage": 0, "m.kind": 11, "m.work_phase": 4}
        self.assertEqual(lookup("split_c_t", values | {"m.observed": 14 << 16}),
                         ("split_load_c", ()))
        for phase in (17, 18, 19):
            self.assertEqual(lookup("split_c_t", values | {"m.observed": phase << 16}),
                             ("split_load_c_tp", ()))
        self.assertEqual(lookup("split_c_t", values | {"m.kind": 3}), ("split_load_c", ()))
        self.assertIn("v.first==m.split_probe_client&&v.second==m.split_tp_expected", SOURCE)

    def test_shared_application_writer_preserves_crob_for_read(self):
        writer = block(SOURCE, "RegisterAction<n_application_state_t,bit<1>,bit<16>>(application_state) write_read_state=")
        self.assertIn("v.read_identity=m.compare_read_app[15:0]", writer)
        self.assertIn("if(m.kind!=8w9){v.crob=m.compare_application[15:0];}", writer)
        self.assertIn("m.compare_read_app=32w0xffff;write_read_state.execute(1w0)", SOURCE)

    def test_public_tail_probe_extracts_all_native_bytes_before_checksum_finish(self):
        probe = (ROOT / "p4/response_only_split_n_compact.p4").read_text()
        dispatch = block(probe, "state split_last_fb{")
        self.assertIn("transition finish_shallow", dispatch)
        self.assertNotIn("select(", dispatch)
        self.assertIn("transition split_public_eth", block(probe, "state native_prefix{"))
        self.assertIn("(4w4,4w5,8w6,16w137):split_public_ip_flags", block(probe, "state split_public_ip{"))
        self.assertIn("transition split_public_b1", block(probe, "state split_public_first{"))
        for state in ("split_public_eth", "split_public_ip", "split_public_ip_flags",
                      "split_public_tcp", "split_public_ts", "split_public_ts_kind"):
            # The actual compiler rejected metadata and parser-written constant
            # selectors; this disjoint public graph only selects packet fields.
            body = block(probe, "state " + state + "{")
            selectors = re.findall(r"transition select\(([^)]*)\)", body)
            self.assertTrue(selectors, state)
            self.assertTrue(all(field.startswith("hdr.") for selector in selectors
                                for field in selector.split(",")), state)
        states = ["split_public_b1", "split_public_b2", "split_public_b3", "split_public_b4"]
        for state, following in zip(states, states[1:] + ["finish"]):
            body = block(probe, "state " + state + "{")
            self.assertIn("tc.subtract(hdr.", body)
            self.assertIn("transition " + following + ";", body)
        crc = entries(probe, "crc_t")[0]
        self.assertEqual(crc, (("8w11", "1w1"), "crc_head_first", ()))
        # Native tail is link10 + four full18-byte blocks + one3-byte block.
        self.assertEqual(10 + 4 * 18 + 3, 85)
        gate = entries(probe, "split_tail_valid_t")[0]
        self.assertEqual(gate[0][:6], ("16w0x993a",) * 6)
        self.assertIn("m.split_full_tail==1w1&&(m.split_tail_valid==8w0||m.network_valid==1w0)", probe)

    def test_normalization_metadata_is_copied_at_the_originating_extraction(self):
        parser = block(SOURCE, "state normalized{")
        for extraction, copy in (
                ("pkt.extract(hdr.envelope)", "m.normalized_epoch=hdr.envelope.epoch"),
                ("pkt.extract(hdr.work_generation)", "m.wire_ack=hdr.work_generation.generation"),
                ("pkt.extract(hdr.expected_cell)", "m.same_syn=(bit<1>)((bit<8>)hdr.expected_cell.expected_cell"),
                ("pkt.extract(hdr.event)", "m.split_ack_proof=hdr.event.code")):
            self.assertIn(extraction + ";" + copy, parser)
        for name in ("normalized_input", "split_normalized_input", "committed_input"):
            body = block(SOURCE, "state " + name + "{")
            self.assertNotRegex(body, r"=hdr\.")
            self.assertNotRegex(body, r"m\.(?:split_proof_start|split_ack_proof|wire_ack|normalized_epoch|same_syn)=")

    def test_only_qualified_normalized_ack_interprets_the_saved_start_as_a_proof(self):
        values = {"m.lap": 1, "hdr.event.phase": 0xe1,
                  "hdr.event.reserved": 0x4c53, "m.packet_kind": 3}
        for code in (130, 131):
            self.assertEqual(lookup("normalization_scope", values | {"hdr.event.code": code}),
                             ("scope_split_ack", ()))
        # An ordinary normalized ACK must not acquire a split proof merely
        # because its raw event code or aux happens to equal one.
        self.assertEqual(lookup("normalization_scope", values | {
            "hdr.event.reserved": 0, "hdr.event.code": 131}), ("scope_ordinary_ack", ()))
        for changes in ({"m.lap": 0}, {"hdr.event.phase": 3},
                        {"m.packet_kind": 1}, {"hdr.event.reserved": 1}):
            self.assertEqual(lookup("normalization_scope", values | {
                "hdr.event.code": 131} | changes), ("scope_no_split_proof", ()))
        self.assertIn("m.split_ack_proof=8w0", block(SOURCE, "action scope_ordinary_ack()"))
        self.assertIn("m.same_syn=1w0", block(SOURCE, "action scope_split_ack()"))
        control = block(SOURCE, "control n_Ingress(")
        body = control[control.rindex(" apply{"):]
        self.assertEqual(body.count("normalization_scope.apply()"), 1)
        self.assertLess(body.index("normalization_scope.apply()"), body.index("connection.apply()"))
        self.assertEqual(lookup("split_probe_t", {
            "m.packet_kind": 3, "m.split_ack_proof": 0}), ("NoAction", ()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
