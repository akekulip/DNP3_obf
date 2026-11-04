"""Source-contract and private wire-format tests; not compiled-model evidence."""
import importlib.util
import itertools
import re
import struct
import unittest
from functools import lru_cache
from pathlib import Path

from lin.test_two_piece_contract import table_rows
table_rows = lru_cache(maxsize=32)(table_rows)

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "p4/response_only_split_t_bound.p4"
REFERENCE = ROOT / "p4/response_only_two_piece.p4"
CONSTANTS = dict(t_T_IN=180, t_HELD_RETURN=182, t_KIND_REQUEST=9, t_KIND_ACK=10,
                 t_KIND_RESPONSE=11, t_KIND_OPERATE=12, t_KIND_RESET=13,
                 t_KIND_OPEN=14, t_KIND_OPERATE_DUP=15, t_KIND_REQUEST_DUP=16,
                 t_ROLE_ACK_BLK=11, t_ROLE_RESP_BLK=12, t_ROLE_ACK_HELD=14,
                 t_ROLE_RESP_HELD=15, t_ROLE_SPLIT_HELD=16,
                 t_SPLIT_FIRST=128, t_SPLIT_LAST=129)


def number(value):
    return CONSTANTS[value] if value in CONSTANTS else int(re.sub(r"^\d+w", "", value), 0)


def matches(pattern, value):
    if pattern == "_":
        return True
    if "&&&" in pattern:
        expected, mask = [number(v.strip()) for v in pattern.split("&&&")]
        return value & mask == expected & mask
    return value == number(pattern)


def decision(source, table, values):
    keys, rows, default = table_rows(source, table)
    for patterns, action in rows:
        if all(matches(p, values[k]) for k, p in zip(keys, patterns)):
            return action
    return default


def tag_values(**overrides):
    values = {"ig_intr_md.ingress_port": 180, "md.event_kind": 9,
              "hdr.tev.stage": 128, "md.e_bad": 0, "md.cur_gen": 20,
              "hdr.ladder.role": 0}
    values.update(overrides)
    return values


def body(source, name):
    return re.search(r"\baction\s+" + name + r"\([^)]*\)\s*\{(.*?)\n    \}", source, re.S).group(1)


class SplitTBindingContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.reference = SOURCE.read_text(), REFERENCE.read_text()
        spec = importlib.util.spec_from_file_location("split_t_driver", ROOT / "scripts/model/driver_split_t_bound.py")
        cls.driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.driver)

    def test_changes_are_confined_to_t(self):
        def outside(s):
            begin, end = s.index("// Active ladder roles:"), s.index("header x_")
            return s[:begin], s[end:]
        self.assertEqual(outside(self.source), outside(self.reference))

    def test_one_new_32bit_bank_preserves_existing_declarations(self):
        pattern = r"^\s*Register<([^\n]+)>\(([^;\n]+)\)\s+(\w+);"
        before = dict((m[2], m[:2]) for m in re.findall(pattern, self.reference, re.M))
        after = dict((m[2], m[:2]) for m in re.findall(pattern, self.source, re.M))
        self.assertEqual(set(after) - set(before), {"request_tag_reg"})
        self.assertEqual(after["request_tag_reg"], ("bit<32>, bit<1>", "1, 0"))
        self.assertEqual({k: after[k] for k in before}, before)

    def test_tag_binding_precedes_both_child_writes(self):
        apply = self.source[self.source.index("lifetime_access.apply(); gen_access.apply();"):]
        order = [apply.index(v) for v in ("gen_access.apply()", "request_tag_access.apply()",
                                          "bind_request_tag()", "child_seen0_access.apply()",
                                          "child_seen1_access.apply()")]
        self.assertEqual(order, sorted(order))
        self.assertIn("md.e_bad = md.e_bad | md.request_tag_diff", body(self.source, "bind_request_tag"))

    def test_parser_rejections_cannot_enter_register_work(self):
        self.assertIn("md.token_ok = 0; md.bound_ok = 0", self.source)
        self.assertIn("if (md.bound_ok == 1) {", self.source)
        self.assertIn("state opaque_ethernet { pkt.extract(hdr.eth); md.bound_ok = 1; transition accept; }", self.source)
        self.assertIn("(11, 0) : single_response_child", self.source)
        self.assertIn("(11, t_SPLIT_MAGIC) : prepared_response_child", self.source)
        parser = self.source[self.source.index("parser t_IngressParser"):self.source.index("control t_Ingress(")]
        self.assertNotIn("transition select(hdr.tev.wgen)", parser)
        self.assertNotIn("transition select(hdr.tev.t0q)", parser)

    def test_zero_tag_rejection_precedes_lifecycle_and_generation_writes(self):
        base = {"ig_intr_md.ingress_port": 180, "md.event_kind": 9,
                "hdr.ladder.role": 0, "md.packet_epoch": 2,
                "hdr.tev.stage": 128, "hdr.tev.wgen": 0x1234, "hdr.tev.t0q": 0x5678}
        for kind, field, child in ((9, "hdr.tev.wgen", 128), (16, "hdr.tev.wgen", 128),
                                    (10, "hdr.tev.t0q", 128), (11, "hdr.tev.t0q", 128),
                                    (11, "hdr.tev.t0q", 129)):
            row = dict(base, **{"md.event_kind": kind, "hdr.tev.stage": child, field: 0})
            self.assertEqual(decision(self.source, "lifetime_access", row), "reject_open")
            row[field] = 1
            self.assertEqual(decision(self.source, "lifetime_access", row), "match_epoch")
        row = dict(base, **{"ig_intr_md.ingress_port": 182, "md.event_kind": 0,
                            "hdr.ladder.role": 16, "hdr.tev.t0q": 0})
        self.assertEqual(decision(self.source, "lifetime_access", row), "reject_open")
        row["hdr.tev.t0q"] = 1
        self.assertEqual(decision(self.source, "lifetime_access", row), "match_epoch")
        # reject_open only supplies a bad epoch result; it performs no register action.
        self.assertIn("action reject_open() { md.epoch_delta = 1; }", self.source)

    def test_legacy_lifetime_dispatch_is_unchanged(self):
        fields = ("ig_intr_md.ingress_port", "md.event_kind", "hdr.ladder.role", "md.packet_epoch")
        domains = ((0, 180, 182, 196), (0, 9, 10, 11, 12, 13, 14, 15, 16),
                   (0, 11, 12, 14, 15), (0, 1, 0x7ffffffe, 0x7fffffff, 0x80000000))
        for values in itertools.product(*domains):
            row = dict(zip(fields, values), **{"hdr.tev.stage": 0, "hdr.tev.wgen": 0, "hdr.tev.t0q": 0})
            self.assertEqual(decision(self.source, "lifetime_access", row),
                             decision(self.reference, "lifetime_access", row), row)

    def test_only_valid_fresh_tagged_request_binds(self):
        self.assertEqual(decision(self.source, "request_tag_access", tag_values()), "store_request_tag")
        for bad in (1, 2, 0x80000000):
            self.assertEqual(decision(self.source, "request_tag_access", tag_values(**{"md.e_bad": bad})), "no_request_tag_check")
        self.assertEqual(decision(self.source, "request_tag_access", tag_values(**{"md.cur_gen": 0xffff})), "clear_request_tag")
        for kind in (9, 12, 13, 14):
            row = tag_values(**{"md.event_kind": kind, "hdr.tev.stage": 0})
            self.assertEqual(decision(self.source, "request_tag_access", row), "clear_request_tag")

    def test_prepared_ack_response_and_retry_bind_to_same_n_identity(self):
        for kind, child, expected in ((10, 128, "match_request_tag"), (11, 128, "match_request_tag"),
                                      (11, 129, "match_request_tag"), (16, 128, "match_request_duplicate")):
            row = tag_values(**{"md.event_kind": kind, "hdr.tev.stage": child})
            self.assertEqual(decision(self.source, "request_tag_access", row), expected)
        for kind in (10, 11, 16):
            row = tag_values(**{"md.event_kind": kind, "hdr.tev.stage": 0})
            self.assertEqual(decision(self.source, "request_tag_access", row), "no_request_tag_check")

    def test_held_format_is_disjoint_and_keeps_immutable_tag(self):
        self.assertIn("const bit<8> t_ROLE_SPLIT_HELD = 16", self.source)
        self.assertIn("(t_ROLE_SPLIT_HELD, t_SPLIT_FIRST): split_first_tev", self.source)
        self.assertIn("(t_ROLE_SPLIT_HELD, t_SPLIT_LAST): split_last_tev", self.source)
        self.assertNotIn("(t_ROLE_RESP_HELD, t_SPLIT_FIRST):", self.source)
        self.assertIn("pkt.extract(hdr.tev)", self.source[self.source.index("state split_first_tev"):])
        admit = body(self.source, "admit_split_response")
        self.assertNotIn("hdr.tev.setInvalid()", admit)
        self.assertNotIn("hdr.tev.t0q =", admit)
        for child in (128, 129):
            row = tag_values(**{"ig_intr_md.ingress_port": 182, "md.event_kind": 0,
                                "hdr.ladder.role": 16, "hdr.tev.stage": child})
            self.assertEqual(decision(self.source, "request_tag_access", row), "match_request_tag")

    def test_held_parser_serializes_child_kind_and_scope_checks(self):
        first = self.source[self.source.index("state split_first_tev"):self.source.index("state split_last_tev")]
        last = self.source[self.source.index("state split_last_tev"):self.source.index("state split_held_magic")]
        marker = self.source[self.source.index("state split_held_magic"):self.source.index("state clone_or_token")]
        for state, child in ((first, "t_SPLIT_FIRST"), (last, "t_SPLIT_LAST")):
            self.assertIn("pkt.extract(hdr.tev)", state)
            self.assertIn("transition select(hdr.tev.kind, hdr.tev.stage)", state)
            self.assertIn("(t_KIND_RESPONSE, " + child + "): split_held_magic", state)
            self.assertIn("default: reject", state)
            self.assertNotIn("hdr.ladder.child", state)
            self.assertNotIn("hdr.tev.reserved", state)
        self.assertIn("transition select(hdr.tev.reserved) { t_SPLIT_MAGIC: opaque_ethernet; default: reject; }", marker)

    def test_header_emission_order_and_legacy_exclusivity(self):
        headers = re.search(r"struct t_header_t \{([^}]+)\}", self.source).group(1)
        self.assertLess(headers.index("t_ladder_t ladder"), headers.index("t_tev_t tev"))
        for action in ("hold_ack", "admit_response"):
            self.assertIn("hdr.tev.setInvalid()", body(self.source, action))
        self.assertIn("hdr.ladder.setInvalid()", body(self.source, "export_held"))

    def test_release_and_replay_preserve_n_tag_and_scope(self):
        for action in ("release_split_response", "passthrough_split_response"):
            fragment = body(self.source, action)
            self.assertIn("hdr.tev.reserved = t_SPLIT_MAGIC", fragment)
            self.assertNotIn("hdr.tev.t0q =", fragment)
        release = body(self.source, "release_split_response")
        self.assertIn("hdr.tev.epoch = hdr.ladder.budget", release)
        self.assertIn("hdr.tev.wgen = 16w0 ++ hdr.ladder.generation", release)
        self.assertIn("hdr.tev.stage = hdr.ladder.child", release)

    def test_no_ack_anchor_or_generation_policy_change(self):
        for table in ("gen_access", "ack_go_check", "ack_completion_access"):
            self.assertEqual(table_rows(self.source, table), table_rows(self.reference, table))
        timestamp_write = "value = md.now; out_value = value;"
        self.assertEqual(self.source.count(timestamp_write), self.reference.count(timestamp_write))

    def test_legacy_tin_decisions_match_frozen_reference(self):
        fields = ("md.event_kind", "md.enabled", "md.e_bad", "md.ack_diff", "md.resp_diff", "md.dup_diff", "md.seen0_diff", "md.cur_gen")
        domains = ((9, 10, 11, 12, 15, 16), (0, 1), (0, 1, 2), (0, 1), (0, 1, 0x10000), (0, 1), (0, 1), (14, 0xffff))
        for values in itertools.product(*domains):
            row = dict(zip(fields, values), **{"hdr.tev.stage": 0})
            self.assertEqual(decision(self.source, "tin_verdict", row), decision(self.reference, "tin_verdict", row), row)

    def test_legacy_held_completion_and_anchor_decisions_match(self):
        fields = ("md.e_bad", "md.lgen_diff", "md.gap_delta", "md.commit_diff", "hdr.ladder.role", "md.ack_diff", "md.ack_go")
        for values in itertools.product((0, 1), (0, 1), (0, 0x80000000), (0, 1), (11, 12, 14, 15), (0, 1), (0, 1)):
            row = dict(zip(fields, values), **{"ig_intr_md.ingress_port": 182, "md.event_kind": 0, "hdr.ladder.child": 0})
            for table in ("commit_at_access", "commit_generation_access", "response_completion_access"):
                self.assertEqual(decision(self.source, table, row), decision(self.reference, table, row), (table, row))

    def test_wire_identity_fields_are_unambiguous(self):
        d = self.driver
        epoch, generation, tag = 123, 456, 0xaabbccdd
        self.assertEqual(struct.unpack("!IIIBBH", d.request(epoch, tag, "request")[:16]), (epoch, tag, 0, 9, 128, 0))
        self.assertEqual(struct.unpack("!IIIBBH", d.acknowledgement(epoch, tag, "ack")[:16]), (epoch, 0, tag, 10, 128, 0))
        for child in (128, 129):
            packet = d.retained(epoch, generation, child, tag, "response")
            self.assertEqual(struct.unpack("!BBHI", packet[:8]), (16, child, generation, epoch))
            self.assertEqual(struct.unpack("!IIIBBH", packet[8:24]), (epoch, 0, tag, 11, child, 0x4c53))
            self.assertEqual(packet[24:], d.opaque("response"))

    def test_split_role_does_not_alias_sbo_role(self):
        d = self.driver
        self.assertNotEqual(d.SPLIT_ROLE, 15)
        self.assertEqual(d.retained(1, 1, 128, 1, "split")[:2], bytes((16, 128)))
        self.assertEqual(d.retained(1, 1, 128, 1, "not_sbo", role=15)[:2], bytes((15, 128)))


if __name__ == "__main__":
    unittest.main()
