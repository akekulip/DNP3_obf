"""Static decision-table tests for the private two-piece T checkpoint.

These inspect source rows, not compiled behavior. They do not qualify N/E/x,
receiver acceptance, real TCP progress, placement, or model timing.
"""
import itertools
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "p4/response_only_two_piece.p4"
REFERENCE = ROOT / "p4/response_only.p4"


def table_rows(source, name):
    match = re.search(r"\btable\s+" + name + r"\s*\{(.*?)\n    \}", source, re.S)
    if not match:
        raise ValueError("table missing: " + name)
    body = match.group(1)
    keys = re.search(r"key\s*=\s*\{(.*?)\}", body, re.S).group(1)
    keys = [field.split(":")[0].strip() for field in keys.split(";") if field.strip()]
    entries = re.search(r"const entries\s*=\s*\{(.*?)\}", body, re.S).group(1)
    rows = []
    for row in re.finditer(r"\((.*?)\)\s*:\s*(\w+)\((.*?)\)\s*;", entries, re.S):
        patterns = [v.strip() for v in row.group(1).split(",")]
        if len(patterns) != len(keys):
            raise ValueError("key/row width differs in " + name)
        rows.append((patterns, row.group(2)))
    default = re.search(r"default_action\s*=\s*(\w+)\(", body).group(1)
    return keys, rows, default


CONSTANTS = {
    "t_T_IN": 180, "t_HELD_RETURN": 182, "t_KIND_RESPONSE": 11,
    "t_KIND_REQUEST_DUP": 16, "t_KIND_OPERATE_DUP": 15,
    "t_KIND_OPEN": 14, "t_KIND_RESET": 13, "t_KIND_REQUEST": 9,
    "t_KIND_ACK": 10, "t_KIND_OPERATE": 12,
    "t_ROLE_RESP_HELD": 15, "t_ROLE_RESP_BLK": 12,
    "t_SPLIT_FIRST": 128, "t_SPLIT_LAST": 129,
}


def number(value):
    value = value.strip()
    if value in CONSTANTS:
        return CONSTANTS[value]
    value = re.sub(r"^\d+w", "", value)
    return int(value, 0)


def matches(pattern, value):
    if pattern == "_":
        return True
    if "&&&" in pattern:
        expected, mask = [number(v) for v in pattern.split("&&&")]
        return value & mask == expected & mask
    return value == number(pattern)


def decision(source, name, values):
    keys, rows, default = table_rows(source, name)
    for patterns, action in rows:
        if all(matches(pattern, values[key]) for key, pattern in zip(keys, patterns)):
            return action
    return default


def ready_values(child):
    return {
        "ig_intr_md.ingress_port": 182, "md.event_kind": 0,
        "md.e_bad": 0, "md.lgen_diff": 0, "md.gap_delta": 0,
        "md.commit_diff": 0, "hdr.ladder.role": 15,
        "hdr.ladder.child": child,
        "md.resp_diff": 1, "md.resp_go": 1,
    }


class TwoPieceStaticContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text()
        cls.reference = REFERENCE.read_text()

    def test_only_t_was_changed_at_checkpoint(self):
        def regions(s):
            begin = s.index("// Active ladder roles:")
            end = s.index("header x_", begin)
            return s[s.index("#include <core.p4>"):begin], s[end:]
        self.assertEqual(regions(self.source), regions(self.reference))

    def test_first_release_does_not_complete_transaction(self):
        row = ready_values(128)
        self.assertEqual(decision(self.source, "response_completion_access", row), "response_split_first_try")
        self.assertEqual(decision(self.source, "split_held_verdict", row), "release_split_response")

    def test_second_waits_for_predecessor(self):
        row = ready_values(129)
        self.assertEqual(decision(self.source, "response_completion_access", row), "response_split_last_try")
        self.assertEqual(decision(self.source, "split_held_verdict", row), "rewait_response")
        row["md.resp_diff"] = 0x10000
        self.assertEqual(decision(self.source, "split_held_verdict", row), "release_split_response")

    def test_first_is_not_a_duplicate_until_generation_committed(self):
        row = ready_values(128)
        row["md.resp_diff"] = 0x10000
        self.assertEqual(decision(self.source, "split_held_verdict", row), "drop_duplicate_response")

    def test_second_is_duplicate_after_completion(self):
        row = ready_values(129)
        row["md.resp_diff"] = 0x10000
        row["md.resp_diff"] = 0
        self.assertEqual(decision(self.source, "split_held_verdict", row), "drop_duplicate_response")

    def test_all_children_require_current_epoch_generation_ack_and_same_threshold(self):
        for child in (0, 128, 129):
            ready = ready_values(child)
            expected = {0: "response_done_commit", 128: "response_split_first_try", 129: "response_split_last_try"}[child]
            self.assertEqual(decision(self.source, "response_completion_access", ready), expected)
            for field, failure in (("md.e_bad", 1), ("md.lgen_diff", 1),
                                   ("md.gap_delta", 0x80000000), ("md.commit_diff", 1)):
                row = dict(ready, **{field: failure})
                self.assertEqual(decision(self.source, "response_completion_access", row), "response_done_wait")

    def test_retransmissions_of_released_first_do_not_wait_for_last(self):
        row = {"md.event_kind": 11, "md.enabled": 1, "md.e_bad": 0,
               "md.ack_diff": 0, "md.resp_diff": 0x10000, "md.dup_diff": 0,
               "md.seen0_diff": 0, "hdr.tev.stage": 128, "md.cur_gen": 1000}
        self.assertEqual(decision(self.source, "tin_verdict", row), "passthrough_split_response")
        row["hdr.tev.stage"] = 129
        self.assertEqual(decision(self.source, "tin_verdict", row), "drop_duplicate_response")
        for child in (128, 129):
            row.update({"hdr.tev.stage": child, "md.resp_diff": 0})
            self.assertEqual(decision(self.source, "tin_verdict", row), "passthrough_split_response")
        row.update({"hdr.tev.stage": 0, "md.resp_diff": 0})
        self.assertEqual(decision(self.source, "tin_verdict", row), "passthrough_tev_forward")
        # Current-epoch checks precede all retransmission decisions.
        row.update({"hdr.tev.stage": 128, "md.resp_diff": 0x10000, "md.e_bad": 1})
        self.assertEqual(decision(self.source, "tin_verdict", row), "drop_old_epoch")

    def test_split_replay_preserves_identity_without_a_state_commit(self):
        action = re.search(r"action passthrough_split_response\(\)\s*\{(.*?)\n    \}", self.source, re.S).group(1)
        self.assertIn("hdr.tev.wgen = md.cur_gen", action)
        self.assertNotIn("hdr.tev.stage =", action)
        self.assertNotIn("hdr.tev.epoch =", action)
        self.assertNotIn(".execute(", action)

    def test_legacy_response_still_commits(self):
        self.assertEqual(decision(self.source, "response_completion_access", ready_values(0)), "response_done_commit")

    def test_legacy_completion_truth_table_matches_reference(self):
        fields = ("ig_intr_md.ingress_port", "md.event_kind", "md.e_bad", "md.lgen_diff",
                  "md.gap_delta", "md.commit_diff", "hdr.ladder.role")
        domains = ((180, 182), (0, 11, 15, 16), (0, 1), (0, 1),
                   (0, 0x80000000), (0, 1), (12, 15))
        for values in itertools.product(*domains):
            row = ready_values(0)
            row.update(zip(fields, values))
            self.assertEqual(decision(self.source, "response_completion_access", row),
                             decision(self.reference, "response_completion_access", row), row)

    def test_atomic_phase_uses_the_existing_completion_bank(self):
        self.assertNotIn("child_released0_reg", self.source)
        self.assertIn("Register<bit<32>, bit<1>>(1, 0) resp_done_reg", self.source)
        self.assertIn("md.pending_gen = md.cur_gen | 32w0x10000", self.source)
        self.assertIn("if (value == md.pending_gen) { value = md.cur_gen; }", self.source)
        self.assertIn("if (value != md.cur_gen) { value = md.pending_gen; }", self.source)
        # With a16bit generation, tag0x10000 cannot alias another current generation.
        for gen, other in itertools.product((0, 1, 2, 32768, 65534, 65535), repeat=2):
            self.assertNotEqual(gen | 0x10000, other)
            self.assertEqual(((gen | 0x10000) ^ other) == 0x10000, gen == other)

    def test_no_additional_ack_timestamp_write(self):
        for name in ("ack_go_check", "commit_at_access", "commit_generation_access", "ack_completion_access"):
            self.assertEqual(table_rows(self.source, name), table_rows(self.reference, name))
        self.assertEqual(self.source.count("value = md.now; out_value = value;"),
                         self.reference.count("value = md.now; out_value = value;"))

    def test_split_export_keeps_epoch_child_and_generation(self):
        action = re.search(r"action release_split_response\(\)\s*\{(.*?)\n    \}", self.source, re.S).group(1)
        self.assertIn("hdr.tev.epoch = hdr.ladder.budget", action)
        self.assertIn("hdr.tev.wgen = 16w0 ++ hdr.ladder.generation", action)
        self.assertIn("hdr.tev.stage = hdr.ladder.child", action)


if __name__ == "__main__":
    unittest.main()
