"""Regression proof for ordered ACK/timestamp association; no hardware claim."""
import itertools
import importlib.util
import json
import re
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path

from lin.test_two_piece_contract import table_rows as parse_table_rows

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "p4/response_only.p4"
CANDIDATE = ROOT / "p4/response_only_ack_compact.p4"
table_rows = lru_cache(maxsize=16)(parse_table_rows)
CONSTANTS = dict(t_T_IN=180, t_HELD_RETURN=182, t_KIND_RESPONSE=11,
                 t_KIND_REQUEST_DUP=16, t_KIND_OPERATE_DUP=15,
                 t_ROLE_RESP_HELD=15, t_ROLE_RESP_BLK=12)


def choice(source, table, values):
    def integer(s):
        return CONSTANTS[s] if s in CONSTANTS else int(re.sub(r"^\d+w", "", s), 0)
    def match(pattern, value):
        if pattern == "_":
            return True
        if "&&&" in pattern:
            expected, mask = [integer(v.strip()) for v in pattern.split("&&&")]
            return value & mask == expected & mask
        return integer(pattern) == value
    keys, rows, default = table_rows(source, table)
    for patterns, action in rows:
        if all(match(p, values[k]) for k, p in zip(keys, patterns)):
            return action
    return default


def schedules(events, clock_stage=2, gap=0, start=100, stale_timestamp=0):
    """Execute three shared banks at fixed ordered stages, one packet per tick.

    Events are (kind, generation, eligible). ACK eligibility abstracts the
    existing epoch/ladder/readiness gate, which this change does not alter.
    Generation-zero events may occur only before positive generations in
    valid schedules; T generations saturate and never return to zero.
    """
    packets = [dict(kind=k, gen=g, eligible=eligible,
                    now=(start + 2 * n) & 0xffffffff) for n, (k, g, eligible) in enumerate(events)]
    done, timestamp, association = 0, stale_timestamp, 0xffffffff
    tag_stage, decision_stage = clock_stage + 1, clock_stage + 2
    observed = []
    for tick in range(len(packets) + decision_stage):
        if tick < len(packets):
            p = packets[tick]
            p["ack_diff"] = done ^ p["gen"]
            if p["kind"] == "ACK" and p["eligible"]:
                done = p["gen"]
        for stage, operation in ((clock_stage, "clock"), (tag_stage, "tag"), (decision_stage, "decide")):
            index = tick - stage
            if not 0 <= index < len(packets):
                continue
            p = packets[index]
            is_commit = p["kind"] == "ACK" and p["eligible"] and p["ack_diff"] != 0
            if operation == "clock":
                if is_commit:
                    timestamp = p["now"]
                elif p["kind"] == "RESPONSE":
                    p["anchor"] = timestamp
                    p["time_ok"] = ((p["now"] - gap - timestamp) & 0x80000000) == 0
            elif operation == "tag":
                if is_commit:
                    association = p["gen"]
                elif p["kind"] == "RESPONSE":
                    p["old_association"] = association
            elif p["kind"] == "RESPONSE":
                common = p["eligible"] and p["time_ok"]
                observed.append(dict(packet=index, generation=p["gen"], anchor=p["anchor"],
                                     old=bool(common and p["old_association"] == p["gen"]),
                                     compact=bool(common and p["gen"] != 0 and p["ack_diff"] == 0)))
    return observed


class AckOrderingRegression(unittest.TestCase):
    def assert_equivalent(self, events, **kwargs):
        rows = schedules(events, **kwargs)
        self.assertTrue(all(r["old"] == r["compact"] for r in rows), (events, kwargs, rows))
        return rows

    def test_zero_generation_cannot_use_initial_zero_ack_done(self):
        rows = self.assert_equivalent((("RESPONSE", 0, True), ("ACK", 0, True), ("RESPONSE", 0, True)))
        self.assertTrue(rows)
        self.assertTrue(all(not r["old"] and not r["compact"] for r in rows))

    def test_positive_generation_without_ack_never_uses_stale_clock(self):
        for gen in (1, 2, 0xfffe, 0xffff):
            rows = self.assert_equivalent((("RESPONSE", gen, True),), stale_timestamp=1)
            self.assertFalse(rows[0]["compact"])

    def test_response_ahead_of_ack_waits_then_retry_can_progress(self):
        events = (("RESPONSE", 1, True), ("ACK", 1, True), ("RESPONSE", 1, True))
        rows = self.assert_equivalent(events)
        self.assertFalse(rows[0]["compact"])
        self.assertTrue(rows[1]["compact"])

    def test_ack_before_response_is_timestamped_before_response_reads(self):
        rows = self.assert_equivalent((("ACK", 1, True), ("RESPONSE", 1, True)), clock_stage=7)
        self.assertTrue(rows[0]["compact"])
        self.assertEqual(rows[0]["anchor"], 100)

    def test_duplicate_ack_does_not_move_anchor(self):
        rows = self.assert_equivalent((("ACK", 1, True), ("ACK", 1, True), ("RESPONSE", 1, True)))
        self.assertEqual(rows[0]["anchor"], 100)

    def test_ineligible_ack_then_ready_retry(self):
        rows = self.assert_equivalent((("ACK", 1, False), ("RESPONSE", 1, True),
                                      ("ACK", 1, True), ("RESPONSE", 1, True)))
        self.assertFalse(rows[0]["compact"])
        self.assertTrue(rows[1]["compact"])
        self.assertEqual(rows[1]["anchor"], 104)

    def test_previous_generation_ack_does_not_qualify_new_response(self):
        rows = self.assert_equivalent((("ACK", 1, True), ("RESPONSE", 2, True),
                                      ("ACK", 2, True), ("RESPONSE", 2, True)))
        self.assertFalse(rows[0]["compact"])
        self.assertTrue(rows[1]["compact"])

    def test_timestamp_wrap_and_delay_remain_common_to_both_designs(self):
        events = (("ACK", 1, True), ("RESPONSE", 1, True), ("RESPONSE", 1, True))
        for start, gap in itertools.product((0xfffffff8, 0xfffffffe, 0, 100), (0, 1, 3, 20)):
            self.assert_equivalent(events, start=start, gap=gap)

    def test_overlapping_fixed_pipeline_schedules(self):
        alphabet = (("ACK", 1, True), ("ACK", 2, True), ("ACK", 1, False),
                    ("RESPONSE", 1, True), ("RESPONSE", 2, True))
        for length in range(1, 6):
            for events in itertools.product(alphabet, repeat=length):
                for clock_stage in (1, 2, 7):
                    self.assert_equivalent(events, clock_stage=clock_stage, gap=1)

    def test_nonwrapping_generation_is_a_real_required_invariant(self):
        # If state is manually rolled back to zero after live operation, the
        # designs differ. Such rollback is outside T's saturating lifecycle.
        rows = schedules((("ACK", 1, True), ("ACK", 0, True), ("RESPONSE", 0, True)))
        self.assertTrue(rows[0]["old"])
        self.assertFalse(rows[0]["compact"])

    def test_c72_table_requires_explicit_association_even_with_old_timestamp(self):
        s = REFERENCE.read_text()
        row = {"ig_intr_md.ingress_port": 182, "md.event_kind": 0, "md.e_bad": 0,
               "md.lgen_diff": 0, "md.gap_delta": 0, "md.commit_diff": 1,
               "hdr.ladder.role": 15}
        self.assertEqual(choice(s, "response_completion_access", row), "response_done_wait")
        row["md.commit_diff"] = 0
        self.assertEqual(choice(s, "response_completion_access", row), "response_done_commit")


class AckCompactSourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reference, cls.source = REFERENCE.read_text(), CANDIDATE.read_text()

    def test_only_t_changes(self):
        def regions(s):
            begin, end = s.index("// Active ladder roles:"), s.index("header x_")
            return s[:begin], s[end:]
        self.assertEqual(regions(self.source), regions(self.reference))

    def test_exactly_one_existing_bank_is_removed(self):
        pattern = r"^\s*Register<([^\n]+)>\(([^;\n]+)\)\s+(\w+);"
        before = {m[2]: m[:2] for m in re.findall(pattern, self.reference, re.M)}
        after = {m[2]: m[:2] for m in re.findall(pattern, self.source, re.M)}
        self.assertEqual(set(before) - set(after), {"ack_commit_gen_reg"})
        self.assertEqual({name: before[name] for name in after}, after)
        self.assertNotIn("ack_commit_gen_reg", self.source)
        self.assertNotIn("commit_generation_access", self.source)
        self.assertNotIn("md.commit_diff", self.source)

    def test_existing_ack_clock_and_lifecycle_tables_remain_identical(self):
        for table in ("ack_completion_access", "commit_at_access", "ack_go_check", "gen_access", "lifetime_access"):
            self.assertEqual(table_rows(self.source, table), table_rows(self.reference, table))
        for action in ("ack_done_read", "ack_done_try", "commit_at_gap", "commit_at_write"):
            pattern = r"\b" + action + r"\s*=\s*\{(.*?)\n    \};"
            self.assertEqual(re.search(pattern, self.source, re.S).group(1),
                             re.search(pattern, self.reference, re.S).group(1))

    def test_shared_bank_order_is_preserved_at_one_call_site(self):
        for name in ("ack_completion_access.apply()", "commit_at_access.apply()", "response_completion_access.apply()"):
            self.assertEqual(self.source.count(name), 1)
        positions = [self.source.index(v) for v in ("ack_completion_access.apply()", "commit_at_access.apply()", "response_completion_access.apply()")]
        self.assertEqual(positions, sorted(positions))

    def test_generation_zero_cannot_commit_held_response_or_blocker(self):
        for role in (12, 15):
            row = {"ig_intr_md.ingress_port": 182, "md.event_kind": 0, "md.e_bad": 0,
                   "md.lgen_diff": 0, "md.gap_delta": 0, "md.ack_diff": 0,
                   "hdr.ladder.role": role, "md.cur_gen": 0}
            self.assertEqual(choice(self.source, "response_completion_access", row), "response_done_wait")
            row["md.cur_gen"] = 1
            self.assertEqual(choice(self.source, "response_completion_access", row),
                             "response_done_commit" if role == 15 else "response_done_blocker_ready")

    def test_positive_generation_truth_table_matches_c72_when_associations_match(self):
        fields = ("ig_intr_md.ingress_port", "md.event_kind", "md.e_bad", "md.lgen_diff", "md.gap_delta", "hdr.ladder.role")
        domains = ((180, 182), (0, 11, 15, 16), (0, 1), (0, 1), (0, 0x80000000), (11, 12, 14, 15))
        for values in itertools.product(*domains):
            for gen, diff in itertools.product((1, 2, 0xfffe, 0xffff), (0, 1, 0xffffffff)):
                row = dict(zip(fields, values), **{"md.ack_diff": diff, "md.commit_diff": diff, "md.cur_gen": gen})
                self.assertEqual(choice(self.source, "response_completion_access", row),
                                 choice(self.reference, "response_completion_access", row), row)


class AckValidationAdaptation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("ack_compact_driver", ROOT / "scripts/model/driver_ack_compact.py")
        cls.driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.driver)

    def test_patch_generation_keeps_canonical_scripts_unchanged(self):
        changes = self.driver.validation_changes(ROOT)
        before = {name: (ROOT / name).read_bytes() for name in changes}
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "ack_compact.patch"
            manifest = self.driver.write_gate_patch(ROOT, target)
            self.assertTrue(target.read_text())
            self.assertEqual(len(manifest["files"]), 6)
            self.assertTrue(manifest["no_BFRT_alias"])
            self.assertEqual(json.loads(target.with_suffix(".patch.json").read_text()), manifest)
        self.assertEqual(before, {name: (ROOT / name).read_bytes() for name in changes})

    def test_adapted_assertions_observe_real_surviving_ack_bank(self):
        changes = self.driver.validation_changes(ROOT)
        text = changes["scripts/model/model_response_ready.py"][1]
        self.assertIn("('ack_done_reg', generation)", text)
        self.assertIn("'ack_commit_at_reg','ack_done_reg'", text)
        env = {"__name__": "ack_compact_validation_fixture", "__file__": str(ROOT / "scripts/model/model_response_ready.py")}
        exec(compile(text, env["__file__"], "exec"), env)
        point = dict(generation_before=4, generation_after=5, epoch=7, ack_release_units=100,
                     lane_registers={"gen_alloc_reg": [dict(after=5)], "cur_epoch_reg": [dict(after=7)],
                                     "ack_commit_at_reg": [dict(t_units=100, after=100)],
                                     "ack_done_reg": [dict(t_units=100, after=5)]},
                     ack_state_transitions=[dict(before=4, after=5, t_units=100)])
        self.assertEqual(env["lane_integrity_problems"](point), [])
        point["lane_registers"]["ack_done_reg"][0]["after"] = 4
        self.assertTrue(env["lane_integrity_problems"](point))
        point["lane_registers"].pop("ack_done_reg")
        self.assertTrue(env["lane_integrity_problems"](point))

    def test_wire_helpers_retain_c72_stage_zero_format(self):
        import struct
        packet = self.driver.tev(123, 10, "ack")
        self.assertEqual(struct.unpack("!IIIBBH", packet[:16]), (123, 0, 0, 10, 0, 0))
        packet = self.driver.held(123, 456, 14, "held_ack")
        self.assertEqual(struct.unpack("!BBHI", packet[:8]), (14, 0, 456, 123))
        self.assertEqual(packet[8:], self.driver.opaque("held_ack"))


if __name__ == "__main__":
    unittest.main()
