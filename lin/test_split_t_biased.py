"""Validity-encoding source/abstract regressions; never compiled-model evidence."""
import hashlib
import itertools
import re
import unittest
from pathlib import Path

from lin import test_split_t_resource as reference

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "p4/response_only_split_t_bound.p4"
FAILED = ROOT / "p4/response_only_split_t_resource.p4"
CANDIDATE = ROOT / "p4/response_only_split_t_biased.p4"
BIAS = 0x10000
State, Event = reference.State, reference.Event


def bank_step(source, stored, event):
    """Physical paired-bank model; dispatch comes from the candidate tables."""
    generation, tag = stored
    if not BIAS <= generation <= BIAS + 0xffff:
        raise ValueError("generation seed outside encoded ABI")
    selection = reference.decision(source, "request_binding_inputs", reference.values(event))
    operand = (event.wgen if selection in ("new_request_tag", "check_request_duplicate")
               else event.t0q if selection == "check_request_tag" else 0)
    check = selection in ("check_request_tag", "check_request_duplicate")
    action = reference.decision(source, "gen_access", reference.values(event))
    bad = 1 if action == "bad_gen" else 2 if action == "duplicate_close_gen" else 0
    if action == "live_admit_gen":
        generation = generation + 1 if generation < BIAS + 0xfffe else BIAS + 0xffff
        tag = operand if generation != BIAS + 0xffff else 0
    elif action == "live_reset_gen":
        generation, tag = min(generation + 1, BIAS + 0xffff), 0
    elif action == "live_store_gen":
        tag = operand if generation != BIAS + 0xffff else 0
    elif check and tag != operand:
        return stored, 0, bad
    return State(generation, tag), generation, bad


def biased_step(source, state, event):
    stored, raw, bad = bank_step(source, State(BIAS | state.generation, state.tag), event)
    decode = reference.decision(source, "request_binding_decode", {"md.cur_gen": raw})
    if decode == "reject_request_tag":
        generation, bad = 0, bad | 1
    elif decode == "bind_request_tag":
        generation = raw & 0xffff
    else:
        raise AssertionError(decode)
    return State(stored.generation & 0xffff, stored.tag), (generation, bool(bad))


class BiasedGenerationBinding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.source = BASE.read_text(), CANDIDATE.read_text()

    def test_references_remain_frozen(self):
        for path, expected in (
            (BASE, "502fc3fb45b24ceac73b9cb5e6af4bb8ebe8437d26fcde6113011cbf54bf5f4a"),
            (FAILED, "dfa2d933d4f7b3c14f489028391886e65e4a556c5c9fca0ed5c5eb08867a45b0")):
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)

    def test_all_non_t_source_and_t_parsers_are_unchanged(self):
        reference.PairedGenerationBinding.test_all_non_t_source_and_t_parsers_are_unchanged(self)

    def test_policy_tables_and_action_uniqueness_are_preserved(self):
        reference.PairedGenerationBinding.test_epoch_ack_child_response_and_timing_policy_tables_are_identical(self)
        reference.PairedGenerationBinding.test_action_names_are_unique_within_each_control(self)

    def test_pair_initializer_and_all_other_banks(self):
        pattern = r"^\s*Register<([^\n]+)>\(([^;\n]+)\)\s+(\w+);"
        old = {m[2]: m[:2] for m in re.findall(pattern, self.base, re.M)}
        new = {m[2]: m[:2] for m in re.findall(pattern, self.source, re.M)}
        self.assertEqual(set(old) - set(new), {"request_tag_reg"})
        self.assertEqual(set(new) - set(old), set())
        self.assertEqual(new.pop("gen_alloc_reg"),
                         ("t_generation_binding_t, bit<1>", "1, {32w0x10000, 0}"))
        old.pop("gen_alloc_reg")
        old.pop("request_tag_reg")
        self.assertEqual(new, old)
        self.assertIn("struct t_generation_binding_t { bit<32> generation; bit<32> request_tag; }", self.source)

    def test_peek_uses_only_predicated_memory_or_zero_without_bank_write(self):
        begin = self.source.index(" gen_peek = {")
        end = self.source.index("\n    };", begin)
        body = self.source[begin:end]
        self.assertRegex(body, r"if\s*\(md.request_tag_check == 1 && value.request_tag != md.request_tag_arg\)\s*\{\s*out_value = 0;\s*\}\s*else\s*\{\s*out_value = value.generation;\s*\}")
        self.assertNotRegex(body, r"out_value\s*=\s*[^;]*[|&^+]")
        self.assertNotRegex(body, r"value\.(?:generation|request_tag)\s*=")

    def test_encoded_cap_and_decode_source_contract(self):
        self.assertIn("value.generation < 32w0x1ffff", self.source)
        self.assertIn("value.generation < 32w0x1fffe", self.source)
        self.assertEqual(self.source.count("value.generation != 32w0x1ffff"), 1)
        self.assertIn("else { value.generation = 32w0x1ffff; value.request_tag = 0; }", self.source)
        self.assertIn("md.cur_gen = md.cur_gen & 32w0xffff", self.source)
        self.assertIn("md.e_bad = md.e_bad | 1; md.cur_gen = 0", self.source)
        self.assertEqual(reference.decision(self.source, "request_binding_decode", {"md.cur_gen": 0}), "reject_request_tag")
        self.assertEqual(reference.decision(self.source, "request_binding_decode", {"md.cur_gen": BIAS}), "bind_request_tag")

    def test_single_access_four_actions_and_existing_decode_position(self):
        actions = re.findall(r"RegisterAction<t_generation_binding_t, bit<1>, bit<32>>\(gen_alloc_reg\) (\w+)", self.source)
        self.assertEqual(actions, ["gen_peek", "gen_bump", "gen_admit", "gen_store_disabled"])
        apply = self.source[self.source.index("lifetime_access.apply();"):]
        order = [apply.index(text) for text in ("request_binding_inputs.apply()", "gen_access.apply()",
                                               "request_binding_decode.apply()", "child_seen0_access.apply()")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(self.source.count("gen_access.apply()"), 1)
        self.assertEqual(self.source.count("request_binding_decode.apply()"), 1)
        self.assertNotIn("request_tag_access", self.source)
        keys = self.source[self.source.index("table request_binding_inputs"):self.source.index("action bind_request_tag")]
        self.assertNotIn("md.cur_gen", keys)
        self.assertNotIn("md.e_bad", keys)

    def test_bijection_and_read_only_mismatch_for_every_valid_generation(self):
        encoded = {BIAS | g for g in range(0x10000)}
        self.assertEqual(len(encoded), 0x10000)
        self.assertNotIn(0, encoded)
        for generation in range(0x10000):
            stored = State(BIAS | generation, 0x12345678)
            self.assertEqual(stored.generation & 0xffff, generation)
            for tag in (0x12345678, 0x12355678, 0x92345678):
                event = Event(kind=11, enabled=0, t0q=tag)
                after, raw, bad = bank_step(self.source, stored, event)
                self.assertEqual(after, stored)
                self.assertEqual((raw, bad), (stored.generation if tag == stored.tag else 0, 0))
                actual = biased_step(self.source, State(generation, stored.tag), event)
                self.assertEqual(actual, (State(generation, stored.tag),
                                         (generation, False) if tag == stored.tag else (0, True)))

    def test_unencoded_clear_is_outside_the_new_initialization_abi(self):
        for generation in (0, 1, 0xffff, 0x20000, 0xffffffff):
            with self.assertRaises(ValueError):
                bank_step(self.source, State(generation, 0), Event())

    def test_reference_events_cover_disabled_zero_and_saturation(self):
        events = (Event(), Event(enabled=0), Event(kind=16), Event(kind=16, enabled=0),
                  Event(kind=16, wgen=0x92345678), Event(kind=10, t0q=0x12345678),
                  Event(kind=11, t0q=0x12355678), Event(kind=13, stage=0),
                  Event(kind=14, stage=0), Event(kind=12, stage=0),
                  Event(kind=12, stage=0, enabled=0), Event(epoch_delta=1))
        for generation, tag, event in itertools.product((0, 1, 0xfffd, 0xfffe, 0xffff),
                                                        (0, 0x12345678), events):
            state = State(generation, tag)
            self.assertEqual(reference.visible_step(biased_step(self.source, state, event)),
                             reference.visible_step(reference.reference_step(self.base, state, event)))

    def test_mismatch_cannot_write_downstream_state_or_forward(self):
        events = (Event(kind=10, t0q=0x92345678), Event(kind=11, t0q=0x92345678),
                  Event(kind=11, stage=129, t0q=0x92345678), Event(kind=16, wgen=0x92345678),
                  Event(port=182, kind=0, role=16, stage=129, t0q=0x92345678))
        for generation, enabled, event in itertools.product((0, 1, 0xfffe, 0xffff), (0, 1), events):
            event = event._replace(enabled=enabled)
            state = State(generation, 0x12345678)
            self.assertEqual(biased_step(self.source, state, event), (state, (0, True)))
            row = dict(reference.values(event, generation=0, bad=1), **{
                "md.ack_go": 0, "md.ack_diff": 1, "md.resp_diff": 1, "md.dup_diff": 1,
                "md.seen0_diff": 0, "md.lgen_diff": 0, "md.gap_delta": 0,
                "md.commit_diff": 0, "md.resp_go": 1, "hdr.ladder.child": event.stage,
                "hdr.ladder.budget": 1})
            for table, allowed in (
                ("child_seen0_access", {"read_seen0", "NoAction"}), ("child_seen1_access", {"NoAction"}),
                ("ack_completion_access", {"read_ack_completion"}),
                ("commit_at_access", {"read_gap_delta", "NoAction"}),
                ("commit_generation_access", {"read_commit_gen", "NoAction"}),
                ("response_completion_access", {"response_done_wait", "NoAction"})):
                self.assertIn(reference.decision(self.source, table, row), allowed)
            verdict = "tin_verdict" if event.port == 180 else "split_held_verdict"
            self.assertEqual(reference.decision(self.source, verdict, row), "drop_old_epoch")

    def test_transition_grid_matches_separate_banks(self):
        domains = ((0, 1, 0xfffd, 0xfffe, 0xffff), (0, 1, 0x12345678), (180, 182, 196),
                   (0, 9, 10, 11, 12, 13, 14, 15, 16), (0, 128, 129), (0, 15, 16),
                   (0, 1), (0, 1, 0x80000000))
        for generation, tag, port, kind, stage, role, enabled, epoch_delta in itertools.product(*domains):
            event = Event(port=port, kind=kind, stage=stage, role=role, enabled=enabled,
                          epoch_delta=epoch_delta, t0q=0x12355678)
            state = State(generation, tag)
            self.assertEqual(reference.visible_step(biased_step(self.source, state, event)),
                             reference.visible_step(reference.reference_step(self.base, state, event)))

    def test_overlapping_fixed_order_schedules(self):
        alphabet = (Event(), Event(wgen=0x12355678), Event(kind=11, t0q=0x12345678),
                    Event(kind=16), Event(enabled=0), Event(kind=13, stage=0))
        count = 0
        for size in range(1, 5):
            for events in itertools.product(alphabet, repeat=size):
                for initial in (State(0, 0), State(20, 0x12345678), State(0xfffd, 0x12345678)):
                    state, results = initial, []
                    for event in events:
                        state, result = biased_step(self.source, state, event)
                        results.append(reference.visible_result(result))
                    for lag in (1, 2, 7):
                        expected_state, expected_results = reference.separate_bank_schedule(self.base, initial, events, lag)
                        self.assertEqual((state, results), (expected_state, list(map(reference.visible_result, expected_results))))
                        count += 1
        self.assertEqual(count, 13986)


if __name__ == "__main__":
    unittest.main()
