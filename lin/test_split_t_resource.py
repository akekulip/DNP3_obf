"""Reference transition/order regressions; never compiled-model evidence."""
import itertools
import hashlib
import re
import unittest
from collections import namedtuple
from pathlib import Path

from lin.test_split_t_bound import decision

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "p4/response_only_split_t_bound.p4"
CANDIDATE = ROOT / "p4/response_only_split_t_resource.p4"
State = namedtuple("State", "generation tag")
Event = namedtuple("Event", "port kind stage role enabled epoch_delta epoch wgen t0q")
Event.__new__.__defaults__ = (180, 9, 128, 0, 1, 0, 10, 0x12345678, 0)


def values(event, generation=0, bad=0):
    return dict(zip(("ig_intr_md.ingress_port", "md.event_kind", "hdr.tev.stage",
                     "hdr.ladder.role", "md.enabled", "md.epoch_delta",
                     "md.packet_epoch", "hdr.tev.wgen", "hdr.tev.t0q"), event),
                **{"md.cur_gen": generation, "md.e_bad": bad})


def reference_gen(source, generation, event):
    action = decision(source, "gen_access", values(event))
    if action == "live_admit_gen":
        generation = generation + 1 if generation < 0xfffe else 0xffff
    elif action == "live_reset_gen":
        generation = min(generation + 1, 0xffff)
    bad = 1 if action == "bad_gen" else 2 if action == "duplicate_close_gen" else 0
    return generation, bad


def reference_tag(source, tag, generation, bad, event):
    action = decision(source, "request_tag_access", values(event, generation, bad))
    if action == "store_request_tag":
        tag = event.wgen
    elif action == "clear_request_tag":
        tag = 0
    elif action == "match_request_tag":
        bad |= tag ^ event.t0q
    elif action == "match_request_duplicate":
        bad |= tag ^ event.wgen
    return tag, bad


def reference_step(source, state, event):
    generation, bad = reference_gen(source, state.generation, event)
    tag, bad = reference_tag(source, state.tag, generation, bad, event)
    return State(generation, tag), (generation, bool(bad))


def paired_step(source, state, event):
    """Abstract the four paired SALU actions, with dispatch read from P4 tables."""
    selection = decision(source, "request_binding_inputs", values(event))
    operand = event.wgen if selection in ("new_request_tag", "check_request_duplicate") else event.t0q if selection == "check_request_tag" else 0
    check = selection in ("check_request_tag", "check_request_duplicate")
    action = decision(source, "gen_access", values(event))
    generation, tag = state
    result = generation
    bad = 1 if action == "bad_gen" else 2 if action == "duplicate_close_gen" else 0
    if action == "live_admit_gen":
        generation = generation + 1 if generation < 0xfffe else 0xffff
        tag = operand if generation != 0xffff else 0
        result = generation
    elif action == "live_reset_gen":
        generation = min(generation + 1, 0xffff)
        tag, result = 0, generation
    elif action == "live_store_gen":
        tag = operand if generation != 0xffff else 0
    elif check and tag != operand:
        result = 0x10000
    return State(generation, tag), (result & 0xffff, bool(bad | (result & 0x10000)))


def visible_result(result):
    """Rejected metadata does not escape; downstream rejection is checked below."""
    generation, rejected = result
    return (None if rejected else generation), rejected


def visible_step(step):
    state, result = step
    return state, visible_result(result)


def separate_bank_schedule(source, initial, events, tag_lag):
    """Fixed packet order at each bank; generation/tag stages can overlap."""
    generation, tag = initial
    captured, results = {}, {}
    for tick in range(len(events) + tag_lag):
        if tick < len(events):
            generation, bad = reference_gen(source, generation, events[tick])
            captured[tick] = generation, bad
        index = tick - tag_lag
        if index >= 0:
            cur_gen, bad = captured[index]
            tag, bad = reference_tag(source, tag, cur_gen, bad, events[index])
            results[index] = cur_gen, bool(bad)
    return State(generation, tag), [results[n] for n in range(len(events))]


class GenerationBindingReference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = BASE.read_text()

    def step(self, state=State(20, 0x12345678), event=Event()):
        return reference_step(self.source, state, event)

    def test_tagged_request_advances_once_and_keeps_all_tag_bits(self):
        for tag in (1, 0x12345678, 0x7ffffffe):
            self.assertEqual(self.step(event=Event(wgen=tag)), (State(21, tag), (21, False)))

    def test_disabled_request_at_zero_keeps_tag_without_advancing(self):
        state, result = self.step(State(0, 0), Event(enabled=0))
        self.assertEqual((state, result), (State(0, 0x12345678), (0, False)))
        self.assertEqual(self.step(state, Event(kind=11, t0q=state.tag, enabled=0)),
                         (state, (0, False)))

    def test_disabled_duplicate_still_checks_full_identity(self):
        state = State(0, 0x12345678)
        self.assertEqual(self.step(state, Event(kind=16, enabled=0)), (state, (0, False)))
        self.assertEqual(self.step(state, Event(kind=16, enabled=0, wgen=0x12355678)),
                         (state, (0, True)))

    def test_ack_both_children_and_held_compare_full_tag(self):
        events = [Event(kind=10, t0q=0x12345678), Event(kind=11, t0q=0x12345678),
                  Event(kind=11, stage=129, t0q=0x12345678),
                  Event(port=182, kind=0, role=16, stage=129, t0q=0x12345678)]
        for event in events:
            self.assertEqual(self.step(event=event), (State(20, 0x12345678), (20, False)))
            self.assertEqual(self.step(event=event._replace(t0q=0x12355678)),
                             (State(20, 0x12345678), (20, True)))

    def test_stale_epoch_cannot_rebind_or_advance(self):
        for kind in (9, 10, 11, 12, 13, 14, 16):
            state, result = self.step(event=Event(kind=kind, epoch_delta=1, wgen=0x76543210))
            self.assertEqual(state, State(20, 0x12345678))
            self.assertEqual(result, (20, True))

    def test_ordinary_request_and_operate_clear_tag(self):
        for enabled, kind in itertools.product((0, 1), (9, 12)):
            generation = 20 + enabled
            self.assertEqual(self.step(event=Event(kind=kind, stage=0, enabled=enabled)),
                             (State(generation, 0), (generation, False)))

    def test_open_and_reset_bump_clear_tag_but_duplicate_reset_does_neither(self):
        for kind in (13, 14):
            self.assertEqual(self.step(event=Event(kind=kind, stage=0)),
                             (State(21, 0), (21, False)))
        self.assertEqual(self.step(event=Event(kind=13, stage=0, epoch_delta=0x80000000)),
                         (State(20, 0x12345678), (20, True)))

    def test_exhaustion_clears_tag_without_wrapping(self):
        for generation, enabled in itertools.product((0xfffd, 0xfffe, 0xffff), (0, 1)):
            next_generation = min(generation + enabled, 0xffff)
            tag = 0 if next_generation == 0xffff else 0x12345678
            self.assertEqual(self.step(State(generation, 9), Event(enabled=enabled)),
                             (State(next_generation, tag), (next_generation, False)))

    def test_request_retry_never_advances_generation(self):
        self.assertEqual(self.step(event=Event(kind=16)), (State(20, 0x12345678), (20, False)))

    def test_legacy_ack_and_response_do_not_compare_tag(self):
        for kind in (10, 11, 15, 16):
            self.assertEqual(self.step(event=Event(kind=kind, stage=0, t0q=1, wgen=1)),
                             (State(20, 0x12345678), (20, False)))


class PairedGenerationBinding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.source = BASE.read_text(), CANDIDATE.read_text()

    def test_reference_is_still_exactly_frozen(self):
        self.assertEqual(hashlib.sha256(BASE.read_bytes()).hexdigest(),
                         "502fc3fb45b24ceac73b9cb5e6af4bb8ebe8437d26fcde6113011cbf54bf5f4a")

    def test_all_non_t_source_and_t_parsers_are_unchanged(self):
        for start, end in ((None, "// Active ladder roles:"), ("header x_", None),
                           ("parser t_IngressParser", "@pa_no_overlay"),
                           ("control t_IngressDeparser", "header x_")):
            def region(s):
                return s[0 if start is None else s.index(start):len(s) if end is None else s.index(end)]
            self.assertEqual(region(self.source), region(self.base))

    def test_only_generation_bank_changes_and_tag_bank_disappears(self):
        pattern = r"^\s*Register<([^\n]+)>\(([^;\n]+)\)\s+(\w+);"
        old = {m[2]: m[:2] for m in re.findall(pattern, self.base, re.M)}
        new = {m[2]: m[:2] for m in re.findall(pattern, self.source, re.M)}
        self.assertEqual(set(old) - set(new), {"request_tag_reg"})
        self.assertEqual(set(new) - set(old), set())
        self.assertEqual(new.pop("gen_alloc_reg"), ("t_generation_binding_t, bit<1>", "1, {0, 0}"))
        old.pop("gen_alloc_reg")
        old.pop("request_tag_reg")
        self.assertEqual(new, old)
        self.assertIn("struct t_generation_binding_t { bit<32> generation; bit<32> request_tag; }", self.source)

    def test_single_atomic_access_has_four_register_actions(self):
        actions = re.findall(r"RegisterAction<t_generation_binding_t, bit<1>, bit<32>>\(gen_alloc_reg\) (\w+)", self.source)
        self.assertEqual(actions, ["gen_peek", "gen_bump", "gen_admit", "gen_store_disabled"])
        apply = self.source[self.source.index("lifetime_access.apply();"):]
        order = [apply.index(text) for text in ("request_binding_inputs.apply()", "gen_access.apply()",
                                               "bind_request_tag()", "child_seen0_access.apply()",
                                               "child_seen1_access.apply()")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(self.source.count("gen_access.apply()"), 1)
        self.assertNotIn("request_tag_access", self.source)
        keys = self.source[self.source.index("table request_binding_inputs"):self.source.index("action bind_request_tag")]
        self.assertNotIn("md.cur_gen", keys)
        self.assertNotIn("md.e_bad", keys)

    def test_action_names_are_unique_within_each_control(self):
        controls = list(re.finditer(r"\bcontrol\s+(\w+)\s*\(", self.source))
        for index, match in enumerate(controls):
            end = controls[index + 1].start() if index + 1 < len(controls) else len(self.source)
            names = re.findall(r"\baction\s+(\w+)\s*\(", self.source[match.end():end])
            self.assertEqual(len(names), len(set(names)), match.group(1))
        self.assertNotIn("request_tag_diff", self.source)

    def test_read_only_peek_uses_copy_or_literal_output_without_bank_write(self):
        # Actual SDE 9.13.2 rejected an output-only OR on the 64-bit paired bank.
        # Conditional selection of a stored word or literal needs no such ALU op.
        begin = self.source.index(" gen_peek = {")
        end = self.source.index("\n    };", begin)
        body = self.source[begin:end]
        self.assertIn("out_value = value.generation;", body)
        self.assertIn("out_value = 32w0x10000;", body)
        self.assertNotRegex(body, r"out_value\s*=\s*[^;]*[|&^+]")
        self.assertNotRegex(body, r"value\.(?:generation|request_tag)\s*=")

    def test_epoch_ack_child_response_and_timing_policy_tables_are_identical(self):
        from lin.test_two_piece_contract import table_rows
        for table in ("lifetime_access", "child_seen0_access", "child_seen1_access",
                      "ack_go_check", "ack_completion_access", "commit_at_access",
                      "commit_generation_access", "response_completion_access", "tin_verdict",
                      "held_verdict", "token_verdict"):
            self.assertEqual(table_rows(self.source, table), table_rows(self.base, table), table)

    def test_identity_result_has_distinct_flag_including_generation_zero(self):
        self.assertIn("out_value = 32w0x10000", self.source)
        self.assertIn("md.e_bad = md.e_bad | (md.cur_gen & 32w0x10000)", self.source)
        self.assertIn("md.cur_gen = md.cur_gen & 32w0xffff", self.source)
        for generation in (0, 1, 0xfffe, 0xffff):
            state = State(generation, 0x12345678)
            for tag in (0x12345678, 0x12355678, 0x92345678):
                event = Event(kind=11, t0q=tag, enabled=0)
                actual = paired_step(self.source, state, event)
                self.assertEqual(visible_step(actual),
                                 visible_step(reference_step(self.base, state, event)))
                self.assertEqual(actual, (state, (generation, False) if tag == state.tag else (0, True)))

    def test_literal_mismatch_cannot_write_downstream_state_or_forward(self):
        events = (Event(kind=10, t0q=0x92345678),
                  Event(kind=11, t0q=0x92345678),
                  Event(kind=11, stage=129, t0q=0x92345678),
                  Event(kind=16, wgen=0x92345678),
                  Event(port=182, kind=0, role=16, t0q=0x92345678),
                  Event(port=182, kind=0, role=16, stage=129, t0q=0x92345678))
        # The only ACK-go enabling entry requires e_bad==0; its default is zero.
        from lin.test_two_piece_contract import table_rows
        keys, rows, _ = table_rows(self.source, "ack_go_check")
        self.assertTrue(rows)
        self.assertTrue(all(patterns[keys.index("md.e_bad")] == "0" for patterns, _ in rows))
        self.assertIn("default_action = set_ack_go(0)", self.source)
        for generation, enabled, event in itertools.product((0, 1, 0xfffe, 0xffff), (0, 1), events):
            event = event._replace(enabled=enabled)
            state = State(generation, 0x12345678)
            self.assertEqual(paired_step(self.source, state, event), (state, (0, True)))
            row = dict(values(event, generation=0, bad=0x10000), **{
                "md.ack_go": 0, "md.ack_diff": 1, "md.resp_diff": 1,
                "md.dup_diff": 1, "md.seen0_diff": 0, "md.lgen_diff": 0,
                "md.gap_delta": 0, "md.commit_diff": 0, "md.resp_go": 1,
                "hdr.ladder.child": event.stage, "hdr.ladder.budget": 1})
            for table, allowed in (
                ("child_seen0_access", {"read_seen0", "NoAction"}),
                ("child_seen1_access", {"NoAction"}),
                ("ack_completion_access", {"read_ack_completion"}),
                ("commit_at_access", {"read_gap_delta", "NoAction"}),
                ("commit_generation_access", {"read_commit_gen", "NoAction"}),
                ("response_completion_access", {"response_done_wait", "NoAction"})):
                self.assertIn(decision(self.source, table, row), allowed, (generation, event, table))
            verdict = "tin_verdict" if event.port == 180 else "split_held_verdict"
            self.assertEqual(decision(self.source, verdict, row), "drop_old_epoch")

    def test_transition_grid_matches_separate_banks(self):
        domains = ((0, 1, 0xfffd, 0xfffe, 0xffff), (0, 1, 0x12345678),
                   (180, 182, 196), (0, 9, 10, 11, 12, 13, 14, 15, 16),
                   (0, 128, 129), (0, 15, 16), (0, 1), (0, 1, 0x80000000))
        for generation, tag, port, kind, stage, role, enabled, epoch_delta in itertools.product(*domains):
            event = Event(port=port, kind=kind, stage=stage, role=role,
                          enabled=enabled, epoch_delta=epoch_delta, t0q=0x12355678)
            state = State(generation, tag)
            self.assertEqual(visible_step(paired_step(self.source, state, event)),
                             visible_step(reference_step(self.base, state, event)), (state, event))

    def test_overlapping_fixed_order_bank_schedules(self):
        alphabet = (Event(), Event(wgen=0x12355678), Event(kind=11, t0q=0x12345678),
                    Event(kind=16), Event(enabled=0), Event(kind=13, stage=0))
        schedules = 0
        for size in range(1, 5):
            for events in itertools.product(alphabet, repeat=size):
                for initial in (State(0, 0), State(20, 0x12345678), State(0xfffd, 0x12345678)):
                    state, results = initial, []
                    for event in events:
                        state, result = paired_step(self.source, state, event)
                        results.append(visible_result(result))
                    for tag_lag in (1, 2, 7):
                        reference_state, reference_results = separate_bank_schedule(self.base, initial, events, tag_lag)
                        self.assertEqual((state, results),
                                         (reference_state, list(map(visible_result, reference_results))),
                                         (initial, events, tag_lag))
                        schedules += 1
        self.assertEqual(schedules, 13986)


if __name__ == "__main__":
    unittest.main()
