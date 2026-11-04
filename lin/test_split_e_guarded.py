"""Software contract/source checks; this does not execute the P4 on the SDE model."""

from dataclasses import dataclass
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
MASK = 0xFFFFFFFF
ACTIVE = 0x80000000
FIRST, BOTH, FAILED, RETIRED = 1, 2, 3, 4


def identity_step(word, tag, kind, *, msb):
    """Compare old/new word representations, not execution of the P4."""
    active = ACTIVE if msb else 1
    retired_mask = MASK ^ active
    if kind == 0:  # genuine SYNACK retains the watermark
        return word & retired_mask, 0
    if not 0 < tag < 0x7FFFFFFF:
        return word, 0
    expected = tag if msb else tag << 1
    if kind == 4:
        expected |= active
    returned = word
    if kind == 1:
        if (msb or word & active == 0) and word < expected:
            word = expected | active
        returned = word
    elif kind == 4 and word == expected:
        word &= retired_mask
    difference = (returned - expected) & MASK
    guard = (1 if difference == 0 else 0) if kind == 4 else (
        2 if difference == active else 3 if difference == 0 else 0
    )
    return word, guard


@dataclass(frozen=True)
class CompletionProof:
    tag: int
    epoch: int
    cached_start: int
    native_ack: int
    wire_ack: int
    proof_stage: int = 131
    owner: int = 19
    both_seen: bool = True
    genuine: bool = True


def n_qualifies_complete(proof, tag, epoch, native_start):
    """Required N producer contract. E does not independently reconstruct this proof."""
    return (
        proof.genuine and proof.both_seen and proof.owner == 19
        and proof.proof_stage == 131 and proof.tag == tag
        and proof.epoch == epoch and proof.cached_start == native_start
        and proof.native_ack == (native_start + 377) & MASK
    )


@dataclass
class Guarded:
    wire: int = 1000
    outstanding: int = 0
    watermark: int = 0
    active: bool = False
    tag: int = 0
    phase: int = 0
    released_wire: int = 0
    padded: bool = False

    def early_first(self, tag):
        if not 0 < tag < 0x7FFFFFFF:
            return 0
        if not self.active and self.watermark < tag:
            self.watermark, self.active = tag, True
            return 1
        if self.watermark == tag:
            return 2 if self.active else 3
        return 0

    def first(self, tag, padded=True, enabled=None):
        guard = self.early_first(tag)
        if guard not in (1, 2) or tag <= self.tag:
            return False
        if enabled is not None and enabled != padded:
            return False
        self.tag, self.phase = tag, FAILED
        if self.outstanding == 0:
            self.phase = FIRST
            self.padded = padded
            self.released_wire = (self.wire + (316 if padded else 292)) & MASK
            return True
        return False

    def tail(self, tag, padded=None):
        padded = self.padded if padded is None else padded
        if self.watermark != tag or not self.active:
            return False
        if self.tag == tag and self.phase == FIRST and padded == self.padded:
            self.phase = BOTH
            self.released_wire = (self.released_wire + (93 if padded else 85)) & MASK
            return True
        return False

    def complete_private(self, tag, wire_ack):
        # Early authoritative retirement precedes any legacy account mutation.
        if self.watermark != tag or not self.active:
            return False
        self.active = False
        self.wire, self.outstanding = wire_ack, 0
        if self.tag != tag or self.phase != BOTH:
            return False  # invalid producer proof: must not have reached this path
        self.phase = RETIRED
        return True

    def reconnect(self, wire):
        self.wire, self.outstanding = wire, 0
        self.active = False  # retain the global tag watermark
        # Context tag/phase/mode persist; a newer N tag replaces them on grant.


class BehavioralContract(unittest.TestCase):
    def test_native_and_padded_mode_account_only_actual_release_bytes(self):
        for padded, first_len, tail_len in ((False, 292, 85), (True, 316, 93)):
            for wire in (1000, MASK - 100):
                p = Guarded(wire=wire)
                self.assertTrue(p.first(101, padded=padded, enabled=padded))
                self.assertEqual(p.released_wire, (wire + first_len) & MASK)
                self.assertEqual((p.wire, p.outstanding), (wire, 0))
                self.assertFalse(p.tail(101, padded=not padded))
                self.assertEqual(p.phase, FIRST)
                self.assertTrue(p.tail(101, padded=padded))
                end = (wire + first_len + tail_len) & MASK
                self.assertEqual(p.released_wire, end)
                self.assertTrue(p.complete_private(101, end))
                self.assertEqual((p.wire, p.outstanding), (end, 0))

    def test_failed_new_first_preserves_previous_committed_mode(self):
        for padded in (False, True):
            p = Guarded()
            self.assertTrue(p.first(101, padded=padded))
            self.assertTrue(p.tail(101))
            self.assertTrue(p.complete_private(101, p.released_wire))
            p.outstanding = 1
            self.assertFalse(p.first(102, padded=not padded))
            self.assertEqual(p.phase, FAILED)
            self.assertEqual(p.padded, padded)

    def test_context_survives_reconnect_until_a_strictly_newer_tag(self):
        p = Guarded()
        self.assertTrue(p.first(101, padded=True))
        previous = (p.tag, p.phase, p.padded)
        p.reconnect(8000)
        self.assertEqual((p.tag, p.phase, p.padded), previous)
        self.assertFalse(p.first(101, padded=False))
        self.assertTrue(p.first(102, padded=False))
        self.assertEqual((p.tag, p.phase, p.padded), (102, FIRST, False))

    def test_first_rejects_configuration_profile_mismatch(self):
        for padded in (False, True):
            p = Guarded()
            self.assertFalse(p.first(101, padded=padded, enabled=not padded))
            self.assertEqual((p.tag, p.phase, p.wire), (0, 0, 1000))

    def test_full_width_account_output_preserves_legacy_mutations_and_grant(self):
        for wire in (0, 1000, MASK):
            for u in (0, 1, 60, 141, 0x51A00064, 0x80000000, MASK):
                for native, prepared in ((49, 60), (91, 141), (134, 158)):
                    old_grant = u == 0
                    increment = prepared if old_grant else native
                    original = ((wire + increment) & MASK, (u + increment) & MASK, old_grant)
                    # New SALU output is full OLD U, interpreted outside the bank.
                    returned = u
                    new = ((wire + increment) & MASK, (u + increment) & MASK, returned == 0)
                    self.assertEqual(new, original)
                    # Split-first access is strictly a full-width read.
                    self.assertEqual((wire, u, returned), (wire, u, u))

    def test_scalar_identity_preserves_the_complete_legal_tag_domain(self):
        word = 0
        for tag in (1, 101, 0x3FFFFFFF, 0x40000000, 0x7FFFFFFE):
            expected = tag
            self.assertEqual(expected & ~ACTIVE, tag)
            # FIRST returns its resulting word unconditionally.
            if word < expected:
                word = expected | ACTIVE
            self.assertEqual((word - expected) & MASK, ACTIVE)
            self.assertEqual(word & ~ACTIVE, tag)
            # COMPLETE returns the old word and retires only its exact live tag.
            returned = word
            if word == expected | ACTIVE:
                word &= ~ACTIVE
            self.assertEqual((returned - (expected | ACTIVE)) & MASK, 0)
            self.assertEqual(word, expected)
            # Same retired FIRST cannot reopen; its output is replay-only.
            if word < expected:
                word = expected | ACTIVE
            self.assertEqual((word - expected) & MASK, 0)
            word &= ~ACTIVE  # genuine SYNACK retains all tag bits
            self.assertEqual(word, tag)

    def test_msb_identity_matches_old_guards_across_tag_bit_boundaries(self):
        # A boundary sample of the full legal domain, not an exhaustive 2^31 run.
        tags = sorted({1, 101, 0x7FFFFFFE} | {
            tag for bit in range(31) for tag in ((1 << bit)-1, 1 << bit, (1 << bit)+1)
            if 0 < tag < 0x7FFFFFFF
        })
        for saved in [0] + tags:
            for active in (False, True):
                if saved == 0 and active:
                    continue
                old = (saved << 1) | int(active)
                new = saved | (ACTIVE if active else 0)
                for tag in tags + [0, 0x7FFFFFFF, ACTIVE, MASK]:
                    for kind in (1, 2, 3, 4):
                        old_after, old_guard = identity_step(old, tag, kind, msb=False)
                        new_after, new_guard = identity_step(new, tag, kind, msb=True)
                        self.assertEqual(new_guard, old_guard, (saved, active, tag, kind))
                        self.assertEqual(new_after & ~ACTIVE, old_after >> 1)
                        self.assertEqual(bool(new_after & ACTIVE), bool(old_after & 1))

    def test_msb_identity_preserves_replay_retirement_and_reset_sequence(self):
        events = (
            (101, 1, 2), (101, 1, 2), (102, 1, 0),  # active cannot be replaced
            (100, 4, 0), (102, 4, 0), (101, 2, 2), (101, 3, 2),
            (101, 4, 1), (101, 4, 0), (101, 1, 3),  # retire only once, replay only
            (102, 1, 2), (101, 4, 0), (0, 0, 0),  # stale completion, genuine reset
            (101, 1, 0), (102, 1, 3), (0x40000000, 1, 2),
            (0x40000000, 4, 1), (0x7FFFFFFE, 1, 2), (0x7FFFFFFE, 4, 1),
            (0x7FFFFFFE, 1, 3), (0x7FFFFFFF, 1, 0), (ACTIVE, 1, 0),
        )
        old = new = 0
        for tag, kind, expected_guard in events:
            old, old_guard = identity_step(old, tag, kind, msb=False)
            new, new_guard = identity_step(new, tag, kind, msb=True)
            self.assertEqual((old_guard, new_guard), (expected_guard, expected_guard))
            self.assertEqual((new & ~ACTIVE, bool(new & ACTIVE)), (old >> 1, bool(old & 1)))

    def test_first_and_tail_commit_only_actual_released_lengths(self):
        p = Guarded()
        self.assertTrue(p.first(101))
        self.assertEqual((p.wire, p.outstanding, p.released_wire), (1000, 0, 1316))
        self.assertTrue(p.tail(101))
        self.assertEqual((p.wire, p.outstanding, p.released_wire), (1000, 0, 1409))
        self.assertFalse(p.tail(101))
        self.assertTrue(p.complete_private(101, 1409))
        self.assertEqual((p.wire, p.outstanding, p.phase), (1409, 0, RETIRED))

    def test_full_width_legacy_collision_cannot_grant_tail(self):
        for u in (1, 0x51A00064, 0x52A00064, 0x80000000, MASK):
            p = Guarded(outstanding=u)
            self.assertFalse(p.first(101))
            self.assertFalse(p.tail(101))
            self.assertEqual((p.wire, p.outstanding, p.phase), (1000, u, FAILED))

    def test_old_completion_cannot_mutate_account_after_later_transaction(self):
        p = Guarded()
        for tag, end in ((101, 1409), (102, 1818)):
            self.assertTrue(p.first(tag))
            self.assertTrue(p.tail(tag))
            self.assertTrue(p.complete_private(tag, end))
        before = vars(p).copy()
        self.assertFalse(p.complete_private(101, 1409))
        self.assertEqual(vars(p), before)

    def test_duplicate_completion_is_rejected_before_account_sync(self):
        p = Guarded()
        self.assertTrue(p.first(101))
        self.assertTrue(p.tail(101))
        self.assertTrue(p.complete_private(101, 1409))
        before = vars(p).copy()
        self.assertFalse(p.complete_private(101, 1000))
        self.assertEqual(vars(p), before)

    def test_retired_first_cannot_rebind_or_reopen(self):
        p = Guarded()
        self.assertTrue(p.first(101))
        self.assertTrue(p.tail(101))
        self.assertTrue(p.complete_private(101, 1409))
        before = vars(p).copy()
        self.assertEqual(p.early_first(101), 3)
        self.assertFalse(p.first(101))
        self.assertFalse(p.first(100))
        self.assertEqual(vars(p), before)
        self.assertTrue(p.first(102))

    def test_newer_first_cannot_replace_an_active_transaction(self):
        p = Guarded()
        self.assertTrue(p.first(101))
        before = vars(p).copy()
        self.assertFalse(p.first(102))
        self.assertEqual(vars(p), before)

    def test_reconnect_retains_watermark_and_rejects_stale_first(self):
        p = Guarded(outstanding=33)
        self.assertFalse(p.first(101))
        p.reconnect(MASK - 100)
        self.assertEqual(p.watermark, 101)
        self.assertFalse(p.first(101))
        self.assertTrue(p.first(102))
        self.assertEqual(p.released_wire, 215)
        self.assertTrue(p.tail(102))
        self.assertEqual(p.released_wire, 308)

    def test_zero_negative_and_exhausted_tag_domains_are_rejected(self):
        for tag in (0, -1, 0x7FFFFFFF, 0x80000000, MASK):
            p = Guarded()
            self.assertFalse(p.first(tag))
            self.assertEqual(p.watermark, 0)

    def test_complete_producer_requires_actual_full_cache_proof(self):
        good = CompletionProof(101, 7, MASK - 100, 276, 1409)
        self.assertTrue(n_qualifies_complete(good, 101, 7, MASK - 100))
        changes = (
            {"genuine": False}, {"owner": 5}, {"both_seen": False},
            {"proof_stage": 130}, {"tag": 100}, {"epoch": 6},
            {"cached_start": MASK - 101}, {"native_ack": 275},
        )
        for change in changes:
            bad = CompletionProof(**(vars(good) | change))
            self.assertFalse(n_qualifies_complete(bad, 101, 7, MASK - 100))

    def test_unqualified_same_tag_complete_is_not_an_e_guarantee(self):
        # Explicit fault-model boundary: tag equality alone is not actual completion.
        # N must reject this producer input because no final cached image exists.
        p = Guarded()
        self.assertTrue(p.first(101))
        bad = CompletionProof(101, 7, 0, 292, 1316, proof_stage=130, both_seen=False)
        self.assertFalse(n_qualifies_complete(bad, 101, 7, 0))
        self.assertEqual(p.phase, FIRST)


class SourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "p4/response_only_split_e_guarded.p4").read_text()
        cls.canonical = (ROOT / "p4/response_only.p4").read_text()
        cls.e = cls.source.split("typedef bit<4> r_slot_t;", 1)[1].split("/* Generated isolated T reconnect candidate. */", 1)[0]

    def test_only_e_changed(self):
        self.assertEqual(self.source.split("typedef bit<4> r_slot_t;")[0], self.canonical.split("typedef bit<4> r_slot_t;")[0])
        marker = "/* Generated isolated T reconnect candidate. */"
        self.assertEqual(self.source.split(marker)[1], self.canonical.split(marker)[1])

    def test_maximum_four_actions_per_e_bank(self):
        counts = {}
        for bank in re.findall(r"RegisterAction<[^;]+?>\((\w+)\)\s+\w+\s*=", self.e):
            counts[bank] = counts.get(bank, 0) + 1
        self.assertEqual(counts["acct"], 4)
        self.assertEqual(counts["img_start"], 4)
        self.assertEqual(counts["split_ctx"], 4)
        self.assertEqual(counts["split_identity"], 4)
        self.assertTrue(all(count <= 4 for count in counts.values()), counts)

    def test_guard_precedes_account_and_late_grant(self):
        apply = self.e.split("settle_t.apply();", 1)[1]
        self.assertLess(apply.index("split_identity_t.apply();"), apply.index("split_acct_t.apply();"))
        self.assertLess(apply.index("split_acct_t.apply();"), apply.index("split_context_t.apply();"))
        self.assertIn("if (m.split == 0 || m.split_guard != 0)", apply)

    def test_watermark_is_retained_on_genuine_synack(self):
        reset = self.e.split("split_identity_reset =", 1)[1].split("action first_split_identity", 1)[0]
        self.assertIn("v = v & 32w0x7fffffff", reset)
        self.assertNotIn("v = 0", reset)
        self.assertIn("v < m.split_expected", self.e)
        self.assertIn("m.split_guard != 3", self.e)

    def test_identity_preparation_uses_whole_tag_words(self):
        preparation = self.e.split("action split_tag_from_aux()", 1)[1].split("table split_tag_t", 1)[0]
        self.assertNotIn("[30:0]", preparation)
        self.assertNotIn("1w0}", preparation)
        self.assertNotIn("1w1}", preparation)
        self.assertIn("split_tag_aux_word.get({hdr.prov.aux})", preparation)
        self.assertIn("split_tag_sync_word.get({hdr.sync.request_tag}) | 32w0x80000000", preparation)

    def test_actual_identity_guard_table_preserves_all_consumers(self):
        table = self.e.split("table split_identity_guard_t", 1)[1].split("Register<bit<32>", 1)[0]
        rows = re.findall(r"\(8w(\d+),32w(0x[\da-f]+|\d+)\): set_split_guard\(8w(\d+)\)", table)
        actual = {(int(kind), int(diff, 0)): int(guard) for kind, diff, guard in rows}
        self.assertEqual(actual, {
            (1, ACTIVE): 2, (1, 0): 3,
            (2, ACTIVE): 2, (2, 0): 3,
            (3, ACTIVE): 2, (3, 0): 3,
            (4, 0): 1,
        })
        self.assertIn("const default_action = set_split_guard(8w0)", table)

    def test_new_state_actions_have_at_most_two_source_comparisons(self):
        limits = {
            "split_identity_first": 1, "split_identity_read": 0,
            "split_identity_retire": 1, "split_identity_reset": 0,
            "split_context_first": 2, "split_context_tail": 2,
            "split_context_read": 2, "split_context_lifecycle": 2,
        }
        for action, expected in limits.items():
            body = self.e.split(action + " =", 1)[1].split("};", 1)[0]
            comparisons = re.findall(r"==|!=|\bv(?:\.\w+)?\s*<\s*m\.", body)
            self.assertEqual(len(comparisons), expected, action)
        first = self.e.split("split_identity_first =", 1)[1].split("};", 1)[0]
        self.assertEqual(first.count("rv ="), 1)
        self.assertIn("rv = v", first)

    def test_complete_work_retains_all_twenty_eight_carrier_bytes(self):
        self.assertIn("header r_split_sync_h { bit<32> request_tag; bit<32> wire_ack; bit<32> normalized_epoch; }", self.e)
        self.assertIn("(8w0xe8, 8w37): split_complete", self.e)
        self.assertIn("m.split = 8w4; pkt.extract(hdr.sync)", self.e)
        self.assertIn("hdr.prov.kind = 3; hdr.prov.stage = 37; hdr.prov.reserved = 0", self.e)
        self.assertIn("pkt.emit(hdr.prov); pkt.emit(hdr.sync); pkt.emit(hdr.eth)", self.e)
        self.assertIn("split_sync_wire_ack.get({hdr.sync.wire_ack})", self.e)
        self.assertIn("split_tag_sync.get({hdr.sync.request_tag})", self.e)

    def test_account_read_has_full_width_result(self):
        self.assertIn("RegisterAction<r_pair32, r_slot_t, bit<32>>(acct) acct_try", self.e)
        body = self.e.split("acct_try =", 1)[1].split("RegisterAction", 1)[0]
        self.assertIn("out bit<32> rv", body)
        self.assertIn("rv = v.hi", body)
        self.assertEqual(body.count("rv ="), 1)
        self.assertIn("if (m.split != 1)", body)
        self.assertIn("(8w1,32w0): grant_legacy_account()", self.e)
        self.assertNotIn("0x51a00000", self.e)

    def test_complete_parser_is_bounded_to_empty_timestamp_ack(self):
        sync_ip = self.e.split("state sync_ip {", 1)[1].split("state eth", 1)[0]
        self.assertIn("(4w4,4w5,8w6,16w52): sync_ip_frag", sync_ip)
        self.assertIn("default: reject", sync_ip)
        sync_tcp = self.e.split("state sync_tcp", 1)[1].split("state sync_ts12", 1)[0]
        self.assertIn("(4w8,8w16,4w0,16w0): sync_ts12", sync_tcp)
        self.assertNotIn("dl_len", sync_tcp)
        self.assertNotIn("synack_ts", sync_tcp)

    def test_egress_parser_selectors_use_extracted_packet_fields(self):
        parser = self.e.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
        selectors = re.findall(r"transition\s+select\((.*?)\)\s*\{", parser, re.S)
        self.assertTrue(selectors)
        for selector in selectors:
            self.assertNotRegex(selector, r"\bm\.", selector)

    def test_complete_parser_graph_does_not_merge_into_generic_parser(self):
        parser = self.e.split("parser r_EgParser", 1)[1].split("control r_Egress", 1)[0]
        states = {}
        for match in re.finditer(r"\bstate\s+(\w+)\s*\{", parser):
            start, depth = match.end(), 1
            end = start
            while depth:
                depth += (parser[end] == "{") - (parser[end] == "}")
                end += 1
            states[match[1]] = parser[start:end - 1]
        def reachable(root):
            pending, reached = [root], set()
            while pending:
                state = pending.pop()
                if state in reached:
                    continue
                reached.add(state)
                if state in ("accept", "reject"):
                    continue
                body = states[state]
                targets = re.findall(r"\btransition\s+(\w+)\s*;", body)
                targets += re.findall(r":\s*(\w+)\s*[;}]", body)
                self.assertTrue(targets, state)
                pending.extend(targets)
            return reached
        reached = reachable("split_complete")
        self.assertEqual(reached, {
            "split_complete", "sync_eth", "sync_ip", "sync_ip_frag",
            "sync_tcp", "sync_ts12", "accept", "reject",
        })
        # Byte accounting for this explicit graph, not a compiler-depth result.
        extracted = sorted(re.findall(
            r"pkt\.extract\(hdr\.(\w+)\)",
            " ".join(states[state] for state in reached if state in states),
        ))
        self.assertEqual(extracted, ["eth", "ip", "sync", "tcp", "tso"])
        self.assertEqual(8 + 16 + 14 + 20 + 12 + 20 + 12, 102)
        for root in ("split_first", "split_last"):
            self.assertEqual(reachable(root), {
                root, "split_eth", "split_ip", "split_ip_frag", "split_tcp",
                "split_ts12", "accept", "reject",
            })

    def test_actual_reverse_table_has_no_holes_and_preserves_first_piece_ack(self):
        table = self.e.split("table classify_split_rev", 1)[1].split("table classify_split_native_rev", 1)[0]
        entries = re.findall(
            r"\(32w(\d+),32w(0x[0-9a-f]+|\d+)(?:\s*&&&\s*32w(0x[0-9a-f]+|\d+))?\):\s*(\w+)\(\)", table
        )

        def decode(span, offset, wire_end):
            relative = (offset - wire_end) & MASK
            matches = []
            for shape, value, mask, action in entries:
                mask = int(mask, 0) if mask else MASK
                if int(shape) == span and relative & mask == int(value, 0) & mask:
                    matches.append(action)
            self.assertEqual(len(matches), 1, (span, offset, matches))
            action = matches[0]
            if action == "rev_translate":
                return span + offset - wire_end
            return 292 if action == "split_withhold_tail" else 0

        for span, wire_end in ((292, 316), (377, 409)):
            mapped = [decode(span, a, wire_end) for a in range(wire_end + 50)]
            self.assertEqual(mapped, sorted(mapped))
            self.assertEqual(mapped[316], 292)
            self.assertEqual(mapped[wire_end], span)

    def test_native_reverse_table_translates_each_byte_and_rejects_older_ack(self):
        table = self.e.split("table classify_split_native_rev", 1)[1].split("Hash<bit<16>>", 1)[0]
        entries = re.findall(
            r"\(32w(\d+),32w(0x[0-9a-f]+|\d+)(?:\s*&&&\s*32w(0x[0-9a-f]+|\d+))?\):\s*(\w+)\(\)", table
        )
        for span in (292, 377):
            for offset in range(-1, span + 50):
                relative = (offset - span) & MASK
                matches = [action for shape, value, mask, action in entries
                           if int(shape) == span
                           and relative & int(mask or str(MASK), 0) == int(value, 0)]
                self.assertEqual(matches, [] if offset < 0 else ["rev_translate"])
                if matches:
                    for native_start, wire_start in ((100, 100), (MASK - 100, 30), (100, MASK - 20)):
                        wire_end = (wire_start + span) & MASK
                        native_end = (native_start + span) & MASK
                        wire_ack = (wire_start + offset) & MASK
                        translated = (native_end + ((wire_ack - wire_end) & MASK)) & MASK
                        self.assertEqual(translated, (native_start + offset) & MASK)

    def test_profile_table_uses_actual_child_and_ipv4_length(self):
        table = self.e.split("table split_profile_t", 1)[1].split("/* ============", 1)[0]
        rows = re.findall(r"\(8w(\d+),16w(\d+)\): split_piece_profile\((\d+),(\d+),(\d+)\)", table)
        self.assertEqual({tuple(map(int, row)) for row in rows}, {
            (1, 344, 292, 292, 1), (1, 368, 292, 316, 9),
            (2, 137, 85, 85, 1), (2, 145, 85, 93, 9),
        })
        parser = self.e.split("state split_ts12", 1)[1].split("state ts12", 1)[0]
        for child, iplen, _, _, _ in map(lambda row: tuple(map(int, row)), rows):
            for flags in (16, 24):
                self.assertIn(f"16w{iplen},8w{child+127},8w{flags}", parser)

    def test_replay_table_uses_committed_mode_and_rejects_other_image(self):
        table = self.e.split("table classify_split_fwd", 1)[1].split("Register<bit<32>", 1)[0]
        rows = re.findall(r"\(([^()]*)\):\s*(split_commit|split_replay)\(([^()]*)\)", table)

        def number(value):
            return None if value.strip() == "_" else int(re.sub(r"^\d+w", "", value.strip()), 0)

        parsed = [(tuple(map(number, key.split(","))), action, number(arg) if arg else None)
                  for key, action, arg in rows]
        for padded, first, tail, flag in ((False, 292, 85, 0), (True, 316, 93, 8)):
            cases = (
                (1, 0, -292, 1 | flag, first, -first),
                (1, 0, -377, 2 | flag, first, -first-tail),
                (2, 292, -85, 2 | flag, tail, -tail),
                (1, 0, -377, 4 | flag, first, -first-tail),
                (2, 292, -85, 4 | flag, tail, -tail),
            )
            for child, p, q, context, length, expected in cases:
                values = (child, MASK, 0, p, q & MASK, context, length)
                matches = [(action, arg) for key, action, arg in parsed
                           if all(k is None or k == v for k, v in zip(key, values))]
                self.assertEqual(matches, [("split_replay", expected & MASK)])
                other_length = (292 if padded else 316) if child == 1 else (85 if padded else 93)
                other = values[:-1] + (other_length,)
                self.assertFalse(any(all(k is None or k == v for k, v in zip(key, other))
                                     for key, _, _ in parsed))
        self.assertNotIn("m.enable", table)

    def test_reverse_mode_and_context_lifecycle_use_committed_state(self):
        apply = self.e.split("settle_t.apply();", 1)[1]
        self.assertIn("m.split_context[3:3] == 0", apply)
        self.assertIn("classify_split_native_rev.apply()", apply)
        read = self.e.split("split_context_read =", 1)[1].split("};", 1)[0]
        self.assertIn("v.lo == m.split_tag || m.normalize == 1", read)
        self.assertNotIn("v.lo = 0", read)
        first = self.e.split("split_context_first =", 1)[1].split("};", 1)[0]
        self.assertIn("v.lo < m.split_tag", first)
        self.assertIn("(v.hi & r_SPLIT_CTX_PAD) | r_SPLIT_CTX_FAILED", first)
        tail = self.e.split("split_context_tail =", 1)[1].split("};", 1)[0]
        self.assertIn("v.hi == m.split_phase", tail)

    def test_tail_window_action_uses_one_arithmetic_operation_per_assignment(self):
        body = self.e.split("action split_withhold_tail()", 1)[1].split("@stage(8)", 1)[0]
        assignments = re.findall(r"(?:m|hdr)\.[\w.]+\s*=\s*([^;]+);", body)
        self.assertTrue(assignments)
        for expression in assignments:
            self.assertLessEqual(len(re.findall(r"[+-]", expression)), 1, expression)

    def test_tail_word_packing_targets_the_instantiated_control_only(self):
        annotations = self.e.split("/* ------------------------------------------------------------------ egress */", 1)[1].split("control r_Egress(", 1)[0]
        atomic = re.findall(r'@pa_atomic\("egress",\s*"([^"]+)"\)', self.e)
        self.assertEqual(atomic, ["m.tail_wnd"])
        self.assertIn('@pa_atomic("egress","m.tail_wnd")', annotations)
        self.assertNotIn('@pa_container_size("egress"', self.e)
        self.assertNotIn("@pa_no_split", self.e)
        self.assertIn("bit<32> tail_wnd;", self.e)

    def test_prepared_tail_window_base_preserves_modular_window_result(self):
        for window in (0, 1, 2, 93, 128, 1024, 65534, 65535):
            scaled = window << 7
            for relative_ack in range(-93, 0):
                old = (377 + scaled + relative_ack - 292) & MASK
                prepared_base = (85 + scaled) & MASK
                new = (prepared_base + relative_ack) & MASK
                self.assertEqual(new, old)
                # Same stage-9 input means the same zero/clamp/scale decision.
                edge = (relative_ack + scaled) & MASK
                def advertised(value):
                    if edge & 0x80000000:
                        return 0
                    return (value >> 7) & 0xFFFF if value & 0xFF800000 == 0 else 0xFFFF
                self.assertEqual(advertised(new), advertised(old))

    def test_context_table_qualifies_fresh_policy_before_replay(self):
        table = self.e.split("table split_context_t", 1)[1].split("const default_action", 1)[0]
        rows = re.findall(r"\(([^()]*)\):\s*(\w+)\(\)", table)

        def number(value):
            return None if value.strip() == "_" else int(re.sub(r"^\d+w", "", value.strip()), 0)

        parsed = [(tuple(map(number, key.split(","))), action) for key, action in rows]

        def classify(values):
            for key, action in parsed:
                if all(k is None or k == v for k, v in zip(key, values)):
                    return action
            return "NoAction"

        for phase, enabled in ((1, 0), (9, 1)):
            self.assertEqual(classify((0, 1, 1, 0, 2, phase, enabled)), "first_split_context")
            self.assertEqual(classify((0, 1, 1, 0, 2, phase, 1-enabled)), "invalid_split_policy")
            # A retired replay is read-only even at a coincident frontier and
            # even when the live enable flag differs from its old image.
            self.assertEqual(classify((0, 1, 1, 0, 3, phase, 1-enabled)), "read_split_context")
        self.assertEqual(classify((1, 0, 2, 0, 0, 0, 0)), "read_split_context")

    def test_n_counter_nonwrap_contract_is_visible_in_canonical_source(self):
        counter = self.canonical.split("Register<bit<32>,bit<1>>(1,0) counter;", 1)[1].split("Register<bit<32>,bit<1>>(1,0) owner;", 1)[0]
        self.assertIn("if(v<32w0x7ffffffe)", counter)
        self.assertIn("v=v+32w1;r=v", counter)
        self.assertNotIn("v=0", counter)


if __name__ == "__main__":
    unittest.main(verbosity=2)
