"""Source checks and an explicit executable counterexample to the E packing probe.

This is a small Python model of the proposed account contract, not P4-model evidence.
The invariant test intentionally remains failing while the full-width legacy collision
is unresolved. Do not suppress that failure to report the checkpoint as qualified.
"""

from pathlib import Path
import re
import unittest


MASK = 0xFFFFFFFF
FIRST = 0x51A00000
BOTH = 0x52A00000
ROOT = Path(__file__).resolve().parents[1]


def account_first(wire_end, state):
    if state == 0:
        return (wire_end + 316) & MASK, FIRST + 316, True
    return wire_end, state, False


def account_tail(wire_end, state):
    if FIRST <= state <= FIRST + 316:
        return (wire_end + 93) & MASK, state + 0x0100005D, True
    return wire_end, state, False


def qualified_ack(wire_end, state, ack, proof):
    delta = (wire_end - ack) & MASK
    if not proof:
        return delta, True  # canonical full-width legacy update
    if FIRST <= state <= FIRST + 316 and delta <= 316:
        return FIRST + delta, True
    if BOTH <= state <= BOTH + 409 and delta <= 409:
        return (0 if delta == 0 else BOTH + delta), True
    return state, state == 0 and delta == 0


def inverse_child_cut(offset, both):
    """Conservative whole-native-child inverse used by this checkpoint."""
    wire_end, native_end = (409, 377) if both else (316, 292)
    if offset >= wire_end:
        return native_end + offset - wire_end
    if both and offset >= 316:
        return 292
    return 0


class SourceChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "p4/response_only_split_e.p4").read_text()
        cls.canonical = (ROOT / "p4/response_only.p4").read_text()

    def test_only_e_partition_changed(self):
        before = "typedef bit<4> r_slot_t;"
        after = "/* Generated isolated T reconnect candidate. */"
        self.assertEqual(self.source.split(before)[0], self.canonical.split(before)[0])
        self.assertEqual(self.source.split(after)[1], self.canonical.split(after)[1])

    def test_private_parser_and_ack_contract_are_explicit(self):
        for token in (
            "r_SPLIT_MAGIC = 16w0x4c53",
            "(8w0xe3, 8w128): split_first",
            "(8w0xe3, 8w129): split_last",
            "(8w0xe4, 8w132): split_ack",
            "hdr.prov.stage = 130",
            "hdr.prov.stage = 131",
            "hdr.prov.aux = m.p",
        ):
            self.assertIn(token, self.source)

    def test_no_new_register_or_pre_t_aggregate_reservation(self):
        # Same banks, additional actions. This does not prove compiler placement.
        register = r"Register<[^;]+;"
        self.assertEqual(re.findall(register, self.source), re.findall(register, self.canonical))
        action = self.source.split("acct_split_first =", 1)[1].split("action do_acct_arm", 1)[0]
        self.assertIn("v.lo = v.lo + 316", action)
        self.assertIn("v.lo = v.lo + 93", action)
        self.assertNotIn("v.lo = v.lo + 409", action)

    def test_replay_has_both_children_after_tail(self):
        self.assertIn("split_replay(32w0xfffffe67)", self.source)  # -409
        self.assertIn("split_replay(32w0xffffffa3)", self.source)  # -93
        self.assertIn("m.q - 85", self.source)


class ContractChecks(unittest.TestCase):
    def test_first_and_tail_account_at_their_release(self):
        w, state, grant = account_first(MASK - 150, 0)
        self.assertTrue(grant)
        self.assertEqual(state, FIRST + 316)
        self.assertEqual(w, 165)
        w, state, grant = account_tail(w, state)
        self.assertTrue(grant)
        self.assertEqual(w, 258)
        self.assertEqual(state, BOTH + 409)
        self.assertFalse(account_tail(w, state)[2])

    def test_first_ack_keeps_tail_ownership(self):
        w, state, _ = account_first(1000, 0)
        state, accepted = qualified_ack(w, state, w, proof=True)
        self.assertTrue(accepted)
        self.assertEqual(state, FIRST)
        w, state, grant = account_tail(w, state)
        self.assertTrue(grant)
        self.assertEqual(state, BOTH + 93)
        state, accepted = qualified_ack(w, state, w, proof=True)
        self.assertTrue(accepted)
        self.assertEqual(state, 0)

    def test_invalid_ack_does_not_mutate_split_account(self):
        w, state, _ = account_first(0, 0)
        self.assertEqual(qualified_ack(w, state, w + 1, proof=True), (state, False))
        self.assertEqual(qualified_ack(w, state, (w - 317) & MASK, proof=True), (state, False))

    def test_unmarked_legacy_ack_retains_all_32_bits(self):
        self.assertEqual(qualified_ack(0, FIRST + 100, 1, proof=False), (MASK, True))
        for value in (0, FIRST + 100, BOTH + 100, MASK, 0x80000000):
            self.assertEqual(account_first(1000, value)[2], value == 0)

    def test_ack_mapping_is_monotone_and_has_first_piece_cut(self):
        mapped = [inverse_child_cut(a, both=True) for a in range(600)]
        self.assertEqual(mapped, sorted(mapped))
        self.assertEqual(mapped[315], 0)
        self.assertEqual(mapped[316], 292)
        self.assertEqual(mapped[408], 292)
        self.assertEqual(mapped[409], 377)
        self.assertEqual(inverse_child_cut(316, both=False), 292)

    def test_NO_tail_grant_after_first_nongrant_with_full_width_legacy_account(self):
        # Counterexample: N's stable response marker proves ownership, not E commit.
        # The phase value can already be a full-width canonical outstanding account.
        w, legacy_state, first_grant = account_first(1000, FIRST + 100)
        self.assertFalse(first_grant)
        self.assertEqual(w, 1000)
        _, _, tail_grant = account_tail(w, legacy_state)
        self.assertFalse(tail_grant, "FAILED GATE: legacy account aliases committed-first phase")


if __name__ == "__main__":
    unittest.main(verbosity=2)
