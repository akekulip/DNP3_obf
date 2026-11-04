"""Contract-level counterexamples and source isolation checks for the context probe.

These tests do not execute P4. The stale completion case remains a real failure.
"""

from dataclasses import dataclass
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
MASK = 0xFFFFFFFF
IDLE, FIRST, BOTH, FAILED, RETIRED = 0, 1, 2, 3, 4


@dataclass
class Probe:
    legacy_wire: int = 1000
    legacy_u: int = 0
    tag: int = 0
    phase: int = IDLE
    wire_released: int = 0

    def first(self, tag):
        if self.phase not in (IDLE, RETIRED):
            return False
        self.tag, self.phase = tag, FAILED
        if self.legacy_u == 0:
            self.phase = FIRST
            self.wire_released = (self.legacy_wire + 316) & MASK
            return True
        return False

    def tail(self, tag):
        if self.tag == tag and self.phase == FIRST:
            self.phase = BOTH
            self.wire_released = (self.wire_released + 93) & MASK
            return True
        return False

    def partial(self, tag):
        return self.tag == tag and self.phase in (FIRST, BOTH)

    def complete(self, tag, wire_ack):
        # Actual proposed bank order: legacy synchronization precedes context guard.
        self.legacy_wire, self.legacy_u = wire_ack, 0
        if self.tag == tag and self.phase == BOTH:
            self.phase = RETIRED
            return True
        return False

    def reconnect(self, wire_start):
        self.legacy_wire, self.legacy_u = wire_start, 0
        self.tag, self.phase, self.wire_released = 0, IDLE, 0


class ContextContract(unittest.TestCase):
    def test_tag_collision_no_longer_grants_tail(self):
        for outstanding in (0x51A00064, 0x52A00064, MASK, 0x80000000, 1):
            p = Probe(legacy_u=outstanding)
            self.assertFalse(p.first(101))
            self.assertEqual(p.legacy_u, outstanding)
            self.assertEqual(p.phase, FAILED)
            self.assertFalse(p.tail(101))

    def test_actual_release_accounting_and_complete_sync(self):
        p = Probe()
        self.assertTrue(p.first(101))
        self.assertEqual((p.legacy_wire, p.legacy_u), (1000, 0))
        self.assertEqual(p.wire_released, 1316)
        self.assertTrue(p.partial(101))
        self.assertTrue(p.tail(101))
        self.assertEqual((p.legacy_wire, p.legacy_u), (1000, 0))
        self.assertEqual(p.wire_released, 1409)
        self.assertFalse(p.tail(101))
        self.assertTrue(p.complete(101, 1409))
        self.assertEqual((p.legacy_wire, p.legacy_u, p.phase), (1409, 0, RETIRED))

    def test_cross_tag_tail_and_partial_are_rejected(self):
        p = Probe()
        self.assertTrue(p.first(101))
        self.assertFalse(p.tail(102))
        self.assertFalse(p.partial(102))
        self.assertEqual(p.phase, FIRST)

    def test_failure_requires_genuine_reconnect(self):
        p = Probe(legacy_u=33)
        self.assertFalse(p.first(101))
        self.assertFalse(p.first(102))
        self.assertFalse(p.tail(101))
        p.reconnect(MASK - 100)
        self.assertTrue(p.first(102))
        self.assertEqual(p.wire_released, 215)
        self.assertTrue(p.tail(102))
        self.assertEqual(p.wire_released, 308)

    def test_NO_account_mutation_from_stale_completion_after_new_transaction(self):
        p = Probe()
        self.assertTrue(p.first(101))
        self.assertTrue(p.tail(101))
        self.assertTrue(p.complete(101, 1409))
        self.assertTrue(p.first(102))
        self.assertTrue(p.tail(102))
        self.assertTrue(p.complete(102, 1818))
        # A delayed copy of the prior complete work must not roll back the frontier.
        before = (p.legacy_wire, p.legacy_u, p.tag, p.phase)
        self.assertFalse(p.complete(101, 1409))
        self.assertEqual(
            (p.legacy_wire, p.legacy_u, p.tag, p.phase), before,
            "FAILED GATE: acct synchronized before current context rejects stale completion",
        )


class ContextSource(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = (ROOT / "p4/response_only_split_e_context.p4").read_text()
        cls.c = (ROOT / "p4/response_only.p4").read_text()

    def test_only_e_changed(self):
        self.assertEqual(self.s.split("typedef bit<4> r_slot_t;")[0], self.c.split("typedef bit<4> r_slot_t;")[0])
        marker = "/* Generated isolated T reconnect candidate. */"
        self.assertEqual(self.s.split(marker)[1], self.c.split(marker)[1])

    def test_separate_context_and_full_width_legacy_account(self):
        self.assertIn("Register<r_pair32, r_slot_t>(16, {0, 0}) split_ctx", self.s)
        self.assertNotIn("0x51a00000", self.s)
        self.assertNotIn("0x52a00000", self.s)
        self.assertIn("rv = v.hi;", self.s)
        self.assertIn("v.lo = m.ina; v.hi = 0;", self.s)

    def test_split_release_has_no_legacy_account_addition(self):
        chunk = self.s.split("acct_split_read =", 1)[1].split("action do_acct_arm", 1)[0]
        self.assertNotIn("v.lo = v.lo +", chunk)
        self.assertIn("v.lo = hdr.prov.aux", chunk)

    def test_order_dependency_is_present_and_visible(self):
        self.assertLess(self.s.index("split_acct_t.apply();"), self.s.index("split_context_t.apply();"))
        self.assertIn("(8w0xe4, 8w133): split_complete", self.s)
        self.assertIn("hdr.prov.stage = 131", self.s)
        self.assertIn("split_replay(32w0xfffffe67)", self.s)
        self.assertIn("split_replay(32w0xffffffa3)", self.s)


if __name__ == "__main__":
    unittest.main(verbosity=2)
