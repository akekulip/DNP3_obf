"""Interpret the N source ABI and byte fixtures; not SDK/model execution."""
import hashlib
from pathlib import Path
import re
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lin import test_split_n_functional as checks

ROOT = Path(__file__).resolve().parents[1]
N_PATH = ROOT / "p4/response_only_split_n_native_first.p4"
N14 = ROOT / "results/builds/lin_n_functional_14/source/response_only_split_n_native_first.p4"
OVERLAYS = ('@pa_mutually_exclusive("ingress", "hdr.split_first_blocks[11]", "hdr.split_u0")\n'
            '@pa_mutually_exclusive("ingress", "hdr.split_first_blocks[12]", "hdr.split_u1")\n'
            '@pa_mutually_exclusive("ingress", "hdr.split_first_blocks[13]", "hdr.split_b2_compact")\n')


def merged(base, additions):
    result = base.copy()
    result.update(additions)
    return result


def baseline_source():
    source = N14.read_text()
    marker = '@pa_mutually_exclusive("ingress", "hdr.rd_req", "hdr.rd_req_full")'
    return source.replace(marker, OVERLAYS + marker, 1)


def retained_mode_source(source):
    """The complete allowed delta from immutable N15; no global numeric edits."""
    def edit(marker, transform):
        nonlocal source
        before = checks.block(source, marker)
        after = transform(before)
        if before == after:
            raise AssertionError("missing intended ABI delta: " + marker)
        source = source.replace(before, after, 1)

    def clone_rows(body, old, new, count, size=None, complete=False):
        rows = list(re.finditer(r"\([^(){};]*\):\w+\([^;]*\);", body))
        # Match full literals, including the first/last tuple positions.
        selected = [row for row in rows if old in row[0].split("):", 1)[0].strip("()").split(",")]
        if len(selected) != count:
            raise AssertionError((old, len(selected), count))
        for row in reversed(selected):
            clone = row[0].replace(old, new)
            if complete:
                clone = clone.replace(":first_split(8w37)", ":first_split(8w41)")
            body = body[:row.end()] + clone + body[row.end():]
        if size:
            body = body.replace("size=" + str(size[0]) + ";", "size=" + str(size[1]) + ";", 1)
        return body

    edit("state split_normalized_input{", lambda b: b.replace("8w131:eth;", "8w131:eth;8w135:eth;"))
    edit("state envelope_event{", lambda b: b.replace("16w0x0128:read_t0;", "16w0x0128:read_t0;16w0x0129:read_t0;")
         .replace("16w0x0228:read_t0;", "16w0x0228:read_t0;16w0x0229:read_t0;"))
    for table, count, size in (("normalization_scope", 1, (3, 4)), ("retired_proof_scope", 1, (2, 3)),
                               ("split_probe_t", 1, (4, 5)), ("first_event", 9, None)):
        edit("table " + table + "{", lambda b, c=count, s=size, t=table:
             clone_rows(b, "8w131", "8w135", c, s, complete=t == "first_event"))
    for table, count, size in (("network", 2, (50, 51)), ("guard", 1, (63, 64))):
        edit("table " + table + "{", lambda b, c=count, s=size: clone_rows(b, "8w37", "8w41", c, s))

    def continuations(body):
        for phase, stage, action in ((1, "_", "next_stage"), (2, "2w2", "split_sync_before_retire")):
            row = f"(32w{phase},32w0,8w37,{stage},_,32w0,_,_,_,_,_):{action}();"
            if body.count(row) != 1:
                raise AssertionError(row)
            body = body.replace(row, row + row.replace("8w37", "8w41"), 1)
        return body

    edit("table continuation_t{", continuations)
    edit("action split_sync_before_retire()", lambda b: b.replace("hdr.event.code=8w37;", ""))
    return source


def before_retained_mode(source):
    """Project only a separately exact-tested ABI delta for older isolation checks."""
    baseline = baseline_source()
    if source == baseline:
        return baseline
    # Lazy import avoids a cycle in the independent, exact shared-CRC oracle.
    from lin.test_split_n_shared_crc import before_shared_crc
    if before_shared_crc(source) != retained_mode_source(baseline):
        raise AssertionError("N changed outside the exact retained-mode/shared-CRC deltas")
    return baseline


class RetainedModeContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = N_PATH.read_text()

    def lookup(self, table, values):
        with patch.object(checks, "SOURCE", self.source):
            return checks.lookup(table, values)

    @staticmethod
    def complete(proof):
        return {"m.kind": 3, "m.observed": (19 << 16) | 73, "m.direction": 1,
                "m.split_tag": 0x12345678, "m.split_epoch_ok": 1, "m.split_protocol_ok": 1,
                "m.split_ack_proof": proof, "m.split_ack_span": 377}

    def test_exact_allowed_delta_preserves_all_other_source(self):
        from lin.test_split_n_shared_crc import before_shared_crc
        self.assertEqual(hashlib.sha256(baseline_source().encode()).hexdigest(),
                         "e0be1e9c1abfa7452e59e5ec86a56890e950d3181eae439c4c6ee38b215b280a")
        self.assertEqual(before_shared_crc(self.source), retained_mode_source(baseline_source()))
        for table in ("normalization_scope", "retired_proof_scope", "split_probe_t", "network", "guard", "first_event", "continuation_t"):
            body = checks.block(self.source, "table " + table + "{")
            size = int(re.search(r"size=(\d+);", body)[1])
            self.assertLessEqual(len(checks.entries(self.source, table)), size, table)

    def test_proof_mode_survives_both_policy_flip_directions(self):
        for proof, expected in ((131, 37), (135, 41)):
            for configured_padding in (0, 1):
                values = merged(self.complete(proof), {"m.enabled": configured_padding, "m.profile": configured_padding})
                self.assertEqual(self.lookup("first_event", values), ("first_split", (expected,)))
                self.assertEqual(self.lookup("split_probe_t", {"m.packet_kind": 3, "m.split_ack_proof": proof}),
                                 ("split_ack_probe", ()))

    def test_complete_proofs_require_scoped_ack_current_tag_epoch_and_protocol(self):
        for proof in (131, 135):
            scope = {"m.lap": 1, "hdr.event.phase": 0xe1, "hdr.event.reserved": 0x4c53,
                     "hdr.event.code": proof, "m.packet_kind": 3}
            self.assertEqual(self.lookup("normalization_scope", scope), ("scope_split_ack", ()))
            for key, wrong in (("m.lap", 0), ("hdr.event.phase", 0xe6), ("hdr.event.reserved", 0), ("m.packet_kind", 11)):
                self.assertNotEqual(self.lookup("normalization_scope", merged(scope, {key: wrong})), ("scope_split_ack", ()))
            for key in ("m.split_tag", "m.split_epoch_ok", "m.split_protocol_ok"):
                self.assertEqual(self.lookup("first_event", merged(self.complete(proof), {key: 0})), ("first_split_reject", ()))
            self.assertNotIn(self.lookup("first_event", merged(self.complete(proof), {"m.direction": 2})),
                             (("first_split", (37,)), ("first_split", (41,))))

    def test_incomplete_and_quarantined_ownership_cannot_complete(self):
        for proof in (131, 135):
            for owner, span in ((17, 377), (18, 377), (19, 376), (19, 378), (6, 377)):
                values = merged(self.complete(proof), {"m.observed": (owner << 16) | 73, "m.split_ack_span": span})
                self.assertEqual(self.lookup("first_event", values), ("first_split", (39,)))
            self.assertEqual(self.lookup("retired_proof_scope", {"m.stage": 0, "m.packet_kind": 3,
                             "m.observed": (5 << 16) | 73, "m.split_ack_proof": proof}), ("scope_ordinary_ack", ()))
        probe = checks.block(self.source, "action split_ack_probe()")
        self.assertIn("m.split_ack_span=hdr.tcp.ack-m.split_proof_start", probe)
        for start in (0, 0xffffff00, 0xfffffff0):
            self.assertEqual((((start + 377) & 0xffffffff) - start) & 0xffffffff, 377)

    def test_existing_work_path_preserves_mode_and_full_28_byte_envelope(self):
        sync = checks.block(self.source, "action split_sync_before_retire()")
        self.assertNotRegex(sync, r"hdr\.(?:event\.code|t0|origin|envelope|work_generation|expected_cell)\s*=")
        self.assertNotIn("hdr.event.code=", sync)
        self.assertIn("hdr.event.phase=8w0xe8", sync)
        self.assertIn("hdr.event.reserved=16w0x4c53", sync)
        self.assertIn("tm.ucast_egress_port=n_N_ACK_RETURN", sync)
        parser = checks.block(self.source, "state envelope_event{")
        for kind in (37, 41):
            for phase in (1, 2):
                self.assertIn(f"16w0x{phase:02x}{kind:02x}:read_t0;", parser)
                values = {"m.work_phase": phase, "m.epoch_diff": 0, "m.kind": kind,
                          "m.stage": phase, "m.owner_diff": 0}
                self.assertEqual(self.lookup("continuation_t", values),
                                 ("next_stage" if phase == 1 else "split_sync_before_retire", ()))
            fields = (0x11223344, 0x55667788, (19 << 16) | 73, 0xe8, kind, 0x4c53,
                      0x12345678, 0xfedcba98, 0x11223344)
            envelope = struct.pack("!IIIBBHIII", *fields)
            self.assertEqual(len(envelope), 28)
            returned = envelope[:12] + bytes([3, 37, 0, 0]) + envelope[16:]
            self.assertEqual(returned[:12] + returned[16:], envelope[:12] + envelope[16:])
            self.assertEqual(returned[12:16], bytes([3, 37, 0, 0]))
        # E returns37 for both; phase3/code41 must not be admitted as a success.
        self.assertNotIn("16w0x0329:read_t0", parser)
        self.assertEqual(checks.block(self.source, "state split_sync_return_code{"),
                         checks.block(baseline_source(), "state split_sync_return_code{"))

    def test_no_e_success_return_cannot_publish_owner_free_or_bypass(self):
        base = {"m.split_sync_return": 1, "m.stage": 3, "m.kind": 37, "m.work_phase": 3,
                "m.epoch_diff": 0, "hdr.expected_cell.expected_cell[31:16]": 19,
                "hdr.t0.t0q": 0x12345678, "m.split_sync_epoch_diff": 0}
        self.assertEqual(self.lookup("split_retire_command", base), ("split_retire", ()))
        for key, wrong in (("m.split_sync_return", 0), ("m.kind", 41), ("m.work_phase", 0),
                           ("m.epoch_diff", 1), ("hdr.expected_cell.expected_cell[31:16]", 5),
                           ("hdr.t0.t0q", 0), ("m.split_sync_epoch_diff", 1)):
            self.assertEqual(self.lookup("split_retire_command", merged(base, {key: wrong})), ("NoAction", ()))
        for marker in ("table split_retire_command{", "action split_retire()", ">>(owner) compare_owner=",
                       "action terminal_ack()", "action split_sync_deltas()"):
            self.assertEqual(checks.block(self.source, marker), checks.block(baseline_source(), marker))
        # A missing return leaves no N execution that could retire owner19. This
        # says nothing about E mutations before a late wrong-mode failure.

    def test_older_24_unchanged_plus_three_explicit_shared_crc_adaptations(self):
        from lin.test_split_n_shared_crc import SharedNCRCContracts
        adapted = {"test_final_carrier_uses_exact_x_contract_and_nonzero_epoch_generation",
                   "test_compact_preparation_is_early_and_cannot_enable_emission",
                   "test_tail_checksum_aliases_are_valid_only_for_the_qualified_tail",
                   "test_generated_checksum_headers_have_no_impossible_parsed_valid_dependency",
                   "test_control_selected_validity_preserves_native_and_compact_packet_bytes",
                   "test_completion_replaces_phase_two_hop_and_keeps_owner_until_return",
                   "test_crc_groups_cover_each_remaining_first_piece_block_in_existing_four_visits",
                   "test_private_envelope_preserves_full_native_bytes_with_direct_checksums",
                   "test_full_first_parser_checks_every_original_byte_and_keeps_counter_continuation"}
        names = unittest.defaultTestLoader.getTestCaseNames(checks.SplitNFunctionalContracts)
        self.assertEqual(len(names), 33)
        suite = unittest.TestSuite(checks.SplitNFunctionalContracts(name) for name in names if name not in adapted)
        for name in ("test_crc_groups_cover_every_original_block_and_tail",
                     "test_private_phase_dispatch_has_no_merged_constant_selector",
                     "test_all_fixtures_keep_native_bytes_cursor_and_crc_groups"):
            suite.addTest(SharedNCRCContracts(name))
        result = unittest.TestResult()
        with patch.object(checks, "SOURCE", self.source):
            suite.run(result)
        problems = [(case.id(), details.splitlines()[-1]) for case, details in result.failures + result.errors]
        self.assertEqual(result.testsRun, 27)
        self.assertEqual(problems, [])
        # Five compact-first methods are superseded by the16 hybrid source/byte
        # checks; the old fixed37 assertion is covered by the37/41 ABI cases.
        # The three parser/CRC methods are replaced explicitly: private dispatch,
        # full native bytes including the counter continuation, and every CRC
        # group/guard across four visits. The other24 methods execute unchanged;
        # this is not reported as33pass.


if __name__ == "__main__":
    unittest.main()
