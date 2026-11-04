"""Source and byte contracts for one PHV lifetime-alias experiment.

These are software expectations, not SDK execution or full-N qualification.
"""
import hashlib
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_split_crc_shared as shared


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "p4/probes/split_crc_shared_lookahead.p4"
PROBE = ROOT / "p4/probes/split_crc_alias_lifetime.p4"
BASE_SHA = "c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043"
N_SHA = "ae9b8b534c117d05cb1252f0b1a184921187f3888cb59f4f85b997717b9a7d6a"
LATE_VALUES = (0x5A36C9E1, 0xA5C9361E, 0x17E84BD2, 0xE817B42D)
ALIAS = '@pa_alias("ingress", "hdr.split_crc_view0.w0", "m.split_probe_start")'


def normalized(source):
    """Use the frozen interpreter with the new view's explicit source rename."""
    return source.replace("split_crc_view0", "view0")


def expected_source(base):
    """Reviewable allowed delta from the actual compiled c901 tiny source."""
    source = base.replace(
        "/* SDK-legality probe only: non-consuming 18 B views before unchanged native extracts.\n"
        " * No N ownership, TCP mapping or relay operation is implemented here.\n"
        " * Output begins with a 2 B diagnostic raw checksum, then the optional 1 B input phase,\n"
        " * followed by the original 292 B DNP3 frame without byte changes. */",
        "/* Lifetime-alias experiment, derived from compiled c901 shared-CRC probe.\n"
        " * Output: raw checksum16 | late value32 | optional private phase8 | native292.\n"
        " * The one explicit alias is a hypothesis requiring SDK byte qualification.\n"
        " * No full N, TCP mapping, timing, state or hardware qualification. */")
    source = source.replace("view0", "split_crc_view0")
    source = source.replace("header diagnostic_h{bit<16> raw_sum;}",
                            "header diagnostic_h{bit<16> raw_sum;bit<32> late_start;}")
    source = source.replace("struct metadata_t{", "struct metadata_t{bit<32> split_probe_start;")
    source = source.replace("control probe_Ingress(", ALIAS + "\ncontrol probe_Ingress(")
    late = (
        " action late_probe(bit<32> value){m.split_probe_start=value;}\n"
        " table late_probe_stage{key={m.stage:exact;m.crc0:exact;m.crc1:exact;m.crc2:exact;m.crc3:exact;}\n"
        " actions={late_probe;NoAction;}size=4;const entries={"
        + "".join("(2w%d,16w0x993a,16w0x993a,16w0x993a,16w0x993a):late_probe(32w0x%08x);"
                  % (phase, value) for phase, value in enumerate(LATE_VALUES))
        + "}const default_action=NoAction();}\n")
    source = source.replace(" apply{crc0_stage.apply();", late + " apply{crc0_stage.apply();")
    source = source.replace("raw_guard.apply();if(prs.parser_err", "raw_guard.apply();late_probe_stage.apply();if(prs.parser_err")
    source = source.replace("hdr.diagnostic.raw_sum=m.raw_sum;",
                            "hdr.diagnostic.raw_sum=m.raw_sum;hdr.diagnostic.late_start=m.split_probe_start;")
    return source


def late_action(source, phase, crc_results):
    """Read the real constant table and independently constructed lookup key."""
    table = shared.checks.block(source, "table late_probe_stage{")
    entries = re.findall(
        r"\(2w(\d),16w0x993a,16w0x993a,16w0x993a,16w0x993a\):late_probe\(32w0x([0-9a-f]{8})\);", table)
    if len(entries) != 4:
        raise AssertionError("unexpected late table rows")
    if not all(crc_results):
        return "NoAction", None
    return "late_probe", dict((int(key), int(value, 16)) for key, value in entries)[phase]


def check_output(native, phase, private, frame, raw_sum=None):
    """Strict pure oracle for a future SDK adapter; raw checksum is relative only."""
    expected_input = (bytes([phase]) if private else b"") + native
    if len(frame) != 6 + len(expected_input) or frame[6:] != expected_input:
        raise AssertionError("phase/native bytes, output length, or un-emitted views differ")
    if int.from_bytes(frame[2:6], "big") != LATE_VALUES[phase]:
        raise AssertionError("late alias value differs")
    if raw_sum is not None and frame[:2] != raw_sum:
        raise AssertionError("raw checksum differs across visits")
    return frame[:2]


class AliasLifetimeContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = PROBE.read_text() if PROBE.exists() else ""
        cls.base = BASE.read_text()

    def test_frozen_reference_and_n_are_unchanged(self):
        self.assertEqual(hashlib.sha256(BASE.read_bytes()).hexdigest(), BASE_SHA)
        self.assertEqual(hashlib.sha256((ROOT / "p4/response_only_split_n_native_first.p4").read_bytes()).hexdigest(), N_SHA)

    def test_only_one_same_width_packet_to_metadata_alias_is_added(self):
        self.assertEqual(self.source, expected_source(self.base))
        self.assertEqual(self.source.count("@pa_alias("), 1)
        self.assertIn(ALIAS, self.source)
        header = shared.checks.block(self.source, "header block_h{")
        metadata = shared.checks.block(self.source, "struct metadata_t{")
        self.assertIn("bit<32> w0;", header)
        self.assertIn("bit<32> split_probe_start;", metadata)
        self.assertNotIn("pa_container_type", self.source)
        self.assertNotIn("mocha", self.source)
        guidance = (ROOT / "evidence/compiler_pragmas_01.txt").read_text(encoding="utf-8")
        section = guidance[guidance.index("pa_alias: Specifies"):guidance.index("pa_container_size:")]
        self.assertIn("maximum of one packet field/intrinsic metadata", section)
        self.assertIn("same width", section)
        self.assertIn("without additional correctness checks", section)

    def test_parser_hash_guard_and_native_deparser_remain_exact(self):
        source = normalized(self.source)
        for needle in ("parser probe_IgParser(", "control probe_IgDeparser("):
            self.assertEqual(shared.checks.block(source, needle), shared.checks.block(self.base, needle))
        for column in range(4):
            needle = "table crc%d_stage{" % column
            self.assertEqual(shared.checks.block(source, needle), shared.checks.block(self.base, needle))
        for needle in ("table raw_guard{", "action crc2_tail()", "action crc3_pad()"):
            self.assertEqual(shared.checks.block(source, needle), shared.checks.block(self.base, needle))
        # No extra raw field becomes MAU-read merely to generate the late value.
        before = shared.checks.block(self.base, "control probe_Ingress(")
        after = shared.checks.block(source, "control probe_Ingress(")
        fields = r"hdr\.(?:raw\[\d+\]|tail|first|dl)\.[\w\[\]:]+"
        self.assertEqual(re.findall(fields, after), re.findall(fields, before))

    def test_crc_result_dependency_precedes_late_overwrite_and_output(self):
        source = self.source
        parser = shared.checks.block(source, "parser probe_IgParser(")
        self.assertNotIn("m.split_probe_start", parser)
        self.assertEqual(source.count("m.split_probe_start="), 1)
        self.assertIn("m.split_probe_start=value;", shared.checks.block(source, "action late_probe("))
        late = shared.checks.block(source, "table late_probe_stage{")
        self.assertEqual(re.findall(r"(m\.\w+):exact;", late),
                         ["m.stage", "m.crc0", "m.crc1", "m.crc2", "m.crc3"])
        apply = shared.checks.block(shared.checks.block(source, "control probe_Ingress("), "apply{")
        sequence = ["crc%d_stage.apply()" % i for i in range(4)]
        sequence += ["raw_guard.apply()", "late_probe_stage.apply()", "hdr.diagnostic.late_start=m.split_probe_start"]
        positions = [apply.index(item) for item in sequence]
        self.assertEqual(positions, sorted(positions))
        # The alias word has one early hash read and no late/deparser read.
        self.assertEqual(source.count("hdr.split_crc_view0.w0"), 2)  # pragma plus hash
        self.assertNotIn("split_crc_view0", shared.checks.block(source, "control probe_IgDeparser("))
        diagnostic = shared.checks.block(source, "header diagnostic_h{")
        self.assertEqual(re.findall(r"bit<(\d+)> (\w+);", diagnostic), [("16", "raw_sum"), ("32", "late_start")])

    def test_all_fixture_phases_preserve_bytes_and_use_distinct_late_values(self):
        source = normalized(self.source)
        for policy in (0, 1):
            for row in shared.fixtures.load_vectors(policy)["samples"]:
                native = bytes.fromhex(row["native_pieces"][0])
                for phase in range(4):
                    cursor, headers, extracts, subtractions, complete = shared.parse_native(source, native, phase)
                    self.assertTrue(complete)
                    self.assertEqual(cursor, 292)
                    self.assertEqual(subtractions, extracts)
                    self.assertEqual(b"".join(headers[name] for name in extracts), native)
                    crcs = shared.active_crc_results(source, headers, phase)
                    self.assertEqual(crcs, [True] * 4)
                    self.assertEqual(shared.raw_guard_result(source, headers, phase), ("NoAction", ()))
                    self.assertEqual(late_action(self.source, phase, crcs), ("late_probe", LATE_VALUES[phase]))
                    self.assertNotEqual(LATE_VALUES[phase], int.from_bytes(headers["view0"][:4], "big"))
                    for private in ((False, True) if phase == 0 else (True,)):
                        expected_input = (bytes([phase]) if private else b"") + native
                        frame = b"\x12\x34" + LATE_VALUES[phase].to_bytes(4, "big") + expected_input
                        self.assertEqual(check_output(native, phase, private, frame), b"\x12\x34")

    def test_each_raw_block_crc_and_tail_crc_still_gate_the_active_phase(self):
        source = normalized(self.source)
        for policy in (0, 1):
            for row in shared.fixtures.load_vectors(policy)["samples"]:
                native = bytes.fromhex(row["native_pieces"][0])
                for index in range(14):
                    for offset in (0, 16):
                        corrupt = bytearray(native)
                        corrupt[28 + index * 18 + offset] ^= 1
                        for phase in range(4):
                            _, headers, _, _, complete = shared.parse_native(source, bytes(corrupt), phase)
                            self.assertTrue(complete)
                            crcs = shared.active_crc_results(source, headers, phase)
                            expected = "NoAction" if phase == index // 4 else "late_probe"
                            self.assertEqual(late_action(self.source, phase, crcs)[0], expected)
                for offset in (280, 290):
                    corrupt = bytearray(native)
                    corrupt[offset] ^= 1
                    _, headers, _, _, _ = shared.parse_native(source, bytes(corrupt), 3)
                    crcs = shared.active_crc_results(source, headers, 3)
                    self.assertEqual(crcs, [True, True, False, True])
                    self.assertEqual(late_action(self.source, 3, crcs), ("NoAction", None))

    def test_truncation_and_invalid_phase_rejection_expectations_are_retained(self):
        source = normalized(self.source)
        native = bytes.fromhex(shared.fixtures.load_vectors(0)["samples"][0]["native_pieces"][0])
        for length in range(292):
            for phase in range(4):
                _, _, extracts, subtractions, complete = shared.parse_native(source, native[:length], phase)
                self.assertFalse(complete)
                self.assertEqual(extracts, subtractions)
        dispatch = shared.checks.block(source, "state private_phase{")
        self.assertIn("default:reject", dispatch)
        self.assertIn("if(prs.parser_err!=16w0){md.drop_ctl=3w1;}", source)

    def test_byte_oracle_rejects_late_value_payload_length_and_checksum_mutations(self):
        native = bytes.fromhex(shared.fixtures.load_vectors(0)["samples"][0]["native_pieces"][0])
        phase = 2
        frame = b"\x12\x34" + LATE_VALUES[phase].to_bytes(4, "big") + bytes([phase]) + native
        self.assertEqual(check_output(native, phase, True, frame, b"\x12\x34"), b"\x12\x34")
        for index in (2, 5, 6, 7, len(frame) - 1):
            corrupt = bytearray(frame)
            corrupt[index] ^= 1
            with self.assertRaises(AssertionError):
                check_output(native, phase, True, bytes(corrupt), b"\x12\x34")
        for malformed in (frame[:-1], frame + b"\0", b"\x12\x35" + frame[2:]):
            with self.assertRaises(AssertionError):
                check_output(native, phase, True, malformed, b"\x12\x34")


if __name__ == "__main__":
    unittest.main()
