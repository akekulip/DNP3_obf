"""Tiny shared-view legality probe contracts, not target execution evidence."""
import hashlib
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lin import model_read_padding as fixtures
from lin import test_split_n_functional as checks
from lin import test_split_x as x_checks

ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "p4/probes/split_crc_shared_lookahead.p4"


def parse_native(source, native, phase):
    """Interpret only fixed extract/lookahead/subtract states in the probe."""
    cursor, headers, extracts, subtractions = 0, {}, [], []
    state = "p%d_dl" % phase
    while state != "finish":
        body = checks.block(source, "state " + state + "{")
        look = re.search(r"hdr\.(view[0-3])=pkt.lookahead<block_h>\(\);", body)
        if look:
            if cursor + 18 > len(native):
                return cursor, headers, extracts, subtractions, False
            headers[look[1]] = native[cursor:cursor + 18]
        extract = re.search(r"pkt.extract\(hdr\.(\w+(?:\[\d+\])?)\);", body)
        if extract:
            name = extract[1]
            size = 10 if name == "dl" else 12 if name == "tail" else 18
            if cursor + size > len(native):
                return cursor, headers, extracts, subtractions, False
            headers[name] = native[cursor:cursor + size]
            extracts.append(name)
            cursor += size
            subtract = re.search(r"tc.subtract\(hdr\.(\w+(?:\[\d+\])?)\);", body)
            if subtract:
                subtractions.append(subtract[1])
        state = re.search(r"transition (\w+);", body)[1]
    return cursor, headers, extracts, subtractions, True


def active_crc_results(source, headers, phase):
    passed = []
    for column in range(4):
        table = checks.block(source, "table crc%d_stage{" % column)
        action = re.search(r"2w%d:(\w+)\(\);" % phase, table)[1]
        body = checks.block(source, "action " + action + "()")
        if "=16w0x993a" in body:
            passed.append(True)
            continue
        operands = re.findall(r"hdr\.(view[0-3]|tail)\.(\w+)", body)
        if operands:
            names = {name for name, _ in operands}
            if len(names) != 1:
                raise AssertionError("unexpected CRC field construction")
            name = names.pop()
            fields = ("data", "crc") if name == "tail" else ("w0", "w1", "w2", "w3", "crc")
            if operands != [(name, field) for field in fields]:
                raise AssertionError("CRC tuple differs from its original byte order")
            data = headers[name]
            passed.append(x_checks.crc_bytes(data[:-2]) == data[-2:])
    if len(passed) != 4:
        raise AssertionError((phase, passed))
    return passed


def raw_guard_result(source, headers, phase):
    passed = active_crc_results(source, headers, phase)
    block = headers["raw[0]"]
    tail = headers["tail"]
    values = {"m.crc%d" % i: 0x993a if valid else 0 for i, valid in enumerate(passed)}
    values.update({"hdr.raw[0].w2[15:0]": int.from_bytes(block[10:12], "big"),
                   "hdr.raw[0].w3[31:8]": int.from_bytes(block[12:15], "big"),
                   "hdr.tail.data[71:32]": int.from_bytes(tail[1:6], "big")})
    with patch.object(checks, "SOURCE", source):
        return checks.lookup("raw_guard", values)


class SharedCRCProbeContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = PROBE.read_text() if PROBE.exists() else ""

    def test_full_n_is_not_changed_by_tiny_probe(self):
        self.assertEqual(hashlib.sha256((ROOT / "p4/response_only_split_n_native_first.p4").read_bytes()).hexdigest(),
                         "286613c8046506e0caaa903e038324a781748d272e03146e0033edac70fce0d7")

    def test_crc_hashes_are_separate_tables_matching_native_n_structure(self):
        control = checks.block(self.source, "control probe_Ingress(")
        apply = checks.block(control, "apply{")
        positions = []
        for column in range(4):
            table = checks.block(self.source, "table crc%d_stage{" % column)
            for action in re.findall(r"\b(\w+);", checks.block(table, "actions=")):
                if action == "NoAction":
                    continue
                body = checks.block(self.source, "action " + action + "()")
                self.assertLessEqual(body.count(".get("), 1, "SDK immediate pathway cannot pack all four hashes")
                writes = re.findall(r"m\.crc(\d)=", body)
                self.assertEqual(writes, [str(column)])
            positions.append(apply.index("crc%d_stage.apply()" % column))
        self.assertEqual(positions, sorted(positions))
        self.assertLess(positions[-1], apply.index("raw_guard.apply()"))

    def test_dispatch_is_before_disjoint_paths_and_uses_packet_phase_only(self):
        self.assertTrue(self.source, "legality probe has not been implemented")
        parser = checks.block(self.source, "parser probe_IgParser(")
        self.assertNotRegex(parser, r"transition select\(m\.")
        dispatch = checks.block(parser, "state private_phase{")
        self.assertIn("pkt.extract(hdr.phase)", dispatch)
        self.assertIn("transition select(hdr.phase.value)", dispatch)
        self.assertIn("default:reject", dispatch)
        for phase in range(4):
            self.assertIn("8w%d:p%d_dl" % (phase, phase), dispatch)
        self.assertIn("transition p0_dl", checks.block(parser, "state public_native{"))
        self.assertNotIn("select", checks.block(parser, "state public_native{"))

    def test_each_phase_retains_all_original_extracts_and_subtractions(self):
        for kind, bits in (("link_h", 80), ("block_h", 144), ("tail_h", 96),
                           ("phase_h", 8), ("diagnostic_h", 16)):
            declaration = checks.block(self.source, "header " + kind)
            self.assertEqual(sum(map(int, re.findall(r"bit<(\d+)>", declaration))), bits)
        for phase in range(4):
            captures = []
            for index in range(14):
                body = checks.block(self.source, "state p%d_block%d{" % (phase, index))
                self.assertIn("pkt.extract(hdr.raw[%d]);tc.subtract(hdr.raw[%d]);" % (index, index), body)
                look = re.search(r"hdr.view(\d)=pkt.lookahead<block_h>\(\);", body)
                if index // 4 == phase:
                    self.assertIsNotNone(look)
                    self.assertEqual(int(look[1]), index % 4)
                    self.assertLess(body.index("lookahead"), body.index("pkt.extract"))
                    captures.append(index)
                else:
                    self.assertIsNone(look)
            self.assertEqual(captures, list(range(phase * 4, min(14, phase * 4 + 4))))
        deparser = checks.block(self.source, "control probe_IgDeparser(")
        self.assertNotIn("hdr.view", deparser)
        self.assertEqual(re.findall(r"pkt.emit\(hdr\.(\w+)\)", deparser),
                         ["diagnostic", "phase", "dl", "first", "raw", "tail"])
        self.assertNotIn("setInvalid", self.source)
        self.assertNotRegex(self.source, r"hdr\.(?:raw\[\d+\]|tail|dl|first)\.\w+(?:\[[^\]]+\])?\s*=")

    def test_native_cursor_bytes_and_all_crc_groups_across_every_fixture(self):
        for policy in (0, 1):
            for row in fixtures.load_vectors(policy)["samples"]:
                native = bytes.fromhex(row["native_pieces"][0])
                for phase in range(4):
                    cursor, headers, extracts, subtractions, complete = parse_native(self.source, native, phase)
                    self.assertTrue(complete)
                    self.assertEqual(cursor, 292)
                    self.assertEqual(subtractions, extracts)
                    self.assertEqual(extracts, ["dl", "first"] + ["raw[%d]" % i for i in range(14)] + ["tail"])
                    self.assertEqual(b"".join(headers[name] for name in extracts), native)
                    self.assertEqual(active_crc_results(self.source, headers, phase), [True] * 4)
                    self.assertEqual(raw_guard_result(self.source, headers, phase), ("NoAction", ()))

    def test_each_of_14_block_corruptions_is_checked_in_its_original_phase(self):
        for policy in (0, 1):
            for row in fixtures.load_vectors(policy)["samples"]:
                native = bytes.fromhex(row["native_pieces"][0])
                for index in range(14):
                    for offset in (0, 16):
                        corrupted = bytearray(native)
                        corrupted[28 + index * 18 + offset] ^= 1
                        failed = []
                        for phase in range(4):
                            _, headers, _, _, complete = parse_native(self.source, bytes(corrupted), phase)
                            self.assertTrue(complete)
                            if not all(active_crc_results(self.source, headers, phase)):
                                failed.append(phase)
                        self.assertEqual(failed, [index // 4])

    def test_raw_tail_crc_and_guard_anchors_are_not_replaced(self):
        self.assertIn("CRCPolynomial<bit<16>>(16w0x3D65,true,false,false,16w0,16w0xFFFF)", self.source)
        guard = checks.block(self.source, "table raw_guard{")
        for field in ("hdr.raw[0].w2[15:0]", "hdr.raw[0].w3[31:8]", "hdr.tail.data[71:32]"):
            self.assertIn(field, guard)
        tail_action = checks.block(self.source, "action crc2_tail()")
        self.assertIn("tail_hash.get({hdr.tail.data,hdr.tail.crc})", tail_action)
        self.assertIn("m.crc3=16w0x993a", checks.block(self.source, "action crc3_pad()"))
        self.assertIn("raw_guard.apply()", checks.block(self.source, "control probe_Ingress("))
        native = bytearray.fromhex(fixtures.load_vectors(0)["samples"][0]["native_pieces"][0])
        for offset in (280, 290):
            malformed = native.copy()
            malformed[offset] ^= 1
            _, headers, _, _, _ = parse_native(self.source, bytes(malformed), 3)
            self.assertEqual(active_crc_results(self.source, headers, 3), [True, True, False, True])
        # A different object profile with a freshly valid tail CRC must still
        # fail the unchanged raw anchor guard on every validation visit.
        malformed = native.copy()
        malformed[281] ^= 1
        malformed[290:292] = x_checks.crc_bytes(malformed[280:290])
        for phase in range(4):
            _, headers, _, _, _ = parse_native(self.source, bytes(malformed), phase)
            self.assertEqual(active_crc_results(self.source, headers, phase), [True] * 4)
            self.assertEqual(raw_guard_result(self.source, headers, phase), ("reject_packet", ()))
        self.assertIn("if(prs.parser_err!=16w0){md.drop_ctl=3w1;}", self.source)

    def test_truncation_cannot_advance_past_the_original_extract(self):
        native = bytes.fromhex(fixtures.load_vectors(0)["samples"][0]["native_pieces"][0])
        widths = [10, 18] + [18] * 14 + [12]
        for size in range(292):
            expected_cursor, completed = 0, 0
            for width in widths:
                if expected_cursor + width > size:
                    break
                expected_cursor += width
                completed += 1
            for phase in range(4):
                cursor, _, extracts, subtractions, complete = parse_native(self.source, native[:size], phase)
                self.assertFalse(complete)
                self.assertEqual(cursor, expected_cursor)
                self.assertEqual(len(extracts), completed)
                self.assertEqual(subtractions, extracts)


if __name__ == "__main__":
    unittest.main()
