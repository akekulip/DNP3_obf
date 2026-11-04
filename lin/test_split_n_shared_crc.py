"""Full-N shared CRC view contracts; source/byte oracles, not SDK execution."""
from functools import lru_cache
import hashlib
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lin import model_read_padding as fixtures
from lin import test_split_n_functional as checks
from lin import test_split_n_retained_mode as abi_checks
from lin import test_split_x as x_checks

ROOT = Path(__file__).resolve().parents[1]
N_PATH = ROOT / "p4/response_only_split_n_native_first.p4"


def frozen_source():
    return abi_checks.retained_mode_source(abi_checks.baseline_source())


def shared_crc_source(source):
    """Exact bounded parser/hash delta from the frozen retained-mode candidate."""
    original = source
    declarations = "".join("n_block_h split_crc_view%d;" % i for i in range(4))
    source = source.replace("struct n_headers_t{", "struct n_headers_t{" + declarations, 1)
    proof = checks.block(source, "state split_work_proof{")
    source = source.replace(proof, proof.replace("transition eth;", "transition split_crc_phase;"), 1)
    additions = ["state split_crc_phase{transition select(hdr.event.phase){8w1:split_crc_p1_eth;8w2:split_crc_p2_eth;8w3:split_crc_p3_eth;default:reject;}}"]
    corridor = ("eth", "ip", "rx_response_ip_flags", "rx_response_tcp", "rx_response_tcp_ts",
                "rx_response_tcp_ts_kind", "rx_response_tcp_ts_body", "rx_response_dl", "split_first_fb")
    for phase in range(1, 4):
        prefix = "split_crc_p%d_" % phase
        for name in corridor:
            body = checks.block(original, "state " + name + "{")
            body = body.replace("state " + name + "{", "state " + prefix + name + "{", 1)
            if name == "eth":
                body = body.replace("16w0x0800:ip;", "16w0x0800:" + prefix + "ip;")
            elif name == "ip":
                body = body.replace("(4w4,4w5,8w6,16w344):rx_response_ip_flags;",
                                    "(4w4,4w5,8w6,16w344):" + prefix + "rx_response_ip_flags;")
            elif name == "rx_response_dl":
                body = body.replace("(8w0xff,16w344):split_first_fb;",
                                    "(8w0xff,16w344):" + prefix + "split_first_fb;")
            elif name == "split_first_fb":
                body = body.replace("transition split_public_first_block_0;",
                                    "transition " + prefix + "split_public_first_block_0;")
            else:
                for target in corridor:
                    body = re.sub(r"(?<=:)" + target + r"(?=;)", prefix + target, body)
                    body = body.replace("transition " + target + ";", "transition " + prefix + target + ";")
            additions.append(body)
        for index in range(14):
            name = "split_public_first_block_%d" % index
            body = checks.block(original, "state " + name + "{")
            body = body.replace("state " + name + "{", "state " + prefix + name + "{", 1)
            if index < 13:
                body = body.replace("transition split_public_first_block_%d;" % (index + 1),
                                    "transition " + prefix + "split_public_first_block_%d;" % (index + 1))
            if index // 4 == phase:
                body = body.replace("{", "{hdr.split_crc_view%d=pkt.lookahead<n_block_h>();" % (index % 4), 1)
            additions.append(body)
    parser = checks.block(source, "parser n_IgParser(")
    source = source.replace(parser, parser[:-1] + "\n " + "\n ".join(additions) + "\n}", 1)
    for index in range(4):
        marker = "state split_public_first_block_%d{" % index
        body = checks.block(source, marker)
        source = source.replace(body, body.replace("{", "{hdr.split_crc_view%d=pkt.lookahead<n_block_h>();" % index, 1), 1)
    for index in range(14):
        column, phase = index % 4, index // 4
        marker = "action split_first_crc%d_%d()" % (column, phase)
        body = checks.block(source, marker)
        source = source.replace(body, body.replace("hdr.split_first_blocks[%d]" % index,
                                                   "hdr.split_crc_view%d" % column), 1)
    return source


def consolidated_crc_source(source):
    """Reuse the tiny probe's one identical normal hash/action per column."""
    for column in range(4):
        canonical = "split_first_crc%d_0" % column
        canonical_body = checks.block(source, "action " + canonical + "()")
        table_marker = "table split_first_crc%d_t{" % column
        table = checks.block(source, table_marker)
        changed = table
        for phase in range(1, 4 if column < 2 else 3):
            name = "split_first_crc%d_%d" % (column, phase)
            body = checks.block(source, "action " + name + "()")
            normalized = body.replace(name, canonical).replace(
                "split_first_hash%d" % (phase * 4 + column), "split_first_hash%d" % column)
            if normalized != canonical_body:
                raise AssertionError("CRC actions are not identical: " + name)
            source = source.replace(body, "", 1)
            changed = changed.replace(name + ";", "").replace(name + "();", canonical + "();")
        source = source.replace(table, changed, 1)
    for index in range(4, 14):
        declaration = " Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) split_first_hash%d;\n" % index
        if source.count(declaration) != 1:
            raise AssertionError("missing identical hash declaration: " + str(index))
        source = source.replace(declaration, "", 1)
    return source


def before_shared_crc(source):
    frozen = frozen_source()
    shared = shared_crc_source(frozen)
    if source not in (frozen, shared, consolidated_crc_source(shared)):
        raise AssertionError("N changed outside the exact shared-CRC parser/hash/consolidation deltas")
    return frozen


@lru_cache(maxsize=256)
def state_body(source, name):
    return checks.block(source, "state " + name + "{")


def parse_first(source, native, phase):
    """Follow the actual fixed first-piece extract/lookahead/subtract sequence."""
    if len(native) < 10:
        return 0, {}, [], [], False
    prefix = "split_crc_p%d_" % phase if phase else ""
    state, cursor = prefix + "split_first_fb", 10
    headers, extracts, subtractions = {"dl": native[:10]}, ["dl"], ["dl"]
    while state != "finish":
        body = state_body(source, state)
        look = re.search(r"hdr\.(split_crc_view[0-3])=pkt.lookahead<n_block_h>\(\);", body)
        if look:
            if cursor + 18 > len(native):
                return cursor, headers, extracts, subtractions, False
            headers[look[1]] = native[cursor:cursor + 18]
        name = re.search(r"pkt.extract\(hdr\.(\w+(?:\[\d+\])?)\);", body)[1]
        width = 12 if name == "split_first_tail" else 18
        if cursor + width > len(native):
            return cursor, headers, extracts, subtractions, False
        headers[name] = native[cursor:cursor + width]
        cursor += width
        extracts.append(name)
        subtractions.append(re.search(r"tc.subtract\(hdr\.(\w+(?:\[\d+\])?)\);", body)[1])
        state = re.search(r"transition (\w+);", body)[1]
    return cursor, headers, extracts, subtractions, True


def crc_results(source, headers, phase):
    passed = []
    for column in range(4):
        table = checks.block(source, "table split_first_crc%d_t{" % column)
        action = re.search(r"2w%d:(\w+)\(\);" % phase, table)[1]
        body = checks.block(source, "action " + action + "()")
        if "=16w0x993a" in body:
            passed.append(True)
            continue
        operands = re.findall(r"hdr\.(split_crc_view[0-3]|split_first_tail)\.(\w+)", body)
        names = {name for name, _ in operands}
        if len(names) != 1:
            raise AssertionError((action, operands))
        name = names.pop()
        fields = ("data", "crc") if name == "split_first_tail" else ("w0", "w1", "w2", "w3", "crc")
        if operands != [(name, field) for field in fields]:
            raise AssertionError("CRC input byte order differs")
        data = headers[name]
        passed.append(x_checks.crc_bytes(data[:-2]) == data[-2:])
    return passed


def guard_result(source, headers, phase):
    passed = crc_results(source, headers, phase)
    block = headers["split_first_blocks[0]"]
    tail = headers["split_first_tail"]
    values = {"m.split_crc%d" % (i + 1): 0x993a if valid else 0
              for i, valid in enumerate(passed)}
    values.update({"hdr.split_first_blocks[0].w2[15:0]": int.from_bytes(block[10:12], "big"),
                   "hdr.split_first_blocks[0].w3[31:8]": int.from_bytes(block[12:15], "big"),
                   "hdr.split_first_tail.data[71:32]": int.from_bytes(tail[1:6], "big")})
    with patch.object(checks, "SOURCE", source):
        return checks.lookup("split_first_crc_guard", values)


class SharedNCRCContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = N_PATH.read_text()

    def test_exact_source_delta_preserves_state_abi_visits_and_deparser(self):
        frozen = frozen_source()
        self.assertEqual(hashlib.sha256(frozen.encode()).hexdigest(),
                         "286613c8046506e0caaa903e038324a781748d272e03146e0033edac70fce0d7")
        shared = shared_crc_source(frozen)
        self.assertEqual(hashlib.sha256(shared.encode()).hexdigest(),
                         "03deee11230013cd5c3299e629dd5edad21bb08e7141f59a7c8898784a43eabb")
        self.assertEqual(self.source, consolidated_crc_source(shared))
        for marker in ("struct n_meta_t", "control n_IgDeparser(", "table split_first_crc_guard{", "table crc_t{",
                       "table split_retire_command{", "table continuation_t{", "action split_sync_before_retire()"):
            self.assertEqual(checks.block(self.source, marker), checks.block(frozen, marker))
        self.assertNotIn("split_crc_view", checks.block(self.source, "control n_IgDeparser("))

    def test_one_hash_instance_and_action_per_active_crc_column(self):
        control = checks.block(self.source, "control n_Ingress(")
        declarations = re.findall(r"Hash<bit<16>>\(HashAlgorithm_t.CUSTOM,poly\) (split_first_hash\d+);", control)
        self.assertEqual(declarations, ["split_first_hash%d" % index for index in (0, 1, 2, 3, 14)])
        for column in range(4):
            table = checks.block(control, "table split_first_crc%d_t{" % column)
            expected = ["split_first_crc%d_0" % column]
            if column == 2:
                expected.append("split_first_crc2_3")
            if column == 3:
                expected.append("split_first_crc_pad")
            expected.append("NoAction")
            self.assertEqual(re.findall(r"(\w+);", checks.block(table, "actions=")), expected)
            for phase in range(4):
                expected_action = "split_first_crc%d_0" % column
                if phase == 3 and column == 2:
                    expected_action = "split_first_crc2_3"
                if phase == 3 and column == 3:
                    expected_action = "split_first_crc_pad"
                self.assertIn("2w%d:%s();" % (phase, expected_action), table)
                body = checks.block(control, "action " + expected_action + "()")
                if expected_action.endswith("_pad"):
                    self.assertIn("m.split_crc4=16w0x993a", body)
                else:
                    operands = re.findall(r"hdr\.(split_crc_view[0-3]|split_first_tail)\.(\w+)", body)
                    header = "split_first_tail" if phase == 3 and column == 2 else "split_crc_view%d" % column
                    fields = ("data", "crc") if header == "split_first_tail" else ("w0", "w1", "w2", "w3", "crc")
                    self.assertEqual(operands, [(header, field) for field in fields])
                    extern = 14 if header == "split_first_tail" else column
                    self.assertIn("m.split_crc%d=split_first_hash%d.get(" % (column + 1, extern), body)
        for index in range(4, 14):
            self.assertNotRegex(control, r"\bsplit_first_hash%d\b" % index)

    def test_private_phase_dispatch_has_no_merged_constant_selector(self):
        proof = state_body(self.source, "split_work_proof")
        self.assertIn("pkt.extract(hdr.t0)", proof)
        self.assertNotIn("pkt.extract(hdr.origin)", proof)
        self.assertNotIn("split_crc_proof", self.source)
        self.assertIn("transition split_crc_phase;", proof)
        phase = state_body(self.source, "split_crc_phase")
        self.assertIn("transition select(hdr.event.phase)", phase)
        for value in (1, 2, 3):
            self.assertIn("8w%d:split_crc_p%d_eth" % (value, value), phase)
        self.assertIn("default:reject", phase)
        parser = checks.block(self.source, "parser n_IgParser(")
        self.assertNotRegex(parser, r"transition select\(m\.(?:stage|split_private)")
        for name in ("split_work_event", "split_normalized_input", "normalized_input", "split_sync_return"):
            self.assertEqual(state_body(self.source, name), state_body(frozen_source(), name))

    def test_private_corridors_retain_exact_network_predicates_and_nonfirst_paths(self):
        names = ("eth", "ip", "rx_response_ip_flags", "rx_response_tcp", "rx_response_tcp_ts",
                 "rx_response_tcp_ts_kind", "rx_response_tcp_ts_body", "rx_response_dl", "split_first_fb")
        for phase in (1, 2, 3):
            prefix = "split_crc_p%d_" % phase
            for name in names:
                self.assertEqual(state_body(self.source, prefix + name).replace(prefix, ""),
                                 state_body(frozen_source(), name), (phase, name))
        # Original public, normalized, legacy, tail and unsupported paths retain
        # every field/checksum operation; only valid private len344 is routed.
        for name in names:
            self.assertEqual(state_body(self.source, name), state_body(frozen_source(), name))

    def test_crc_groups_cover_every_original_block_and_tail(self):
        for name, width in (("n_block_h", 144), ("n_split_first_tail_h", 96)):
            body = checks.block(self.source, "header " + name)
            self.assertEqual(sum(map(int, re.findall(r"bit<(\d+)>", body))), width)
        covered = set()
        for phase in range(4):
            prefix = "split_crc_p%d_" % phase if phase else ""
            for index in range(14):
                name = "split_public_first_block_%d" % index
                body = state_body(self.source, prefix + name)
                look = re.search(r"hdr.split_crc_view(\d)=pkt.lookahead<n_block_h>\(\);", body)
                if index // 4 == phase:
                    self.assertIsNotNone(look)
                    self.assertEqual(int(look[1]), index % 4)
                    self.assertLess(body.index("lookahead"), body.index("pkt.extract"))
                    covered.add(index)
                else:
                    self.assertIsNone(look)
                without_view = re.sub(r"hdr.split_crc_view\d=pkt.lookahead<n_block_h>\(\);", "", body)
                self.assertEqual(without_view.replace(prefix, "") if prefix else without_view,
                                 state_body(frozen_source(), name))
        self.assertEqual(covered, set(range(14)))
        for column in range(4):
            marker = "table split_first_crc%d_t{" % column
            table = checks.block(self.source, marker)
            self.assertIn("key={m.stage:exact;}", table)
            self.assertIn("size=4;const default_action=NoAction();", table)
            self.assertEqual(len(re.findall(r"2w[0-3]:(\w+)\(\);", table)), 4)
        for name in ("split_first_crc2_3", "split_first_crc_pad"):
            marker = "action " + name + "()"
            self.assertEqual(checks.block(self.source, marker), checks.block(frozen_source(), marker))
        control = checks.block(self.source, "control n_Ingress(")
        raw_reads = re.findall(r"hdr\.split_first_blocks\[\d+\]\.\w+(?:\[[^]]+\])?", control)
        self.assertEqual(raw_reads, ["hdr.split_first_blocks[0].w2[15:0]", "hdr.split_first_blocks[0].w3[31:8]"])

    def test_all_fixtures_keep_native_bytes_cursor_and_crc_groups(self):
        for policy in (0, 1):
            for sample in fixtures.load_vectors(policy)["samples"]:
                native = bytes.fromhex(sample["native_pieces"][0])
                second = bytes.fromhex(sample["native_pieces"][1])
                _, user0 = checks.decode_frame(native)
                _, user1 = checks.decode_frame(second)
                self.assertEqual((len(user0), len(user1)), (250, 65))
                self.assertEqual(user0[26:31], bytes.fromhex("1e01000029"))
                self.assertEqual(user0[241:246], bytes.fromhex("1401000007"))
                self.assertEqual(user1[37:42], bytes.fromhex("0a02000016"))
                application = user0[1:] + user1[1:]
                self.assertEqual(application[245:250], user0[246:250] + user1[1:2])
                for phase in range(4):
                    cursor, headers, extracts, subtractions, complete = parse_first(self.source, native, phase)
                    self.assertTrue(complete)
                    self.assertEqual(cursor, 292)
                    self.assertEqual(extracts, subtractions)
                    self.assertEqual(b"".join(headers[name] for name in extracts), native)
                    self.assertEqual(crc_results(self.source, headers, phase), [True] * 4)
                    self.assertEqual(guard_result(self.source, headers, phase), ("NoAction", ()))
        self.assertIn("(8w11,_,2w1):crc_head_first()", checks.block(self.source, "table crc_t{"))

    def test_each_block_corruption_is_checked_in_its_original_visit(self):
        for policy in (0, 1):
            for sample in fixtures.load_vectors(policy)["samples"]:
                native = bytes.fromhex(sample["native_pieces"][0])
                for index in range(14):
                    for offset in (0, 16):
                        bad = bytearray(native)
                        bad[28 + index * 18 + offset] ^= 1
                        failed = []
                        for phase in range(4):
                            _, headers, _, _, complete = parse_first(self.source, bytes(bad), phase)
                            self.assertTrue(complete)
                            if not all(crc_results(self.source, headers, phase)):
                                failed.append(phase)
                        self.assertEqual(failed, [index // 4])

    def test_original_tail_crc_and_both_raw_profile_anchors_still_reject(self):
        self.assertIn("CRCPolynomial<bit<16>>(16w0x3D65,true,false,false,16w0,16w0xFFFF)",
                      self.source)
        for policy in (0, 1):
            for sample in fixtures.load_vectors(policy)["samples"]:
                native = bytearray.fromhex(sample["native_pieces"][0])
                for offset in (280, 290):
                    malformed = native.copy()
                    malformed[offset] ^= 1
                    _, headers, _, _, complete = parse_first(self.source, bytes(malformed), 3)
                    self.assertTrue(complete)
                    self.assertEqual(crc_results(self.source, headers, 3), [True, True, False, True])
                    self.assertEqual(guard_result(self.source, headers, 3), ("split_bad_tail", ()))
                # Recompute each affected CRC so the unchanged raw guards,
                # rather than a CRC failure, must reject both profile anchors.
                for offset, start, crc_at in ((38, 28, 44), (40, 28, 44), (281, 280, 290)):
                    malformed = native.copy()
                    malformed[offset] ^= 1
                    malformed[crc_at:crc_at + 2] = x_checks.crc_bytes(malformed[start:crc_at])
                    for phase in range(4):
                        _, headers, _, _, complete = parse_first(self.source, bytes(malformed), phase)
                        self.assertTrue(complete)
                        self.assertEqual(crc_results(self.source, headers, phase), [True] * 4)
                        self.assertEqual(guard_result(self.source, headers, phase), ("split_bad_tail", ()))

    def test_short_input_preserves_completed_native_extract_and_checksum_trace(self):
        native = bytes.fromhex(fixtures.load_vectors(0)["samples"][0]["native_pieces"][0])
        widths = [10, 18] + [18] * 14 + [12]
        for length in range(292):
            cursor, count = 0, 0
            for width in widths:
                if cursor + width > length:
                    break
                cursor += width
                count += 1
            for phase in range(4):
                actual, _, extracts, subtractions, complete = parse_first(self.source, native[:length], phase)
                self.assertFalse(complete)
                self.assertEqual(actual, cursor)
                self.assertEqual(len(extracts), count)
                self.assertEqual(extracts, subtractions)


if __name__ == "__main__":
    unittest.main()
