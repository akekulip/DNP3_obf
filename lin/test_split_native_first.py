"""Hybrid byte/source contracts; these checks do not execute the P4 or SDK."""
import hashlib
import importlib
from pathlib import Path
import re
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lin import model_read_padding as reference_driver
from lin import test_split_n_functional as n_checks
from lin import test_split_x as x_checks
from lin.test_split_n_retained_mode import before_retained_mode

ROOT = Path(__file__).resolve().parents[1]
N_PATH = ROOT / "p4/response_only_split_n_native_first.p4"
X_PATH = ROOT / "p4/response_only_split_x_native_first.p4"
RAW_FIRST = 48
DATA_OVERLAY_PAIRS = ((11, "split_u0"), (12, "split_u1"), (13, "split_b2_compact"))


def data_overlay_pairs(source):
    return [(int(index), alias) for index, alias in re.findall(
        r'@pa_mutually_exclusive\("ingress", "hdr\.split_first_blocks\[(\d+)\]", "hdr\.(\w+)"\)', source)]


class OverlayHeaders(dict):
    """Byte oracle for permitted DATA overlaps; not a target allocator/model."""

    def __init__(self, headers, pairs, backing):
        super().__init__(headers)
        self.pairs = dict((alias, index) for index, alias in pairs)
        dict.__setitem__(self, "split_first_blocks", backing)

    def __getitem__(self, name):
        if name in self.pairs:
            offset = self.pairs[name] * 18
            size = sum(width for _, width in n_checks.header_fields(name)) // 8
            return dict.__getitem__(self, "split_first_blocks")[offset:offset + size]
        return dict.__getitem__(self, name)

    def __setitem__(self, name, value):
        if name in self.pairs:
            offset = self.pairs[name] * 18
            backing = dict.__getitem__(self, "split_first_blocks")
            if len(value) > 18:
                raise AssertionError("alias exceeds its proposed first-block storage")
            dict.__setitem__(self, "split_first_blocks", backing[:offset] + value + backing[offset + len(value):])
        else:
            dict.__setitem__(self, name, value)

    def setdefault(self, name, default=None):
        if name in self.pairs:
            return self[name]
        return dict.setdefault(self, name, default)


def checksum_tuple(source, headers, delta, residual):
    """Pack the actual first-piece deparser tuple against independent wire bytes."""
    arguments = re.search(r"tcp_split_first\.update\(\{(.*?)\}\)", source, re.S)[1]
    declarations = x_checks.block(source, r"struct x_headers_t")
    data = b""
    for term in map(str.strip, arguments.split(",")):
        if term in ("m.len_delta", "m.residual"):
            data += struct.pack("!H", delta if term == "m.len_delta" else residual)
            continue
        name, member = re.fullmatch(r"hdr\.(\w+)\.(\w+)", term).groups()
        kind = re.search(r"(\w+)\s+" + name + r"\s*;", declarations)[1]
        fields = [(field, int(width)) for width, field in re.findall(
            r"bit<(\d+)>\s+(\w+)\s*;", x_checks.block(source, r"header " + kind))]
        position = 0
        for field, width in fields:
            if field == member:
                if position % 8 or width % 8:
                    raise AssertionError("unexpected non-byte field in TCP update tuple")
                data += headers[name][position // 8:(position + width) // 8]
                break
            position += width
        else:
            raise AssertionError(term)
    return n_checks.checksum(data)


def source_native_first_gate(source, carrier):
    """Interpret the new exact parser guards/profile; not target execution."""
    if len(carrier) != 374 or carrier[12:16] != bytes([11, RAW_FIRST, 0x4c, 0x53]):
        return False
    wire, values = carrier[16:], {}
    declarations = x_checks.block(source, r"struct x_headers_t")
    for name, data in {"eth": wire[:14], "ip": wire[14:34], "tcp": wire[34:54],
                       "tso": wire[54:66], "dl": wire[66:76], "rh": wire[76:81],
                       "robj": wire[81:86], "p03": wire[86:90], "p45": wire[90:92],
                       "c0": wire[92:94]}.items():
        kind = re.search(r"(\w+)\s+" + name + r"\s*;", declarations)[1]
        fields = re.findall(r"bit<(\d+)>\s+(\w+)\s*;", x_checks.block(source, r"header " + kind))
        total, position = sum(int(width) for width, _ in fields), 0
        for width, member in fields:
            width = int(width)
            position += width
            values["hdr." + name + "." + member] = (int.from_bytes(data, "big") >> (total - position)) & ((1 << width) - 1)
    state, visited = "native_first_eth", set()
    while state != "split_dl":
        if state in visited or not state.startswith("native_first_"):
            raise AssertionError("unexpected native-first parser path: " + state)
        visited.add(state)
        body = x_checks.block(source, r"state " + state)
        selection = re.search(r"transition select\(([^)]+)\)\s*\{(.*)", body, re.S)
        keys = selection[1].split(",")
        following = "split_reject"
        for row, target in re.findall(r"(\([^)]*\)|\w+)\s*:\s*(\w+)\s*;", selection[2]):
            if row == "default":
                continue
            literals = row.strip("()").split(",")
            expected = [x_checks.constant(source, value.strip()) if value.strip().startswith("x_")
                        else n_checks.number(value.strip()) for value in literals]
            if [values[key.strip()] for key in keys] == expected:
                following = target
                break
        if following == "split_reject":
            return False
        state = following
    if x_checks.crc_bytes(wire[76:92]) != wire[92:94]:
        return False
    return all(values[key] & mask == expected & mask for key, (expected, mask) in
               x_checks.profile_row(source, "split_first_profile").items())


class NativeFirstContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n = N_PATH.read_text()
        cls.x = X_PATH.read_text()
        cls.old_n = (ROOT / "p4/response_only_split_n_functional.p4").read_text()
        cls.old_x = (ROOT / "p4/response_only_split_x_functional.p4").read_text()

    def test_reference_sources_are_unchanged(self):
        for name, digest in {
            "p4/response_only_split_n_functional.p4": "a8f55f21422b27dbdabf6aeb7c58a296bd7578309cab40c11112e88502d1e00e",
            "p4/response_only_split_x_functional.p4": "234ad71599ebe44e428c960ce68986c832a0d544e8e76ab7ef207cd16dc7ceb7",
            "p4/probes/read_padding_functional.p4": "dbf461c7bad5d03c509deecf378334b51cae12e978bce2c6017ed7ff84f074cb",
            "lin/model_read_padding.py": "73868cec8c582f50a23336a0d15f5cf2d39f159551fe338e9f1c47d804e1086f",
        }.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)

    def test_n_has_no_first_compact_aliases_or_early_copy(self):
        declarations = n_checks.block(self.n, "struct n_headers_t")
        self.assertNotRegex(declarations, r"\bsplit_(?:ip|tcp);", "first-only aliases must be removed")
        self.assertNotIn("action deparse_copy_network()", self.n)
        self.assertNotIn("action deparse_compact()", self.n)
        preparation = n_checks.block(self.n, "table split_prepare_layout{")
        self.assertNotIn("(2w1)", preparation)
        self.assertIn("(2w2):deparse_prepare_tail()", preparation)
        emission = n_checks.block(self.n, "table split_deparse_layout{")
        self.assertNotIn("2w1", emission)
        self.assertIn("8w35):deparse_compact_tail_virtual()", emission)
        self.assertIn("hdr.event.code=8w48", n_checks.block(self.n, "action emit_split_child()"))

    def test_n_parser_ownership_crc_and_e8_order_are_exact(self):
        before_abi = before_retained_mode(self.n)
        self.assertEqual(n_checks.block(before_abi, "parser n_IgParser("),
                         n_checks.block(self.old_n, "parser n_IgParser("))
        boundary = "/* Internal N work retains native headers;"
        for source in (self.n, self.old_n):
            self.assertIn(boundary, source)
        new_control = before_abi[before_abi.index("control n_Ingress("):before_abi.index(boundary)]
        old_control = self.old_n[self.old_n.index("control n_Ingress("):self.old_n.index(boundary)]
        self.assertEqual(new_control.replace("hdr.event.code=8w48", "hdr.event.code=8w34"), old_control)
        self.assertEqual(self.n[self.n.index("  m.return_abort="):self.n.index("control n_IgDeparser(")],
                         self.old_n[self.old_n.index("  m.return_abort="):self.old_n.index("control n_IgDeparser(")])
        suffix = "/* Generated isolated E protected reconnect candidate. */"
        self.assertEqual(self.n[self.n.index(suffix):], self.old_n[self.old_n.index(suffix):])

    def test_tail_preparation_and_checksum_tuples_are_exact(self):
        for name in ("deparse_copy_tail_network", "deparse_checksum_context", "deparse_prepare_tail",
                     "deparse_strip_native", "deparse_compact_tail_virtual"):
            self.assertEqual(n_checks.block(self.n, "action " + name + "()"),
                             n_checks.block(self.old_n, "action " + name + "()"), name)
        new_deparser = n_checks.block(self.n, "control n_IgDeparser(")
        old_deparser = n_checks.block(self.old_n, "control n_IgDeparser(")
        self.assertEqual(new_deparser, old_deparser.replace("pkt.emit(hdr.split_ip);", "")
                         .replace("pkt.emit(hdr.split_tcp);", ""))

    def test_x_has_disjoint_native_first_and_unchanged_tail_parser(self):
        self.assertEqual(x_checks.constant(self.x, "x_SPLIT_RAW_FIRST"), RAW_FIRST)
        self.assertEqual(x_checks.constant(self.x, "x_SPLIT_RAW_TAIL"), 35)
        marker = x_checks.block(self.x, r"state split_first_mark")
        self.assertIn("transition native_first_eth", marker)
        for name in ("split_tail_mark", "split_eth", "split_ip", "split_ip_shape", "split_ip_frag",
                     "split_tcp", "split_ts", "split_b0", "split_b1", "split_b2", "split_b3", "split_tail"):
            if name in ("split_ip_shape", "split_ts"):
                continue  # The unreachable compact-first alternatives are removed.
            self.assertEqual(x_checks.block(self.x, r"state " + name),
                             x_checks.block(self.old_x, r"state " + name), name)
        first_ip = x_checks.block(self.x, r"state native_first_ip")
        self.assertIn("hdr.ip.version, hdr.ip.ihl, hdr.ip.proto, hdr.ip.len", first_ip)
        self.assertIn("(4w4, 4w5, 8w6, 16w344)", first_ip)
        self.assertIn("default: split_reject", first_ip)
        first_tcp = x_checks.block(self.x, r"state native_first_tcp")
        for field in ("sport", "dport"):
            self.assertIn("hdr.tcp." + field, first_tcp)
        self.assertIn("(x_SPLIT_TCP_SOURCE, x_SPLIT_TCP_DEST): native_first_tcp_shape", first_tcp)
        first_shape = x_checks.block(self.x, r"state native_first_tcp_shape")
        for field in ("offset", "reserved", "urgent"):
            self.assertIn("hdr.tcp." + field, first_shape)
        self.assertIn("(4w8, 4w0, 16w0): native_first_ts", first_shape)
        self.assertIn("default: split_reject", first_shape)
        self.assertRegex(self.x, r'@dontmerge\("egress"\)\s*state native_first_tcp_shape')
        self.assertIn("tcp_old.subtract({hdr.tcp.checksum})", first_tcp)
        self.assertIn("tcp_old.subtract_all_and_deposit(m.residual)", first_tcp)
        first_ts = x_checks.block(self.x, r"state native_first_ts")
        self.assertIn("32w0x0101080a", first_ts)
        self.assertIn("default: split_reject", first_ts)
        self.assertIn("transition split_b0", x_checks.block(self.x, r"state split_ts"))

    def test_native_first_selects_fit_documented_match_register_width(self):
        # Actual SDE probe17/18 reports one16b and two8b match registers.
        # Check the source selectors, rather than a separately invented model.
        declarations = x_checks.block(self.x, r"struct x_headers_t")
        widths = {}
        for kind, header in re.findall(r"(\w+)\s+(\w+)\s*;", declarations):
            for width, member in re.findall(r"bit<(\d+)>\s+(\w+)\s*;",
                                            x_checks.block(self.x, r"header " + kind)):
                widths["hdr." + header + "." + member] = int(width)
        parser = x_checks.block(self.x, r"parser x_EgParser\([^)]*\)")
        for state in re.findall(r"state (native_first_\w+)\s*\{", parser):
            body = x_checks.block(self.x, r"state " + state)
            selector = re.search(r"transition select\(([^)]+)\)", body)
            self.assertIsNotNone(selector, state)
            bits = sum(widths[field.strip()] for field in selector[1].split(","))
            self.assertLessEqual(bits, 32, state + " exceeds actual target match registers")

    def test_x_only_first_format_and_checksum_responsibility_changes(self):
        prefix = reference_driver.X_MARKER.decode()
        self.assertEqual(self.x.split(prefix)[0], self.old_x.split(prefix)[0])
        self.assertEqual(self.x[self.x.index("Pipeline(n_IgParser()"):],
                         self.old_x[self.old_x.index("Pipeline(n_IgParser()"):])
        new_control = self.x.split("control x_Egress(")[1].split("control x_EgDeparser(")[0]
        old_control = self.old_x.split("control x_Egress(")[1].split("control x_EgDeparser(")[0]
        self.assertEqual(new_control.replace("16w378", "16w363")
                         .replace("if (m.split == 8w2) { restore_split_headers_t.apply(); }",
                                  "if (m.split != 0) { restore_split_headers_t.apply(); }"), old_control)
        new_deparser = x_checks.block(self.x, r"control x_EgDeparser\([^)]*\)")
        old_deparser = x_checks.block(self.old_x, r"control x_EgDeparser\([^)]*\)")
        self.assertEqual(new_deparser.replace(
            "tcp_split_first.update({m.len_delta, hdr.tso.a, hdr.tso.b, hdr.tso.c,",
            "tcp_split_first.update({m.len_delta, hdr.tso.b, hdr.tso.c,"), old_deparser)

    def test_first_native_residual_matches_actual_checksum_tuple(self):
        for policy in (0, 1):
            for sample in reference_driver.load_vectors(policy)["samples"]:
                native_pieces = [bytes.fromhex(p) for p in sample["native_pieces"]]
                expected_pieces = [bytes.fromhex(p) for p in sample["expected_pieces"]]
                for tp in range(64):
                    old = reference_driver.retime(native_pieces, tp)[0]
                    new = reference_driver.retime(expected_pieces, tp)[0]
                    native = reference_driver.ethernet_packet(old, 0xffffffc0, 0)
                    output = reference_driver.ethernet_packet(new, 0xffffffc0, 0)
                    old_checksum = int.from_bytes(native[50:52], "big")
                    timestamps = native[54:66]
                    residual = x_checks.folded([(~old_checksum) & 65535] + [
                        (~word) & 65535 for word in x_checks.words(timestamps + old[:28])])
                    headers = {"tso": output[54:66], "pll": new[:10], "plu2": new[10:22],
                               "pluc": new[22:24], "dl": new[24:34], "rh": new[34:39],
                               "robj": new[39:44], "p03": new[44:48], "p45": new[48:50],
                               "c0": new[50:52]}
                    self.assertEqual(checksum_tuple(self.x, headers, 24, residual),
                                     int.from_bytes(output[50:52], "big"))
                    self.assertEqual(new[52:], old[28:])

    def test_model_adapter_inputs_and_tail_contract(self):
        adapter = importlib.import_module("lin.model_read_padding_native_first")
        for policy in (0, 1):
            original = reference_driver.case_matrix(policy)
            cases = adapter.case_matrix(policy)
            self.assertGreaterEqual(len(cases), len(original))
            for before, after in zip(original, cases):
                if before["child"] == 1:
                    self.assertEqual(after, before)
                elif after["expectation"] == "wire":
                    packet = reference_driver.inspect_ethernet(after["input"][16:])
                    self.assertEqual(packet["ip_length"], 344)
                    self.assertEqual(len(packet["payload"]), 292)
                    self.assertEqual(len(after["input"]), 374)
                    self.assertEqual(after["input"][13], RAW_FIRST)
                    self.assertEqual(after["expected"], before["expected"])
            self.assertEqual(adapter.preflight(policy)["model_execution"], False)
            self.assertEqual(reference_driver.FUNCTIONAL_SOURCE.name, "response_only_split_x_functional.p4")

    def test_source_guards_reject_malformed_native_model_inputs(self):
        adapter = importlib.import_module("lin.model_read_padding_native_first")
        cases = adapter.case_matrix(0)
        for case in cases:
            if case["child"] or case["expectation"] == "opaque-unprepared":
                continue
            with self.subTest(case=case["name"]):
                # Epoch/workgen and the existing first-CRC/profile checks are
                # separate source guards from the newly parsed native network.
                accepted = source_native_first_gate(self.x, case["input"])
                accepted &= case["input"][:4] != b"\0" * 4 and case["input"][4:8] != b"\0" * 4
                self.assertEqual(accepted, case["expectation"] == "wire")

    def test_varied_native_headers_keep_first_checksum_responsibility(self):
        adapter = importlib.import_module("lin.model_read_padding_native_first")
        for policy in (0, 1):
            for case in adapter.case_matrix(policy):
                if not case["name"].startswith("native-headers") or case["child"]:
                    continue
                old, new = case["input"][16:], case["expected"][16:]
                reference_driver.inspect_ethernet(old)
                reference_driver.inspect_ethernet(new)
                if not case["padding_enabled"]:
                    self.assertEqual(old, new)
                    continue
                old_csum = int.from_bytes(old[50:52], "big")
                residual = x_checks.folded([(~old_csum) & 65535] + [
                    (~word) & 65535 for word in x_checks.words(old[54:66] + old[66:94])])
                data = new[66:]
                headers = {"tso": new[54:66], "pll": data[:10], "plu2": data[10:22],
                           "pluc": data[22:24], "dl": data[24:34], "rh": data[34:39],
                           "robj": data[39:44], "p03": data[44:48], "p45": data[48:50], "c0": data[50:52]}
                self.assertEqual(checksum_tuple(self.x, headers, 24, residual), int.from_bytes(new[50:52], "big"))

    def test_n_source_emits_native_first_and_unchanged_compact_tail(self):
        adapter = importlib.import_module("lin.model_read_padding_native_first")
        for sample in reference_driver.load_vectors(0)["samples"]:
            for child in (0, 1):
                native = bytes.fromhex(sample["native_pieces"][child])
                wire = reference_driver.ethernet_packet(native, 0xfffffff0, child)
                headers = {"eth": wire[:14], "ip": wire[14:34], "tcp": wire[34:54],
                           "rts0": wire[54:56], "rts1": wire[56:58], "rts": wire[58:66]}
                valid = set(headers)
                if child:
                    headers.update(dl=native[:10], first=native[10:28], split_b1=native[28:46],
                                   split_b2=native[46:64], split_b3=native[64:82], split_b4=native[82:])
                    valid.update(headers)
                    with patch.object(n_checks, "SOURCE", self.n):
                        metadata = {}
                        n_checks.prepare_deparse_headers("deparse_prepare_tail", headers, metadata, valid)
                        n_checks.prepare_deparse_headers("deparse_compact_tail_virtual", headers, metadata, valid)
                        n_checks.update_valid_deparser_checksums(headers, metadata, valid)
                    order = ("split_eth", "split_tail_ip", "split_tail_tcp", "rts",
                             "split_u0", "split_u1", "split_b2_compact", "split_b3", "split_b4")
                    actual = b"".join(headers[name] for name in order if name in valid)
                    expected = reference_driver.compact_carrier(native, child, 0xfffffff0)[0][16:]
                else:
                    with patch.object(n_checks, "SOURCE", self.n):
                        n_checks.prepare_deparse_headers("deparse_native", headers, {}, valid)
                    actual = b"".join(headers[name] for name in
                                      ("eth", "ip", "tcp", "rts0", "rts1", "rts") if name in valid) + native
                    expected = adapter.native_first_carrier(native, 0xfffffff0)[16:]
                self.assertEqual(actual, expected)

    def test_n_data_overlay_annotations_follow_actual_branch_exclusion(self):
        self.assertEqual(data_overlay_pairs(self.n), list(DATA_OVERLAY_PAIRS))
        parser = n_checks.block(self.n, "parser n_IgParser(")
        control = n_checks.block(self.n, "control n_Ingress(")
        self.assertNotRegex(control, r"m\.split_shape\s*=(?!=)")
        assignments = re.findall(r"m\.split_shape=(2w\d+)", parser)
        self.assertEqual(assignments, ["2w0", "2w1", "2w2", "2w1", "2w1", "2w1"])
        shapes = [("split_first_fb", "2w1"), ("split_last_fb", "2w2")]
        shapes.extend(("split_crc_p%d_split_first_fb" % phase, "2w1") for phase in (1, 2, 3))
        for state, shape in shapes:
            self.assertIn("m.split_shape=" + shape, n_checks.block(parser, "state " + state + "{"))

        states = {name: n_checks.block(parser, "state " + name + "{")
                  for name in re.findall(r"\bstate (\w+)\{", parser)}

        def reachable(start):
            seen, pending = set(), [start]
            while pending:
                current = pending.pop()
                if current in seen or current in ("accept", "reject"):
                    continue
                seen.add(current)
                transition = states[current].split("transition", 1)[1]
                pending.extend(re.findall(r":(\w+);", transition) if transition.lstrip().startswith("select")
                               else re.findall(r"^\s*(\w+);", transition))
            return "".join(states[name] for name in seen)

        first_paths = [reachable("split_first_fb")]
        first_paths.extend(reachable("split_crc_p%d_split_first_fb" % phase) for phase in (1, 2, 3))
        tail_path = reachable("split_last_fb")
        self.assertNotIn("hdr.split_first_blocks[", tail_path)
        for index, alias in DATA_OVERLAY_PAIRS:
            for first_path in first_paths:
                self.assertIn("pkt.extract(hdr.split_first_blocks[%d])" % index, first_path)
            self.assertNotIn("hdr." + alias, parser)
            for action in re.findall(r"\baction (\w+)\(", control):
                body = n_checks.block(control, "action " + action + "(")
                if re.search(r"hdr\." + alias + r"\.\w+=(?!=)", body):
                    self.assertEqual(action, "deparse_prepare_tail")
        with patch.object(n_checks, "SOURCE", self.n):
            for shape in (0, 1, 2, 3):
                action, _ = n_checks.lookup("split_prepare_layout", {"m.split_shape": shape})
                self.assertEqual(action, "deparse_prepare_tail" if shape == 2 else "NoAction")

    def test_n_data_overlay_excludes_unconditional_checksum_destinations(self):
        deparser = n_checks.block(self.n, "control n_IgDeparser(")
        writes = re.findall(r"hdr\.(\w+)\.(\w+)\s*=", deparser)
        self.assertEqual(writes, [("split_tail_ip", "checksum"), ("split_tail_tcp", "checksum")])
        aliases = {alias for _, alias in data_overlay_pairs(self.n)}
        self.assertEqual(aliases, {alias for _, alias in DATA_OVERLAY_PAIRS})
        self.assertTrue(aliases.isdisjoint(name for name, _ in writes))
        for alias in aliases:
            self.assertIn("hdr." + alias + ".", deparser)  # Actual checksum reads remain unconditional.
            self.assertIn("pkt.emit(hdr." + alias + ")", deparser)
        self.assertNotIn("if(", deparser)

    def test_n_data_overlay_is_only_change_from_frozen_n14_source(self):
        previous = ROOT / "results/builds/lin_n_functional_14/source/response_only_split_n_native_first.p4"
        self.assertEqual(hashlib.sha256(previous.read_bytes()).hexdigest(),
                         "a5529bce855fa23f3debf6283c97c24249504c9c953c6bfe8153b95e1f968ad7")
        normalized = re.sub(r'@pa_mutually_exclusive\("ingress", "hdr\.split_first_blocks\[\d+\]", "hdr\.\w+"\)\n',
                            "", before_retained_mode(self.n))
        self.assertEqual(normalized, previous.read_text())

    def test_n_data_overlay_preserves_all_fixture_deparse_paths(self):
        pairs = data_overlay_pairs(self.n)
        self.assertEqual(pairs, list(DATA_OVERLAY_PAIRS))
        deparser = n_checks.block(self.n, "control n_IgDeparser(")
        emits = re.findall(r"pkt.emit\(hdr\.(\w+)\)", deparser)
        tuple_headers = set(re.findall(r"hdr\.(\w+)\.\w+", deparser))
        meta_widths = dict((name, int(width)) for width, name in re.findall(
            r"bit<(\d+)>\s+(\w+);", n_checks.block(self.n, "struct n_meta_t")))
        tuple_metadata = set(re.findall(r"m\.(\w+)", deparser))
        with patch.object(n_checks, "SOURCE", self.n):
            for policy in (0, 1):
                for sample in reference_driver.load_vectors(policy)["samples"]:
                    for child in (0, 1):
                        native = bytes.fromhex(sample["native_pieces"][child])
                        wire = reference_driver.ethernet_packet(native, 0xfffffff0, child)
                        parsed = {"eth": wire[:14], "ip": wire[14:34], "tcp": wire[34:54],
                                  "rts0": wire[54:56], "rts1": wire[56:58], "rts": wire[58:66],
                                  "dl": native[:10], "first": native[10:28]}
                        if child:
                            parsed.update(split_b1=native[28:46], split_b2=native[46:64],
                                          split_b3=native[64:82], split_b4=native[82:])
                        else:
                            parsed.update(split_first_blocks=native[28:280], split_first_tail=native[280:292])
                        for fill in (0, 255):
                            for private, phase, code in ((0, 226, 0), (1, 1, 32 + child), (1, 2, 32 + child),
                                                         (1, 3, 32 + child), (1, 11, 35 if child else RAW_FIRST),
                                                         (1, 11, 255)):
                                valid = set(parsed)
                                backing = bytes([fill]) * 252 if child else parsed["split_first_blocks"]
                                headers = OverlayHeaders(parsed, pairs, backing)
                                flags = {name: (1 << meta_widths[name]) - 1 if fill else 0 for name in tuple_metadata}
                                for name in tuple_headers - set(headers) - set(headers.pairs):
                                    headers[name] = bytes([fill]) * (sum(width for _, width in n_checks.header_fields(name)) // 8)
                                early, _ = n_checks.lookup("split_prepare_layout", {"m.split_shape": child + 1})
                                if early != "NoAction":
                                    n_checks.prepare_deparse_headers(early, headers, flags, valid)
                                final, _ = n_checks.lookup("split_deparse_layout", {
                                    "m.split_private": private, "m.split_shape": child + 1,
                                    "hdr.event.phase": phase, "hdr.event.code": code})
                                n_checks.prepare_deparse_headers(final, headers, flags, valid)
                                # Deliberately execute BOTH unconditional checksum writes even
                                # when their headers are invalid. Their targets are not aliased.
                                n_checks.update_valid_deparser_checksums(headers, flags, {"split_tail_ip", "split_tail_tcp"})
                                actual = b"".join(headers[name] for name in emits if name in valid)
                                compact = child and private and phase == 11 and code == 35
                                expected = reference_driver.compact_carrier(native, child, 0xfffffff0)[0][16:] if compact else wire
                                self.assertEqual(actual, expected, (policy, sample["name"] if "name" in sample else "fixture",
                                                                   child, fill, private, phase, code))
                                if not child:
                                    self.assertEqual(headers["split_first_blocks"], native[28:280])


if __name__ == "__main__":
    unittest.main()
