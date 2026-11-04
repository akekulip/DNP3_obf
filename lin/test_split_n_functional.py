"""Byte and source-contract checks; these do not replace SDE/model validation."""
from pathlib import Path
import hashlib
import json
import re
import struct
import unittest

import test_split_n as legacy_contracts
from test_split_n import block, entries, matches, number, decode_frame

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "p4/response_only_split_n_functional.p4"
SOURCE = SOURCE_PATH.read_text() if SOURCE_PATH.exists() else ""
ARCHIVE = ROOT / "evidence/archive/read_complete_01__vectors__segmented_vectors.json"


def lookup(table_name, values):
    table = block(SOURCE, "table " + table_name + "{")
    key = block(table, "key=")
    names = re.findall(r"([^;{}]+):(?:exact|ternary);", key)
    actual = [values.get(name.strip(), 0) for name in names]
    for patterns, action, args in entries(SOURCE, table_name):
        if len(patterns) != len(actual):
            raise AssertionError((table_name, len(patterns), len(actual)))
        if all(matches(pattern, value) for pattern, value in zip(patterns, actual)):
            return action, tuple(map(number, args))
    default = re.search(r"const default_action=(\w+)\(\);", table)
    return default[1] if default else None, ()


def sum16(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total


def checksum(data):
    return sum16(data) ^ 65535


def split_tail(native):
    """Independent byte oracle for the documented private carrier, not P4 execution."""
    assert len(native) == 85 and native[:10] == bytes.fromhex("0564464401000000d028")
    blocks = [native[10 + 18 * i:28 + 18 * i] for i in range(4)]
    user = b"".join(part[:16] for part in blocks) + native[82:83]
    assert user[37:42] == bytes.fromhex("0a02000016")
    proof = b"".join(part[16:] for part in blocks[:3])
    compact = user[:32] + user[32:37] + user[42:48] + blocks[3] + native[82:85]
    return proof, compact


def restore_tail(proof, compact):
    assert len(proof) == 6 and len(compact) == 64
    return (bytes.fromhex("0564464401000000d028") + compact[:16] + proof[:2]
            + compact[16:32] + proof[2:4] + compact[32:37]
            + bytes.fromhex("0a02000016") + compact[37:43] + proof[4:6]
            + compact[43:64])


def header_fields(name):
    declaration = re.search(r"(\w+)\s+" + name + r";", block(SOURCE, "struct n_headers_t"))
    definition = block(SOURCE, "header " + declaration[1])
    return [(field, int(width)) for width, field in re.findall(r"bit<(\d+)>\s+(\w+);", definition)]


def header_field(headers, name, field):
    widths = header_fields(name)
    total = sum(width for _, width in widths)
    offset = 0
    for current, width in widths:
        offset += width
        if current == field:
            return (int.from_bytes(headers[name], "big") >> (total - offset)) & ((1 << width) - 1)
    raise AssertionError((name, field))


def assign_header_field(headers, name, field, value):
    widths = header_fields(name)
    total = sum(width for _, width in widths)
    word = int.from_bytes(headers[name], "big")
    offset = 0
    for current, width in widths:
        offset += width
        if current == field:
            shift = total - offset
            mask = ((1 << width) - 1) << shift
            headers[name] = ((word & ~mask) | ((value << shift) & mask)).to_bytes(total // 8, "big")
            return
    raise AssertionError((name, field))


def prepare_deparse_headers(action, headers, flags, valid_headers=None):
    """Evaluate only source-selected validity, field-copy and enable assignments."""
    if valid_headers is None:
        valid_headers = set(headers)
    body = block(SOURCE, "action " + action + "()").split("{", 1)[1].rsplit("}", 1)[0]
    statements = body.split(";")
    for statement in map(str.strip, statements):
        if not statement:
            continue
        invalid = re.fullmatch(r"hdr\.(\w+)\.setInvalid\(\)", statement)
        made_valid = re.fullmatch(r"hdr\.(\w+)\.setValid\(\)", statement)
        field = re.fullmatch(r"hdr\.(\w+)\.(\w+)=(.+)", statement)
        assign = re.fullmatch(r"m\.(\w+)=(.+)", statement)
        call = re.fullmatch(r"(deparse_\w+)\(\)", statement)
        if invalid:
            valid_headers.discard(invalid[1])
        elif made_valid:
            valid_headers.add(made_valid[1])
            headers.setdefault(made_valid[1], bytes(sum(width for _, width in header_fields(made_valid[1])) // 8))
        elif field:
            operand = re.fullmatch(r"hdr\.(\w+)\.(\w+)", field[3])
            value = header_field(headers, operand[1], operand[2]) if operand else number(field[3])
            headers.setdefault(field[1], bytes(sum(width for _, width in header_fields(field[1])) // 8))
            assign_header_field(headers, field[1], field[2], value)
        elif assign:
            operand = re.fullmatch(r"hdr\.(\w+)\.(\w+)", assign[2])
            flags[assign[1]] = header_field(headers, operand[1], operand[2]) if operand else number(assign[2])
        elif call:
            prepare_deparse_headers(call[1], headers, flags, valid_headers)
        else:
            raise AssertionError("unexpected deparse-preparation statement: " + statement)
    return valid_headers


def update_valid_deparser_checksums(headers, metadata, valid_headers):
    """Evaluate emitted checksum tuples only; this is an independent byte check."""
    deparser = block(SOURCE, "control n_IgDeparser(")
    for target, arguments in re.findall(r"hdr\.(\w+)\.checksum=\w+\.update\(\{([^}]+)\}\)", deparser):
        if target not in valid_headers:
            continue
        packed, total = 0, 0
        for operand in map(str.strip, arguments.split(",")):
            field = re.fullmatch(r"hdr\.(\w+)\.(\w+)", operand)
            meta = re.fullmatch(r"m\.(\w+)", operand)
            if field:
                name, member = field.groups()
                width = dict(header_fields(name))[member]
                value = header_field(headers, name, member)
            elif meta:
                member = meta[1]
                width = int(re.search(r"bit<(\d+)>\s+" + member + ";", block(SOURCE, "struct n_meta_t"))[1])
                value = metadata[member]
            else:
                width = int(re.fullmatch(r"(\d+)w(?:0x[0-9a-fA-F]+|\d+)", operand)[1])
                value = number(operand)
            total += width
            packed = (packed << width) | value
        if total % 16:
            raise AssertionError("checksum tuple is not word aligned")
        assign_header_field(headers, target, "checksum", checksum(packed.to_bytes(total // 8, "big")))


def normalization_paths():
    """Trace the actual parser graph until the native Ethernet parser begins."""
    parser = block(SOURCE, "parser n_IgParser(")
    states = {name: block(parser, "state " + name + "{")
              for name in re.findall(r"\bstate\s+(\w+)\{", parser)}

    def visit(name, path):
        if name == "eth":
            yield path
            return
        if name in ("accept", "reject"):
            return
        if name in path:
            raise AssertionError("unexpected normalization parser cycle")
        transition = states[name].split("transition", 1)[1]
        targets = re.findall(r":(\w+);", transition) if transition.lstrip().startswith("select") else re.findall(r"^\s*(\w+);", transition)
        for target in dict.fromkeys(targets):
            yield from visit(target, path + [name])

    return states, list(visit("normalized", []))


class SplitNFunctionalContracts(unittest.TestCase):
    def test_functional_source_is_present(self):
        self.assertTrue(SOURCE_PATH.exists())

    def test_frozen_sources_remain_exact(self):
        expected = {
            "response_only_split_n.p4": "4c1fe06b74f0507770158bc47fb915875ac8a21b3a453e8b182d85c0ace56dc4",
            "response_only_split_n_compact.p4": "bac8b25c95608568162df55c1767d2b259ad95ad9698b60569472d88984f7734",
            "response_only_split_n_quick.p4": "76ad72dd2d52b8c2b699c7ba4a6448f59ce953dfecceaeec780af45559605f05",
        }
        for name, digest in expected.items():
            self.assertEqual(hashlib.sha256((ROOT / "p4" / name).read_bytes()).hexdigest(), digest)

    def test_all_archived_tail_bytes_roundtrip_with_original_crc_proof(self):
        samples = json.loads(ARCHIVE.read_text())["samples"]
        self.assertEqual(len(samples), 16)
        for row in samples:
            native = bytes.fromhex(row["native"])[292:]
            proof, compact = split_tail(native)
            self.assertEqual(len(compact), 64)
            self.assertEqual(restore_tail(proof, compact), native)
            self.assertEqual(compact[43:], native[64:])

    def test_native_and_virtual_tcp_checksums_are_distinct_and_verifiable(self):
        native = bytes.fromhex(json.loads(ARCHIVE.read_text())["samples"][0]["native"])[292:]
        proof, compact = split_tail(native)
        ip_pair = bytes.fromhex("0a0a0a010a0a0a02")
        options = bytes.fromhex("0101080a1122334455667788")
        base = struct.pack("!HHIIBBHHH", 20000, 54321, 0xfffffff0, 0x10203040, 0x80, 0x18, 32768, 0, 0)
        old_pseudo = ip_pair + struct.pack("!BBH", 0, 6, 32 + len(native))
        new_pseudo = ip_pair + struct.pack("!BBH", 0, 6, 32 + len(compact))
        old = checksum(old_pseudo + base + options + native)
        new = checksum(new_pseudo + base + options + compact)
        self.assertNotEqual(old, new)
        original_base = base[:16] + struct.pack("!H", old) + base[18:]
        self.assertEqual(sum16(old_pseudo + original_base + options + restore_tail(proof, compact)), 65535)
        damaged = bytearray(compact)
        damaged[-4] ^= 1
        self.assertNotEqual(sum16(old_pseudo + original_base + options + restore_tail(proof, damaged)), 65535)

    def test_private_envelope_preserves_full_native_bytes_with_direct_checksums(self):
        private = block(SOURCE, "state split_work_proof{")
        self.assertIn("pkt.extract(hdr.t0)", private)
        self.assertIn("transition eth", private)
        self.assertNotIn("pkt.extract(hdr.origin)", private)
        self.assertNotIn("split_crc_proof", SOURCE)
        # Existing extracted ingress prefix16 plus20B internal work and native network66.
        self.assertEqual(16 + 20 + 66 + 292, 394)
        self.assertEqual(16 + 20 + 66 + 85, 187)

    def test_native_work_has_scoped_provenance_and_no_reconstructed_parser_constants(self):
        reserved = block(SOURCE, "state envelope_reserved{")
        self.assertIn("16w0x4c53:split_work_event", reserved)
        public = block(SOURCE, "state split_last_fb{")
        self.assertIn("split_public_b1", public)
        self.assertNotIn("split_private", public)
        parser = block(SOURCE, "state split_work_event{")
        self.assertIn("16w0x0120", parser)
        self.assertIn("16w0x0324", parser)
        native_parser = block(SOURCE, "parser n_IgParser(")
        self.assertNotIn("state split_private_ip", native_parser)
        self.assertNotIn("hdr.ip.setValid()", native_parser)
        self.assertNotIn("hdr.tcp.setValid()", native_parser)
        self.assertIn("pkt.extract(hdr.ip);ic.add(hdr.ip)", native_parser)

    def test_context_metadata_is_selected_after_parser_from_actual_extracted_source(self):
        states, paths = normalization_paths()
        self.assertEqual(len(paths), 4)
        for path in paths:
            with self.subTest(path=path):
                packet_writes = [write for state in path for write in
                                 re.findall(r"m\.(wire_ack|normalized_epoch)=([^;]+);", states[state])]
                self.assertEqual(packet_writes, [])
                extracts = [name for state in path for name in re.findall(r"pkt.extract\(hdr\.(\w+)\)", states[state])]
                flags = {field: 0 for field in ("lap", "committed")}
                for state in path:
                    flags.update({field: number(value) for field, value in
                                  re.findall(r"m\.(lap|committed)=(1w[01]);", states[state])})
                action, args = lookup("input_context", {"hdr.origin.isValid()": "origin" in extracts,
                                                       "m.lap": flags["lap"], "m.committed": flags["committed"]})
                self.assertEqual(args, ())
                assignments = dict(re.findall(r"m\.(wire_ack|normalized_epoch)=([^;]+);",
                                              block(SOURCE, "action " + action + "()")))
                expected = ({"wire_ack": "hdr.origin.wire_ack", "normalized_epoch": "hdr.origin.normalized_epoch"}
                            if "split_sync_return" in path else
                            {"wire_ack": "hdr.work_generation.generation", "normalized_epoch": "hdr.envelope.epoch"})
                self.assertEqual(assignments, expected)

    def test_normalization_metadata_repair_keeps_exact_input_extractions_and_e8_proof(self):
        states, paths = normalization_paths()
        for path in paths:
            extracts = [name for state in path for name in re.findall(r"pkt.extract\(hdr\.(\w+)\)", states[state])]
            expected = ["envelope", "work_generation", "expected_cell", "event"]
            if "split_sync_return" in path:
                expected += ["t0", "origin"]
                self.assertIn("m.split_sync_return=1w1", states["split_sync_return"])
                self.assertIn("m.stage=2w3", states["split_sync_return"])
                self.assertIn("m.kind=8w37", states["split_sync_return"])
            self.assertEqual(extracts, expected)
        self.assertIn("(8w3,16w0):split_sync_return_code", states["normalized"])
        self.assertIn("8w37:split_sync_return", states["split_sync_return_code"])

    def test_parser_context_has_no_historical_field_copies_or_double_writes(self):
        parser = block(SOURCE, "parser n_IgParser(")
        for field in ("wire_ack", "normalized_epoch"):
            self.assertEqual(re.findall(r"m\." + field + r"=([^;]+);", parser), ["32w0"])
        self.assertEqual(parser.count("pkt.extract(hdr.origin)"), 1)
        self.assertNotIn("hdr.origin.setValid()", parser)

    def test_context_selection_precedes_all_consumers_and_keeps_origin_priority(self):
        control = block(SOURCE, "control n_Ingress(")
        apply = block(control, "apply{")
        self.assertEqual(SOURCE.count("input_context.apply()"), 1)
        first_table = re.search(r"(\w+)\.apply\(\)", apply)
        self.assertEqual(first_table[1], "input_context")
        self.assertNotRegex(apply[:first_table.start()], r"(?:m\.(?:wire_ack|normalized_epoch)|hdr\.(?:origin|work_generation|envelope))")
        for origin in (False, True):
            for lap in (0, 1):
                for committed in (0, 1):
                    with self.subTest(origin=origin, lap=lap, committed=committed):
                        action, args = lookup("input_context", {"hdr.origin.isValid()": origin,
                                                               "m.lap": lap, "m.committed": committed})
                        expected = "recover_origin_context" if origin else "recover_tev_context" if lap or committed else "NoAction"
                        self.assertEqual((action, args), (expected, ()))
        for action in ("recover_origin_context", "recover_tev_context"):
            body = block(SOURCE, "action " + action + "()")
            statements = [statement.strip() for statement in body.split("{", 1)[1].rsplit("}", 1)[0].split(";") if statement.strip()]
            self.assertEqual(len(statements), 2)
            self.assertTrue(all(re.fullmatch(r"m\.(?:wire_ack|normalized_epoch)=hdr\.[\w.]+", statement) for statement in statements))

    def test_omitted_network_constants_are_proven_before_mint(self):
        table = block(SOURCE, "table split_public_constants{")
        for item in ("16w0x0800", "4w4", "4w5", "8w6", "16w20000", "LIN_SPLIT_MASTER_PORT", "4w8", "4w0", "16w0", "16w0x0101", "16w0x080a"):
            self.assertIn(item, table)
        self.assertIn("split_public_constants.apply()", block(SOURCE, "control n_Ingress("))

    def test_tail_full_tcp_result_is_not_overwritten_by_shallow_admission(self):
        table = block(SOURCE, "table crc_t{")
        self.assertIn("(8w11,_,2w2):crc_head_first()", table)
        for part in ("b1", "b2", "b3", "b4"):
            state = block(SOURCE, "state split_public_" + part + "{")
            self.assertIn("pkt.extract(hdr.split_" + part + ")", state)
            self.assertIn("tc.subtract(hdr.split_" + part + ")", state)
        self.assertIn("transition finish", block(SOURCE, "state split_public_b4{"))
        self.assertIn("m.tcp_sum=tc.get()", block(SOURCE, "state finish{"))
        crcs = block(SOURCE, "table split_tail_crc_t{")
        self.assertIn("const default_action=split_private_crcs()", crcs)

    def test_final_carrier_uses_exact_x_contract_and_nonzero_epoch_generation(self):
        child = block(SOURCE, "action emit_split_child()")
        tail = block(SOURCE, "action emit_split_tail()")
        self.assertIn("hdr.event.code=8w34", child)
        self.assertIn("hdr.event.code=8w35", tail)
        self.assertIn("hdr.work_generation.generation=hdr.envelope.epoch", child)
        self.assertIn("hdr.expected_cell.expected_cell=hdr.t0.t0q", child)
        deparser = block(SOURCE, "control n_IgDeparser(")
        self.assertIn("m.tcp_length=16w96", block(SOURCE, "action deparse_checksum_context()"))
        self.assertIn("m.split_checksum_ts0=hdr.rts0.v", SOURCE)
        self.assertIn("m.split_checksum_ts1=hdr.rts1.v", SOURCE)
        self.assertIn("hdr.split_tail_tcp.checksum=split_tail_tcp_new.update", deparser)

    def test_checksum_tuples_have_no_nonzero_literals_or_invalid_header_reads(self):
        deparser = block(SOURCE, "control n_IgDeparser(")
        for arguments in re.findall(r"\.update\(\{([^}]+)\}\)", deparser):
            literals = re.findall(r"\b\d+w(?:0x[0-9a-fA-F]+|\d+)\b", arguments)
            self.assertTrue(all(number(value) == 0 for value in literals), literals)
        context = block(SOURCE, "action deparse_checksum_context()")
        for field, original in (("version", "hdr.ip.version"), ("ihl", "hdr.ip.ihl"), ("proto", "hdr.ip.proto"),
                                ("sport", "hdr.tcp.sport"), ("dport", "hdr.tcp.dport"),
                                ("offset", "hdr.tcp.offset"), ("reserved", "hdr.tcp.reserved")):
            self.assertIn("m.split_checksum_" + field + "=" + original, context)
        tail = block(SOURCE, "action deparse_prepare_tail()")
        self.assertIn("deparse_checksum_context()", tail)
        self.assertNotIn("deparse_checksum_context()", block(SOURCE, "action deparse_compact_tail_virtual()"))

    def test_compact_preparation_is_early_and_cannot_enable_emission(self):
        control = block(SOURCE, "control n_Ingress(")
        for name in ("deparse_copy_network", "deparse_copy_tail_network", "deparse_checksum_context", "deparse_prepare_tail"):
            action = block(SOURCE, "action " + name + "()")
            self.assertNotIn(".setValid()", action)
            self.assertNotIn(".setInvalid()", action)
            # Draft preparation never writes the genuine input headers.
            self.assertNotRegex(action, r"hdr\.(?:eth|ip|tcp|rts0|rts1|first|split_b[1234])\.\w+=")
        for name in ("deparse_compact", "deparse_compact_tail_virtual"):
            late = block(SOURCE, "action " + name + "()")
            self.assertNotIn("deparse_copy_network()", late)
            self.assertNotIn("deparse_checksum_context()", late)
            self.assertNotRegex(late, r"hdr\.\w+\.\w+=")
        self.assertEqual(SOURCE.count("split_prepare_layout.apply()"), 1)
        self.assertLess(control.index("split_prepare_layout.apply()"), control.index("normalization_scope.apply()"))
        self.assertEqual(lookup("split_prepare_layout", {"m.split_shape": 0}), ("NoAction", ()))
        self.assertEqual(lookup("split_prepare_layout", {"m.split_shape": 1}), ("deparse_copy_network", ()))
        self.assertEqual(lookup("split_prepare_layout", {"m.split_shape": 2}), ("deparse_prepare_tail", ()))

    def test_tail_checksum_aliases_are_valid_only_for_the_qualified_tail(self):
        early = block(SOURCE, "action deparse_prepare_tail()")
        late = block(SOURCE, "action deparse_compact_tail_virtual()")
        deparser = block(SOURCE, "control n_IgDeparser(")
        targets = re.findall(r"hdr\.(\w+)\.checksum=\w+\.update", deparser)
        self.assertEqual(targets, ["split_tail_ip", "split_tail_tcp"])
        layout = block(SOURCE, "table split_deparse_layout{")
        self.assertIn("m.split_private:exact", layout)
        self.assertIn("(1w1,2w2,8w11,8w35):deparse_compact_tail_virtual()", layout)
        for name in ("split_tail_ip", "split_tail_tcp"):
            self.assertNotIn("hdr." + name + ".setValid()", early)
            self.assertIn("hdr." + name + ".setValid()", late)
            self.assertEqual(SOURCE.count("hdr." + name + ".setValid()"), 1)
            self.assertNotIn("hdr." + name + ".setValid()", block(SOURCE, "action deparse_compact()"))
        self.assertNotIn("deparse_compact()", late)
        self.assertNotIn("split_ip_checksum", SOURCE)
        self.assertNotIn("split_tail_checksum", SOURCE)

    def test_late_layout_provenance_is_immutable_trusted_parser_scope(self):
        parser = block(SOURCE, "parser n_IgParser(")
        control = block(SOURCE, "control n_Ingress(")
        self.assertIn("bit<1> split_private;", SOURCE)
        self.assertIn("m.split_private=1w0", block(SOURCE, "state start{"))
        self.assertIn("m.split_private=1w1", block(SOURCE, "state split_work_proof{"))
        self.assertEqual(re.findall(r"m\.split_private=(1w[01])", parser), ["1w0", "1w1"])
        self.assertNotRegex(control, r"m\.split_private=")
        for table_name in ("split_deparse_layout", "abort_t0_scope"):
            table_key = block(block(SOURCE, "table " + table_name + "{"), "key=")
            self.assertIn("m.split_private:exact", table_key)
            self.assertNotIn("m.split_carrier", table_key)
        self.assertIn("16w0x4c53:split_work_event", block(SOURCE, "state envelope_reserved{"))
        self.assertNotIn("m.split_private", block(SOURCE, "state split_sync_return{"))

    def test_generated_checksum_headers_have_no_impossible_parsed_valid_dependency(self):
        native_parser = block(SOURCE, "parser n_IgParser(")
        native_control = block(SOURCE, "control n_Ingress(")
        # These aliases are generated only at the final x handoff. A fresh parse
        # leaves them invalid; they never have a parsed-valid bit to reset later.
        for name in ("split_eth", "split_ip", "split_tcp", "split_tail_ip", "split_tail_tcp", "split_u0", "split_u1", "split_b2_compact"):
            self.assertNotRegex(native_parser, r"pkt\.extract\(hdr\." + name + r"\b")
            self.assertFalse("hdr." + name + ".setInvalid()" in native_control,
                             name + " has no parsed-valid bit for the compiler's reset pass")
            self.assertIn("hdr." + name + ".setValid()", native_control)

    def test_deparser_has_unconditional_tail_checksums_and_unconditional_emits(self):
        deparser = block(SOURCE, "control n_IgDeparser(")
        guards = re.findall(r"if\s*\(([^)]+)\)", deparser)
        self.assertEqual(guards, [])
        self.assertNotIn("&&", deparser)
        self.assertNotIn("else", deparser)
        self.assertNotIn("hdr.split_ip.checksum=hdr.ip.checksum", deparser)
        self.assertNotIn("hdr.split_tcp.checksum=hdr.tcp.checksum", deparser)
        self.assertNotRegex(deparser, r"\bhdr\.(?:ip|tcp)\.")
        emits = re.findall(r"pkt.emit\(hdr\.(\w+)\)", deparser)
        self.assertEqual(len(emits), len(set(emits)))
        self.assertEqual(SOURCE.count("split_deparse_layout.apply()"), 1)

    def test_control_selected_validity_preserves_native_and_compact_packet_bytes(self):
        sample = bytes.fromhex(json.loads(ARCHIVE.read_text())["samples"][0]["native"])
        first, tail = sample[:292], sample[292:]
        proof, compact = split_tail(tail)
        eth = bytes.fromhex("00112233445566778899aabb0800")
        ts = bytes.fromhex("0101080a1122334455667788")

        def network_for(payload):
            ip = struct.pack("!BBHHHBBHII", 0x45, 0, 52 + len(payload), 7, 0x4000, 64, 6, 0,
                             0x0a0a0a01, 0x0a0a0a02)
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
            tcp = struct.pack("!HHIIBBHHH", 20000, 54321, 0xfffffff0, 0x10203040, 0x80, 0x18, 32768, 0, 0)
            pseudo = ip[12:] + struct.pack("!BBH", 0, 6, 32 + len(payload))
            tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + ts + payload)) + tcp[18:]
            return {"eth": eth, "ip": ip, "tcp": tcp, "rts0": ts[:2], "rts1": ts[2:4], "rts": ts[4:]}

        def compact_network(network):
            ip, tcp = network["ip"], network["tcp"]
            return eth[:12] + ip[1:9] + ip[10:] + tcp[4:12] + tcp[13:18] + ts[4:]

        # Match the native parser: generated compact aliases start invalid on
        # every public/private visit. Draft bytes may exist early without validity.
        first_headers = {"dl": first[:10], "first": first[10:28], "split_first_blocks": first[28:280],
                         "split_first_tail": first[280:292]}
        tail_headers = {"dl": tail[:10], "first": tail[10:28], "split_b1": tail[28:46], "split_b2": tail[46:64],
                        "split_b3": tail[64:82], "split_b4": tail[82:]}
        emits = re.findall(r"pkt.emit\(hdr\.(\w+)\)", block(SOURCE, "control n_IgDeparser("))
        cases = [(0, 1, 1, 32, first_headers, False), (1, 1, 1, 32, first_headers, False),
                 (1, 1, 11, 34, first_headers, True), (0, 2, 11, 35, tail_headers, False),
                 (1, 2, 1, 33, tail_headers, False), (1, 2, 11, 35, tail_headers, True)]
        for private, shape, phase, code, payload_headers, compact_output in cases:
            with self.subTest(private=private, shape=shape, phase=phase, code=code):
                native = first if shape == 1 else tail
                network = network_for(native)
                standard_network = eth + network["ip"] + network["tcp"] + ts
                output_payload = compact if compact_output and shape == 2 else native
                expected = ((compact_network(network_for(output_payload)) if compact_output else standard_network)
                            + output_payload)
                action, args = lookup("split_deparse_layout", {"m.split_private": private, "m.split_shape": shape,
                                                               "hdr.event.phase": phase, "hdr.event.code": code})
                self.assertEqual(args, ())
                headers, flags = network | payload_headers, {}
                valid = set(headers)
                early, args = lookup("split_prepare_layout", {"m.split_shape": shape})
                self.assertEqual(args, ())
                prepare_deparse_headers(early, headers, flags, valid)
                self.assertEqual(b"".join(headers[name] for name in emits if name in valid),
                                 standard_network + native)
                prepare_deparse_headers(action, headers, flags, valid)
                update_valid_deparser_checksums(headers, flags, valid)
                self.assertEqual(b"".join(headers[name] for name in emits if name in valid), expected)
                if compact_output and shape == 1:
                    self.assertEqual(headers["split_ip"][-10:-8], network["ip"][10:12])
                    self.assertEqual(headers["split_tcp"][-2:], network["tcp"][16:18])
                if shape == 2:
                    expected_context = {"version": 4, "ihl": 5, "proto": 6, "sport": 20000,
                                        "dport": 54321, "offset": 8, "reserved": 0,
                                        "ts0": 0x0101, "ts1": 0x080a}
                    for field, value in expected_context.items():
                        self.assertEqual(flags["split_checksum_" + field], value)
                    self.assertEqual(flags["tcp_length"], 96)

    def test_completion_replaces_phase_two_hop_and_keeps_owner_until_return(self):
        vals = {"m.work_phase": 2, "m.epoch_diff": 0, "m.kind": 37, "m.stage": 2, "m.owner_diff": 0}
        self.assertEqual(lookup("continuation_t", vals), ("split_sync_before_retire", ()))
        sync = block(SOURCE, "action split_sync_before_retire()")
        self.assertIn("hdr.event.phase=8w0xe8", sync)
        self.assertIn("hdr.event.code=8w37", sync)
        self.assertIn("hdr.event.reserved=16w0x4c53", sync)
        self.assertIn("tm.ucast_egress_port=n_N_ACK_RETURN", sync)
        self.assertNotIn("setInvalid", sync)
        base = {"m.split_sync_return": 1, "m.stage": 3, "m.kind": 37, "m.work_phase": 3,
                "m.epoch_diff": 0, "hdr.expected_cell.expected_cell[31:16]": 19, "hdr.t0.t0q": 73,
                "m.split_sync_epoch_diff": 0}
        self.assertEqual(lookup("split_retire_command", base), ("split_retire", ()))
        for key, value in (("m.split_sync_return", 0), ("m.work_phase", 0), ("m.epoch_diff", 1),
                           ("hdr.expected_cell.expected_cell[31:16]", 5), ("hdr.t0.t0q", 0),
                           ("m.split_sync_epoch_diff", 1)):
            self.assertEqual(lookup("split_retire_command", base | {key: value}), ("NoAction", ()))

    def test_split_retirement_uses_early_fullword_expected_and_preserves_generation(self):
        control = block(SOURCE, "control n_Ingress(")
        apply = block(control, "apply{")
        self.assertIn("m.expected=hdr.expected_cell.expected_cell", apply[:apply.index("input_context.apply()")])
        # Prior helpers never write the expected word; owner_command is the only
        # earlier owner writer and selects NoAction for a checked E8 return.
        prefix = apply[apply.index("input_context.apply()"):apply.index("split_retire_command.apply()")]
        for table_name in re.findall(r"(\w+)\.apply\(\)", prefix):
            if table_name == "owner_command":
                self.assertEqual(lookup(table_name, {"m.stage": 3, "m.kind": 37,
                                                    "m.work_phase": 3, "m.epoch_diff": 0}), ("NoAction", ()))
                continue
            table = block(SOURCE, "table " + table_name + "{")
            names = re.findall(r"\b(\w+);", block(table, "actions="))
            for name in names:
                if name != "NoAction":
                    self.assertNotIn("m.expected=", block(SOURCE, "action " + name + "("),
                                     "early expected owner word changed before retirement")
        retire = block(SOURCE, "action split_retire()")
        self.assertNotIn("m.expected=", retire)
        self.assertIn("m.owner_op=1w1", retire)
        expression = re.search(r"m.desired=([^;]+);", retire)[1]
        cas = block(SOURCE, ">>(owner) compare_owner=")
        self.assertIn("r=v-m.expected", cas)
        self.assertIn("if(v==m.expected){v=m.desired;}", cas)
        for generation in (1, 73, 0x8000, 0xffff):
            expected = (19 << 16) | generation
            operands = expression.split("++")
            self.assertEqual(len(operands), 2)
            self.assertEqual(operands[1], "hdr.expected_cell.expected_cell[15:0]")
            desired = (number(operands[0]) << 16) | (expected & 0xffff)
            self.assertEqual(desired, (5 << 16) | generation)
            for observed in (expected, expected ^ 1, (5 << 16) | generation, (19 << 16) | (generation ^ 0x8000)):
                difference = (observed - expected) & 0xffffffff
                resulting_owner = desired if observed == expected else observed
                self.assertEqual(difference == 0, observed == expected)
                self.assertEqual(resulting_owner, (5 << 16) | generation if observed == expected else observed)

    def test_final_ack_is_ordinary_only_after_successful_retirement_cas(self):
        vals = {"m.work_phase": 3, "m.epoch_diff": 0, "m.kind": 37, "m.stage": 3,
                "m.owner_op": 1, "m.owner_diff": 0}
        self.assertEqual(lookup("continuation_t", vals), ("terminal_ack", ()))
        self.assertNotEqual(lookup("continuation_t", vals | {"m.owner_op": 0}), ("terminal_ack", ()))
        parser = block(SOURCE, "state split_sync_return{")
        self.assertIn("m.split_sync_return=1w1", parser)
        self.assertIn("m.stage=2w3", parser)

    def test_cached_retired_proof_cannot_quarantine_genuine_duplicate_ack(self):
        vals = {"m.stage": 0, "m.packet_kind": 3, "m.observed": (5 << 16) | 9, "m.split_ack_proof": 131}
        self.assertEqual(lookup("retired_proof_scope", vals), ("scope_ordinary_ack", ()))
        self.assertEqual(lookup("retired_proof_scope", vals | {"m.observed": (19 << 16) | 9}), ("NoAction", ()))

    def test_late_genuine_read_ack_keeps_the_same_tag_after_either_child(self):
        base = {"m.kind": 10, "m.direction": 2, "m.server_diff": 0,
                "m.diff_application": 0x101, "m.split_tag": 73,
                "m.split_epoch_ok": 1, "m.split_protocol_ok": 1}
        for owner, delta in ((17, -292), (18, -377), (19, -377)):
            values = base | {"m.observed": (owner << 16) | 5, "m.client_diff": delta & 0xffffffff}
            self.assertEqual(lookup("first_event", values), ("first_split", (10,)))
            self.assertNotEqual(lookup("first_event", values | {"m.split_epoch_ok": 0}), ("first_split", (10,)))

    def test_quarantined_connection_allows_proven_ack_progress_but_no_completion(self):
        base = {"m.kind": 3, "m.observed": (6 << 16) | 5, "m.direction": 1,
                "m.split_tag": 73, "m.split_epoch_ok": 1, "m.split_protocol_ok": 1,
                "m.split_ack_span": 377}
        for proof, kind in ((130, 38), (131, 39)):
            values = base | {"m.split_ack_proof": proof}
            self.assertEqual(lookup("first_event", values), ("first_split", (kind,)))
            self.assertNotEqual(lookup("first_event", values | {"m.split_epoch_ok": 0}), ("first_split", (kind,)))
        self.assertNotEqual(lookup("first_event", base | {"m.split_ack_proof": 131}), ("first_split", (37,)))

    def test_abort_carrier_retains_parseable_work_proof_until_terminal(self):
        parser = block(SOURCE, "state split_work_event{")
        for phase in (1, 2, 3):
            self.assertIn("16w0x%02xff:split_work_proof" % phase, parser)
        for name in ("action go_ret_abort()", "action abort_work()"):
            action = block(SOURCE, name)
            self.assertNotRegex(action, r"\bif\s*\(")
            self.assertIn("m.return_abort=(bit<1>)(8w1)", action)
        body = block(SOURCE, "control n_Ingress(")
        self.assertIn("m.split_carrier==1w1&&(m.network_valid==1w0||m.kind==8w255)){go_ret_abort()", body)

    def test_abort_t0_scope_preserves_split_tag_and_legacy_stripping(self):
        for abort in (0, 1):
            for private in (0, 1):
                expected = "strip_abort_t0" if abort == 1 and private == 0 else "NoAction"
                self.assertEqual(lookup("abort_t0_scope", {"m.return_abort": abort,
                                                           "m.split_private": private}),
                                 (expected, ()))
        strip = block(SOURCE, "action strip_abort_t0()")
        self.assertEqual(strip.split("{", 1)[1].rsplit("}", 1)[0], "hdr.t0.setInvalid();")
        body = block(SOURCE, "control n_Ingress(")
        self.assertIn("m.return_abort=(bit<1>)(8w0)", body)
        self.assertLess(body.index("continuation_t.apply()"), body.index("abort_t0_scope.apply()"))
        self.assertLess(body.index("abort_t0_scope.apply()"), body.index("split_deparse_layout.apply()"))

    def test_functional_placement_uses_physical_budget_instead_of_old_stage_nine_pin(self):
        n_source = SOURCE.split("/* Generated isolated E protected reconnect candidate. */", 1)[0]
        self.assertNotIn("@stage(9)", n_source)

    def test_full_first_parser_checks_every_original_byte_and_keeps_counter_continuation(self):
        rows = json.loads(ARCHIVE.read_text())["samples"]
        for row in rows:
            native = bytes.fromhex(row["native"])
            first, tail = native[:292], native[292:]
            _, user0 = decode_frame(first)
            _, user1 = decode_frame(tail)
            self.assertEqual((len(user0), len(user1)), (250, 65))
            self.assertEqual(user0[26:31], bytes.fromhex("1e01000029"))
            self.assertEqual(user0[241:246], bytes.fromhex("1401000007"))
            self.assertEqual(user1[37:42], bytes.fromhex("0a02000016"))
            # First counter point is five bytes: four in frame0, one in frame1.
            app = user0[1:] + user1[1:]
            self.assertEqual(app[245:250], user0[246:250] + user1[1:2])
            reconstructed = first[:28] + b"".join(first[28 + 18*i:46 + 18*i] for i in range(14)) + first[280:292]
            self.assertEqual(reconstructed, first)
        # Public and admitted private work now enter the same actual native parser graph.
        self.assertIn("transition eth", block(SOURCE, "state split_work_proof{"))
        for i in range(14):
            state = block(SOURCE, "state split_public_first_block_%d{" % i)
            self.assertIn("pkt.extract(hdr.split_first_blocks[%d])" % i, state)
            self.assertIn("tc.subtract(hdr.split_first_blocks[%d])" % i, state)
        final = block(SOURCE, "state split_public_first_tail{")
        self.assertIn("pkt.extract(hdr.split_first_tail)", final)
        self.assertIn("transition finish", final)
        table = block(SOURCE, "table crc_t{")
        self.assertIn("(8w11,_,2w1):crc_head_first()", table)
        deparser = block(SOURCE, "control n_IgDeparser(")
        self.assertIn("pkt.emit(hdr.split_first_blocks)", deparser)
        self.assertIn("pkt.emit(hdr.split_first_tail)", deparser)

    def test_crc_groups_cover_each_remaining_first_piece_block_in_existing_four_visits(self):
        covered = set()
        for column in range(4):
            table = block(SOURCE, "table split_first_crc%d_t{" % column)
            rows = re.findall(r"(2w[0-3]):(\w+)\(\);", block(table, "const entries"))
            self.assertEqual(len(rows), 4)
            for phase, action in rows:
                stage = number(phase)
                if stage == 3 and column == 3:
                    self.assertEqual(action, "split_first_crc_pad")
                    continue
                index = stage * 4 + column
                body = block(SOURCE, "action split_first_crc%d_%d()" % (column, stage))
                marker = "hdr.split_first_blocks[%d]" % index if index < 14 else "hdr.split_first_tail"
                self.assertIn(marker, body)
                self.assertNotIn(index, covered)
                covered.add(index)
        self.assertEqual(covered, set(range(15)))
        layout = block(SOURCE, "table split_first_crc_guard{")
        for signature in ("16w0x1e01", "24w0x000029", "40w0x1401000007"):
            self.assertIn(signature, layout)
        body = block(SOURCE, "control n_Ingress(")
        self.assertIn("m.kind==8w255", body)

    def test_existing_134_byte_integrity_path_is_checked_against_functional_tables(self):
        previous = legacy_contracts.SOURCE
        try:
            legacy_contracts.SOURCE = SOURCE
            case = legacy_contracts.SplitNSourceChecks()
            case.test_primary_integrity_fixture_uses_legacy_response_binding_after_tagged_request()
            case.test_first_then_last_and_last_then_first()
            case.test_transport_and_application_identity_are_required()
        finally:
            legacy_contracts.SOURCE = previous

    def test_canonical_t_e_x_suffix_remains_unchanged_for_root_integration(self):
        marker = "/* Generated isolated E protected reconnect candidate. */"
        old = (ROOT / "p4/response_only_split_n.p4").read_text()
        self.assertEqual(SOURCE[SOURCE.index(marker):], old[old.index(marker):])


if __name__ == "__main__":
    unittest.main()
