"""Source-bound SBO construction checks; no compiler, model, network or hardware.

Two expected failures retain rejected exploratory designs: prepared-only
construction cannot reproduce c72's busy-account native forwarding, and a full
backup exceeds the parser bound. Do not count them as passing behavior gates.
These tests execute scalar P4 assignments and lookup rows, not the target
pipeline or its register placement.
"""
import importlib.util
import json
from functools import lru_cache
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "p4/response_only_sbo_pre_t.p4").read_text()
BASE = (ROOT / "p4/response_only.p4").read_text()
E = SOURCE.split("control r_Egress(", 1)[1].split("control r_EgDeparser(", 1)[0]
X = SOURCE.split("control x_Egress(", 1)[1].split("control x_EgDeparser(", 1)[0]
BASE_E = BASE.split("control r_Egress(", 1)[1].split("control r_EgDeparser(", 1)[0]
BASE_X = BASE.split("control x_Egress(", 1)[1].split("control x_EgDeparser(", 1)[0]
DUAL = (ROOT / "p4/response_only_sbo_dual_view.p4").read_text()
DUAL_E = DUAL.split("control r_Egress(", 1)[1].split("control r_EgDeparser(", 1)[0]
DUAL_X = DUAL.split("control x_Egress(", 1)[1].split("control x_EgDeparser(", 1)[0]
COMPACT = (ROOT / "p4/response_only_sbo_compact_view.p4").read_text()
COMPACT_E = COMPACT.split("control r_Egress(", 1)[1].split("control r_EgDeparser(", 1)[0]
COMPACT_X = COMPACT.split("control x_Egress(", 1)[1].split("control x_EgDeparser(", 1)[0]
COMPACT14 = (ROOT / "results/builds/lin_sbo_compact_14/source/response_only_sbo_compact_view.p4").read_text()
COMPACT14_E = COMPACT14.split("control r_Egress(", 1)[1].split("control r_EgDeparser(", 1)[0]
spec = importlib.util.spec_from_file_location("sbo_pre_t_oracle", ROOT / "scripts/model/relay_sbo_vectors.py")
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


def block(text, kind, name):
    match = re.search(r"\b" + kind + r"\s+" + name + r"\b", text)
    if not match:
        raise AssertionError((kind, name))
    start = text.index("{", match.start())
    end, depth = start, 1
    while depth:
        end += 1
        depth += (text[end] == "{") - (text[end] == "}")
    return text[start + 1:end]


@lru_cache(maxsize=None)
def literal_rows(name, action):
    body = block(X, "table", name)
    return {int(key): tuple(int(value) for value in re.findall(r"(?:8|16)w(\d+)", args))
            for key, args in re.findall(r"8w(\d+)\s*:\s*" + action + r"\(([^()]*)\)", body)}


@lru_cache(maxsize=None)
def header_fields(name):
    text = COMPACT if name.startswith("cv_") else SOURCE
    return [(field, int(width)) for width, field in re.findall(r"bit<(\d+)>\s+(\w+)\s*;", block(text, "header", name))]


TYPES = dict(dl="r_dl_h", cb0="r_ctl_b0_h", ctn="r_ctl_tail_n_h", cstatus="r_ctl_status_h",
             cd2="r_ctl_dl_h", cs2="r_ctl_seg2_h", cs3="r_ctl_seg3_h", ip="r_ip_h")


def expression(value, fields):
    value = value.strip()
    if "++" in value:
        left, right = value.split("++", 1)
        right_value, right_bits = expression(right, fields)
        left_value, left_bits = expression(left, fields)
        return ((left_value << right_bits) | right_value, left_bits + right_bits)
    for operator in ("^", "&", "+"):
        if operator in value:
            left, right = (expression(v, fields) for v in value.split(operator, 1))
            return ({"^": lambda: left[0] ^ right[0], "&": lambda: left[0] & right[0],
                     "+": lambda: left[0] + right[0]}[operator](), left[1])
    sliced = re.fullmatch(r"(.+)\[(\d+):(\d+)\]", value)
    if sliced:
        source, high, low = sliced.groups()
        high, low = int(high), int(low)
        return ((expression(source, fields)[0] >> low) & ((1 << (high - low + 1)) - 1), high - low + 1)
    constant = re.fullmatch(r"(?:(\d+)w)?(0x[0-9a-fA-F]+|\d+)", value)
    if constant:
        width, number = constant.groups()
        return (int(number, 0), int(width or 32))
    return fields[value]


def execute_x_transform(native, dual=False, compact=False, tos=0):
    fields, valid = {}, {"dl", "cb0", "ctn", "cstatus", "ip"}
    cursor = 0
    for header in ("dl", "cb0", "ctn", "cstatus"):
        for name, width in header_fields(TYPES[header]):
            assert width % 8 == 0
            fields["hdr." + header + "." + name] = (int.from_bytes(native[cursor:cursor + width // 8], "big"), width)
            cursor += width // 8
    assert cursor == len(native)
    fields["hdr.ip.len"] = (101, 16)
    if compact:
        fields.update({"hdr.eth.dst": (0x001122334455, 48), "hdr.eth.src": (0x001122334466, 48),
                       "hdr.tso.a": (0x0101080a, 32), "hdr.tso.b": (1, 32), "hdr.tso.c": (2, 32),
                       "hdr.ip.version": (4, 4), "hdr.ip.ihl": (5, 4), "hdr.ip.proto": (6, 8),
                       "hdr.ip.checksum": (0x5678, 16), "hdr.tcp.checksum": (0x1234, 16),
                       "hdr.ip.tos": (tos, 8), "hdr.ip.id": (1, 16), "hdr.ip.flags": (2, 3),
                       "hdr.ip.frag": (0, 13), "hdr.ip.ttl": (64, 8),
                       "hdr.ip.src": (0xc0a80101, 32), "hdr.ip.dst": (0xc0a80102, 32)})
    status1 = fields["hdr.ctn.status"][0]
    status2 = fields["hdr.cstatus.status"][0]
    seq = fields["hdr.cb0.tpctrl"][0]
    _, contribution = literal_rows("in_ct_t", "tail_status_crc")[status1]
    next_transport, baseline = literal_rows("crc_ctl_tail2_t", "tail_sequence_crc")[seq]
    fields["m.ctcrc2"] = (contribution ^ baseline, 16)
    fields["m.ctcrc3"] = (literal_rows("status_crc_t", "status_crc")[status2][1], 16)
    fields["hdr.cs2.tpctrl"] = (next_transport, 8)
    action_text = block(COMPACT_X if compact else DUAL_X if dual else X, "action", "ctl_eligible")
    statements = re.sub(r"/\*.*?\*/", "", action_text, flags=re.S).split(";")
    if compact:
        early_copies = [statement for statement in block(COMPACT_X, "action", "in_dl").split(";")
                        if re.match(r"\s*hdr\.\w+\.\w+\s*=", statement)]
        statements = early_copies + statements
    for statement in statements:
        statement = statement.strip()
        if not statement:
            continue
        validity = re.fullmatch(r"hdr\.(\w+)\.set(Valid|Invalid)\(\)", statement)
        if validity:
            name, operation = validity.groups()
            valid.add(name) if operation == "Valid" else valid.discard(name)
        else:
            target, value = statement.split("=", 1)
            if re.fullmatch(r"hdr\.\w+", target.strip()) and re.fullmatch(r"hdr\.\w+", value.strip()):
                old, new = value.strip() + ".", target.strip() + "."
                fields.update({key.replace(old, new, 1): content for key, content in list(fields.items()) if key.startswith(old)})
                continue
            result, bits = expression(value, fields)
            fields[target.strip()] = (result & ((1 << bits) - 1), bits)
    if compact:
        # Serialize the selected prebuilt physical view; logical checksum aliases
        # are invalidated in x and do not represent an emitted packet.
        ed = COMPACT.split("control r_EgDeparser(", 1)[1].split("/* Generated isolated T reconnect candidate. */", 1)[0]
        emit = re.findall(r"pkt.emit\(hdr\.(\w+)\)", ed)
        invalid = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", block(COMPACT_E, "action", "select_compact_prepared")))
        types = {name: kind for kind, name in re.findall(r"(\w+_h)\s+(\w+)\s*;", block(COMPACT, "struct", "x_headers_t"))}
        image = b"".join(fields["hdr." + header + "." + name][0].to_bytes(width // 8, "big")
                         for header in emit if header.startswith("u_") and header in valid - invalid
                         for name, width in header_fields(types[header]))
        image += b"".join(fields["hdr.u_status." + name][0].to_bytes(width // 8, "big")
                          for name, width in header_fields(types["u_status"]))
        return image, fields
    image = b""
    for header in ("dl", "cb0", "ctn", "cstatus", "cd2", "cs2", "cs3"):
        if header in valid:
            for name, width in header_fields(TYPES[header]):
                image += fields["hdr." + header + "." + name][0].to_bytes(width // 8, "big")
    return image, fields


def first_forward_action(frontier, grant):
    # Execute the first matching const row, rather than assuming the decision.
    values = (frontier, grant, 0, 49, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x18)
    rows = block(E, "table", "classify_fwd")
    for key, action in re.findall(r"\(([^()]*)\)\s*:\s*(\w+)\([^()]*\);", rows):
        terms = [term.strip() for term in key.split(",")]
        if len(terms) != len(values):
            continue
        matches = []
        for term, actual in zip(terms, values):
            if term == "_":
                matches.append(True)
            elif "&&&" in term:
                expected, mask = (expression(part, {})[0] for part in term.split("&&&"))
                matches.append(actual & mask == expected & mask)
            else:
                matches.append(actual == expression(term, {})[0])
        if all(matches):
            return action
    raise AssertionError("no forward row")


def source_bound_nongrant_disposition(prepared):
    fields = {"v.lo": (1, 32), "v.hi": (1, 32), "m.ina": (60, 32),
              "m.leff": (49, 32), "rv": (0, 8)}
    # RegisterAction declarations place the instance name after the template.
    match = re.search(r"\(acct\)\s+acct_try\s*=\s*\{", E)
    if not match:
        raise AssertionError("acct_try definition missing")
    account = E[match.end():E.index("};", match.end())]
    condition = re.search(r"if\s*\(v.hi\s*==\s*0\)\s*\{([^{}]*)\}\s*else\s*\{([^{}]*)\}", account)
    if not condition:
        raise AssertionError("unexpected account predicate")
    branch = condition.group(1 if fields["v.hi"][0] == 0 else 2)
    for statement in branch.split(";"):
        if statement.strip():
            target, value = statement.split("=", 1)
            number, _ = expression(value, fields)
            fields[target.strip()] = (number, fields[target.strip()][1])
    action = first_forward_action(frontier=0, grant=fields["rv"][0])
    control = {"m.q": (0, 32), "m.qx": (0, 32), "m.result": (0, 8),
               "m.pad": (0, 1), "m.changed": (0, 1), "md.drop_ctl": (0, 3),
               "r_OUT_TRANSLATE": (2, 8)}
    for statement in block(E, "action", action).split(";"):
        if statement.strip():
            target, value = statement.split("=", 1)
            number, _ = expression(value, control)
            control[target.strip()] = (number, control[target.strip()][1])
    guard = re.search(r"if\s*\(hdr.ctfirst.isValid\(\)\s*&&\s*m.pad\s*==\s*1w0\)\s*\{\s*(\w+)\.apply\(\);\s*\}", E)
    if not guard:
        raise AssertionError("missing prepared nongrant guard")
    if prepared and control["m.pad"][0] == 0:
        table = block(E, "table", guard.group(1))
        drop = re.search(r"const default_action\s*=\s*(\w+)\(\)", table).group(1)
        target, value = block(E, "action", drop).strip().strip(";").split("=", 1)
        control[target.strip()] = expression(value, control)
    return fields, action, control["md.drop_ctl"][0]


class SboPreT(unittest.TestCase):
    def test_pinned_native_fixture_images(self):
        fixture = json.loads((ROOT / "tests/fixtures/vectors/relay_sbo_templates.json").read_text())
        for exchange in fixture["exchanges"]:
            native = bytes.fromhex(exchange["native"])
            image, fields = execute_x_transform(native)
            self.assertEqual(image, bytes.fromhex(exchange["image"]))
            self.assertEqual(fields["hdr.ip.len"][0], 112)
            self.assertEqual(fields["m.len_delta"][0], 11)

    def test_all_transport_sequences_and_statuses(self):
        for seq in range(64):
            for statuses in ((0, 0), (1, 0), (0, 3), (4, 5), (255, 255)):
                native = oracle.control_frame(seq, seq % 16, response=True, statuses=statuses)
                image, _ = execute_x_transform(native)
                self.assertEqual(image, oracle.control_image(native))
                first = oracle.std.deframe(image[:28])[1]
                last = oracle.std.deframe(image[28:])[1]
                self.assertEqual(first[1:] + last[1:], oracle.std.deframe(native)[1][1:])
                self.assertEqual(first[0] & 0xc0, 0x40)
                self.assertEqual(last[0], 0x80 | ((seq + 1) & 63))

    def test_all_native_status_crc_rows(self):
        for status, (native, contribution) in literal_rows("in_ct_t", "tail_status_crc").items():
            tail = bytes.fromhex("00000000") + bytes([status]) + bytes.fromhex("030101c800000000000000")
            self.assertEqual(native, oracle.std.crc(tail))
            self.assertEqual(contribution, oracle.std.crc(b"\x81" + tail[:-1]) ^ literal_rows("crc_ctl_tail2_t", "tail_sequence_crc")[192][1])
        for status, values in literal_rows("status_crc_t", "status_crc").items():
            self.assertEqual(values, (oracle.std.crc(bytes([status])),) * 2)

    def test_independent_prepared_residues(self):
        image = oracle.control_image(oracle.control_frame(63, 0, response=True, statuses=(255, 1)))
        for part in (image[:10], image[10:28], image[28:38], image[38:56], image[56:60]):
            self.assertEqual(oracle.std.crc(part), 0x993a)

    def test_prepared_parser_is_bounded_and_sequences_match(self):
        parser = SOURCE.split("parser r_EgParser(", 1)[1].split("control r_Egress(", 1)[0]
        self.assertEqual(re.findall(r"pkt.extract\(hdr\.(\w+)\)", block(parser, "state", "ctl_prepared")),
                         ["cb0", "cd2", "ctfirst"])
        self.assertEqual(sum(sum(width for _, width in header_fields(kind)) for kind in
                             ("r_dl_h", "r_ctl_b0_h", "r_ctl_dl_h", "r_ctl_cont_h")) // 8, 40)
        pairs = re.findall(r"\(8w(\d+),8w(\d+)\):NoAction\(\)", block(E, "table", "ctl_sequence_profile"))
        self.assertEqual([(int(first), int(last)) for first, last in pairs],
                         [(0x40 | seq, 0x80 | ((seq + 1) & 63)) for seq in range(64)])

    def test_no_n_or_t_logic_change(self):
        self.assertEqual(SOURCE.split("/* Canonical E source", 1)[0], BASE.split("/* Canonical E source", 1)[0])
        begin, end = "/* Generated isolated T reconnect candidate. */", "/* ==== pipe-1 egress:"
        self.assertEqual(SOURCE.split(begin, 1)[1].split(end, 1)[0], BASE.split(begin, 1)[1].split(end, 1)[0])

    def test_read_actions_and_profile_byte_exact(self):
        for name in ("prefix_mx", "prefix_full", "pad_mx", "pad_full", "crc_pl_uc", "crc_pl_uc2", "crc_co_c0", "set_tp", "in_rb0"):
            self.assertEqual(block(X, "action", name), block(BASE_X, "action", name))
        self.assertEqual(block(X, "table", "read_profile"), block(BASE_X, "table", "read_profile"))
        self.assertEqual(block(E, "table", "read_profile"), block(BASE_E, "table", "read_profile"))

    def test_final_e_owns_commitment(self):
        for name in ("front_t", "acct_t", "img_end_t", "img_start_t", "img_wend_t", "classify_fwd"):
            self.assertEqual(block(E, "table", name), block(BASE_E, "table", name))
        self.assertNotIn("Register<", X)
        self.assertNotIn("action ctl_eligible", E)
        self.assertNotIn("hdr.ip.len=", block(E, "action", "ctl_released"))
        self.assertIn("m.leff=32w49", block(E, "action", "ctl_prepared_length"))
        self.assertIn("set_ina(60)", block(E, "table", "ina_img_t"))

    def test_busy_disposition_uses_actual_account_and_classifier(self):
        account, action, drop = source_bound_nongrant_disposition(prepared=True)
        self.assertEqual(account["v.hi"][0], 50)
        self.assertEqual(account["rv"][0], 0)
        self.assertEqual(action, "out_translate")
        self.assertEqual(drop, 1)
        _, native_action, native_drop = source_bound_nongrant_disposition(prepared=False)
        self.assertEqual((native_action, native_drop), ("out_translate", 0))

    def test_dual_view_retains_native_bytes_and_selects_one_payload(self):
        for seq in (0, 1, 62, 63):
            native = oracle.control_frame(seq, seq % 16, response=True, statuses=(3, 1))
            prepared, fields = execute_x_transform(native, dual=True)
            self.assertEqual(prepared, oracle.control_image(native))
            initial = {"dl", "cb0", "ctn", "cstatus", "cd2", "cs2", "cs3", "native_dl", "native_cb0"}
            types = {**TYPES, "native_dl": "r_dl_h", "native_cb0": "r_ctl_b0_h"}
            fields.update({key.replace("hdr.native_ctn.", "hdr.ctn."): value for key, value in list(fields.items()) if key.startswith("hdr.native_ctn.")})
            fields.update({key.replace("hdr.native_cstatus.", "hdr.cstatus."): value for key, value in list(fields.items()) if key.startswith("hdr.native_cstatus.")})
            deparser = DUAL.split("control r_EgDeparser(", 1)[1].split("/* Generated isolated T reconnect candidate. */", 1)[0]
            emit = re.findall(r"pkt.emit\(hdr\.(\w+)\)", deparser)
            for action, expected in (("select_native_view", native), ("select_prepared_view", prepared)):
                invalid = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", block(DUAL_E, "action", action)))
                chosen = initial - invalid
                image = b""
                for header in emit:
                    if header in chosen:
                        for name, width in header_fields(types[header]):
                            image += fields["hdr." + header + "." + name][0].to_bytes(width // 8, "big")
                self.assertEqual(image, expected)
                self.assertNotIn("hdr.ip.len=", block(DUAL_E, "action", action))
                self.assertNotIn("crc=", block(DUAL_E, "action", action))

    def test_compact_union_selects_byte_exact_native_and_prepared_views(self):
        struct = block(COMPACT, "struct", "x_headers_t")
        types = {name: kind for kind, name in re.findall(r"(\w+_h)\s+(\w+)\s*;", struct)}
        types["u_native_offlo"] = "cv_octet_h"
        xd = COMPACT.split("control x_EgDeparser(", 1)[1]
        serialized_order = [h for h in re.findall(r"pkt.emit\(hdr\.(\w+)\)", xd) if h.startswith("u_")]
        ed = COMPACT.split("control r_EgDeparser(", 1)[1].split("/* Generated isolated T reconnect candidate. */", 1)[0]
        selected_order = [h for h in re.findall(r"pkt.emit\(hdr\.(\w+)\)", ed) if h.startswith("u_")]
        for seq in range(64):
            for statuses in ((0, 0), (3, 1), (255, 255)):
                native = oracle.control_frame(seq, seq % 16, response=True, statuses=statuses)
                prepared, fields = execute_x_transform(native, compact=True)
                self.assertEqual(prepared, oracle.control_image(native))
                def encoded(header):
                    return b"".join(fields["hdr." + header + "." + name][0].to_bytes(width // 8, "big")
                                    for name, width in header_fields(types[header]))
                carrier = b"".join(encoded(header) for header in serialized_order)
                self.assertEqual(len(carrier), 68)
                self.assertEqual(carrier[-3:], native[-3:])
                fields["hdr.u_native_offlo.v"] = fields["hdr.u_offlo.v"]
                available = set(serialized_order) | {"u_native_offlo"}
                for action, expected in (("select_compact_native", native), ("select_compact_prepared", prepared)):
                    invalid = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", block(COMPACT_E, "action", action)))
                    image = b"".join(encoded(header) for header in selected_order if header in available - invalid) + carrier[-3:]
                    self.assertEqual(image, expected)
                self.assertEqual(fields["hdr.checks.ip"][0], 0x5678)
                self.assertEqual(fields["hdr.checks.tcp"][0], 0x1234)

    def test_compact_parser_layout_is_160_bytes_without_claiming_compiler_fit(self):
        parser = COMPACT.split("parser r_EgParser(", 1)[1].split("control r_Egress(", 1)[0]
        states = ("compact_provenance", "compact_mac", "compact_ip", "compact_tcp", "compact_ts", "compact_checks",
                  "compact_link", "compact_b0", "compact_tail")
        fields = [h for state in states for h in re.findall(r"pkt.extract\(hdr\.(\w+)\)", block(parser, "state", state))]
        types = {name: kind for kind, name in re.findall(r"(\w+_h)\s+(\w+)\s*;", block(COMPACT, "struct", "r_headers_t"))}
        size = sum(sum(width for _, width in header_fields(types[h])) for h in fields) // 8
        self.assertEqual(size, 133)
        self.assertEqual(size + 27, 160)

    def test_compact_checksum_operands_are_subtracted_where_extracted(self):
        parser = COMPACT.split("parser r_EgParser(", 1)[1].split("control r_Egress(", 1)[0]
        tcp = block(parser, "state", "compact_tcp")
        checks = block(parser, "state", "compact_checks")
        residual = block(parser, "state", "compact_residual")
        self.assertIn("pkt.extract(hdr.tcp)", tcp)
        self.assertIn("tcp_old.subtract({hdr.tcp.seq,hdr.tcp.ack,hdr.tcp.window,hdr.tcp.checksum})", tcp)
        self.assertIn("native_old.subtract({hdr.tcp.seq,hdr.tcp.ack,hdr.tcp.window})", tcp)
        self.assertIn("pkt.extract(hdr.checks)", checks)
        self.assertIn("native_old.subtract({hdr.checks.tcp})", checks)
        self.assertNotIn(".subtract({", residual)
        self.assertNotIn("pkt.extract", residual)
        self.assertIn("native_old.subtract_all_and_deposit(m.native_residual)", residual)
        self.assertIn("tcp_old.subtract_all_and_deposit(m.r_residual)", residual)

    def test_compact_keeps_stream_commitment_tables(self):
        for name in ("front_t", "acct_t", "img_end_t", "img_start_t", "img_wend_t", "classify_fwd"):
            self.assertEqual(block(COMPACT_E, "table", name), block(BASE_E, "table", name))
        self.assertNotIn("Register<", COMPACT_X)
        self.assertNotIn("reject_prepared_nongrant", COMPACT_E)
        self.assertIn("select_compact_native_t.apply()", COMPACT_E)
        self.assertEqual(block(COMPACT_E, "action", "in_dl"), block(E, "action", "in_dl"))

    def test_compact_packing_does_not_rebuild_discarded_logical_headers(self):
        final = block(COMPACT_X, "action", "ctl_eligible")
        # The complete physical union is already built above invalidation.
        # Rewriting its logical input aliases creates avoidable data dependencies.
        discarded = {"eth", "ip", "tso", "dl", "cb0", "ctn", "cstatus", "cd2", "cs2", "cs3"}
        writes = set(re.findall(r"hdr\.(\w+)\.\w+\s*=(?!=)", final))
        self.assertFalse(discarded & writes, discarded & writes)
        invalid = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", final))
        self.assertLessEqual(discarded, invalid)
        self.assertIn("m.len_delta=16w11", final)

    def test_prepared_native_interval_has_one_early_length_definition(self):
        self.assertFalse("ctl_prepared_length_t" in COMPACT_E)
        table = block(COMPACT_E, "table", "leff_t")
        self.assertIn("hdr.ctfirst.isValid() : ternary", table)
        self.assertIn("(_,_,_,_,_,_,_,4w8,true):leff_off(32w0xffffffc1)", table)
        self.assertIn("(4w8,16w112):compact_ts", block(block(COMPACT, "parser", "r_EgParser"), "state", "compact_tcp"))
        self.assertEqual((112 + 0xffffffc1) & 0xffffffff, 49)
        # Restoring the added key/row yields exactly the original leff table.
        legacy = table.replace("; hdr.ctfirst.isValid() : ternary", "")
        legacy = legacy.replace("size = 9", "size = 8")
        legacy = legacy.replace("(_,_,_,_,_,_,_,4w8,true):leff_off(32w0xffffffc1);", "")
        legacy = re.sub(r", false\)(\s*: leff_off|:leff_off)", r")\1", legacy)
        self.assertEqual(legacy, block(BASE_E, "table", "leff_t"))

    def test_prepared_length_row_has_no_exact_key_wildcard(self):
        table = block(COMPACT_E, "table", "leff_t")
        kinds = re.findall(r":\s*(exact|ternary)\s*;", re.search(r"key\s*=\s*\{([^}]*)\}", table).group(1))
        rows = re.findall(r"\(([^()]*)\)\s*:\s*leff_off\(", table)
        self.assertEqual(len(rows), 9)
        for row in rows:
            terms = [term.strip() for term in row.split(",")]
            self.assertEqual(len(terms), len(kinds))
            for kind, term in zip(kinds, terms):
                if kind == "exact":
                    self.assertNotEqual(term, "_")

    def test_untagged_prepared_shape_keeps_native_interval(self):
        payload = oracle.control_image(oracle.control_frame(31, 15, response=True))
        self.assertEqual((len(payload), payload[2]), (60, 21))
        fields = {"hdr.ip.len": (52 + len(payload), 16),
                  "hdr.tso.a": (0x0101080a, 32), "hdr.dl.len": (payload[2], 8)}

        def admitted_headers(source):
            parser = block(source, "parser", "r_EgParser")
            state, headers = "ctl_len", set()
            for _ in range(12):
                if state in ("accept", "reject", "tcp_odd"):
                    return state, headers
                body = block(parser, "state", state)
                headers.update(re.findall(r"pkt.extract\(hdr\.(\w+)\)", body))
                selected = re.search(r"transition select\(([^)]+)\)\s*\{([^}]+)\}", body)
                if selected:
                    actual = expression(selected.group(1), fields)[0]
                    for row in selected.group(2).split(";"):
                        if not row.strip():
                            continue
                        key, destination = map(str.strip, row.split(":", 1))
                        if key == "default":
                            state = destination
                            break
                        terms = key.split("&&&")
                        value = expression(terms[0], fields)[0]
                        mask = expression(terms[1], fields)[0] if len(terms) == 2 else 0xffffffff
                        if actual & mask == value & mask:
                            state = destination
                            break
                else:
                    state = re.search(r"transition (\w+);", body).group(1)
            self.fail("unbounded ordinary response parser walk")

        expected = ("accept", {"tso", "dl"})
        self.assertEqual(admitted_headers(BASE), expected)
        self.assertEqual(admitted_headers(COMPACT), expected)
        self.assertEqual((fields["hdr.ip.len"][0] - 52), 60)
        self.assertIn("hdr.ctfirst.setValid()", block(block(COMPACT, "parser", "r_EgParser"), "state", "compact_alias"))

    def test_checksum_flags_do_not_depend_on_compact_view_invalidation(self):
        apply = COMPACT_E[COMPACT_E.rindex("    apply {"):]
        self.assertFalse("deparser_flags_t" in COMPACT_E)
        self.assertFalse("retire_compact_aliases_t" in COMPACT_E)
        cleanup = block(COMPACT_E, "action", "retire_compact_aliases")
        self.assertNotRegex(cleanup, r"\b(?:m\.|hdr\.prov|hdr\.u_|hdr\.ip|hdr\.tcp)")
        guarded = r"if\s*\(m\.compact\s*==\s*1w1\)\s*\{\s*retire_compact_aliases\(\);\s*\}"
        self.assertEqual(len(re.findall(guarded, apply)), 3)

        def body_at(text, opening):
            start, end, depth = text.index("{", opening), text.index("{", opening), 1
            while depth:
                end += 1
                depth += (text[end] == "{") - (text[end] == "}")
            return text[start + 1:end], end + 1

        outer_condition = "if ((bit<8>)m.dir != 0 && hdr.tcp.isValid())"
        lifetime_condition = "if (m.life_bad == 0 || (hdr.prov.kind != 8w0xe7 && m.life_bad == 32w0x80000000))"
        outer, outer_end = body_at(apply, apply.index(outer_condition))
        valid, valid_end = body_at(outer, outer.index(lifetime_condition))
        self.assertTrue(outer[valid_end:].lstrip().startswith("else"))
        bad_lifetime, _ = body_at(outer, valid_end)
        self.assertTrue(apply[outer_end:].lstrip().startswith("else"))
        fallback, _ = body_at(apply, outer_end)
        for body in (valid, bad_lifetime, fallback):
            self.assertEqual(len(re.findall(guarded, body)), 1)
        self.assertLess(valid.index("fwd_prep_t.apply()"), valid.index("retire_compact_aliases();"))
        self.assertLess(valid.index("retire_compact_aliases();"), valid.index("img_wend_t.apply()"))
        self.assertLess(bad_lifetime.index("drop_lifetime();"), bad_lifetime.index("retire_compact_aliases();"))
        self.assertLess(fallback.index("strip_provenance();"), fallback.index("retire_compact_aliases();"))
        # Original entry guards and all register/table calls retain their
        # order. Only the three branch-local cleanup calls replace the old
        # trailing checksum-flag table call.
        restored = re.sub(guarded, "", apply)
        original = COMPACT14_E[COMPACT14_E.rindex("    apply {"):].replace("deparser_flags_t.apply();", "")
        self.assertEqual(re.sub(r"\s+", "", restored), re.sub(r"\s+", "", original))
        for compact in (0, 1):
            for direction in (0, 1, 2, 3):
                for tcp_valid in (False, True):
                    for life_bad in (0, 1, 0x80000000):
                        for kind in (0xe0, 0xe5, 0xe7):
                            selected = (valid if life_bad == 0 or (kind != 0xe7 and life_bad == 0x80000000)
                                        else bad_lifetime) if direction != 0 and tcp_valid else fallback
                            # Source-bound path coverage; register contents
                            # are not executed by this control-flow fixture.
                            executed = len(re.findall(guarded, selected)) if compact else 0
                            self.assertEqual(executed, compact)
        # Cleanup must compose to exactly the previous physical selector.
        aliases = {"dl", "cb0", "cd2", "ctfirst"}
        retired = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", cleanup))
        self.assertEqual(retired, aliases)
        for compact in (0, 1):
            for action in ("select_compact_native", "select_compact_prepared"):
                old = block(COMPACT14_E, "action", action)
                new = block(COMPACT_E, "action", action)
                stripped = old
                for alias in aliases:
                    stripped = stripped.replace("hdr." + alias + ".setInvalid();", "")
                self.assertEqual(re.sub(r"\s+", "", stripped), re.sub(r"\s+", "", new))
                for mask in range(16):
                    valid = {"prov", "u_nlen", "u_plen", "u_mid", "ip", "tcp"}
                    valid |= {name for bit, name in enumerate(sorted(aliases)) if mask & (1 << bit)}
                    previous = valid - set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", old)) if compact else valid
                    current = valid - retired if compact else valid
                    if compact:
                        current -= set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", new))
                    self.assertEqual(previous, current, (compact, action, mask))

    def test_compact_tos_copy_precedes_final_length_constant(self):
        early = block(COMPACT_X, "action", "in_dl")
        final = block(COMPACT_X, "action", "ctl_eligible")
        self.assertIn("hdr.cip.tos=hdr.ip.tos", early)
        self.assertNotIn("hdr.cip.tos=", final)
        self.assertIn("hdr.cip.len=16w112", final)
        for tos in (0, 1, 0x2e, 0xff):
            _, fields = execute_x_transform(oracle.control_frame(0, 0, response=True), compact=True, tos=tos)
            self.assertEqual(fields["hdr.cip.tos"], (tos, 8))
            self.assertEqual(fields["hdr.cip.len"], (112, 16))

    def test_compact_native_block_residue_preserves_crc_admission(self):
        action = block(COMPACT_X, "action", "in_cb0")
        self.assertIn("m.in_rb0=hash_in_cb0.get", action)
        self.assertNotIn("m.in_cb0", COMPACT_X)
        self.assertNotIn("in_cb0;", block(COMPACT, "struct", "x_meta_t"))
        self.assertIn("if (m.in_rb0 != 16w0x993a) { m.ctl_bad0 = 1w1; }", COMPACT_X)
        operands = re.search(r"hash_in_cb0.get\(\{([^}]*)\}\)", action).group(1).split(",")
        for seq in (0, 1, 31, 63):
            native = oracle.control_frame(seq, seq % 16, response=True, statuses=(3, 1))
            data = native[10:28]
            fields = {}
            offset = 0
            for name, width in header_fields("r_ctl_b0_h"):
                fields["hdr.cb0." + name] = (int.from_bytes(data[offset:offset + width // 8], "big"), width)
                offset += width // 8
            actual = b"".join(expression(operand, fields)[0].to_bytes(expression(operand, fields)[1] // 8, "big")
                              for operand in operands)
            self.assertEqual(actual, data)
            variants = [data] + [data[:i] + bytes([data[i] ^ (1 << bit)]) + data[i + 1:]
                                 for i in range(len(data)) for bit in range(8)]
            for candidate in variants:
                old_valid = oracle.std.crc(candidate[:-2]) == int.from_bytes(candidate[-2:], "little")
                residue_valid = oracle.std.crc(candidate) == 0x993a
                self.assertEqual(old_valid, residue_valid)
                self.assertEqual(residue_valid, candidate == data)

    def test_link_header_residue_removes_swapped_crc_constraint(self):
        action = block(COMPACT_X, "action", "in_dl")
        self.assertIn("m.co_c0=hash_in_dl.get", action)
        self.assertFalse("bit<16> in_dl;" in block(COMPACT, "struct", "x_meta_t"))
        self.assertIn("if (m.co_c0 != 16w0x993a) { m.ctl_badh = 1w1; }", COMPACT_X)
        operands = re.search(r"hash_in_dl.get\(\{([^}]*)\}\)", action)[1].split(",")
        for control, destination, source in ((0x44, 1, 1024), (0xc4, 65535, 0),
                                              (0x04, 0, 65535), (0x84, 0x1234, 0xabcd)):
            prefix = bytes.fromhex("056426") + bytes([control])
            prefix += destination.to_bytes(2, "little") + source.to_bytes(2, "little")
            native = prefix + oracle.std.crc(prefix).to_bytes(2, "little")
            variants = [native] + [native[:i] + bytes([native[i] ^ (1 << bit)]) + native[i + 1:]
                                   for i in range(10) for bit in range(8)]
            for candidate in variants:
                fields, offset = {}, 0
                for name, width in header_fields("r_dl_h"):
                    fields["hdr.dl." + name] = (int.from_bytes(candidate[offset:offset + width // 8], "big"), width)
                    offset += width // 8
                actual = b"".join(expression(operand, fields)[0].to_bytes(expression(operand, fields)[1] // 8, "big")
                                  for operand in operands)
                self.assertEqual(actual, candidate)
                old_valid = oracle.std.crc(candidate[:8]) == int.from_bytes(candidate[8:], "little")
                residue_valid = oracle.std.crc(actual) == 0x993a
                self.assertEqual(old_valid, residue_valid)
                self.assertEqual(residue_valid, candidate == native)

    def test_native_crc_verdicts_are_independent_and_gate_all_four_blocks(self):
        apply = COMPACT_X[COMPACT_X.rindex("    apply {"):]
        checks = re.findall(r"if \(([^\n]+)\) \{ m\.(ctl_bad\w*) = 1w1; \}", apply)
        self.assertEqual(len(checks), 4)
        self.assertEqual(len({target for _, target in checks}), 4,
                         "independent mismatches must not serialize writes to one flag")
        for _, target in checks:
            self.assertIn("m." + target + " == 1w0", apply)
        native = oracle.control_frame(63, 15, response=True, statuses=(3, 255))
        variants = [native] + [native[:i] + bytes([native[i] ^ (1 << bit)]) + native[i + 1:]
                               for i in range(len(native)) for bit in range(8)]
        for candidate in variants:
            fields = {
                "hdr.dl.crc": (int.from_bytes(candidate[8:10], "big"), 16),
                "hdr.ctn.crc1": (int.from_bytes(candidate[44:46], "big"), 16),
                "hdr.cstatus.crc": (int.from_bytes(candidate[47:49], "big"), 16),
                "m.co_c0": (oracle.std.crc(candidate[:10]), 16),
                "m.in_rb0": (oracle.std.crc(candidate[10:28]), 16),
                "m.in_ct": (oracle.std.crc(candidate[28:44]), 16),
                "m.in_rt": (oracle.std.crc(candidate[46:47]), 16),
            }
            bad = []
            for condition, _ in checks:
                left, right = condition.split(" != ", 1)
                bad.append(expression(left.strip("() "), fields)[0] !=
                           expression(right.strip("() "), fields)[0])
            self.assertEqual(not any(bad), candidate == native)

    def test_timestamp_marker_matches_use_serial_16_bit_checks(self):
        cases = (("r_EgParser", (("ts12", "dl"), ("ts12_mid", "dl_mid"),
                                 ("ts12_short", "accept")), "tcp_odd"),
                 ("x_EgParser", (("ts12", "dl"),), "accept"))
        for parser_name, states, rejected in cases:
            parser = block(COMPACT, "parser", parser_name)
            for name, admitted in states:
                first = block(parser, "state", name)
                self.assertEqual(re.findall(r"pkt.extract\(hdr\.(\w+)\)", first), ["tso"])
                self.assertNotIn("select(hdr.tso.a)", first)
                high = re.search(r"select\(([^)]+)\)\s*\{\s*16w(0x[0-9a-fA-F]+):(\w+);\s*default:(\w+);", first)
                self.assertIsNotNone(high, (parser_name, name))
                high_expr, high_value, tail_name, high_reject = high.groups()
                tail = block(parser, "state", tail_name)
                self.assertNotIn("pkt.extract", tail)
                low = re.search(r"select\(([^)]+)\)\s*\{\s*16w(0x[0-9a-fA-F]+):(\w+);\s*default:(\w+);", tail)
                self.assertIsNotNone(low, (parser_name, tail_name))
                low_expr, low_value, low_admit, low_reject = low.groups()
                self.assertEqual((high_reject, low_reject, low_admit), (rejected, rejected, admitted))
                for marker in [0x0101080a] + [0x0101080a ^ (1 << bit) for bit in range(32)]:
                    fields = {"hdr.tso.a": (marker, 32)}
                    hi, hi_width = expression(high_expr, fields)
                    lo, lo_width = expression(low_expr, fields)
                    self.assertEqual((hi_width, lo_width), (16, 16))
                    observed = (admitted if hi == int(high_value, 16) and lo == int(low_value, 16) else rejected)
                    self.assertEqual(observed, admitted if marker == 0x0101080a else rejected)

    def test_compact_deparser_uses_control_selected_single_bit_predicates(self):
        ed = COMPACT.split("control r_EgDeparser(", 1)[1].split("/* Generated isolated T reconnect candidate. */", 1)[0]
        self.assertNotRegex(ed, r"m\.\w+\s*=(?!=)")
        self.assertNotIn("&&", ed)
        self.assertNotIn("else", ed)
        self.assertNotIn("if (m.compact", ed)
        for flag in ("checksum_plain", "checksum_compact_n", "checksum_compact_p"):
            self.assertIn("if (m." + flag + " == 1w1)", ed)
        self.assertNotIn("checksum_ctl", ed)
        self.assertNotIn("tcp_ctl", ed)

    def test_e_checksum_flags_execute_at_original_producers(self):
        parser = block(COMPACT, "parser", "r_EgParser")
        pattern = r"\bm\.(compact|changed|pad|checksum_plain|checksum_compact_n|checksum_compact_p)\s*=(?!=)\s*([^;]+);"

        def execute(text, fields):
            for target, operand in re.findall(pattern, text):
                fields["m." + target] = (expression(operand, fields)[0] & 1, 1)

        actions = [name for name in re.findall(r"\baction\s+(\w+)\s*\(", COMPACT14_E)
                   if re.search(r"m\.(?:changed|pad)\s*=\s*(?:1w)?1\b", block(COMPACT14_E, "action", name))]
        self.assertEqual(len(actions), 15)
        self.assertEqual(set(actions), {"ctl_released", "out_commit", "out_translate", "out_zero", "out_replay",
                                       "out_stale", "out_reset_front_rd", "out_zero_img_60", "out_zero_img_61",
                                       "out_zero_img_141", "out_zero_img_158", "read_eligible", "rev_translate",
                                       "rev_withhold_zero", "rev_withhold_open"})
        old_rows = re.findall(r"\(([^()]*)\):deparser_flags\(([^()]*)\)",
                              block(COMPACT14_E, "table", "deparser_flags_t"))
        for compact in (0, 1):
            for sequence in [()] + [(name,) for name in actions] + [(a, b) for a in actions for b in actions]:
                # Missing initialization remains visible, instead of supplying
                # the desired initial flag values in this test fixture.
                fields = {}
                execute(block(parser, "state", "start"), fields)
                if compact:
                    execute(block(parser, "state", "compact_provenance"), fields)
                for name in sequence:
                    execute(block(COMPACT_E, "action", name), fields)
                old_values = (compact, fields["m.pad"][0], fields["m.changed"][0], compact)
                expected = []
                for terms, result in old_rows:
                    terms = terms.replace("false", "0").replace("true", "1").split(",")
                    if all(term == "_" or int(term) == value for term, value in zip(terms, old_values)):
                        expected.append(tuple(map(int, result.split(","))))
                observed = tuple(fields["m." + name][0] for name in
                                 ("checksum_plain", "checksum_compact_n", "checksum_compact_p"))
                self.assertEqual(len(expected), 1)
                self.assertEqual(expected[0][1], 0)  # old ctl branch is unreachable
                self.assertEqual(observed, (expected[0][0], expected[0][2], expected[0][3]),
                                 (compact, sequence))
                for name in sequence:
                    before = block(COMPACT14_E, "action", name)
                    after = block(COMPACT_E, "action", name)
                    # Preserve each action's original state/output assignments.
                    stripped = re.sub(r"m\.checksum_\w+\s*=[^;]+;", "", after)
                    self.assertEqual(re.sub(r"\s+", "", stripped), re.sub(r"\s+", "", before), name)

    def test_e_ordinary_cd2_checksum_branch_is_unreachable(self):
        parser = block(COMPACT, "parser", "r_EgParser")
        states = {name: block(parser, "state", name) for name in re.findall(r"\bstate\s+(\w+)\s*\{", parser)}
        writers = {name for name, body in states.items()
                   if re.search(r"pkt\.extract\(hdr\.cd2\)|hdr\.cd2\.setValid\(|hdr\.cd2\s*=", body)}
        self.assertEqual(writers, {"compact_alias"})
        seen, pending = set(), ["provenance"]
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            pending.extend(word for word in re.findall(r"\b\w+\b", states[name]) if word in states and word not in seen)
        self.assertTrue(writers.isdisjoint(seen))
        self.assertNotRegex(COMPACT_E, r"pkt\.extract\(hdr\.cd2\)|hdr\.cd2\.setValid\(|hdr\.cd2\s*=")
        self.assertNotRegex(COMPACT_E, r"m\.compact\s*=(?!=)")

    def test_compact_emit_order_is_unconditional_and_aliases_are_hidden(self):
        for deparser in ("r_EgDeparser", "t_IngressDeparser", "x_EgDeparser"):
            depth = 0
            body = block(COMPACT, "control", deparser)
            emitted = []
            for token in re.finditer(r"\{|\}|pkt.emit\(hdr\.(\w+)\)", body):
                if token.group() == "{":
                    depth += 1
                elif token.group() == "}":
                    depth -= 1
                else:
                    self.assertEqual(depth, 1, (deparser, token.group()))
                    emitted.append(token.group(1))
            self.assertEqual(len(emitted), len(set(emitted)), deparser)
        invalid = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", block(COMPACT_E, "action", "retire_compact_aliases")))
        self.assertEqual({"dl", "cb0", "cd2", "ctfirst"}, invalid)
        for action in ("select_compact_native", "select_compact_prepared"):
            invalid = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", block(COMPACT_E, "action", action)))
            self.assertIn("prov", invalid)
            self.assertTrue({"dl", "cb0", "cd2", "ctfirst"}.isdisjoint(invalid))
        invalid = set(re.findall(r"hdr\.(\w+)\.setInvalid\(\)", block(COMPACT_X, "action", "ctl_eligible")))
        self.assertLessEqual({"eth", "ip", "tso", "dl", "cb0", "cd2", "cs2", "cs3"}, invalid)
        tin = block(COMPACT, "control", "t_Ingress")
        for action in ("passthrough_compact_forward", "release_compact_response"):
            self.assertIn("hdr.tev.setInvalid()", block(tin, "action", action))
            self.assertIn("hdr.cprov.setValid()", block(tin, "action", action))
        for action in ("passthrough_tev_forward", "export_held"):
            self.assertNotIn("hdr.cprov", block(tin, "action", action))

    def test_compact_x_checksum_list_is_prepared_wire_image(self):
        xd = COMPACT.split("control x_EgDeparser(", 1)[1]
        operands = re.search(r"tcp_ctl\.update\(\{([^}]*)\}\)", xd).group(1).split(",")
        for seq in (0, 1, 31, 63):
            native = oracle.control_frame(seq, 0, response=True, statuses=(3, 255))
            prepared, fields = execute_x_transform(native, compact=True)
            fields["m.residual"] = (0, 16)
            values = [expression(operand, fields) for operand in operands]
            self.assertTrue(all(width % 8 == 0 for _, width in values))
            actual = b"".join(value.to_bytes(width // 8, "big") for value, width in values)
            expected = b"\x00\x0b\x01\x01\x08\x0a" + (1).to_bytes(4, "big") + (2).to_bytes(4, "big") + prepared + b"\x00\x00"
            self.assertEqual(actual, expected)
            self.assertEqual(fields["m.ctl_marker"], (0x0101080a, 32))
            self.assertEqual(fields["m.ctl_vihl"], (0x45, 8))
            self.assertEqual(fields["m.ctl_protocol"], (6, 8))
        for checksum in ("tcp_ctl", "ip_compact"):
            operands = re.search(checksum + r"\.update\(\{([^}]*)\}\)", xd).group(1)
            self.assertNotRegex(operands, r"\b\d+w(?:0x[1-9a-fA-F][0-9a-fA-F]*|[1-9]\d*)\b")
            self.assertNotRegex(operands, r"m\.\w+\[")

    def test_t_format_folding_keeps_original_verdict_priority(self):
        control = block(COMPACT, "control", "t_Ingress")
        baseline = block(BASE, "control", "t_Ingress")
        self.assertIsNone(re.search(r"\bprovenance_format_t\b", control))
        added = {"tin_verdict": {"passthrough_compact_forward"},
                 "held_verdict": {"release_compact_response"}}
        normalize = lambda text: re.sub(r"\s+", "", text)
        for name, new_actions in added.items():
            current, original = (block(text, "table", name) for text in (control, baseline))
            key = re.search(r"key\s*=\s*\{([^}]+)\}", current)[1]
            self.assertTrue(normalize(key).endswith("hdr.ceth.isValid():ternary;"))
            restored_key = key.rsplit("hdr.ceth.isValid()", 1)[0]
            self.assertEqual(normalize(restored_key), normalize(re.search(r"key\s*=\s*\{([^}]+)\}", original)[1]))
            rows = re.findall(r"\(([^()]*)\)\s*:\s*(\w+)\(([^()]*)\);", current)
            expected = re.findall(r"\(([^()]*)\)\s*:\s*(\w+)\(([^()]*)\);", original)
            restored, compact_rows = [], []
            for index, (terms, action, args) in enumerate(rows):
                old_terms, compact = terms.rsplit(",", 1)
                if action in new_actions:
                    self.assertEqual(compact.strip(), "true")
                    compact_rows.append((index, old_terms, action, args))
                else:
                    self.assertEqual(compact.strip(), "_")
                    restored.append((old_terms, action, args))
            self.assertEqual([tuple(map(normalize, row)) for row in restored],
                             [tuple(map(normalize, row)) for row in expected])
            self.assertEqual(len(compact_rows), 2 if name == "tin_verdict" else 1)
            for index, terms, action, args in compact_rows:
                replacement = "passthrough_tev_forward" if name == "tin_verdict" else "release_response_counted"
                self.assertEqual(tuple(map(normalize, rows[index + 1])),
                                 (normalize(terms + ",_"), replacement, normalize(args)))
            actions = re.search(r"actions\s*=\s*\{([^}]+)\}", current)[1].split(";")
            restored_actions = ";".join(action for action in actions if action.strip() not in new_actions)
            self.assertEqual(normalize(restored_actions), normalize(re.search(r"actions\s*=\s*\{([^}]+)\}", original)[1]))
            self.assertEqual(re.search(r"default_action\s*=\s*([^;]+)", current)[1],
                             re.search(r"default_action\s*=\s*([^;]+)", original)[1])
        self.assertEqual(normalize(control.split("action admit_request", 1)[0]),
                         normalize(baseline.split("action admit_request", 1)[0]))
        for name in re.findall(r"\btable\s+(\w+)\s*\{", baseline):
            if name not in added:
                self.assertEqual(normalize(block(control, "table", name)),
                                 normalize(block(baseline, "table", name)), name)

    def test_t_verdict_actions_preserve_provenance_bytes(self):
        control = block(COMPACT, "control", "t_Ingress")
        constants = {}
        for name, value in re.findall(r"const\s+(?:bit<\d+>|\w+_t)\s+(t_\w+)\s*=\s*([^;]+);", COMPACT):
            try:
                constants[name] = expression(value, {})
            except KeyError:
                pass

        def execute(epoch, compact, held, enabled=0, done=1, go=1, stale=0, kind=11, duplicate=1,
                    overrides=None, reference=False):
            active_control = block(BASE, "control", "t_Ingress") if reference else control
            fields = {**constants, "md.event_kind": (kind, 8), "md.enabled": (enabled, 32),
                      "md.e_bad": (0, 32), "md.ack_diff": (1, 32), "md.resp_diff": (done, 32),
                      "md.dup_diff": (duplicate, 32), "md.seen0_diff": (1, 32), "md.cur_gen": (1, 32),
                      "md.lgen_diff": (stale, 16), "md.ack_go": (go, 8), "md.resp_go": (go, 8),
                      "md.packet_epoch": (epoch, 32), "md.compact_child": (128 if compact else 0, 8),
                      "ig_dprsr_md.drop_ctl": (0, 3), "hdr.tev.epoch": (epoch, 32),
                      "hdr.tev.wgen": (2, 32), "hdr.tev.t0q": (0x4c494e33 if compact else 3, 32), "hdr.tev.kind": (kind, 8),
                      "hdr.tev.stage": (0, 8), "hdr.tev.reserved": (0, 16),
                      "hdr.ladder.role": constants["t_ROLE_ACK_HELD" if kind == 10 else "t_ROLE_RESP_HELD"],
                      "hdr.ladder.generation": (1, 16), "hdr.ladder.child": (128 if compact else 0, 8),
                      "hdr.ladder.budget": (epoch, 32)}
            fields.update(overrides or {})
            valid = ({"ladder"} if held else {"tev"}) | ({"ceth"} if compact else set())

            def value(source):
                source = source.strip()
                validity = re.fullmatch(r"hdr\.(\w+)\.isValid\(\)", source)
                if validity:
                    return (int(validity[1] in valid), 1)
                if source in ("true", "false"):
                    return (int(source == "true"), 1)
                if "|" in source:
                    left, right = map(value, source.split("|", 1))
                    return (left[0] | right[0], left[1])
                if "-" in source:
                    left, right = map(value, source.split("-", 1))
                    return ((left[0] - right[0]) & ((1 << left[1]) - 1), left[1])
                cast = re.fullmatch(r"\(bit<(\d+)>\)(.+)", source)
                if cast:
                    width = int(cast[1])
                    return (value(cast[2])[0] & ((1 << width) - 1), width)
                return expression(source, fields)

            def choose(name):
                table = block(active_control, "table", name)
                keys = [key.strip() for key in re.search(r"key\s*=\s*\{([^}]+)\}", table)[1].split(";") if key.strip()]
                actual = [value(key.split(":", 1)[0])[0] for key in keys]
                for terms, action, args in re.findall(r"\(([^()]*)\)\s*:\s*(\w+)\(([^()]*)\)", table):
                    terms = [term.strip() for term in terms.split(",")]
                    if len(terms) != len(actual):
                        continue
                    matches = []
                    for term, datum in zip(terms, actual):
                        if term == "_":
                            matches.append(True)
                            continue
                        pair = term.split("&&&")
                        expected = value(pair[0])[0]
                        mask = value(pair[1])[0] if len(pair) == 2 else 0xffffffff
                        matches.append(datum & mask == expected & mask)
                    if all(matches):
                        return action, args
                return re.search(r"(?:const )?default_action\s*=\s*(\w+)\(([^()]*)\)", table).groups()

            def action(name, args=""):
                params = re.search(r"\baction\s+" + name + r"\s*\(([^()]*)\)", active_control)[1]
                for param, operand in zip(filter(None, params.split(",")), filter(None, args.split(","))):
                    fields[param.split()[-1]] = value(operand)
                body = re.sub(r"/\*.*?\*/|//[^\n]*", "", block(active_control, "action", name), flags=re.S)
                for statement in body.split(";"):
                    statement = statement.strip()
                    if not statement:
                        continue
                    validity = re.fullmatch(r"hdr\.(\w+)\.set(Valid|Invalid)\(\)", statement)
                    if validity:
                        valid.add(validity[1]) if validity[2] == "Valid" else valid.discard(validity[1])
                        continue
                    call = re.fullmatch(r"(\w+)\(([^()]*)\)", statement)
                    if call:
                        action(call[1], call[2])
                        continue
                    target, operand = map(str.strip, statement.split("=", 1))
                    fields[target] = value(operand)

            verdict = choose("held_verdict" if held else "tin_verdict")
            action(*verdict)
            if "table provenance_format_t" in active_control:
                action(*choose("provenance_format_t"))
            wire = b""
            for header, kind_name in (("cprov", "cv_prov_h"), ("tev", "t_tev_t")):
                if header in valid:
                    for width, name in re.findall(r"bit<(\d+)>\s+(\w+)\s*;", block(COMPACT, "header", kind_name)):
                        wire += fields["hdr." + header + "." + name][0].to_bytes(int(width) // 8, "big")
            if fields["ig_dprsr_md.drop_ctl"][0]:
                wire = b""
            snapshot = {key: datum for key, datum in fields.items()
                        if key.startswith(("md.clone_", "ig_tm_md.", "ig_dprsr_md.")) or
                        (key.startswith("hdr.") and key.split(".")[1] in valid)}
            return wire, fields, (valid, snapshot, verdict[0])

        for epoch in (0, 1, 0x7fffffff):
            for compact in (False, True):
                fresh = (b"\xf7" + epoch.to_bytes(4, "big") + b"\x0b" if compact else
                         epoch.to_bytes(4, "big") + bytes.fromhex("00000002000000030b000000"))
                for enabled, done in ((0, 1), (1, 0)):
                    wire, fields, _ = execute(epoch, compact, False, enabled=enabled, done=done)
                    self.assertEqual((wire, fields["ig_dprsr_md.drop_ctl"][0]), (fresh, 0))
                released = (b"\xf7" + epoch.to_bytes(4, "big") + b"\xe3" if compact else
                            epoch.to_bytes(4, "big") + bytes.fromhex("0000000000000000e3000000"))
                wire, fields, _ = execute(epoch, compact, True)
                self.assertEqual((wire, fields["ig_dprsr_md.drop_ctl"][0]), (released, 0))
                for done, go, stale, drop in ((1, 0, 0, 0), (0, 1, 0, 1), (1, 1, 1, 1)):
                    wire, fields, _ = execute(epoch, compact, True, done=done, go=go, stale=stale)
                    self.assertEqual((wire, fields["ig_dprsr_md.drop_ctl"][0]), (b"", drop))
                wire, fields, _ = execute(epoch, compact, False, enabled=1)
                self.assertEqual(wire, b"")
                self.assertEqual(fields["hdr.ladder.child"][0], 128 if compact else 0)
            wire, fields, _ = execute(epoch, False, True, kind=10)
            self.assertEqual(wire, epoch.to_bytes(4, "big") + bytes.fromhex("0000000000000000e3000000"))
            self.assertEqual(fields["ig_dprsr_md.drop_ctl"][0], 0)

        # Execute every distinct legacy terminal action, with both blocker
        # queues and each format-changing native reset path represented.
        def cv(name):
            return constants[name][0]

        fresh_cases = [
            dict(kind=cv("t_KIND_OPEN")),
            dict(kind=cv("t_KIND_RESET"), overrides={"hdr.tev.stage": (2, 8)}),
            dict(kind=cv("t_KIND_RESET"), overrides={"hdr.tev.stage": (1, 8)}),
            dict(kind=cv("t_KIND_RESET")),
            dict(kind=cv("t_KIND_REQUEST"), overrides={"md.cur_gen": (0xffff, 32)}),
            dict(kind=cv("t_KIND_REQUEST_DUP")), dict(kind=cv("t_KIND_OPERATE_DUP")),
            dict(kind=cv("t_KIND_REQUEST_DUP"), enabled=1, overrides={"md.seen0_diff": (0, 32)}),
            dict(kind=cv("t_KIND_REQUEST")), dict(kind=cv("t_KIND_REQUEST"), enabled=1),
            dict(kind=cv("t_KIND_ACK"), enabled=1, overrides={"md.ack_diff": (0, 32)}),
            dict(kind=cv("t_KIND_ACK"), enabled=1), dict(enabled=1, duplicate=0),
            dict(enabled=1), dict(kind=cv("t_KIND_OPERATE"), enabled=1),
            dict(kind=99, enabled=1, overrides={"md.e_bad": (1, 32)}),
        ]
        held_cases = []
        for role in ("t_ROLE_ACK_BLK", "t_ROLE_RESP_BLK"):
            for extra in ({"md.ack_diff": (0, 32), "md.resp_go": (1, 8)},
                          {"md.resp_diff": (0, 32), "md.seen0_diff": (0, 32)},
                          {"hdr.ladder.budget": (0, 32)}, {}, {"md.lgen_diff": (1, 16)}):
                held_cases.append(dict(go=0, overrides={"hdr.ladder.role": constants[role], **extra}))
        for kind in (10, 11):
            held_cases.extend((dict(kind=kind), dict(kind=kind, done=0, overrides={"md.ack_diff": (0, 32)}),
                               dict(kind=kind, go=0), dict(kind=kind, stale=1)))
        held_cases.append(dict(overrides={"md.e_bad": (1, 32)}))
        covered = set()
        for held, cases in ((False, fresh_cases), (True, held_cases)):
            for case in cases:
                with self.subTest(held=held, case=case):
                    actual = execute(1, False, held, **case)
                    original = execute(1, False, held, reference=True, **case)
                    self.assertEqual((actual[0], actual[2]), (original[0], original[2]))
                    covered.add(actual[2][2])
        expected = set()
        baseline = block(BASE, "control", "t_Ingress")
        for table in ("tin_verdict", "held_verdict"):
            expected.update(action.strip() for action in re.search(
                r"actions\s*=\s*\{([^}]+)\}", block(baseline, "table", table))[1].split(";") if action.strip())
        self.assertEqual(covered, expected)
        for enabled in (0, 1):
            for bad in (0, 1):
                for done in (0, 1):
                    for duplicate in (0, 1):
                        wire, fields, snapshot = execute(1, True, False, enabled=enabled, done=done,
                                                        duplicate=duplicate, overrides={"md.e_bad": (bad, 32)})
                        drop = bool(bad or (enabled and done and not duplicate))
                        hold = not drop and bool(enabled and done)
                        self.assertEqual(fields["ig_dprsr_md.drop_ctl"][0], int(drop))
                        self.assertEqual(wire, b"" if drop or hold else bytes.fromhex("f7000000010b"))
                        if not drop:
                            self.assertFalse({"tev", "cprov"} <= snapshot[0])
                            self.assertEqual("ladder" in snapshot[0], hold)
                            self.assertEqual(fields["ig_tm_md.ucast_egress_port"][0],
                                             cv("t_HELD_RETURN" if hold else "t_FORWARD_PORT"))
                            if hold:
                                self.assertEqual(fields["hdr.ladder.child"][0], 128)
        for bad in (0, 1):
            for stale in (0, 1):
                for done in (0, 1):
                    for go in (0, 1):
                        wire, fields, snapshot = execute(1, True, True, stale=stale, done=done, go=go,
                                                        overrides={"md.e_bad": (bad, 32)})
                        drop = bool(bad or stale or not done)
                        hold = not drop and not go
                        self.assertEqual(fields["ig_dprsr_md.drop_ctl"][0], int(drop))
                        self.assertEqual(wire, b"" if drop or hold else bytes.fromhex("f700000001e3"))
                        if not drop:
                            self.assertFalse({"tev", "cprov"} <= snapshot[0])
                            self.assertEqual("ladder" in snapshot[0], hold)
                            self.assertEqual(fields["ig_tm_md.ucast_egress_port"][0],
                                             cv("t_HELD_RETURN" if hold else "t_FORWARD_PORT"))

    @unittest.expectedFailure
    def test_full_copy_dual_view_fits_parser_depth(self):
        parser = DUAL.split("parser r_EgParser(", 1)[1].split("control r_Egress(", 1)[0]
        path = ("provenance", "eth", "ip", "tcp", "dual_ts", "dual_dl", "dual_prepared", "dual_native")
        parsed = [header for state in path for header in re.findall(r"pkt.extract\(hdr\.(\w+)\)", block(parser, "state", state))]
        struct = block(DUAL, "struct", "r_headers_t")
        types = {name: kind for kind, name in re.findall(r"(r_\w+_h)\s+(\w+)\s*;", struct)}
        size = sum(sum(width for _, width in header_fields(types[header])) for header in parsed) // 8
        # 27B intrinsic overhead is grounded in root's 169B compiler failure for
        # the 142B full prepared parse. This is a layout bound, not a compile run.
        self.assertEqual(size + 27, 258)
        self.assertLessEqual(size + 27, 160)

    @unittest.expectedFailure
    def test_busy_nongrant_is_legacy_equivalent(self):
        # c72: frontier=0, outstanding account nonzero => grant=0, out_translate,
        # native49 forwarded. x has no access to E's outstanding account.
        native = oracle.control_frame(0, 0, response=True)
        prepared, _ = execute_x_transform(native)
        _, _, drop = source_bound_nongrant_disposition(prepared=True)
        legacy = ("forward", native)
        candidate = ("drop", None) if drop else ("forward", prepared)
        # Deliberately fails after executing E: its drop is not native forwarding.
        self.assertEqual(candidate, legacy)


if __name__ == "__main__":
    unittest.main()
