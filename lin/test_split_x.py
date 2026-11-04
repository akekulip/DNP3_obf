"""Source/construction checks for x; compiler/model placement is a separate gate."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / 'scripts/model'))
import dnp3_std as std
import padding_planner as planner

SOURCE = ROOT / 'p4/response_only_split_x.p4'
CANONICAL = ROOT / 'p4/response_only.p4'
X_MARKER = '/* ==== pipe-1 egress: current two-READ prefix construction and checksums ==== */'
EGRESS_INTRINSIC_BYTES = 27  # SDE 9.13.2 parser report, not the public 8-byte prefix.
COMPILED_X15 = ROOT / 'results/builds/lin_split_x_15/source/response_only_split_x.p4'


def block(source, declaration):
    match = re.search(declaration + r'\s*\{', source)
    if not match:
        raise AssertionError('missing P4 block ' + declaration)
    start, end, depth = match.end(), match.end(), 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end - 1]


def profile_row(source, name):
    body = block(source, r'table ' + name)
    keys = re.findall(r'(hdr\.[\w.]+)\s*:', block(body, r'key\s*='))
    values = re.search(r'const entries\s*=\s*\{\s*\((.*?)\)', body, re.S).group(1).split(',')
    row = {}
    for key, value in zip(keys, values, strict=True):
        width, literal, mask = re.fullmatch(
            r'\s*(\d+)w(0x[\da-fA-F]+|\d+)(?:\s*&&&\s*\d+w(0x[\da-fA-F]+|\d+))?\s*', value).groups()
        row[key] = (int(literal, 0), int(mask, 0) if mask else (1 << int(width)) - 1)
    return row


def crc_bytes(data):
    return struct.pack('<H', std.crc(data))


def constant(source, name):
    match = re.search(r'const bit<\d+>\s+' + name + r'\s*=\s*\d+w(0x[0-9a-fA-F]+|\d+)\s*;', source)
    if not match:
        raise AssertionError('missing explicit P4 constant ' + name)
    return int(match.group(1), 0)


def compact_tail_69(native):
    _, user = std.deframe(native)
    assert len(user) == 65
    return user[:48] + user[48:64] + crc_bytes(user[48:64]) + user[64:] + crc_bytes(user[64:])


def compact_tail(native):
    old = compact_tail_69(native)
    assert old[37:42] == bytes.fromhex('0a02000016')
    return old[:37] + old[42:]


def rebuild_tail(compact, octet, source):
    assert len(compact) == 64
    compact = compact[:37] + constant(source, 'x_SPLIT_EXISTING_G10_OBJECT').to_bytes(5, 'big') + compact[37:]
    blocks = [compact[:16], compact[16:32], compact[32:48]]
    blocks[0] = bytes([0x80 | (((blocks[0][0] & 63) + 1) & 63)]) + blocks[0][1:]
    retained_block = compact[48:66]
    last = compact[66:67] + constant(source, 'x_SPLIT_TAIL_OBJECT').to_bytes(7, 'big') + bytes([octet])
    header = constant(source, 'x_SPLIT_TAIL_HEADER').to_bytes(8, 'big')
    return header + crc_bytes(header) + b''.join(b + crc_bytes(b) for b in blocks) + retained_block + last + crc_bytes(last)


def rebuild_native_tail(compact, source):
    assert len(compact) == 64
    compact = compact[:37] + constant(source, 'x_SPLIT_EXISTING_G10_OBJECT').to_bytes(5, 'big') + compact[37:]
    header = constant(source, 'x_SPLIT_NATIVE_TAIL_HEADER').to_bytes(8, 'big')
    return header + crc_bytes(header) + b''.join(
        block + crc_bytes(block) for block in (compact[:16], compact[16:32], compact[32:48])) + compact[48:]


def rebuild_first(native, octet, source):
    head, user = std.deframe(native)
    prefix_head = head[:2] + b'\x11' + head[3:]
    prefix_app = user[1:5] + constant(source, 'x_SPLIT_PREFIX_OBJECT').to_bytes(7, 'big')
    prefix = std.frame(prefix_head, bytes([0x40 | (user[0] & 63)]) + prefix_app)
    rewritten = bytes([((user[0] & 63) + 1) & 63]) + bytes([octet]) * 4 + user[5:]
    return prefix + std.frame(head, rewritten)


def folded(words):
    value = sum(words)
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return value


def words(data):
    padded = data + (b'\0' if len(data) & 1 else b'')
    return struct.unpack('!%dH' % (len(padded) // 2), padded)


def tcp_checksum(payload, timestamps):
    tcp = struct.pack('!HHIIBBHHH', 20000, 54321, 0xffffffc0, 0x11223344,
                      0x80, 0x18, 4096, 0, 0) + timestamps
    pseudo = bytes.fromhex('c0a80a07c0a80a01') + struct.pack('!BBH', 0, 6, len(tcp) + len(payload))
    return (~folded(words(pseudo + tcp + payload))) & 65535


class SplitXTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text()
        cls.archive = json.loads((ROOT / 'evidence/archive/read_complete_01__vectors__segmented_vectors.json').read_text())

    def test_c72_outside_x_is_byte_preserved(self):
        base = CANONICAL.read_bytes()
        self.assertEqual(hashlib.sha256(base).hexdigest(), '97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e')
        self.assertEqual(self.source.split(X_MARKER)[0], base.decode().split(X_MARKER)[0])
        self.assertEqual(self.source[self.source.index('Pipeline(n_IgParser()'):],
                         base.decode()[base.decode().index('Pipeline(n_IgParser()'):])

    def test_parser_static_budget_includes_private_and_intrinsic_headers(self):
        types = {}
        for name, fields in re.findall(r'header\s+(\w+)\s*\{([^}]+)\}', self.source):
            types[name] = sum(map(int, re.findall(r'bit<(\d+)>', fields))) // 8
        overhead = EGRESS_INTRINSIC_BYTES + types['t_tev_t'] + sum(types[n] for n in
            ('x_split_eth_h', 'x_split_ip_h', 'x_split_tcp_h', 'x_split_ts_h'))
        tail = sum(types[n] for n in ('x_split_b0_h', 'x_split_data_h', 'x_split_b2_compact_h',
                                     'x_split_b3_h', 'x_split_tail_h'))
        first = sum(types[n] for n in ('x_dl_h', 'x_rh_h', 'x_robj_h', 'x_d32_h', 'x_d16_h', 'x_crc_h'))
        self.assertEqual((overhead + tail, overhead + first), (158, 122))
        self.assertLessEqual(overhead + tail, 160)
        # Preserve the failed layout calculation so the old 8-byte assumption cannot return.
        failed_overhead = EGRESS_INTRINSIC_BYTES + types['t_tev_t'] + 14 + 20 + 20 + 12
        self.assertEqual(failed_overhead + 69, 178)
        self.assertGreater(failed_overhead + 69, 160)
        self.assertIn('state split_b0', self.source)
        self.assertIn('state split_tail', self.source)

        # Follow every syntactic edge: compiler parser-depth analysis need not
        # infer that a metadata value makes a long edge unreachable.
        struct_body = re.search(r'struct x_headers_t\s*\{([^}]+)\}', self.source).group(1)
        fields = {field: types[type_name] for type_name, field in re.findall(r'(\w+)\s+(\w+)\s*;', struct_body)}
        parser = self.source[self.source.index('parser x_EgParser'):self.source.index('@pa_solitary("egress","m.in_rb0")')]
        states = {}
        for match in re.finditer(r'\bstate\s+(\w+)\s*\{', parser):
            start, depth, end = match.end(), 1, match.end()
            while depth:
                depth += (parser[end] == '{') - (parser[end] == '}')
                end += 1
            states[match.group(1)] = parser[start:end - 1]

        def longest(name):
            body = states[name]
            extracted = sum(fields[field] for field in re.findall(r'pkt.extract\(hdr\.(\w+)\)', body))
            extracted += EGRESS_INTRINSIC_BYTES if 'pkt.extract(eg)' in body else 0
            edges = set(re.findall(r'\btransition\s+(\w+)', body) + re.findall(r':\s*(\w+)\s*[;}]', body)) & states.keys()
            return extracted + max([longest(edge) for edge in edges] or [0])

        self.assertEqual(longest('start'), 158)

    def test_private_provenance_not_length_is_the_admission_contract(self):
        self.assertEqual(constant(self.source, 'x_SPLIT_MAGIC'), 0x4c53)
        self.assertIn('hdr.tev.reserved', self.source[self.source.index('parser x_EgParser'):])
        self.assertTrue('m.split != 0 && m.split_prepared == 0' in self.source)
        self.assertIn('drop_ctl = 1', self.source[self.source.index('control x_Egress'):])
        self.assertIn('LIN_SPLIT_PADDING_ONLINE', self.source)
        self.assertEqual(constant(self.source, 'x_SPLIT_RAW_FIRST'), 0x22)
        self.assertEqual(constant(self.source, 'x_SPLIT_RAW_TAIL'), 0x23)
        self.assertEqual(constant(self.source, 'x_SPLIT_TCP_SOURCE'), 20000)
        self.assertEqual(constant(self.source, 'x_SPLIT_TCP_DEST'), 54321)

    def test_compact_fixed_fields_restore_the_virtual_standard_network_headers(self):
        source_port = constant(self.source, 'x_SPLIT_TCP_SOURCE').to_bytes(2, 'big')
        master_port = constant(self.source, 'x_SPLIT_TCP_DEST').to_bytes(2, 'big')
        for flags in (0x10, 0x18):
            eth = bytes.fromhex('001122334455aabbccddeeff0800')
            ip = bytes.fromhex('45a50074001240003f066789c0a80a07c0a80a01')
            tcp = source_port + master_port + bytes.fromhex('ffffffc01122334480') + bytes([flags]) + bytes.fromhex('100012340000')
            ts = bytes.fromhex('0101080a1122334455667788')
            compact_eth, compact_ip = eth[:12], ip[1:9] + ip[10:]
            compact_tcp, compact_ts = tcp[4:12] + tcp[13:18], ts[4:]
            self.assertEqual(sum(map(len, (compact_eth, compact_ip, compact_tcp, compact_ts))), 51)
            self.assertEqual(compact_eth + bytes.fromhex('0800'), eth)
            self.assertEqual(b'\x45' + compact_ip[:8] + b'\x06' + compact_ip[8:], ip)
            self.assertEqual(source_port + master_port + compact_tcp[:8] + b'\x80' + compact_tcp[8:] + b'\0\0', tcp)
            self.assertEqual(bytes.fromhex('0101080a') + compact_ts, ts)

    def test_explicit_transport_tables_cover_all_wrap_values(self):
        first = re.findall(r'\(8w0x([0-9a-f]+)\): set_split_tp\(8w0x([0-9a-f]+), 8w0x([0-9a-f]+)\)', self.source)
        tail = re.findall(r'\(8w0x([0-9a-f]+), 1w1\): set_split_tail_tp\(8w0x([0-9a-f]+)\)', self.source)
        self.assertEqual(len(first), 64)
        self.assertEqual(len(tail), 64)
        self.assertEqual({int(a, 16): (int(b, 16), int(c, 16)) for a, b, c in first},
                         {0x40 | n: (0x40 | n, (n + 1) & 63) for n in range(64)})
        self.assertEqual({int(a, 16): int(b, 16) for a, b in tail},
                         {0x80 | n: 0x80 | ((n + 1) & 63) for n in range(64)})
        self.assertIn('(8w0x80 &&& 8w0xc0, 1w0): restore_split_tail_tp()', self.source)

    def test_all_archive_images_and_both_flag_policies(self):
        for sample in self.archive['samples']:
            native = bytes.fromhex(sample['native'])
            for octet in (0, 1):
                expected = planner.construct_split([native[:292], native[292:]], octet)
                actual = [rebuild_first(native[:292], octet, self.source),
                          rebuild_tail(compact_tail(native[292:]), octet, self.source)]
                self.assertEqual(list(map(len, actual)), [316, 93])
                self.assertEqual([p.hex() for p in actual], expected['output_piece_hex'])
                prefix = planner.split_frames(actual[0])[0]
                self.assertEqual(int.from_bytes(prefix[8:10], 'big'),
                                 int.from_bytes(native[8:10], 'big') ^ constant(self.source, 'x_SPLIT_PREFIX_CRC_XOR'))

    def test_transport_sequence_wrap_and_counter_continuation(self):
        native = bytes.fromhex(self.archive['samples'][0]['native'])
        frames = planner.split_frames(native)
        inputs = []
        for index, frame in enumerate(frames):
            head, user = std.deframe(frame)
            inputs.append(std.frame(head, bytes([(user[0] & 0xc0) | ((63 + index) & 63)]) + user[1:]))
        actual = [rebuild_first(inputs[0], 0, self.source), rebuild_tail(compact_tail(inputs[1]), 0, self.source)]
        fragments, events = std.reassemble(planner.split_frames(b''.join(actual)))
        self.assertFalse(events)
        self.assertEqual([std.deframe(f)[1][0] for f in planner.split_frames(b''.join(actual))], [0x7f, 0, 0x81])
        self.assertEqual(actual[1].hex(), planner.construct_split(inputs)['output_piece_hex'][1])
        native_tail = rebuild_native_tail(compact_tail(inputs[1]), self.source)
        self.assertEqual(native_tail, inputs[1])
        self.assertEqual(std.deframe(native_tail)[1][0], 0x80)
        before = b''.join(std.deframe(f)[1][1:] for f in inputs)
        self.assertEqual(fragments[0][0][15:296], before[4:285])

    def test_size_disabled_arms_restore_both_native_pieces(self):
        for sample in self.archive['samples']:
            native = bytes.fromhex(sample['native'])
            for timing, sizing in ((False, False), (True, False), (False, True), (True, True)):
                for octet in (0, 1):
                    actual = ([rebuild_first(native[:292], octet, self.source),
                               rebuild_tail(compact_tail(native[292:]), octet, self.source)] if sizing else
                              [native[:292], rebuild_native_tail(compact_tail(native[292:]), self.source)])
                    expected = (planner.construct_split([native[:292], native[292:]], octet)['output_piece_hex']
                                if sizing else [native[:292].hex(), native[292:].hex()])
                    self.assertEqual([part.hex() for part in actual], expected, (timing, sizing, octet))
                    self.assertEqual(list(map(len, actual)), [316, 93] if sizing else [292, 85])
        self.assertIn('m.split != 0 && m.split_prepared == 0', self.source)
        self.assertIn('prepare_split_first_native_t.apply()', self.source)
        self.assertEqual(constant(self.source, 'x_SPLIT_NATIVE_TAIL_HEADER_CRC'), 0xd028)
        native_first_action = re.search(r'action prepare_split_first_native\(\)\s*\{([^}]+)\}', self.source).group(1)
        self.assertIn('m.pad = 0', native_first_action)
        self.assertFalse(re.search(r'hdr\.(?!tev\.)', native_first_action))

    def test_incremental_tcp_checksum_including_odd_tail_padding(self):
        timestamps = bytes.fromhex('0101080a1122334455667788')
        for sample in self.archive['samples']:
            native = bytes.fromhex(sample['native'])
            compact = compact_tail(native[292:])
            for octet in (0, 1):
                for old, new, old_parsed, new_parsed in (
                    (compact, rebuild_tail(compact, octet, self.source), compact,
                     rebuild_tail(compact, octet, self.source)),
                    (compact, rebuild_native_tail(compact, self.source), compact,
                     rebuild_native_tail(compact, self.source)),
                    (native[:292], rebuild_first(native[:292], octet, self.source), native[:28],
                     rebuild_first(native[:292], octet, self.source)[:52]),
                ):
                    # The private carrier omits the fixed four-byte TS marker.
                    # Leave its virtual checksum contribution in the residual;
                    # subtract/add only the timestamp bytes actually carried.
                    carried_timestamps = timestamps[4:]
                    residual = folded([(~tcp_checksum(old, timestamps)) & 65535] +
                                      [65535 - w for w in words(carried_timestamps + old_parsed)])
                    updated = (~folded([len(new) - len(old), residual] + list(words(carried_timestamps + new_parsed)))) & 65535
                    self.assertEqual(updated, tcp_checksum(new, timestamps))
        self.assertIn('8w0, m.residual', self.source)
        self.assertFalse('tcp_old.subtract({32w0x0101080a})' in self.source,
                         'SDE rejects nonzero parser-checksum constants')
        for name in ('tcp_split_first', 'tcp_split_tail', 'tcp_split_tail_native'):
            checksum_tuple = re.search(name + r'\.update\(\{(.*?)\}\)', self.source, re.S).group(1)
            self.assertNotIn('hdr.tso.a', checksum_tuple)
            self.assertIn('hdr.tso.b, hdr.tso.c', checksum_tuple)
        legacy_tuple = re.search(r'tcp_full\.update\(\{(.*?)\}\)', self.source, re.S).group(1)
        self.assertIn('hdr.tso.a, hdr.tso.b, hdr.tso.c', legacy_tuple)
        self.assertIn('m.len_delta = 16w29', self.source)

    def test_deparser_checksum_enables_use_single_bit_flags(self):
        metadata = re.search(r'struct x_meta_t\s*\{([^}]+)\}', self.source).group(1)
        widths = {name: int(width) for width, name in
                  re.findall(r'bit<(\d+)>\s+(\w+)\s*;', metadata)}
        deparser = self.source[self.source.index('control x_EgDeparser'):]
        enables = re.findall(r'if\s*\(m\.(\w+)\s*==\s*(\d+)w(\d+)\)', deparser)
        self.assertEqual(len(enables), 6)
        for field, width, value in enables:
            self.assertEqual((widths[field], int(width)), (1, 1), field)
            self.assertIn(int(value), (0, 1))

    def test_x_control_applies_each_table_in_one_source_location(self):
        control = self.source[self.source.index('control x_Egress('):
                              self.source.index('control x_EgDeparser(')]
        calls = re.findall(r'\b(\w+)\.apply\(\)', control)
        duplicates = sorted(name for name in set(calls) if calls.count(name) > 1)
        self.assertEqual(duplicates, [])

    def test_parser_selects_use_packet_fields_not_constant_metadata(self):
        parser = self.source[self.source.index('parser x_EgParser'):
                             self.source.index('@pa_solitary("egress","m.in_rb0")')]
        selects = re.findall(r'transition\s+select\(([^)]+)\)', parser)
        metadata_selects = [value for value in selects if re.search(r'\bm\.', value)]
        self.assertEqual(metadata_selects, [])
        self.assertIn('select(hdr.tev.stage)', parser)

    def test_legacy_parser_states_preserve_c72_and_release_stage_selector(self):
        def state_body(source, name):
            parser = source[source.index('parser x_EgParser'):]
            match = re.search(r'\bstate ' + name + r'\s*\{', parser)
            self.assertIsNotNone(match, name)
            start, depth, end = match.end(), 1, match.end()
            while depth:
                depth += (parser[end] == '{') - (parser[end] == '}')
                end += 1
            return re.sub(r'\s+', '', parser[start:end - 1])

        baseline = CANONICAL.read_text()
        for name in ('eth', 'ip', 'ip_len', 'ip_frag', 'tcp', 'ts12', 'dl', 'dl_start', 'b0'):
            self.assertEqual(state_body(self.source, name), state_body(baseline, name), name)
        self.assertIn('x_SPLIT_RAW_FIRST:split_dl;', state_body(self.source, 'split_ts'))
        self.assertEqual(state_body(self.source, 'split_dl'),
                         'pkt.extract(hdr.dl);transitionselect(hdr.dl.len){8w0xff:dl_start;default:reject;}')

    def test_each_parser_select_fits_32_match_bits(self):
        header_fields = {name: {field: int(width) for width, field in
                                re.findall(r'bit<(\d+)>\s+(\w+)\s*;', body)}
                         for name, body in re.findall(r'header\s+(\w+)\s*\{([^}]+)\}', self.source)}
        struct_body = re.search(r'struct x_headers_t\s*\{([^}]+)\}', self.source).group(1)
        header_types = {field: name for name, field in re.findall(r'(\w+)\s+(\w+)\s*;', struct_body)}
        parser = self.source[self.source.index('parser x_EgParser'):
                             self.source.index('@pa_solitary("egress","m.in_rb0")')]
        oversized = []
        for selector in re.findall(r'transition\s+select\(([^)]+)\)', parser):
            total = 0
            for value in selector.split(','):
                if value.strip() == 'eg.egress_port':
                    total += 9
                else:
                    name, field, high, low = re.fullmatch(
                        r'hdr\.(\w+)\.(\w+)(?:\[(\d+):(\d+)\])?', value.strip()).groups()
                    declared = header_fields[header_types[name]][field]
                    if high is None:
                        total += declared
                    else:
                        self.assertTrue(0 <= int(low) <= int(high) < declared)
                        total += int(high) - int(low) + 1
            if total > 32:
                oversized.append((selector, total))
        self.assertEqual(oversized, [])

    def test_full_32_bit_guards_drop_before_any_control_work(self):
        parser = self.source[self.source.index('parser x_EgParser'):
                             self.source.index('@pa_solitary("egress","m.in_rb0")')]
        self.assertFalse(re.search(r'transition select\(hdr\.tev\.(epoch|wgen)', parser),
                         'even serial 16-bit TEV guards exhaust actual SDE parser match registers')
        control = self.source[self.source.index('control x_Egress('):
                              self.source.index('control x_EgDeparser(')]
        entry = re.search(r'apply\s*\{\s*if\s*\(m\.split != 0 && hdr\.tev\.(\w+) == (\d+)w0\)\s*'
                          r'\{\s*eg_dprsr_md\.drop_ctl = 1;\s*\}\s*'
                          r'else if\s*\(m\.split != 0 && hdr\.tev\.(\w+) == (\d+)w0\)\s*'
                          r'\{\s*eg_dprsr_md\.drop_ctl = 1;\s*\}\s*else\s*\{', control)
        self.assertIsNotNone(entry, 'invalid scoped carriers must skip every control table and reconstruction')
        self.assertEqual(entry.groups(), ('epoch', '32', 'wgen', '32'))

        values = [0, 0xffffffff, 0xffff0000, 0x0000ffff] + [1 << bit for bit in range(32)]
        for split in (0, 1, 2):
            for epoch in values:
                for generation in values:
                    fields = {'epoch': epoch, 'wgen': generation}
                    dropped = any(split != 0 and fields[name] == 0 for name in entry.groups()[::2])
                    self.assertEqual(dropped, bool(split and (not epoch or not generation)),
                                     (split, epoch, generation))

    def test_third_block_reconstruction_uses_keyed_mau_before_hash_only_crc(self):
        parser = self.source[self.source.index('parser x_EgParser'):
                             self.source.index('@pa_solitary("egress","m.in_rb0")')]
        self.assertFalse(re.search(r'hdr\.sb2\.data\s*=', parser),
                         'SDE split-parser backend rejects this concatenation')
        action = re.search(r'action crc_split_b2\(\)\s*\{(.*?)\}\s*table', self.source, re.S).group(1)
        self.assertIn('hash_split_b2.get({hdr.sb2.data})', action)
        self.assertFalse(re.search(r'hdr\.[\w.]+\s*=', action),
                         'keyless hash action must not also program reconstruction constants')
        for name, arguments in (('set_split_tail_tp', r'bit<8> a'), ('restore_split_tail_tp', '')):
            restore = re.search(r'action ' + name + r'\(' + arguments + r'\)\s*\{([^}]+)\}', self.source).group(1)
            self.assertIn('hdr.sb2.data = hdr.sb2c.before ++ x_SPLIT_EXISTING_G10_OBJECT ++ hdr.sb2c.after', restore)
            self.assertIn('hdr.sb2.setValid()', restore)
            if name == 'restore_split_tail_tp':
                self.assertNotIn('hdr.sb0.tp =', restore)
        control = self.source[self.source.index('control x_Egress('):self.source.index('control x_EgDeparser(')]
        self.assertLess(control.index('split_tail_tp_t.apply()'), control.index('crc_split_b2_t.apply()'))

    def test_dependency_repair_preserves_parser_and_all_table_definitions(self):
        baseline = COMPILED_X15.read_bytes()
        self.assertEqual(hashlib.sha256(baseline).hexdigest(),
                         '31ea08b8887d9659119788f31f74b90078b3923f1ac55b32e313aa9f2609b665')
        baseline = baseline.decode()
        start, end = 'parser x_EgParser', '@pa_solitary("egress","m.in_rb0")'
        self.assertEqual(self.source.split(start)[1].split(end)[0], baseline.split(start)[1].split(end)[0])
        current = self.source.split('control x_Egress(')[1].split('control x_EgDeparser(')[0]
        original = baseline.split('control x_Egress(')[1].split('control x_EgDeparser(')[0]
        names = re.findall(r'\btable\s+(\w+)\s*\{', original)
        self.assertEqual(re.findall(r'\btable\s+(\w+)\s*\{', current), names)
        for name in names:
            self.assertEqual(block(current, r'table ' + name), block(original, r'table ' + name), name)

    def test_early_admission_is_total_only_after_unchanged_profile_checks(self):
        first = profile_row(self.source, 'split_first_profile')
        tail = profile_row(self.source, 'split_tail_profile')
        maps = {int(a, 16): (int(b, 16), int(c, 16)) for a, b, c in re.findall(
            r'\(8w0x([0-9a-f]+)\): set_split_tp\(8w0x([0-9a-f]+), 8w0x([0-9a-f]+)\)', self.source)}
        padded_tail = {int(a, 16): int(b, 16) for a, b in re.findall(
            r'\(8w0x([0-9a-f]+), 1w1\): set_split_tail_tp\(8w0x([0-9a-f]+)\)', self.source)}

        def accepts(row, values):
            return all(values[key] & mask == expected & mask for key, (expected, mask) in row.items())

        first_count = tail_count = 0
        for sizing in (0, 1):
            for tp in range(256):
                for flags in (0x10, 0x18):
                    for app in range(0xc0, 0xd0):
                        values = {key: expected for key, (expected, _) in first.items()}
                        values.update({'hdr.rh.tpctrl': tp, 'hdr.tcp.flags': flags, 'hdr.rh.appctrl': app})
                        admitted = accepts(first, values)
                        self.assertEqual(admitted, 0x40 <= tp <= 0x7f and flags in (0x10, 0x18) and 0xc0 <= app <= 0xcf)
                        if admitted:
                            self.assertEqual(maps[tp], (tp, ((tp & 63) + 1) & 63))
                            first_count += 1
                    values = {key: expected for key, (expected, _) in tail.items()}
                    values.update({'hdr.sb0.tp': tp, 'hdr.tcp.flags': flags})
                    admitted = accepts(tail, values)
                    self.assertEqual(admitted, 0x80 <= tp <= 0xbf and flags in (0x10, 0x18))
                    if admitted:
                        self.assertEqual(padded_tail[tp] if sizing else tp,
                                         0x80 | (((tp & 63) + sizing) & 63))
                        tail_count += 1
        self.assertEqual((first_count, tail_count), (2 * 64 * 2 * 16, 2 * 64 * 2))
        for row, key, allowed in ((first, 'hdr.rh.tpctrl', range(0x40, 0x80)),
                                  (first, 'hdr.rh.appctrl', range(0xc0, 0xd0)),
                                  (first, 'hdr.tcp.flags', (0x10, 0x18)),
                                  (tail, 'hdr.sb0.tp', range(0x80, 0xc0)),
                                  (tail, 'hdr.tcp.flags', (0x10, 0x18))):
            values = {key: expected for key, (expected, _) in row.items()}
            for value in range(256):
                values[key] = value
                self.assertEqual(accepts(row, values), value in allowed, (key, value))
        for row in (first, tail):
            values = {key: expected for key, (expected, _) in row.items()}
            for key in row:
                bad = dict(values)
                bad[key] ^= row[key][1] & -row[key][1]
                self.assertFalse(accepts(row, bad), key)

        pad_first = block(self.source, r'action pad_split_first\(\)')
        self.assertIn('m.split_prepared = 1', pad_first)
        control = self.source.split('control x_Egress(')[1].split('control x_EgDeparser(')[0]
        crc_gate = block(control, r'if \(m.in_rb0 == 16w0x993a\)')
        self.assertIn('if (m.split == 8w1) { split_first_profile.apply(); }', crc_gate)
        for name in ('set_split_tail_tp', 'restore_split_tail_tp'):
            self.assertIn('m.split_prepared = 1', block(self.source, r'action ' + name + r'\([^)]*\)'))
        tail_path = block(control, r'else if \(m.split == 8w2 && m.split_tail_ready == 8w1\)')
        self.assertLess(tail_path.index('split_tail_profile.apply()'), tail_path.index('split_tail_tp_t.apply()'))
        qualified = block(tail_path, r'if \(m.split_prepared == 1w1\)')
        self.assertIn('crc_split_b0_t.apply()', qualified)
        self.assertIn('crc_split_last_t.apply()', qualified)
        self.assertIn('prepare_split_tail_t.apply()', qualified)
        for name in ('prefix_split_first', 'prepare_split_first_native', 'prepare_split_tail', 'prepare_split_tail_native'):
            body = block(self.source, r'action ' + name + r'\(\)')
            self.assertNotIn('m.split_prepared =', body)
        # A profile miss, bad first-block residue or TP-table NoAction never tags a response prepared.
        self.assertIn('const default_action = NoAction()', block(self.source, r'table split_tail_tp_t'))
        self.assertIn('m.split != 0 && m.split_prepared == 0', control)

    def test_tail_byte_is_saved_before_invalidation_and_crc_uses_saved_byte(self):
        padded = block(self.source, r'action set_split_tail_tp\([^)]*\)')
        self.assertLess(padded.index('hdr.slast.original = hdr.stail.data'), padded.index('hdr.stail.setInvalid()'))
        self.assertIn('m.split_tail_checksum = 1', padded)
        native = block(self.source, r'action restore_split_tail_tp\(\)')
        self.assertNotIn('hdr.stail.setInvalid()', native)
        self.assertIn('m.split_tail_native_checksum = 1', native)
        self.assertIn('hash_split_last.get({hdr.slast.original, x_SPLIT_TAIL_OBJECT, x_SPLIT_POINT})',
                      block(self.source, r'action crc_split_last\(\)'))
        for name in ('prepare_split_tail', 'prepare_split_tail_native'):
            body = block(self.source, r'action ' + name + r'\(\)')
            self.assertNotIn('hdr.stail', body)
            self.assertNotIn('split_tail_checksum =', body)
            self.assertNotIn('split_tail_native_checksum =', body)
        for sample in self.archive['samples']:
            tail = bytes.fromhex(sample['native'])[292:]
            header, user = std.deframe(tail)
            for value in range(256):
                changed = std.frame(header, user[:-1] + bytes([value]))
                compact = compact_tail(changed)
                parsed_tail = bytearray(compact[-3:])
                saved = parsed_tail[:1]
                parsed_tail[:] = b'\0\0\0'  # Compiler reset after early invalidation.
                for octet in (0, 1):
                    last = saved + constant(self.source, 'x_SPLIT_TAIL_OBJECT').to_bytes(7, 'big') + bytes([octet])
                    actual = rebuild_tail(compact, octet, self.source)
                    self.assertEqual(actual[-11:], last + crc_bytes(last))
                    expected_user = bytes([0x80 | (((user[0] & 63) + 1) & 63)]) + user[1:-1] + last
                    expected_header = header[:2] + b'\x4e' + header[3:]
                    self.assertEqual(actual, std.frame(expected_header, expected_user))
                self.assertEqual(rebuild_native_tail(compact, self.source), changed)

    def test_first_checksum_selector_move_is_the_only_change_from_compiled_x16(self):
        previous = (ROOT / 'results/builds/lin_split_x_16/source/response_only_split_x.p4').read_bytes()
        self.assertEqual(hashlib.sha256(previous).hexdigest(),
                         '8025157cb3b6b1baf370731104c5654b0be59a43d7951abe1e9aeb067c1fe4e8')
        previous = previous.decode()
        expected = previous.replace(
            'action pad_split_first() { m.pad = 1; m.p1_res = 2w1; m.split_prepared = 1; }',
            'action pad_split_first() { m.pad = 1; m.p1_res = 2w1; m.split_prepared = 1; m.split_first_ready = m.conn_ok; }')
        expected = expected.replace('m.len_delta = 16w24; m.split_first_ready = 1;', 'm.len_delta = 16w24;')
        self.assertNotEqual(expected, previous)
        # Includes parser, CRC computations, final tagging, fail-closed control and every packet field.
        self.assertEqual(self.source, expected)
        self.assertIn('m.split_first_ready = m.conn_ok', block(self.source, r'action pad_split_first\(\)'))
        self.assertNotIn('split_first_ready', block(self.source, r'action prefix_split_first\(\)'))

        row = profile_row(previous, 'split_first_profile')
        good = {key: value for key, (value, _) in row.items()}
        cases = [good]
        for key in ('hdr.rh.tpctrl', 'hdr.rh.appctrl', 'hdr.tcp.flags'):
            cases.extend(dict(good, **{key: value}) for value in range(256))
        for key, (_, mask) in row.items():
            cases.append(dict(good, **{key: good[key] ^ (mask & -mask)}))
        for tp in range(0x40, 0x80):
            for flags in (0x10, 0x18):
                for app in range(0xc0, 0xd0):
                    cases.append(dict(good, **{'hdr.rh.tpctrl': tp, 'hdr.rh.appctrl': app, 'hdr.tcp.flags': flags}))
        for sizing in (0, 1):
            for residue in (0x993a, 0, 0x993b):
                for values in cases:
                    admitted = residue == 0x993a and all(
                        values[key] & mask == value & mask for key, (value, mask) in row.items())
                    # x16 writes 1 only in the padded final action. The relocated
                    # selector copies the stable mode only after identical admission.
                    old_selector = 1 if admitted and sizing else 0
                    new_selector = sizing if admitted else 0
                    self.assertEqual(new_selector, old_selector)
                    self.assertEqual(bool(new_selector), bool(admitted and sizing))


if __name__ == '__main__':
    unittest.main()
