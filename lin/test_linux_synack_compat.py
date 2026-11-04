"""Source proposal and retained-packet checks; no P4/SDK or endpoints run."""
import ast
from pathlib import Path
import re
import struct
import unittest

import linux_synack_compat as compat


def repaired(raw):
    """Independent bytewise Internet checksum for mutated unit inputs."""
    def checksum(data):
        if len(data) % 2:
            data += b'\0'
        value = 0
        for position in range(0, len(data), 2):
            value += data[position] * 256 + data[position + 1]
            value = (value & 65535) + (value >> 16)
        return (~value) & 65535
    raw = bytearray(raw)
    ihl = (raw[14] & 15) * 4
    end = 14 + int.from_bytes(raw[16:18], 'big')
    raw[24:26] = b'\0\0'
    raw[24:26] = struct.pack('!H', checksum(bytes(raw[14:14 + ihl])))
    tcp = 14 + ihl
    raw[tcp + 16:tcp + 18] = b'\0\0'
    pseudo = bytes(raw[26:34]) + struct.pack('!BBH', 0, 6, end - tcp)
    raw[tcp + 16:tcp + 18] = struct.pack('!H', checksum(pseudo + bytes(raw[tcp:end])))
    return bytes(raw)


class SourceProposal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sections = compat.sections()

    def test_source_bindings_fail_closed(self):
        for row in self.sections:
            source = compat.ROOT / row['input_source']
            self.assertEqual(compat.sha(source), row['source_sha256'])
            with self.assertRaisesRegex(ValueError, 'section'):
                compat.proposed(source.read_text() + row['before'], row)

    def test_only_proposed_parser_sections_change(self):
        for row in self.sections:
            original = (compat.ROOT / row['input_source']).read_text()
            changed = compat.proposed(original, row)
            self.assertEqual(changed.replace(row['after'], row['before']), original)
            before = compat.block(original, 'parser', row['parser'])
            after = compat.block(changed, 'parser', row['parser'])
            self.assertEqual(original.replace(before, ''), changed.replace(after, ''))
            for name in row['legacy_states']:
                self.assertEqual(compat.block(before, 'state', name),
                                 compat.block(after, 'state', name))
            self.assertNotIn('Register<', row['after'])
            self.assertNotIn('table ', row['after'])
            self.assertNotIn('setValid', row['after'])
            self.assertNotRegex(row['after'], r'hdr\.\w+\.\w+\s*=')

    def test_n_uses_existing_headers_and_finishes_only_after_full_profile(self):
        row = self.sections[0]
        new = compat.proposed((compat.ROOT / row['input_source']).read_text(), row)
        parser = compat.block(new, 'parser', 'n_IgParser')
        extracted = []
        subtracted = []
        for name in row['new_states']:
            state = compat.block(parser, 'state', name)
            extracted += re.findall(r'pkt.extract\(hdr\.(\w+)\)', state)
            subtracted += re.findall(r'tc.subtract\(hdr\.(\w+)\)', state)
        self.assertEqual(extracted, ['mss', 'hs0', 'hs1', 'hs2', 'oa'])
        self.assertEqual(subtracted, extracted)
        finish = compat.block(parser, 'state', 'linux_synack_finish')
        self.assertIn('m.packet_kind=8w2;m.tcp_sum=tc.get();transition finish_handshake;', finish)
        self.assertIn('(4w10,4w0,16w0,8w18):linux_synack_mss',
                      compat.block(parser, 'state', 'read_tcp'))
        for name in row['new_states'][:-1]:
            self.assertNotIn('m.packet_kind=', compat.block(parser, 'state', name))

    def test_e_keeps_client_and_sel_branches_and_has_serial_shape_checks(self):
        row = self.sections[1]
        self.assertIn('4w10: syn40_dispatch; 4w11: synack_ts;', row['after'])
        self.assertIn('8w18: linux_synack_length; default: syn_ts;', row['after'])
        self.assertIn('16w60: linux_synack_fields;', row['after'])
        self.assertIn('(4w0,16w0): linux_synack_ts;', row['after'])
        self.assertIn('32w0x0402080a: linux_synack_ws;', row['after'])
        self.assertIn('32w0x01030300: accept;', row['after'])
        self.assertNotIn('hdr.tso.c)', row['after'])  # no client zero-echo rule for server

    def test_new_selector_keys_are_serial_and_at_most_32_bits(self):
        widths = {'hdr.mss.kind': 8, 'hdr.mss.len': 8, 'hdr.mss.value': 16, 'hdr.mss.mss': 16,
                  'hdr.hs0.v': 32, 'hdr.oa.v': 32, 'hdr.tso.a': 32,
                  'hdr.tcp.flags': 8, 'hdr.ip.len': 16, 'hdr.tcp.reserved': 4, 'hdr.tcp.urgent': 16}
        for row in self.sections:
            for name in row['new_states']:
                state = compat.block(row['after'], 'state', name)
                for selected in re.findall(r'transition select\(([^)]+)\)', state):
                    self.assertLessEqual(sum(widths[field.strip()] for field in selected.split(',')), 32)

    def test_python38_grammar(self):
        ast.parse(Path(compat.__file__).read_text(), feature_version=(3, 8))


class RetainedPackets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = compat.retained_vectors()
        cls.linux = next(row for row in cls.vectors if row['name'] == 'linux40')

    def test_actual_linux_and_retained_sel_profiles_and_checksums(self):
        expected = {'master40': (40, 7), 'linux40': (40, 0), 'relay44': (44, 0)}
        for row in self.vectors:
            parsed = compat.packet_profile(bytes.fromhex(row['frame_hex']))
            self.assertEqual((parsed['tcp_octets'], parsed['scale']), expected[row['name']])
        self.assertEqual(self.linux['decoded']['options_hex'],
                         '020405b40402080a790904e0385181c701030300')
        self.assertEqual(self.linux['origin']['kind'], 'actual private-veth capture')

    def test_validity_emission_preserves_all_original_option_bytes(self):
        for row in self.vectors:
            raw = bytes.fromhex(row['frame_hex'])
            options = raw[54:]
            if row['name'] == 'relay44':
                n_parts = [options[:4], options[4:8], options[8:12],
                           options[12:16], options[16:20], options[20:24]]
                e_parts = [options[:4], options[4:16], options[16:20], options[20:24]]
            else:
                n_parts = [options[:4], options[4:8], options[8:12], options[12:16], options[16:20]]
                e_parts = [options[:4], options[4:16], options[16:20]]
            self.assertEqual(raw[:54] + b''.join(n_parts), raw)
            self.assertEqual(raw[:54] + b''.join(e_parts), raw)

    def test_corrupted_checksums_and_truncation_rejected(self):
        raw = bytes.fromhex(self.linux['frame_hex'])
        for offset in (24, 50, 62):
            changed = bytearray(raw); changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                compat.packet_profile(bytes(changed))
        with self.assertRaises(ValueError):
            compat.packet_profile(raw[:-1])

    def test_wrong_profiles_rejected_even_with_recomputed_checksums(self):
        raw = bytes.fromhex(self.linux['frame_hex'])
        changes = [(57, 0xb3), (58, 5), (73, 7), (47, 0x52),
                   (46, 0xa1), (53, 1), (20, 0x20), (21, 1), (46, 0xb0)]
        for offset, value in changes:
            changed = bytearray(raw); changed[offset] = value
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                compat.packet_profile(repaired(changed))

    def test_nonzero_server_echo_and_timestamp_wrap_preserved(self):
        raw = bytearray.fromhex(self.linux['frame_hex'])
        for value, echo in ((0, 0), (0xffffffff, 0), (0, 0xffffffff)):
            changed = bytearray(raw)
            changed[62:70] = struct.pack('!II', value, echo)
            packet = repaired(changed)
            parsed = compat.packet_profile(packet)
            self.assertEqual((parsed['timestamp'], parsed['echo']), (value, echo))
        master = bytes.fromhex(self.vectors[0]['frame_hex'])
        changed = bytearray(master); changed[69] = 1
        with self.assertRaises(ValueError):
            compat.packet_profile(repaired(changed))

    def test_ipv4_options_and_payload_do_not_enter_handshake_profile(self):
        raw = bytes.fromhex(self.linux['frame_hex'])
        options = bytearray(raw[:34] + bytes(4) + raw[34:])
        options[14] = 0x46
        options[16:18] = struct.pack('!H', len(options) - 14)
        extra_payload = bytearray(raw + b'X')
        extra_payload[16:18] = struct.pack('!H', len(extra_payload) - 14)
        for changed in (options, extra_payload):
            with self.subTest(length=len(changed)), self.assertRaises(ValueError):
                compat.packet_profile(repaired(changed))

    def test_shape_acceptance_does_not_claim_state_or_endpoint_admission(self):
        raw = bytearray.fromhex(self.linux['frame_hex'])
        raw[42:46] = struct.pack('!I', 123)  # wrong genuine ACK remains a shape, not admission
        self.assertEqual(compat.packet_profile(repaired(raw))['profile'], 'linux40')
        self.assertEqual(compat.requirements()['not_proven'][0], 'genuine state/epoch admission through P4')


if __name__ == '__main__':
    unittest.main()
