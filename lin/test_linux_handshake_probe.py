"""Pure guard/packet-proof tests; these do not exercise a namespace or P4."""
import ast
import socket
import struct
import unittest
from pathlib import Path

import linux_handshake_probe as probe
import model_kernel_read as kernel


class Guards(unittest.TestCase):
    def setUp(self):
        self.original = dict(netns='net:[1]', userns='user:[1]')
        self.outer = dict(platform='linux', netns='net:[2]', userns='user:[2]',
                          uid_map='0 1002 1', euid=0, interfaces=['lo'])

    def test_private_outer_and_subordinate_only(self):
        probe.guard(self.outer, self.original)
        child = dict(self.outer, netns='net:[3]')
        probe.guard(child, self.original, self.outer)
        for changed in (dict(self.outer, netns='net:[1]'), dict(self.outer, userns='user:[1]'),
                        dict(self.outer, interfaces=['lo', 'eth0']), dict(self.outer, platform='win32'),
                        dict(self.outer, uid_map='0 0 4294967295'), dict(self.outer, euid=1002)):
            with self.assertRaises(ValueError):
                probe.guard(changed, self.original)
        for changed in (self.outer, dict(child, userns='user:[3]')):
            with self.assertRaises(ValueError):
                probe.guard(changed, self.original, self.outer)

    def test_configured_interfaces_are_exact(self):
        child = dict(self.outer, netns='net:[3]', interfaces=['lo', 'veth18'])
        probe.guard(child, self.original, self.outer, ('lo', 'veth18'))
        with self.assertRaises(ValueError):
            probe.guard(child, self.original, self.outer)

    def test_python38_syntax_and_frozen_imports(self):
        ast.parse(Path(probe.__file__).read_text(), feature_version=(3, 8))
        for relative, expected in probe.PINS.items():
            self.assertEqual(probe.sha(probe.ROOT / relative), expected)


class Options(unittest.TestCase):
    def test_bounded_profiles_and_legacy_difference(self):
        client = dict(flags=2, ip_header_octets=20, tcp_header_octets=40,
                      options_hex='020405b40402080a556677880000000001030307')
        server = dict(flags=18, ip_header_octets=20, tcp_header_octets=40,
                      options_hex='020405b40402080a112233445566778801030300')
        self.assertTrue(probe.profile_details(client, 'client')['matches'])
        self.assertTrue(probe.profile_details(server, 'server')['matches'])
        for changed in (dict(server, tcp_header_octets=44), dict(server, flags=0x52),
                        dict(server, options_hex=server['options_hex'][:-2] + '07'),
                        dict(server, options_hex=server['options_hex'].replace('05b4', 'ffd7'))):
            self.assertFalse(probe.profile_details(changed, 'server')['matches'])
        for changed in (dict(client, options_hex=client['options_hex'][:-2] + '00'),
                        dict(client, options_hex=client['options_hex'].replace('00000000', '00000001'))):
            self.assertFalse(probe.profile_details(changed, 'client')['matches'])

    def test_malformed_and_wrapped_timestamp(self):
        for options in ('02', '0201', '0208aabb'):
            with self.assertRaises(ValueError):
                probe.option_fields(options)
        self.assertEqual(probe.option_fields('080affffffff00000000'),
                         dict(timestamp_value=0xffffffff, timestamp_echo=0))


def frame(client, seq, ack, flags, payload=b'', options=b''):
    src, dst = (('192.168.10.1', '192.168.10.7') if client else ('192.168.10.7', '192.168.10.1'))
    addresses = socket.inet_aton(src) + socket.inet_aton(dst)
    tcp = struct.pack('!HHIIBBHHH', 54321 if client else 20000, 20000 if client else 54321,
                      seq & 0xffffffff, ack & 0xffffffff, ((20 + len(options)) // 4) << 4, flags, 4096, 0, 0) + options + payload
    tcp = tcp[:16] + struct.pack('!H', kernel.checksum(addresses + struct.pack('!BBH', 0, 6, len(tcp)) + tcp)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0) + addresses
    ip = ip[:10] + struct.pack('!H', kernel.checksum(ip)) + ip[12:]
    return (b'\0' * 12 + b'\x08\0' + ip + tcp).hex()


def packets(cs=100, ss=200):
    rows = [(True, cs, 0, 2, b''), (False, ss, cs + 1, 18, b''),
            (True, cs + 1, ss + 1, 16, b''), (True, cs + 1, ss + 1, 24, b'P'),
            (False, ss + 1, cs + 2, 24, b'Q'), (True, cs + 2, ss + 2, 17, b''),
            (False, ss + 2, cs + 3, 17, b''), (True, cs + 3, ss + 3, 16, b'')]
    return [dict(frame_hex=frame(*row)) for row in rows]


class PacketProof(unittest.TestCase):
    def test_genuine_sequence_and_ack_relationships(self):
        self.assertEqual(probe.flow_proof(packets(), kernel)['tcp_packet_count'], 8)
        self.assertEqual(probe.flow_proof(packets(0xffffffff, 0xfffffffe), kernel)['final_ack']['tcp']['ack'], 1)

    def test_missing_wrong_ack_and_reset_rejected(self):
        for index in (0, 1, 2, 3, 4, 5, 6, 7):
            rows = packets(); del rows[index]
            with self.assertRaises(AssertionError):
                probe.flow_proof(rows, kernel)
        rows = packets(); rows[1]['frame_hex'] = frame(False, 200, 999, 18)
        with self.assertRaises(AssertionError):
            probe.flow_proof(rows, kernel)
        rows = packets(); rows.append(dict(frame_hex=frame(True, 103, 203, 4)))
        with self.assertRaises(AssertionError):
            probe.flow_proof(rows, kernel)

    def test_checksum_corruption_rejected(self):
        rows = packets(); raw = bytearray.fromhex(rows[0]['frame_hex']); raw[-1] ^= 1; rows[0]['frame_hex'] = raw.hex()
        with self.assertRaises(ValueError):
            probe.flow_proof(rows, kernel)

    def test_reordered_handshake_rejected(self):
        rows = packets(); rows[0], rows[1] = rows[1], rows[0]
        with self.assertRaises(AssertionError):
            probe.flow_proof(rows, kernel)


if __name__ == '__main__':
    unittest.main()
