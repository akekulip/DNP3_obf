"""Source contracts for an ingress length legality probe, not SDK evidence."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'p4/probes/ingress_packet_length.p4'


class IngressPacketLengthContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text()

    def test_length_call_is_not_a_dead_parser_assignment(self):
        self.assertEqual(self.source.count('pkt.length()'), 1)
        self.assertRegex(self.source, r'bit<32>\s+observed_length\s*;')
        self.assertRegex(self.source, r'pkt\.extract\(ig\);\s*pkt\.advance\(PORT_METADATA_SIZE\);'
                         r'\s*m\.observed_length\s*=\s*pkt\.length\(\);\s*transition accept;')
        self.assertRegex(self.source, r'if\s*\(m\.observed_length\s*!=\s*32w292\)\s*'
                         r'\{\s*md\.drop_ctl\s*=\s*3w1;\s*\}')

    def test_native_payload_is_not_rewritten_or_fabricated(self):
        self.assertEqual(self.source.count('pkt.extract('), 2)  # Intrinsic headers only.
        self.assertNotIn('pkt.emit(', self.source)
        self.assertNotIn('setValid(', self.source)
        self.assertNotIn('lookahead', self.source)
        self.assertNotIn('Checksum(', self.source)
        self.assertIn('tm.ucast_egress_port = 9w9;', self.source)
        self.assertIn('tm.bypass_egress = 1w1;', self.source)

    def test_no_state_extra_pipeline_or_recirculation_workaround(self):
        self.assertEqual(len(re.findall(r'^Pipeline\(', self.source, re.MULTILINE)), 1)
        self.assertIn('Switch(p0) main;', self.source)
        for forbidden in ('Register', 'Counter(', 'resubmit', 'recirculate', 'mirror',
                          'pkt.advance(32)', 'pkt_length', 'event', 'epoch'):
            self.assertNotIn(forbidden, self.source)


if __name__ == '__main__':
    unittest.main()
