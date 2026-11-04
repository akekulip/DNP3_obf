"""Source and measurement adapter checks; no SDK target is executed here."""
import ast
import hashlib
from pathlib import Path
import struct
import unittest
from unittest import mock

from lin import model_egress_packet_length_growth as probe


class GrowthMeasurementContracts(unittest.TestCase):
    def test_source_changes_only_ingress_growth_and_emits_actual_observation(self):
        source = probe.SOURCE.read_text()
        self.assertIn('if (ig.ingress_port == 9w48) {\n            hdr.prefix.setValid();', source)
        self.assertIn('hdr.prefix.value = 32w0x4c504734;', source)
        self.assertIn('hdr.observation.value = eg.pkt_length;', source)
        self.assertEqual(source.count('pkt.extract('), 2)
        self.assertIn('state start { pkt.extract(eg); transition accept; }', source)
        self.assertIn('apply { pkt.emit(hdr.observation); }', source)
        self.assertIn('tm.ucast_egress_port = 9w9;', source)
        self.assertIn('tm.bypass_egress = 1w0;', source)
        for forbidden in ('pkt.length()', 'drop_ctl', 'Register', 'Counter(', 'recirculate', 'resubmit'):
            self.assertNotIn(forbidden, source)
        self.assertEqual(source.count('Pipeline('), 1)

    def test_same_four_inputs_have_explicit_zero_or_four_byte_growth(self):
        cases = probe.case_matrix()
        self.assertEqual([(case['port'], len(case['input']), case['ingress_growth_bytes']) for case in cases],
                         [(64, 292, 0), (64, 291, 0), (48, 293, 4), (48, 292, 4)])
        original = probe._ORIGINAL_CASE_MATRIX()
        self.assertEqual([case['input'] for case in cases], [case['input'] for case in original])
        self.assertEqual(cases[0]['input'][:-1], cases[1]['input'])
        self.assertEqual(cases[2]['input'], b'\0' + cases[0]['input'])

    def test_observations_do_not_assume_offset_or_growth_sensitivity(self):
        for case in probe.case_matrix():
            prefix = probe.PREFIX if case['port'] == 48 else b''
            for observed in (0, 292, 296, 300, 65535):
                frame = struct.pack('>H', observed) + prefix + case['input']
                result = probe.measure_output(case, {9: [frame], 48: [], 64: []})
                self.assertEqual(result['observed_pkt_length'], observed)
                self.assertEqual(result['prepared_bytes'], len(prefix) + len(case['input']))
                self.assertEqual(result['observed_minus_sent_bytes'], observed - len(case['input']))
                self.assertEqual(result['observed_minus_prepared_bytes'],
                                 observed - len(prefix) - len(case['input']))
                self.assertNotIn('passed', result)
                self.assertFalse(result['admission_qualified'])

    def test_capture_rejects_changed_prefix_input_length_or_multiplicity(self):
        for case in probe.case_matrix():
            prefix = probe.PREFIX if case['port'] == 48 else b''
            frame = b'\0\0' + prefix + case['input']
            variants = [frame[:-1], frame + b'\0', frame[:-1] + bytes([frame[-1] ^ 1])]
            if prefix:
                variants.append(frame[:2] + bytes([prefix[0] ^ 1]) + frame[3:])
            for changed in variants:
                with self.assertRaises(AssertionError):
                    probe.measure_output(case, {9: [changed], 48: [], 64: []})
            for captured in ({9: [], 48: [], 64: []}, {9: [frame, frame], 48: [], 64: []},
                             {9: [frame], 48: [frame], 64: []}):
                with self.assertRaises(AssertionError):
                    probe.measure_output(case, captured)

    def test_adapter_pins_its_identity_and_does_not_modify_historical_module(self):
        from lin import model_egress_packet_length as historical
        self.assertEqual(historical.SOURCE_SHA256,
                         '098aced272ca2fdfdd1851c480975c349ca7f10015e78b53b6cf764d1775811d')
        self.assertEqual(hashlib.sha256(Path(historical.__file__).read_bytes()).hexdigest(), probe.BASE_SHA256)
        self.assertIsNot(historical, probe._base)
        self.assertEqual(probe._base.SOURCE_SHA256, probe.SOURCE_SHA256)
        own_hash = probe.sha(Path(probe.__file__).read_bytes())
        with mock.patch.object(probe, '_ORIGINAL_VERIFY_RUNTIME', return_value={'driver_sha256': probe.BASE_SHA256}) as verify:
            result = probe.verify_runtime(Path('build'), Path('out'), 'net:[123]', own_hash)
            self.assertEqual(verify.call_args.args[-1], probe.BASE_SHA256)
            self.assertEqual(result['driver_sha256'], own_hash)
            self.assertEqual(result['private_verifier_driver_sha256'], probe.BASE_SHA256)
            with self.assertRaises(ValueError):
                probe.verify_runtime(Path('build'), Path('out'), 'net:[123]', '0' * 64)
        with mock.patch.object(probe, 'SOURCE_SHA256', '0' * 64), self.assertRaises(ValueError):
            probe.verify_inputs()

    def test_preflight_is_unqualified_and_retains_reviewed_runtime_verifier(self):
        report = probe.preflight()
        self.assertEqual(report['schema'], 'egress-length-growth-measurement-v1')
        self.assertEqual(report['source_sha256'], probe.SOURCE_SHA256)
        self.assertEqual(report['helper_sha256']['lin/model_egress_packet_length.py'], probe.BASE_SHA256)
        self.assertEqual([case['ingress_growth_bytes'] for case in report['cases']], [0, 0, 4, 4])
        self.assertFalse(report['model_execution'])
        self.assertFalse(report['measurement_complete'])
        self.assertFalse(report['admission_qualified'])
        self.assertFalse(report['protocol_qualified'])
        self.assertNotIn('passed', report)
        for path in (Path(probe.__file__), Path(__file__)):
            ast.parse(path.read_text(), feature_version=(3, 8))


if __name__ == '__main__':
    unittest.main()
