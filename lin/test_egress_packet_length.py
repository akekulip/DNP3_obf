"""Source and measurement-driver checks; no SDK target is executed here."""
import ast
from pathlib import Path
import struct
import unittest
from unittest import mock

from lin import model_egress_packet_length as probe


class EgressPacketLengthContracts(unittest.TestCase):
    def test_source_prepends_known_two_bytes_and_reports_intrinsic_without_filtering(self):
        source = probe.SOURCE.read_text()
        self.assertIn('hdr.prefix.value = 16w0x4c50;', source)
        self.assertIn('hdr.observation.value = eg.pkt_length;', source)
        self.assertIn('hdr.prefix.setValid();', source)
        self.assertIn('hdr.observation.setValid();', source)
        self.assertIn('pkt.emit(hdr.observation); pkt.emit(hdr.prefix);', source)
        self.assertEqual(source.count('pkt.extract('), 3)  # Two intrinsics and the ingress prefix.
        self.assertIn('tm.ucast_egress_port = 9w9;', source)
        self.assertIn('tm.bypass_egress = 1w0;', source)
        for forbidden in ('pkt.length()', 'drop_ctl', 'Register', 'Counter(', 'recirculate', 'resubmit'):
            self.assertNotIn(forbidden, source)
        self.assertEqual(source.count('Pipeline('), 1)

    def test_exact_four_input_measurements_keep_both_native_and_private_lengths(self):
        cases = probe.case_matrix()
        self.assertEqual([(case['port'], len(case['input']), case['native_bytes']) for case in cases],
                         [(64, 292, 292), (64, 291, 291), (48, 293, 292), (48, 292, 291)])
        self.assertEqual(cases[0]['input'][:-1], cases[1]['input'])
        self.assertEqual(cases[2]['input'], b'\0' + cases[0]['input'])
        self.assertEqual(cases[3]['input'], b'\0' + cases[1]['input'])
        self.assertEqual(probe.sha(cases[0]['input']), probe.shared.REPRESENTATIVE_SHA256)

    def test_observation_does_not_assume_length_offset_or_admission_result(self):
        case = probe.case_matrix()[0]
        for observed in (0, 292, 296, 298, 65535):
            output = struct.pack('>H', observed) + probe.PREFIX + case['input']
            result = probe.measure_output(case, {9: [output], 48: [], 64: []})
            self.assertEqual(result['observed_pkt_length'], observed)
            self.assertEqual(result['observed_minus_sent_bytes'], observed - 292)
            self.assertEqual(result['actual_output_bytes'], 296)
            self.assertNotIn('passed', result)
            self.assertFalse(result['admission_qualified'])

    def test_capture_requires_one_exact_output_without_changing_native_or_prefix(self):
        case = probe.case_matrix()[1]
        expected = b'\x01\x27' + probe.PREFIX + case['input']
        for frame in (expected[:-1], expected + b'\0', b'\x01\x27\xff\x50' + case['input'],
                      expected[:-1] + bytes([expected[-1] ^ 1])):
            with self.assertRaises(AssertionError):
                probe.measure_output(case, {9: [frame], 48: [], 64: []})
        for captured in ({9: [], 48: [], 64: []}, {9: [expected, expected], 48: [], 64: []},
                         {9: [expected], 48: [expected], 64: []}):
            with self.assertRaises(AssertionError):
                probe.measure_output(case, captured)

    def test_wrong_source_or_compiler_evidence_cannot_be_relabelled_as_this_probe(self):
        manifest = dict(source=str(probe.SOURCE), source_sha256=probe.SOURCE_SHA256,
                        source_files={probe.SOURCE.name: probe.SOURCE_SHA256},
                        compiler='p4c 9.13.2 (test double)', exit_code=0, milestone='primitive_compiled')
        compiler = mock.Mock()
        compiler.verify_evidence.return_value = {'compiled_artifacts_verified': True}
        compiler.pipeline_contexts.return_value = {'p0': Path('p0/context.json')}
        with mock.patch.object(probe.shared, 'load_compiler', return_value=compiler), \
             mock.patch.object(probe.shared, 'read_json', return_value=manifest) as read:
            probe.verify_build(Path('nonexistent-test-package').resolve())
            for field, value in (('source_sha256', probe.shared.SOURCE_SHA256), ('source_files', {}),
                                 ('compiler', 'p4c 9.13.1'), ('exit_code', 3)):
                read.return_value = dict(manifest, **{field: value})
                with self.subTest(field=field), self.assertRaises(ValueError):
                    probe.verify_build(Path('nonexistent-test-package').resolve())
            read.return_value = manifest
            compiler.verify_evidence.return_value = {'compiled_artifacts_verified': False}
            with self.assertRaises(ValueError):
                probe.verify_build(Path('nonexistent-test-package').resolve())

    def test_preflight_and_source_requirements_do_not_claim_actual_measurements(self):
        report = probe.preflight()
        self.assertEqual(report['planned_case_count'], 4)
        self.assertFalse(report['model_execution'])
        self.assertFalse(report['admission_qualified'])
        self.assertFalse(report['measurement_complete'])
        self.assertNotIn('passed', report)
        for path in (Path(probe.__file__), Path(__file__)):
            ast.parse(path.read_text(), feature_version=(3, 8))
        source = Path(probe.__file__).read_text()
        self.assertIn('shared.private_namespace(', source)
        self.assertIn('shared.verify_processes(', source)
        self.assertIn('shared.match_ingress(', source)
        self.assertIn("'--pkt-log-len', '256', '--pkt-log-len', '4096'", source)


if __name__ == '__main__':
    unittest.main()
