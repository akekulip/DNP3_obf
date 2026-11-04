"""Pure input/oracle/guard tests; these do not execute the SDK or its parser."""
import ast
from collections import Counter
import copy
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

from lin import model_crc_shared_probe as probe


class SharedCRCModelDriverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = probe.case_matrix()

    def test_exact_matrix_includes_all_32_positive_fixtures_and_named_negative_scope(self):
        self.assertEqual(len(self.cases), 387)
        self.assertEqual(len({case['name'] for case in self.cases}), 387)
        self.assertEqual(Counter(case['kind'] for case in self.cases),
                         {'native': 160, 'block-data': 70, 'block-crc': 70,
                          'tail-data': 5, 'tail-crc': 5, 'raw-anchor': 15,
                          'truncated': 60, 'invalid-phase': 2})
        positives = [case for case in self.cases if case['kind'] == 'native']
        self.assertEqual(len({case['fixture'] for case in positives}), 32)
        for identity in {case['fixture'] for case in positives}:
            group = [case for case in positives if case['fixture'] == identity]
            self.assertEqual({(case['port'], case['phase']) for case in group},
                             {(64, 0), (48, 0), (48, 1), (48, 2), (48, 3)})
        self.assertEqual({case['fixture'] for case in self.cases if case['kind'] != 'native'},
                         {probe.REPRESENTATIVE})
        self.assertTrue(all(len(case['input']) >= 14 for case in self.cases))

    def test_independent_crc_and_raw_anchor_oracle_agrees_with_every_full_input(self):
        for case in self.cases:
            native = case['input'][1:] if case['port'] == 48 else case['input']
            if len(native) != 292 or case['kind'] == 'invalid-phase':
                continue
            phase = case['phase']
            checks = []
            for index in range(phase * 4, min(14, phase * 4 + 4)):
                block = native[28 + index * 18:46 + index * 18]
                checks.append(probe.fixtures.std.crc(block[:16]) == struct.unpack('<H', block[16:])[0])
            if phase == 3:
                checks.append(probe.fixtures.std.crc(native[280:290]) == struct.unpack('<H', native[290:])[0])
            anchors = native[38:40] == bytes.fromhex('1e01') and native[40:43] == bytes.fromhex('000029')
            anchors = anchors and native[281:286] == bytes.fromhex('1401000007')
            self.assertEqual(case['drop'], not (all(checks) and anchors), case['name'])

    def test_each_block_mutation_is_rejected_only_in_its_applicable_phase(self):
        for index in range(14):
            for kind in ('block-data', 'block-crc'):
                group = [case for case in self.cases if case['kind'] == kind and case['block'] == index]
                self.assertEqual(len(group), 5)
                for case in group:
                    self.assertEqual(case['drop'], case['phase'] == index // 4)
                    self.assertEqual(len(case['native']), 292)
        guards = [case for case in self.cases if case['kind'] == 'raw-anchor']
        self.assertTrue(all(case['drop'] for case in guards))
        for case in guards:
            native = case['native']
            self.assertEqual(probe.fixtures.std.crc(native[280:290]), struct.unpack('<H', native[290:])[0])
            self.assertEqual(probe.fixtures.std.crc(native[28:44]), struct.unpack('<H', native[44:46])[0])

    def test_raw_output_requires_exact_native_bytes_optional_phase_and_one_capture(self):
        sums = {}
        public = next(case for case in self.cases if case['kind'] == 'native' and case['port'] == 64)
        private = next(case for case in self.cases if case['fixture'] == public['fixture']
                       and case['kind'] == 'native' and case['port'] == 48 and case['phase'] == 3)
        result = probe.check_output(public, {9: [b'\x12\x34' + public['input']], 48: [], 64: []}, sums)
        self.assertEqual(result['raw_checksum_hex'], '1234')
        self.assertFalse(result['absolute_checksum_qualified'])
        expected = b'\x12\x34' + private['input']
        probe.check_output(private, {9: [expected], 48: [], 64: []}, sums)
        for changed in (expected[:-1], expected + b'\0', b'\x12\x34\x02' + private['native'],
                        expected[:-1] + bytes([expected[-1] ^ 1])):
            with self.subTest(changed=changed.hex()[:12]), self.assertRaises(AssertionError):
                probe.check_output(private, {9: [changed], 48: [], 64: []}, sums)
        with self.assertRaisesRegex(AssertionError, 'checksum.*phase'):
            probe.check_output(private, {9: [b'\x12\x35' + private['input']], 48: [], 64: []}, sums)
        for captured in ({9: [expected, expected], 48: [], 64: []},
                         {9: [expected], 48: [expected], 64: []}):
            with self.assertRaises(AssertionError):
                probe.check_output(private, captured, sums)
        dropped = next(case for case in self.cases if case['drop'])
        probe.check_output(dropped, {9: [], 48: [], 64: []}, {})
        with self.assertRaises(AssertionError):
            probe.check_output(dropped, {9: [b'\0' * 294], 48: [], 64: []}, {})

    def test_input_attribution_rejects_truncated_dump_extra_record_or_wrong_tail(self):
        case = next(case for case in self.cases if case['kind'] == 'native')
        record = dict(pipe=0, port=case['port'], frame=case['input'].hex(), actions=[])
        self.assertTrue(probe.match_ingress([record], case))
        trailer = dict(record, frame=(case['input'] + b'\0' * 4).hex())
        self.assertTrue(probe.match_ingress([trailer], case))
        for records in ([dict(record, frame=case['input'][:256].hex())], [record, record],
                        [dict(record, pipe=1)], [dict(record, port=9)],
                        [dict(record, frame=(case['input'][:-1] + b'\xff').hex())]):
            with self.subTest(records=records), self.assertRaises(AssertionError):
                probe.match_ingress(records, case)

    def test_short_sdk_input_allows_only_exact_64_byte_zero_padding(self):
        case = next(case for case in self.cases if case['kind'] == 'truncated'
                    and case['port'] == 64 and len(case['input']) == 14)
        padded = case['input'] + b'\0' * 50
        record = dict(pipe=0, port=64, frame=padded.hex(), actions=[])
        result = probe.match_ingress([record], case)
        self.assertTrue(result['ingress_full_input_matched'])
        self.assertEqual(result['ingress_sent_bytes'], 14)
        self.assertEqual(result['ingress_logged_bytes'], 64)
        self.assertEqual(result['ingress_zero_suffix_bytes'], 50)
        self.assertEqual(result['ingress_log_form'], 'sdk-minimum-frame-zero-padding')
        for changed in (padded[:-1], padded + b'\0', padded[:-1] + b'\x01',
                        case['input'][:-1] + b'\xff' + b'\0' * 50,
                        case['input'] + b'\0' * 5):
            with self.subTest(changed=changed.hex()), self.assertRaises(AssertionError):
                probe.match_ingress([dict(record, frame=changed.hex())], case)
        long_case = next(case for case in self.cases if case['kind'] == 'native' and case['port'] == 64)
        for changed in (long_case['input'][:64], long_case['input'][:256],
                        long_case['input'] + b'\0' * 5):
            with self.assertRaises(AssertionError):
                probe.match_ingress([dict(record, frame=changed.hex())], long_case)

    def test_namespace_guard_requires_exact_private_interfaces_parent_and_passive_log_override(self):
        env = dict(PROG='split_crc_shared_lookahead', DEV_PORTS='9 48 64',
                   MODEL_GRPC='127.0.0.1:50052', MODEL_EXTRA='--pkt-log-len 4096')
        names = {'lo', 'veth18', 'veth19', 'veth96', 'veth97', 'veth128', 'veth129'}
        probe.private_namespace('net:[1]', env, 'net:[2]', names, 'linux')
        for key, value in (('PORT_MAP', 'inputs.json'), ('MODEL_INT_PORT_LOOP', '1'),
                           ('MODEL_NO_PORTMAP', '1'), ('MODEL_EXTRA', '--int-port-loop 1'),
                           ('MODEL_GRPC', '10.0.0.1:50052'), ('DEV_PORTS', '9 48 64 64'),
                           ('DEFENSE4_HW_AUTHORIZED', '1')):
            with self.subTest(key=key), self.assertRaises(ValueError):
                probe.private_namespace('net:[1]', dict(env, **{key: value}), 'net:[2]', names, 'linux')
        for parent, netns, inventory, platform in (('net:[2]', 'net:[2]', names, 'linux'),
                                                  ('', 'net:[2]', names, 'linux'),
                                                  ('net:[1]', 'net:[2]', names | {'eth0'}, 'linux'),
                                                  ('net:[1]', 'net:[2]', names, 'win32')):
            with self.assertRaises(ValueError):
                probe.private_namespace(parent, env, netns, inventory, platform)

    def test_actual_process_guard_requires_one_each_with_exact_args_executable_and_namespace(self):
        commands = {'tofino-model': ['--pkt-log-len', '256', '--pkt-log-len', '4096'],
                    'bf_switchd': ['--init-mode=cold']}
        with tempfile.TemporaryDirectory() as directory:
            install = Path(directory).resolve()
            (install / 'bin').mkdir()
            processes = []
            for index, (name, args) in enumerate(commands.items()):
                executable = install / 'bin' / name
                executable.write_bytes(name.encode())
                processes.append(dict(pid=index + 10, argv=[str(executable)] + args,
                                      executable=str(executable), netns='net:[2]'))
            checked = probe.verify_processes(copy.deepcopy(processes), commands, install, 'net:[2]')
            self.assertEqual(len(checked), 2)
            for row in checked:
                self.assertEqual(row['executable_sha256'], probe.sha(Path(row['executable']).read_bytes()))
            for bad in (processes[:1], processes + [processes[0]],
                        [dict(processes[0], argv=processes[0]['argv'] + ['--int-port-loop', '1']), processes[1]],
                        [dict(processes[0], netns='net:[1]'), processes[1]],
                        [dict(processes[0], executable=str(install / 'other-model')), processes[1]]):
                with self.subTest(processes=bad), self.assertRaises(ValueError):
                    probe.verify_processes(copy.deepcopy(bad), commands, install, 'net:[2]')

    def test_config_derivation_preserves_everything_except_documented_relocations_and_agent(self):
        original = {'p4_devices': [dict(agent0='discard-agent-only', device_id=0, p4_programs=[{
            'program-name': 'probe', 'bfrt-config': 'old-bfrt', 'model_json_path': 'old-model',
            'p4_pipelines': [dict(p4_pipeline_name='p0', context='old-context', config='old-binary',
                                  path='old-path', pipe_scope=[0])], 'retained-field': 'unchanged'}])]}
        frozen = copy.deepcopy(original)
        out = Path('compiler-out')
        expected, program = probe.derive_config(original, out, {'p0': Path('p0/context.json')})
        self.assertEqual(original, frozen)
        self.assertEqual(program, 'probe')
        device = expected['p4_devices'][0]
        self.assertNotIn('agent0', device)
        self.assertEqual(device['device_id'], 0)
        prepared = device['p4_programs'][0]
        self.assertEqual(prepared['retained-field'], 'unchanged')
        self.assertEqual(prepared['bfrt-config'], str(out / 'bfrt.json'))
        self.assertEqual(prepared['model_json_path'], str(out / 'share/probe/aug_model.json'))
        self.assertEqual(prepared['p4_pipelines'], [dict(p4_pipeline_name='p0',
            context=str(out / 'p0/context.json'), config=str(out / 'p0/tofino.bin'),
            path=str(out), pipe_scope=[0])])
        duplicate = copy.deepcopy(original)
        duplicate['p4_devices'][0]['p4_programs'][0]['p4_pipelines'] *= 2
        for bad, inventory in ((duplicate, {'p0': Path('p0/context.json')}),
                               (original, {'p1': Path('p1/context.json')}),
                               (original, {'p0': Path('p0/context.json'), 'p1': Path('p1/context.json')})):
            with self.assertRaises(ValueError):
                probe.derive_config(bad, out, inventory)

    def test_build_guard_rejects_mocked_wrong_source_version_failure_or_pipeline(self):
        manifest = dict(source=str(probe.SOURCE), source_sha256=probe.SOURCE_SHA256,
                        source_files={probe.SOURCE.name: probe.SOURCE_SHA256},
                        compiler='p4c 9.13.2 (test double)', exit_code=0, milestone='primitive_compiled')
        compiler = mock.Mock()
        compiler.verify_evidence.return_value = {'compiled_artifacts_verified': True}
        compiler.pipeline_contexts.return_value = {'p0': Path('p0/context.json')}
        with mock.patch.object(probe, 'load_compiler', return_value=compiler), \
             mock.patch.object(probe, 'read_json', return_value=manifest) as read:
            probe.verify_build(Path('nonexistent-test-package'))
            for key, value in (('source_sha256', '0' * 64), ('source_files', {}),
                               ('compiler', 'p4c 9.13.1'), ('exit_code', 3), ('milestone', 'failed')):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    read.return_value = dict(manifest, **{key: value})
                    probe.verify_build(Path('nonexistent-test-package'))
            read.return_value = manifest
            compiler.pipeline_contexts.return_value = {'p0': Path('p0/context.json'), 'p1': Path('p1/context.json')}
            with self.assertRaises(ValueError):
                probe.verify_build(Path('nonexistent-test-package'))
            compiler.pipeline_contexts.return_value = {'p0': Path('p0/context.json')}
            compiler.verify_evidence.return_value = {'compiled_artifacts_verified': False}
            with self.assertRaises(ValueError):
                probe.verify_build(Path('nonexistent-test-package'))

    def test_preflight_is_explicitly_offline_pinned_and_python38(self):
        report = probe.preflight()
        self.assertFalse(report['model_execution'])
        self.assertFalse(report['hardware'])
        self.assertEqual(report['cases'], 387)
        self.assertEqual(report['planned_case_count'], 387)
        self.assertEqual(report['expected_admissions'] + report['expected_drops'], 387)
        self.assertEqual(report['negative_representative'], probe.REPRESENTATIVE)
        self.assertEqual(report['source_sha256'], 'c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043')
        self.assertFalse(report['absolute_checksum_qualified'])
        for path in (Path(probe.__file__), Path(__file__)):
            ast.parse(path.read_text(), feature_version=(3, 8))


if __name__ == '__main__':
    unittest.main()
