"""Captured-byte input checks only; these tests do not run an SDK or receiver."""
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import software_receiver_gate as gate
import prepare_source0_receiver as source0


ROOT = Path(gate.__file__).resolve().parents[1]
REPORT = ROOT / 'results/models/lin_read_padding_functional_15_04/read_padding_diagnostic.json'
BUILD = ROOT / 'results/builds/lin_read_padding_functional_15'
PAIR = 'archive0-pad1'


class ReceiverCaptureInputTests(unittest.TestCase):
    def load(self, report=REPORT, build=BUILD, pair=PAIR):
        return gate.load_capture(report, build, pair)

    def copy_report(self, folder):
        target = Path(folder) / REPORT.name
        for name in (REPORT.name, 'read_padding_raw_frames.jsonl',
                     'model_config_binding.json', 'noagent.conf'):
            (Path(folder) / name).write_bytes((REPORT.parent / name).read_bytes())
        return target

    def test_actual_payloads_are_loaded_with_bound_provenance(self):
        capture = self.load()
        report = json.loads(REPORT.read_text())
        for pair, key, lengths in (('archive0-pad0', 'native', [292, 85]),
                                   (PAIR, 'prepared', [316, 93])):
            rows = [r for r in report['cases'] if r['pair'] == pair]
            actual = [bytes.fromhex(r['actual_frames_hex'][0])[82:] for r in rows]
            self.assertEqual(capture[key], actual)
            self.assertEqual(list(map(len, actual)), lengths)
        self.assertEqual(capture['provenance']['report_sha256'], gate.sha(REPORT))
        self.assertEqual(capture['provenance']['raw_capture_sha256'], report['raw_capture_sha256'])
        self.assertEqual(capture['provenance']['compiler_manifest_sha256'], gate.sha(BUILD / 'manifest.json'))
        self.assertTrue(capture['provenance']['original_application_bytes_preserved'])
        self.assertTrue(capture['provenance']['original_point_bytes_preserved'])
        self.assertEqual(capture['provenance']['synthetic_indices'], list(range(1024, 1029)))

    def test_both_actual_sdk_policies_bind_genuine_receiver_pairs(self):
        for point, model, build in (
                (0, 'lin_read_padding_functional_15_04', 'lin_read_padding_functional_15'),
                (1, 'lin_read_padding_functional_16_02', 'lin_read_padding_functional_16')):
            with self.subTest(point=point):
                report_path = ROOT / 'results/models' / model / 'read_padding_diagnostic.json'
                report = json.loads(report_path.read_text())
                self.assertTrue(report['passed'])
                self.assertEqual(len(report['cases']), 112)
                capture = self.load(report_path, ROOT / 'results/builds' / build, 'receiver0-pad1')
                self.assertEqual(capture['point_octet'], point)
                for pair, key in (('receiver0-pad0', 'native'), ('receiver0-pad1', 'prepared')):
                    rows = [row for row in report['cases'] if row['pair'] == pair]
                    actual = [bytes.fromhex(row['actual_frames_hex'][0])[82:] for row in rows]
                    self.assertEqual(capture[key], actual)
                app = gate.checked_application(gate.FrameStream().feed(b''.join(capture['native'])))
                self.assertEqual(app[:4], bytes.fromhex('c0819000'))
                self.assertEqual(capture['provenance']['receiver_fixture']['path'],
                                 'lin/fixtures/receiver_source0_01_native.json')

    def test_both_actual_receivers_sent_sdk_chunks_without_reconstruction(self):
        for point, model, build in (
                (0, 'lin_read_padding_functional_15_04', 'lin_read_padding_functional_15'),
                (1, 'lin_read_padding_functional_16_02', 'lin_read_padding_functional_16')):
            with self.subTest(point=point):
                report = ROOT / 'results/models' / model / 'read_padding_diagnostic.json'
                capture = self.load(report, ROOT / 'results/builds' / build, 'receiver0-pad1')
                self.assertEqual(capture['point_octet'], point)
                output = ROOT / ('evidence/captured_receiver_source0_point%d_01' % point)
                run = json.loads((output / 'run.json').read_text())
                verification = json.loads((output / 'verification.json').read_text())
                self.assertEqual(run['exit_code'], 0)
                self.assertFalse(run['hardware'])
                self.assertEqual(run['binary_sha256'],
                                 '7136bc6dcb7d77d07895eaf156fbdb1823216f9f1624c8bbf02e53cd6954f1a5')
                self.assertEqual(run['endpoint_source_sha256'], source0.CONFIGURED_SHA256)
                self.assertEqual(run['capture_input']['report_sha256'], gate.sha(report))
                self.assertEqual(verification['capture_input'], run['capture_input'])
                self.assertTrue(verification['passed'])
                self.assertFalse(verification['master_ignores_synthetic_points'])
                self.assertEqual(verification['synthetic_indices_observed_by_master'],
                                 ['bi:%d' % index for index in range(1024, 1029)])
                for role, key in (('native', 'native'), ('prepared', 'prepared')):
                    rows = [json.loads(line) for line in (output / role / 'proxy.jsonl').read_text().splitlines()]
                    fragments = [row for row in rows if row['event'] == 'fragment']
                    self.assertEqual(len(fragments), 1)
                    self.assertEqual(fragments[0]['native_hex'], [piece.hex() for piece in capture['native']])
                    self.assertEqual(fragments[0]['sent_hex'], [piece.hex() for piece in capture[key]])
                self.assertTrue(gate.verify(output, 1, capture)['passed'])

    def test_report_expected_bytes_are_never_used_as_observed_input(self):
        with tempfile.TemporaryDirectory() as directory:
            report = self.copy_report(directory)
            data = json.loads(report.read_text())
            for row in data['cases']:
                row['expected_hex'] = None
            report.write_text(json.dumps(data))
            self.assertEqual(self.load(report)['prepared'], self.load()['prepared'])

    def test_failed_gate_or_disabled_pair_is_rejected(self):
        failed = ROOT / 'results/models/lin_read_padding_functional_13_01/read_padding_diagnostic.json'
        with self.assertRaisesRegex(ValueError, 'passed SDK'):
            self.load(failed)
        with self.assertRaisesRegex(ValueError, 'pad1'):
            self.load(pair='archive0-pad0')

    def test_historical_driver_report_is_not_a_current_driver_claim(self):
        historical = ROOT / 'results/models/lin_read_padding_functional_15_01/read_padding_diagnostic.json'
        data = json.loads(historical.read_text())
        self.assertTrue(data['passed'])
        self.assertEqual(data['driver_sha256'],
                         '01c29a551e09b28598d101109696f48be4f699ed554384561b340c63c35d142b')
        with self.assertRaisesRegex(ValueError, 'source/driver/fixture binding'):
            self.load(historical)
        source10 = ROOT / 'results/models/lin_read_padding_functional_15_03/read_padding_diagnostic.json'
        unsupported = json.loads(source10.read_text())
        self.assertFalse(unsupported['passed'])
        self.assertEqual(len(unsupported['cases']), 109)
        self.assertEqual(unsupported['cases'][-1]['name'], 'receiver0-pad0-child0')
        self.assertEqual(unsupported['cases'][-1]['actual_frames_hex'], [])

    def test_raw_capture_tamper_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            report = self.copy_report(directory)
            raw = report.parent / 'read_padding_raw_frames.jsonl'
            raw.write_bytes(raw.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'raw capture'):
                self.load(report)

    def test_source_driver_fixture_and_build_bindings_are_required(self):
        for field in ('source_sha256', 'diagnostic_source_sha256', 'driver_sha256',
                      'fixture_sha256', 'compiler_manifest_sha256'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                report = self.copy_report(directory)
                data = json.loads(report.read_text())
                data[field] = '0' * 64
                report.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, 'binding'):
                    self.load(report)

    def test_matching_report_and_raw_bytes_still_require_fixture_input(self):
        with tempfile.TemporaryDirectory() as directory:
            report = self.copy_report(directory)
            data = json.loads(report.read_text())
            row = next(r for r in data['cases'] if r['name'] == PAIR + '-child0')
            row['input_hex'] = '00' + row['input_hex'][2:]
            raw_path = report.parent / 'read_padding_raw_frames.jsonl'
            raw_rows = [json.loads(line) for line in raw_path.read_text().splitlines()]
            for raw in raw_rows:
                if raw['name'] == row['name']:
                    raw['input_hex'] = row['input_hex']
            raw_path.write_text(''.join(json.dumps(raw) + '\n' for raw in raw_rows))
            data['raw_capture_sha256'] = gate.sha(raw_path)
            report.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'fixture input'):
                self.load(report)

    def test_changed_compiler_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            manifest = json.loads((BUILD / 'manifest.json').read_text())
            shutil.copyfile(BUILD / 'manifest.json', build / 'manifest.json')
            paths = ([Path('source') / name for name in manifest['source_files']]
                     + [Path('out') / name for name in manifest['artifact_sha256']])
            for path in paths:
                (build / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(BUILD / path, build / path)
            artifact = build / 'out/p1/tofino.bin'
            raw = artifact.read_bytes()
            artifact.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            with self.assertRaisesRegex(ValueError, 'artifact binding'):
                self.load(build=build)

    def test_independent_checker_rejects_bad_crc_or_changed_original_bytes(self):
        capture = self.load()
        corrupt = list(capture['prepared'])
        data = bytearray(corrupt[1])
        data[-1] ^= 1
        corrupt[1] = bytes(data)
        with self.assertRaises(ValueError):
            gate.check_capture_payloads(capture['native'], corrupt, 0)
        frames = gate.FrameStream().feed(capture['prepared'][0])
        header, user = gate.std.deframe(frames[1])
        altered = bytearray(user)
        altered[10] ^= 1
        changed = [frames[0] + gate.encode(header, bytes(altered)), capture['prepared'][1]]
        with self.assertRaisesRegex(ValueError, 'original application'):
            gate.check_capture_payloads(capture['native'], changed, 0)

    def test_captured_transform_emits_only_actual_chunks(self):
        capture = self.load()
        for enabled in (False, True):
            transform = gate.CapturedTransform(capture, enabled)
            with patch.object(gate.SplitTransform, 'apply', side_effect=AssertionError('generated output used')):
                first, child, record = transform.apply(capture['native'][0])
                self.assertEqual(child, 0)
                self.assertIsNone(record)
                second, child, record = transform.apply(capture['native'][1])
            self.assertEqual([first, second], capture['prepared' if enabled else 'native'])
            self.assertEqual(child, 1)
            self.assertEqual(record['capture_input'], capture['provenance'])
            transform.finish()

    def test_live_native_mismatch_cannot_be_rewritten_or_bypassed(self):
        capture = self.load()
        transform = gate.CapturedTransform(capture, True)
        changed = bytearray(capture['native'][0])
        changed[20] ^= 1
        with self.assertRaisesRegex(ValueError, 'live native'):
            transform.apply(bytes(changed))
        transform = gate.CapturedTransform(capture, True)
        self.assertEqual(transform.apply(capture['native'][0])[0], capture['prepared'][0])
        with self.assertRaisesRegex(ValueError, 'live native'):
            transform.apply(capture['native'][0])
        with self.assertRaisesRegex(ValueError, 'child 1'):
            transform.finish()

    def test_current_archived_points_are_not_the_fixed_software_database(self):
        capture = self.load()
        app = gate.checked_application(gate.FrameStream().feed(b''.join(capture['native'])))
        original = gate.std.parse_objects(app[4:], response=True)
        # FullReadGate.cpp binary index0 is true with ONLINE flags: encoded0x81.
        self.assertNotEqual(original[0][3][0][1], b'\x81')
        self.assertEqual(app[:4], bytes.fromhex('cf81c69a'))

    def test_preflight_performs_no_endpoint_or_namespace_execution(self):
        with patch.object(gate.subprocess, 'run') as run, \
             patch.object(gate.subprocess, 'Popen') as popen, \
             patch.object(gate.sys, 'stdout', new_callable=io.StringIO) as output:
            self.assertEqual(gate.main(['capture-preflight', '--capture-report', str(REPORT),
                                        '--capture-build', str(BUILD)]), 0)
            verdict = json.loads(output.getvalue())
            self.assertEqual(verdict['status'], 'captured-bytes-validated')
            self.assertFalse(verdict['receiver_execution'])
            self.assertFalse(verdict['hardware'])
            run.assert_not_called()
            popen.assert_not_called()

    def test_capture_cannot_be_reused_for_multiple_live_transactions(self):
        with patch.object(gate, 'load_capture') as load, patch.object(gate.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'exactly one read'):
                gate.run('unused', 'unused', 2, capture_report=REPORT, capture_build=BUILD)
            load.assert_not_called()
            run.assert_not_called()


class NativeFirstCaptureInputTests(unittest.TestCase):
    report = ROOT / 'results/models/lin_read_padding_functional_19_01/read_padding_diagnostic.json'
    build = ROOT / 'results/builds/lin_read_padding_functional_19'
    adapter_sha256 = '720ac490049542333cabd2953c6135e0c45ac706386d5341a58fbf2594fe4b41'
    carrier_format = 'native-first48-compact-tail35-v1'

    def copy_report(self, directory):
        target = Path(directory) / self.report.name
        for name in (self.report.name, 'read_padding_raw_frames.jsonl',
                     'model_config_binding.json', 'noagent.conf'):
            (Path(directory) / name).write_bytes((self.report.parent / name).read_bytes())
        return target

    def test_native_first_actual_payloads_and_abi_provenance(self):
        report = json.loads(self.report.read_text())
        self.assertTrue(report['passed'])
        self.assertEqual(len(report['cases']), 398)
        for pair in ('archive0-pad1', 'receiver0-pad1'):
            capture = gate.load_capture(self.report, self.build, pair)
            for label, key in ((pair[:-1] + '0', 'native'), (pair, 'prepared')):
                rows = [row for row in report['cases'] if row['pair'] == label]
                actual = [bytes.fromhex(row['actual_frames_hex'][0])[82:] for row in rows]
                self.assertEqual(capture[key], actual)
            provenance = capture['provenance']
            self.assertEqual(provenance['carrier_format'], self.carrier_format)
            self.assertEqual(provenance['adapter_sha256'], self.adapter_sha256)
            self.assertEqual(provenance['reference_driver_sha256'], report['driver_sha256'])
            self.assertEqual(provenance['source_sha256'], report['source_sha256'])
            self.assertEqual(provenance['raw_capture_sha256'], report['raw_capture_sha256'])
            self.assertEqual(provenance['compiler_manifest_sha256'], gate.sha(self.build / 'manifest.json'))

    def test_native_first_abi_fields_are_all_required_and_pinned(self):
        fields = ('carrier_format', 'adapter_sha256', 'reference_driver_sha256')
        for field in fields:
            for remove in (False, True):
                with self.subTest(field=field, remove=remove), tempfile.TemporaryDirectory() as directory:
                    path = self.copy_report(directory)
                    report = json.loads(path.read_text())
                    if remove:
                        del report[field]
                    else:
                        report[field] = 'unreviewed-carrier' if field == 'carrier_format' else '0' * 64
                    path.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, 'native-first.*binding'):
                        gate.load_capture(path, self.build)

    def test_native_first_adapter_file_must_match_its_reviewed_hash(self):
        original_sha = gate.sha
        def changed_adapter(path):
            return '0' * 64 if Path(path).name == 'model_read_padding_native_first.py' else original_sha(path)
        with patch.object(gate, 'sha', side_effect=changed_adapter):
            with self.assertRaisesRegex(ValueError, 'native-first.*binding'):
                gate.load_capture(self.report, self.build)

    def test_native_first_keeps_source_driver_fixture_and_compiler_bindings(self):
        for field in ('source_sha256', 'diagnostic_source_sha256', 'driver_sha256',
                      'fixture_sha256', 'compiler_manifest_sha256', 'compiler_model_binding'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                path = self.copy_report(directory)
                report = json.loads(path.read_text())
                if field == 'compiler_model_binding':
                    report[field]['source_sha256'] = '0' * 64
                else:
                    report[field] = '0' * 64
                path.write_text(json.dumps(report))
                with self.assertRaisesRegex(ValueError, 'binding'):
                    gate.load_capture(path, self.build)

    def test_native_first_expected_bytes_are_not_observations(self):
        original = gate.load_capture(self.report, self.build, 'receiver0-pad1')
        with tempfile.TemporaryDirectory() as directory:
            path = self.copy_report(directory)
            report = json.loads(path.read_text())
            for row in report['cases']:
                row['expected_hex'] = None
            path.write_text(json.dumps(report))
            observed = gate.load_capture(path, self.build, 'receiver0-pad1')
            self.assertEqual(observed['prepared'], original['prepared'])
            self.assertEqual(observed['native'], original['native'])


class Source0EndpointConfigurationTests(unittest.TestCase):
    def test_only_the_two_link_addresses_change(self):
        original = source0.SOURCE.read_bytes()
        configured = source0.configured_source(original)
        changed = [(i, before, after) for i, (before, after) in
                   enumerate(zip(original.splitlines(), configured.splitlines()), 1) if before != after]
        self.assertEqual([i for i, _, _ in changed], [150, 176])
        self.assertEqual(len(original.splitlines()), len(configured.splitlines()))
        with self.assertRaisesRegex(ValueError, 'source hash'):
            source0.configured_source(original + b'\n')

    def test_build_commands_are_the_retained_compiler_and_link_settings(self):
        commands, library = source0.build_settings()
        self.assertEqual(commands[0], ['/usr/bin/c++', '-O3', '-DNDEBUG',
            '-I/tmp/claude-1002/full_read_build_01/source/cpp/lib/include',
            '-c', 'FullReadGate.cpp', '-o', 'FullReadGate.cpp.o'])
        self.assertEqual(commands[1], ['/usr/bin/c++', '-O3', '-DNDEBUG',
            'FullReadGate.cpp.o', '-o', 'full_read_gate',
            '-Wl,-rpath,/tmp/claude-1002/full_read_build_01/build/cpp/lib', str(library)])

    def test_source_preparation_neither_compiles_nor_overwrites(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(source0.subprocess, 'run') as run:
            output = Path(directory) / 'configured'
            manifest = source0.prepare(output)
            self.assertEqual((output / 'FullReadGate.cpp').read_bytes(),
                             source0.configured_source(source0.SOURCE.read_bytes()))
            self.assertEqual(gate.sha(output / 'DecoyGateCommandHandler.h'), source0.HEADER_SHA256)
            self.assertFalse(manifest['compilation'])
            run.assert_not_called()
            with self.assertRaises(FileExistsError):
                source0.prepare(output)

    def test_receiver_refuses_configuration_without_a_successful_bound_build(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'configured'
            source0.prepare(output)
            with self.assertRaisesRegex(ValueError, 'successful configured build'):
                gate.load_endpoint_configuration(output / 'configuration_manifest.json', output / 'full_read_gate')

    def test_configuration_and_retrieved_build_identities_cannot_be_changed(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'configured'
            original = source0.prepare(output)
            path = output / 'configuration_manifest.json'
            fields = ('original_source_sha256', 'configured_source_sha256', 'header_sha256',
                      'helper_sha256', 'retrieval_sha256', 'library_sha256', 'commands', 'build_inputs_sha256')
            for field in fields:
                with self.subTest(field=field):
                    changed = dict(original, **{field: 'tampered'})
                    path.write_text(json.dumps(changed))
                    with self.assertRaisesRegex(ValueError, 'configuration/source/build identity'):
                        gate.load_endpoint_configuration(path, output / 'full_read_gate')
            path.write_text(json.dumps(original))
            for name in ('FullReadGate.cpp', 'DecoyGateCommandHandler.h', 'configuration.patch'):
                with self.subTest(file=name):
                    file = output / name
                    before = file.read_bytes()
                    file.write_bytes(before + b'\n')
                    with self.assertRaisesRegex(ValueError, 'source/header/patch identity'):
                        gate.load_endpoint_configuration(path, output / 'full_read_gate')
                    file.write_bytes(before)
            with patch.object(source0, 'RETRIEVAL_SHA256', '0' * 64):
                with self.assertRaisesRegex(ValueError, 'retrieval identity'):
                    source0.build_settings()

    def test_a_claimed_build_still_requires_the_exact_binary_and_object(self):
        # These deliberately invalid unit records are never accepted build evidence.
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'configured'
            manifest = source0.prepare(output)
            manifest.update(compilation=True, exit_code=0, binary_sha256='0' * 64)
            path = output / 'configuration_manifest.json'
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'binary/compiler/library identity'):
                gate.load_endpoint_configuration(path, output / 'another-binary')
            binary = output / 'full_read_gate'
            binary.write_bytes(b'unit-only invalid build artifact')
            with self.assertRaisesRegex(ValueError, 'binary/compiler/library identity'):
                gate.load_endpoint_configuration(path, binary)
            manifest.update(binary_sha256=gate.sha(binary), object_sha256='0' * 64)
            (output / 'FullReadGate.cpp.o').write_bytes(b'unit-only invalid object')
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'binary/compiler/library identity'):
                gate.load_endpoint_configuration(path, binary)

    def test_invalid_configuration_stops_before_namespace_or_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'configured'
            source0.prepare(output)
            with patch.object(gate.subprocess, 'run') as run, patch.object(gate.subprocess, 'Popen') as popen:
                with self.assertRaisesRegex(ValueError, 'successful configured build'):
                    gate.run(output / 'full_read_gate', Path(directory) / 'unused', 1,
                             endpoint_configuration=output / 'configuration_manifest.json')
                run.assert_not_called()
                popen.assert_not_called()
                self.assertFalse((Path(directory) / 'unused').exists())

    def test_configured_source_provenance_is_forwarded_to_the_child(self):
        # Mock only orchestration: no configured build or endpoint run is claimed.
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'full_read_gate'
            binary.write_bytes(b'unit-only orchestration input')
            output = Path(directory) / 'run'
            configuration = Path(directory) / 'configuration_manifest.json'
            identity = {'configured_source_sha256': source0.CONFIGURED_SHA256}
            with patch.object(gate, 'load_endpoint_configuration', return_value=identity) as load, \
                    patch.object(gate.os, 'stat') as stat, patch.object(gate.subprocess, 'run') as run:
                stat.return_value.st_ino = 123
                run.return_value.returncode = 0
                self.assertEqual(gate.run(binary, output, 1, endpoint_configuration=configuration), 0)
                load.assert_called_once_with(configuration, binary.resolve())
                command = run.call_args[0][0]
                self.assertEqual(command[-2:], ['--endpoint-configuration', str(configuration.resolve())])
            recorded = json.loads((output / 'run.json').read_text())
            self.assertEqual(recorded['endpoint_source_sha256'], source0.CONFIGURED_SHA256)
            self.assertEqual(recorded['endpoint_configuration'], identity)


if __name__ == '__main__':
    unittest.main()
