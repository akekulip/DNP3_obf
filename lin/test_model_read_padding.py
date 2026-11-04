"""Unit checks of diagnostic inputs/oracles; none execute or simulate the SDK."""
import hashlib
import json
from pathlib import Path
import struct
import shutil
import tempfile
import unittest
from unittest.mock import patch

from lin import model_read_padding as diagnostic


class ReadPaddingDiagnosticTests(unittest.TestCase):
    def test_source0_fixture_binds_actual_native_prepared_and_configured_build(self):
        fixture_path = diagnostic.ROOT / 'lin/fixtures/receiver_source0_01_native.json'
        fixture = json.loads(fixture_path.read_text())
        sample, provenance = diagnostic.load_receiver_fixture(fixture_path, 0)
        self.assertEqual(sample['native_pieces'], fixture['native_pieces'])
        self.assertEqual(sample['expected_pieces'], fixture['prepared_pieces'])
        self.assertEqual(provenance['endpoint_source_sha256'],
                         'd3ca01a354e8550a841a1f8d5c89ed5263176e795dbc43de691ee094cdafeaae')
        self.assertEqual(provenance['endpoint_binary_sha256'],
                         '7136bc6dcb7d77d07895eaf156fbdb1823216f9f1624c8bbf02e53cd6954f1a5')
        self.assertEqual(provenance['endpoint_configuration'], fixture['endpoint_configuration'])
        self.assertEqual(provenance['path'], 'lin/fixtures/receiver_source0_01_native.json')
        self.assertEqual([bytes.fromhex(piece)[:10].hex() for piece in sample['native_pieces']],
                         ['0564ff44010000002b9f', '0564464401000000d028'])
        for point in (0, 1):
            original = diagnostic.case_matrix(point)
            extended = diagnostic.case_matrix(point, receiver_fixture=fixture_path)
            self.assertEqual(extended[:108], original)
            self.assertEqual(len(extended), 112)
            self.assertEqual([case['name'] for case in extended[108:]],
                             ['receiver0-pad0-child0', 'receiver0-pad0-child1',
                              'receiver0-pad1-child0', 'receiver0-pad1-child1'])
            self.assertEqual([case['input'][13] for case in extended[108:]], [34, 35, 34, 35])
            report = diagnostic.preflight(point, functional=True, receiver_fixture=fixture_path)
            self.assertFalse(report['model_execution'])
            self.assertEqual(report['receiver_fixture']['endpoint_configuration'], fixture['endpoint_configuration'])

    def test_source0_captured_build_and_binary_tampering_are_rejected(self):
        fixture_path = diagnostic.ROOT / 'lin/fixtures/receiver_source0_01_native.json'
        fixture = json.loads(fixture_path.read_text())
        build = diagnostic.ROOT / Path(fixture['endpoint_configuration']['path']).parent
        for name in ('full_read_gate', 'FullReadGate.cpp', 'configuration_manifest.json', 'compile.log'):
            with self.subTest(artifact=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for source in fixture['source_files'].values():
                    target = root / source['path']
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(diagnostic.ROOT / source['path'], target)
                copied = root / build.relative_to(diagnostic.ROOT)
                shutil.copytree(build, copied)
                file = copied / name
                file.write_bytes(file.read_bytes() + b'\n')
                with patch.object(diagnostic, 'ROOT', root):
                    with self.assertRaisesRegex(ValueError, 'receiver configured build'):
                        diagnostic.load_receiver_fixture(fixture_path, 0)

    def test_default_108_cases_are_byte_exact_for_both_policies(self):
        for point, digest in ((0, 'f82c327400ed0386b44467b30697fd384f33e77d26c7431c0cb7f38f94bace61'),
                              (1, '777d4a8edb5580c3da3d45d1d94f0a2397d460b8b8c518df2a22d9beaeabede4')):
            cases = [dict(case, input=case['input'].hex(), expected=None if case['expected'] is None
                          else case['expected'].hex()) for case in diagnostic.case_matrix(point)]
            self.assertEqual(len(cases), 108)
            encoded = json.dumps(cases, sort_keys=True, separators=(',', ':')).encode()
            self.assertEqual(hashlib.sha256(encoded).hexdigest(), digest)

    def test_optional_receiver_cases_append_four_genuine_native_inputs(self):
        fixture_path = diagnostic.ROOT / 'lin/fixtures/receiver_02_native.json'
        for point in (0, 1):
            original = diagnostic.case_matrix(point)
            extended = diagnostic.case_matrix(point, receiver_fixture=fixture_path)
            self.assertEqual(extended[:108], original)
            self.assertEqual(len(extended), 112)
            self.assertEqual([case['name'] for case in extended[108:]],
                             ['receiver0-pad0-child0', 'receiver0-pad0-child1',
                              'receiver0-pad1-child0', 'receiver0-pad1-child1'])
            for enabled in (0, 1):
                pair = extended[108 + enabled * 2:110 + enabled * 2]
                actual_inputs = [diagnostic.inspect_ethernet(case['expected'][16:])['payload'] for case in pair]
                points = diagnostic.complete_response(actual_inputs)
                extras = [row for row in points if row[2] >= 1024]
                self.assertEqual(len(extras), 5 if enabled else 0)
                if enabled:
                    self.assertEqual({row[3] for row in extras}, {bytes([point])})
                self.assertEqual(actual_inputs[0][10] & 63, 0)
            report = diagnostic.preflight(point, functional=True, receiver_fixture=fixture_path)
            self.assertEqual(report['cases'], 112)
            self.assertFalse(report['model_execution'])
            self.assertEqual(report['receiver_fixture']['sha256'], diagnostic.sha(fixture_path.read_bytes()))

    def test_receiver_fixture_binds_retained_logs_and_point0_accepted_construction(self):
        fixture_path = diagnostic.ROOT / 'lin/fixtures/receiver_02_native.json'
        sample, provenance = diagnostic.load_receiver_fixture(fixture_path, 0)
        self.assertEqual(list(map(lambda h: len(bytes.fromhex(h)), sample['native_pieces'])), [292, 85])
        users = [user for piece in sample['native_pieces'] for _, user in diagnostic.frame_sections(bytes.fromhex(piece))]
        self.assertEqual(users[0][:5], bytes.fromhex('40c0819000'))
        accepted = diagnostic.ROOT / provenance['source_files']['prepared']['path']
        fragment = next(json.loads(line) for line in accepted.read_text().splitlines()
                        if json.loads(line)['event'] == 'fragment')
        self.assertEqual(sample['expected_pieces'], fragment['sent_hex'])

    def test_changed_receiver_fixture_or_native_log_is_rejected(self):
        fixture_path = diagnostic.ROOT / 'lin/fixtures/receiver_02_native.json'
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / fixture_path.name
            changed.write_bytes(fixture_path.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'receiver fixture hash'):
                diagnostic.load_receiver_fixture(changed, 0)
            fixture = json.loads(fixture_path.read_text())
            native = Path(directory) / fixture['source_files']['native']['path']
            native.parent.mkdir(parents=True)
            native.write_bytes(b'not the retained software capture')
            with patch.object(diagnostic, 'ROOT', Path(directory)):
                with self.assertRaisesRegex(ValueError, 'receiver source'):
                    diagnostic.load_receiver_fixture(fixture_path, 0)

    def test_probe_contains_exact_production_x_and_two_pipeline_stub(self):
        original = diagnostic.SOURCE.read_bytes()
        self.assertEqual(hashlib.sha256(original).hexdigest(), diagnostic.SOURCE_SHA256)
        probe = diagnostic.DIAGNOSTIC.read_bytes()
        self.assertEqual(probe, diagnostic.diagnostic_source())
        self.assertEqual(probe.count(diagnostic.x_section(original)), 1)
        self.assertIn(b'diag_EmptyEgDeparser()) p0;', probe)
        self.assertIn(b'x_EgDeparser()) p1;', probe)
        self.assertIn(b'Switch(p0, p1) main;', probe)
        self.assertNotIn(b'control t_Ingress', probe)
        self.assertNotIn(b'control n_Ingress', probe)

    def test_both_pinned_fixture_sets_preserve_original_measurements(self):
        for octet in (0, 1):
            vectors = diagnostic.load_vectors(octet)
            self.assertEqual(len(vectors['samples']), 16)
            for sample in vectors['samples']:
                native = [bytes.fromhex(x) for x in sample['native_pieces']]
                expected = [bytes.fromhex(x) for x in sample['expected_pieces']]
                self.assertEqual(list(map(len, native)), [292, 85])
                self.assertEqual(list(map(len, expected)), [316, 93])
                before = diagnostic.complete_response(native)
                after = diagnostic.complete_response(expected)
                original = [point for point in after if point[2] < 1024]
                self.assertEqual(original, before)
                added = [point for point in after if point[2] >= 1024]
                self.assertEqual([point[2] for point in added], list(range(1024, 1029)))
                self.assertEqual({point[3] for point in added}, {bytes([octet])})

    def test_compact_carriers_have_virtual_valid_network_checksums(self):
        sample = diagnostic.load_vectors(0)['samples'][0]
        for child, text in enumerate(sample['native_pieces']):
            native = bytes.fromhex(text)
            carrier, virtual = diagnostic.compact_carrier(native, child, 0xffffff80)
            self.assertEqual(len(carrier), 67 + (292 if child == 0 else 64))
            self.assertEqual(struct.unpack('!IIIBBH', carrier[:16]),
                             (0x11223344, 7, 0x7654321, 11, 34 + child, 0x4c53))
            parsed = diagnostic.inspect_ethernet(virtual)
            self.assertEqual(len(parsed['payload']), 292 if child == 0 else 64)
            self.assertEqual(parsed['ip_length'], 344 if child == 0 else 116)
            self.assertEqual(carrier[16:28], virtual[:12])
            self.assertEqual(carrier[67:], native if child == 0 else diagnostic.compact_tail(native))

    def test_declared_wrap_cases_cover_tcp_and_both_transport_wrap_boundaries(self):
        cases = diagnostic.case_matrix(0)
        for sequence in (62, 63):
            for enabled in (0, 1):
                pair = [c for c in cases if c['pair'] == 'wrap%d-pad%d' % (sequence, enabled)]
                self.assertEqual(len(pair), 2)
                outputs = [diagnostic.inspect_ethernet(c['expected'][16:]) for c in pair]
                self.assertEqual(outputs[1]['tcp_sequence'], (0xffffff80 + 292) & 0xffffffff)
                users = [user for p in outputs for _, user in diagnostic.frame_sections(p['payload'])]
                self.assertEqual([u[0] & 63 for u in users],
                                 [(sequence + i) & 63 for i in range(3 if enabled else 2)])

    def test_malformed_cases_and_unknown_marker_disposition_are_explicit(self):
        cases = diagnostic.case_matrix(0)
        names = ' '.join(c['name'] for c in cases)
        for name in ('zero-epoch', 'zero-generation', 'wrong-ip-length', 'bad-tcp-flags',
                     'bad-first-crc', 'bad-first-profile', 'bad-tail-transport',
                     'truncated-tail', 'old-raw-marker', 'unknown-magic'):
            self.assertIn(name, names)
        self.assertTrue(any(c['expectation'] == 'drop' for c in cases))
        unknown = [c for c in cases if 'unknown-magic' in c['name']]
        self.assertTrue(unknown)
        for case in unknown:
            self.assertEqual(case['expectation'], 'opaque-unprepared')
            self.assertEqual(case['expected'], case['input'])

    def test_network_checker_rejects_corrupted_declared_packets(self):
        declared = diagnostic.ethernet_packet(b'fixture-checksum-input', 123)
        for offset in (24, 50, len(declared) - 1):
            changed = bytearray(declared)
            changed[offset] ^= 1
            with self.assertRaises(ValueError):
                diagnostic.inspect_ethernet(bytes(changed))

    def test_preflight_never_claims_a_model_result(self):
        for octet in (0, 1):
            report = diagnostic.preflight(octet)
            self.assertFalse(report['model_execution'])
            self.assertEqual(report['status'], 'offline-preflight-only')
            self.assertEqual(report['capture_port'], 180)
            self.assertGreater(report['cases'], 76)

    def test_compile_flag_parser_accounts_for_both_policies_and_fixed_port(self):
        self.assertEqual(diagnostic.compile_parameters(['bf-p4c', 'probe.p4']), (0, 54321))
        self.assertEqual(diagnostic.compile_parameters([
            'bf-p4c', '-DLIN_SPLIT_PADDING_ONLINE=1', '-D',
            'LIN_SPLIT_MASTER_PORT=16w54321', 'probe.p4']), (1, 54321))
        with self.assertRaises(ValueError):
            diagnostic.compile_parameters(['bf-p4c', '-DLIN_SPLIT_PADDING_ONLINE=2'])

    def test_sdk_network_guard_uses_current_namespace_interfaces(self):
        environment = dict(DEV_PORTS='9 180', MODEL_GRPC='127.0.0.1:50052', PROG='read_padding')
        interfaces = list(enumerate(('lo', 'veth18', 'veth19', 'veth360', 'veth361'), 1))
        with patch.dict(diagnostic.os.environ, environment, clear=True), \
                patch.object(diagnostic.socket, 'if_nameindex', return_value=interfaces) as current, \
                patch.object(diagnostic.Path, 'iterdir', side_effect=AssertionError('host sysfs consulted')):
            diagnostic.require_private_network('read_padding')
        current.assert_called_once_with()

    def test_sdk_network_guard_still_rejects_extra_interfaces_ports_and_overrides(self):
        environment = dict(DEV_PORTS='9 180', MODEL_GRPC='127.0.0.1:50052', PROG='read_padding')
        interfaces = list(enumerate(('lo', 'veth18', 'veth19', 'veth360', 'veth361'), 1))
        for changed in (interfaces[:-1], interfaces + [(6, 'eth0')]):
            with self.subTest(interfaces=changed), \
                    patch.dict(diagnostic.os.environ, environment, clear=True), \
                    patch.object(diagnostic.socket, 'if_nameindex', return_value=changed), \
                    self.assertRaises(ValueError):
                diagnostic.require_private_network('read_padding')
        rejected = {name: 'enabled' for name in
                    ('PORT_MAP', 'MODEL_INT_PORT_LOOP', 'MODEL_NO_PORTMAP', 'MODEL_EXTRA')}
        rejected.update(DEV_PORTS='9 180 1', MODEL_GRPC='10.0.0.1:50052', PROG='other_program')
        for key, value in rejected.items():
            with self.subTest(variable=key), \
                    patch.dict(diagnostic.os.environ, dict(environment, **{key: value}), clear=True), \
                    patch.object(diagnostic.socket, 'if_nameindex', return_value=interfaces), \
                    self.assertRaises(ValueError):
                diagnostic.require_private_network('read_padding')
        with patch.dict(diagnostic.os.environ, environment, clear=True), \
                patch.object(diagnostic.socket, 'if_nameindex', side_effect=OSError('enumeration failed')), \
                self.assertRaises(OSError):
            diagnostic.require_private_network('read_padding')


if __name__ == '__main__':
    unittest.main()
