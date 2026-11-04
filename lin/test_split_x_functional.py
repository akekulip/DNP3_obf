"""Regression checks for the separate parser repair; no SDK result is synthesized."""
import hashlib
import json
from pathlib import Path
import re
import struct
import unittest

from lin import model_read_padding as diagnostic
from lin import test_split_x as construction

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'p4/response_only_split_x_functional.p4'
PROBE = ROOT / 'p4/probes/read_padding_functional.p4'
BASE = ROOT / 'p4/response_only_split_x_padding_focus.p4'
BASE_SHA = '05aca90ca890b2a2b2f546c89010230cd86eec84c0fbd1933b8e7ed36175dd41'


def expected_repair(source, mau_timestamp=True, tail_constraint='overlay', drop_parser_errors=False,
                    explicit_reject=False, mau_protocol=False, exact_carrier_length=False):
    replacements = (
        ('bit<16> checksum; }\nheader x_split_ts_h { bit<32> value;',
         'bit<16> checksum; bit<8> ts_first; }\nheader x_split_ts_h { bit<24> value;'),
        ('hdr.ip.setValid(); hdr.ip.version = 4w4; hdr.ip.ihl = 4w5; hdr.ip.proto = 8w6;',
         'hdr.ip.setValid(); hdr.ip.proto = 8w6;'),
        ('hdr.tcp.seq = hdr.stcp.seq; hdr.tcp.ack = hdr.stcp.ack; hdr.tcp.offset = 4w8; hdr.tcp.reserved = 4w0;',
         'hdr.tcp.seq = hdr.stcp.seq; hdr.tcp.ack = hdr.stcp.ack;'),
        ('tcp_old.subtract({hdr.stcp.checksum});',
         'tcp_old.subtract({hdr.stcp.checksum, hdr.stcp.ts_first});'),
        ('hdr.stcp.setInvalid(); transition split_ts;', 'transition split_ts;'),
        ('hdr.tso.b = hdr.sts.value;', 'hdr.tso.b = hdr.stcp.ts_first ++ hdr.sts.value;'),
        ('hdr.sts.setInvalid(); transition select(hdr.tev.stage)',
         'hdr.stcp.setInvalid(); hdr.sts.setInvalid(); transition select(hdr.tev.stage)'),
        ('    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_in_rb0;',
         '    action restore_split_headers() { hdr.ip.version = 4w4; hdr.ip.ihl = 4w5;\n'
         '        hdr.tcp.offset = 4w8; hdr.tcp.reserved = 4w0; }\n'
         '    table restore_split_headers_t { actions = { restore_split_headers; } size = 1;\n'
         '        const default_action = restore_split_headers(); }\n'
         '    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_in_rb0;'),
        ('        else {\n            if (hdr.c0.isValid() ||',
         '        else {\n            if (m.split != 0) { restore_split_headers_t.apply(); }\n'
         '            if (hdr.c0.isValid() ||'),
    )
    for old, new in replacements:
        if source.count(old) != 1:
            raise AssertionError('repair is not unique: ' + old)
        source = source.replace(old, new)
    if mau_timestamp:
        for old, new in (
            (' hdr.tso.b = hdr.stcp.ts_first ++ hdr.sts.value;', ''),
            ('hdr.stcp.setInvalid(); hdr.sts.setInvalid(); transition select(hdr.tev.stage)',
             'transition select(hdr.tev.stage)'),
            ('hdr.tcp.offset = 4w8; hdr.tcp.reserved = 4w0; }',
             'hdr.tcp.offset = 4w8; hdr.tcp.reserved = 4w0;\n'
             '        hdr.tso.b = hdr.stcp.ts_first ++ hdr.sts.value;\n'
             '        hdr.stcp.setInvalid(); hdr.sts.setInvalid(); }'),
        ):
            if source.count(old) != 1:
                raise AssertionError('timestamp move is not unique: ' + old)
            source = source.replace(old, new)
        if tail_constraint == 'pack':
            source = source.replace('control x_Egress(',
                '@pa_no_pack("p1","egress","hdr.sb2c.before","hdr.tcp.offset")\n'
                '@pa_no_pack("p1","egress","hdr.sb2c.before","hdr.tcp.reserved")\n'
                'control x_Egress(')
        elif tail_constraint == 'overlay':
            source = source.replace('control x_Egress(',
                '@pa_no_overlay("p1","egress","hdr.sb2c.before")\n'
                'control x_Egress(')
    if drop_parser_errors:
        old = '        if (m.split != 0 && hdr.tev.epoch == 32w0) { eg_dprsr_md.drop_ctl = 1; }'
        new = ('        if (eg_prsr_md.parser_err != 16w0) { eg_dprsr_md.drop_ctl = 1; }\n'
               '        else if (m.split != 0 && hdr.tev.epoch == 32w0) { eg_dprsr_md.drop_ctl = 1; }')
        if source.count(old) != 1:
            raise AssertionError('parser error guard insertion is not unique')
        source = source.replace(old, new)
    if explicit_reject:
        parser = construction.block(source, r'parser x_EgParser\([^\{]+')
        if parser.count(': reject;') != 6:
            raise AssertionError('explicit reject edge count changed')
        marked = parser.replace(': reject;', ': split_reject;').replace(
            '    state split_first_mark',
            '    state split_reject { m.split = 8w255; transition accept; }\n'
            '    state split_first_mark')
        source = source.replace(parser, marked)
        old = '        if (eg_prsr_md.parser_err != 16w0) { eg_dprsr_md.drop_ctl = 1; }'
        new = ('        if (m.split == 8w255) { eg_dprsr_md.drop_ctl = 1; }\n'
               '        else if (eg_prsr_md.parser_err != 16w0) { eg_dprsr_md.drop_ctl = 1; }')
        if source.count(old) != 1:
            raise AssertionError('explicit reject guard insertion is not unique')
        source = source.replace(old, new)
    if mau_protocol:
        for old, new in (
            ('pkt.extract(hdr.sip); hdr.ip.setValid(); hdr.ip.proto = 8w6;',
             'pkt.extract(hdr.sip); hdr.ip.setValid();'),
            ('action restore_split_headers() { hdr.ip.version = 4w4; hdr.ip.ihl = 4w5;',
             'action restore_split_headers() { hdr.ip.version = 4w4; hdr.ip.ihl = 4w5; hdr.ip.proto = 8w6;'),
        ):
            if source.count(old) != 1:
                raise AssertionError('protocol restore move is not unique')
            source = source.replace(old, new)
    if exact_carrier_length:
        old = '        else if (eg_prsr_md.parser_err != 16w0) { eg_dprsr_md.drop_ctl = 1; }'
        new = (old + '\n'
               '        else if (m.split == 8w1 && eg.pkt_length != 16w363) { eg_dprsr_md.drop_ctl = 1; }\n'
               '        else if (m.split == 8w2 && eg.pkt_length != 16w135) { eg_dprsr_md.drop_ctl = 1; }')
        if source.count(old) != 1:
            raise AssertionError('carrier length guard insertion is not unique')
        source = source.replace(old, new)
    return source


class SplitXFunctionalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = BASE.read_text()
        cls.source = SOURCE.read_text()

    def test_retained_actual_failure_is_not_relabelled_as_a_pass(self):
        evidence = ROOT / 'results/models/lin_read_padding_diag_00_03'
        report = json.loads((evidence / 'read_padding_diagnostic.json').read_text())
        self.assertEqual(report['source_sha256'], BASE_SHA)
        self.assertFalse(report['passed'])
        row = report['cases'][0]
        self.assertEqual(row['name'], 'archive0-pad0-child0')
        self.assertEqual(row['actual_frames_hex'], [])
        self.assertTrue(row['ingress_observed'] and row['model_log_idle'])
        log = (evidence / 'model.out').read_text()
        self.assertIn('Table x_Egress.split_first_profile is miss', log)
        self.assertIn('hdr.tcp.reserved[3:0] = 0x4', log)
        self.assertIn('byte_swap 0x00060 selects bytes beyond end_pos 12', log)
        self.assertIn('updating PHV word 324 to value     0x4712', log)

    def test_only_bounded_parser_boundary_and_early_restore_change(self):
        self.assertEqual(hashlib.sha256(BASE.read_bytes()).hexdigest(), BASE_SHA)
        self.assertEqual(hashlib.sha256(expected_repair(self.base, mau_timestamp=False).encode()).hexdigest(),
                         'd73596d2a371b3bec706daa223ff06b70bc60181466ee6d449b9165e7963d1b7')
        self.assertEqual(hashlib.sha256(expected_repair(self.base, tail_constraint=None).encode()).hexdigest(),
                         '54962d8910e64a51f9fbfb70b1e42d142c10a8a74d3ebc8185409032a3853dd9')
        self.assertEqual(hashlib.sha256(expected_repair(self.base, tail_constraint='pack').encode()).hexdigest(),
                         '75170d37516cff7946da1eab2cf4bc14760909ee7ab1e1bf24c49e97203d1216')
        self.assertEqual(hashlib.sha256(expected_repair(self.base).encode()).hexdigest(),
                         '8ca16fe48131392f9a4b8ca0b3e78fdcc40500c244c6d7101fedadd6ddeab203')
        self.assertEqual(hashlib.sha256(expected_repair(self.base, drop_parser_errors=True).encode()).hexdigest(),
                         '2257342ef68c2526d7cbc35cfe7db468c4634825dc8f08f752295f39d789f838')
        self.assertEqual(hashlib.sha256(expected_repair(self.base, drop_parser_errors=True,
                                                       explicit_reject=True).encode()).hexdigest(),
                         '60d7d0fb591c613bb73d0392a432c9b5e6e13f6a2987deb2a83836a9db05546d')
        self.assertEqual(hashlib.sha256(expected_repair(self.base, drop_parser_errors=True,
                                                       explicit_reject=True, mau_protocol=True).encode()).hexdigest(),
                         '2edbcb74b1bd138f24e236d8e56ff2d57df6d06f86721fe9f3b1339b02782e6e')
        self.assertEqual(self.source, expected_repair(self.base, drop_parser_errors=True,
                                                    explicit_reject=True, mau_protocol=True,
                                                    exact_carrier_length=True))
        self.assertEqual(self.source.split(diagnostic.X_MARKER.decode())[0],
                         self.base.split(diagnostic.X_MARKER.decode())[0])
        self.assertEqual(self.source[self.source.index('control x_EgDeparser'):],
                         self.base[self.base.index('control x_EgDeparser'):])

    def test_probe_has_exact_new_x_and_unchanged_two_pipe_stub(self):
        raw = SOURCE.read_bytes()
        section = raw[raw.index(diagnostic.X_MARKER):raw.index(b'Pipeline(n_IgParser()')]
        self.assertEqual(PROBE.read_bytes(), diagnostic.PREAMBLE + section + diagnostic.POSTAMBLE)

    def test_functional_diagnostic_is_explicit_and_pins_both_sources(self):
        for octet in (0, 1):
            old = diagnostic.preflight(octet)
            new = diagnostic.preflight(octet, functional=True)
            self.assertEqual(old['source_sha256'], BASE_SHA)
            self.assertEqual(new['source_sha256'], hashlib.sha256(SOURCE.read_bytes()).hexdigest())
            self.assertEqual(new['diagnostic_source_sha256'], hashlib.sha256(PROBE.read_bytes()).hexdigest())
            self.assertEqual(old['cases'], new['cases'])
            self.assertFalse(new['model_execution'])

    def test_header_restore_precedes_profile_consumers_but_follows_epoch_guards(self):
        parser = construction.block(self.source, r'parser x_EgParser\([^\{]+')
        for field in ('hdr.ip.version', 'hdr.ip.ihl', 'hdr.tcp.offset', 'hdr.tcp.reserved'):
            self.assertNotRegex(parser, re.escape(field) + r'\s*=')
        control = construction.block(self.source, r'control x_Egress\([^\{]+')
        apply = construction.block(control, r'apply')
        restored = apply.index('restore_split_headers_t.apply()')
        for guard in ('hdr.tev.epoch == 32w0', 'hdr.tev.wgen == 32w0'):
            self.assertLess(apply.index(guard), restored)
        self.assertIn('if (m.split != 0) { restore_split_headers_t.apply(); }', apply)
        self.assertLess(restored, apply.index('p1_conn.apply()'))
        self.assertLess(restored, apply.index('split_first_profile.apply()'))
        for name in ('split_first_profile', 'split_tail_profile', 'read_profile'):
            self.assertEqual(construction.block(self.source, r'table ' + name),
                             construction.block(self.base, r'table ' + name))

    def test_timestamp_is_reconstructed_in_mau_before_temporary_invalidation(self):
        parser = construction.block(self.source, r'parser x_EgParser\([^\{]+')
        self.assertNotIn('hdr.tso.b =', parser)
        for temporary in ('hdr.stcp', 'hdr.sts'):
            self.assertNotIn(temporary + '.setInvalid()', parser)
        restored = construction.block(self.source, r'action restore_split_headers\(\)')
        reconstruction = 'hdr.tso.b = hdr.stcp.ts_first ++ hdr.sts.value;'
        self.assertIn(reconstruction, restored)
        for temporary in ('hdr.stcp', 'hdr.sts'):
            self.assertLess(restored.index(reconstruction), restored.index(temporary + '.setInvalid()'))

    def test_reconstructed_protocol_is_restored_in_mau_after_parser(self):
        parser = construction.block(self.source, r'parser x_EgParser\([^\{]+')
        self.assertNotRegex(parser, r'hdr\.ip\.proto\s*=')
        restored = construction.block(self.source, r'action restore_split_headers\(\)')
        self.assertIn('hdr.ip.proto = 8w6;', restored)
        apply = construction.block(construction.block(self.source, r'control x_Egress\([^\{]+'),
                                   r'apply')
        self.assertLess(apply.index('restore_split_headers_t.apply()'),
                        apply.index('split_first_profile.apply()'))

    def test_retained_reject_variant_protocol_corruption_is_not_accepted(self):
        evidence = ROOT / 'results/models/lin_read_padding_functional_11_01'
        report = json.loads((evidence / 'read_padding_diagnostic.json').read_text())
        self.assertEqual(report['source_sha256'],
                         '60d7d0fb591c613bb73d0392a432c9b5e6e13f6a2987deb2a83836a9db05546d')
        self.assertFalse(report['passed'])
        self.assertEqual(len(report['cases']), 1)
        row = report['cases'][0]
        self.assertTrue(row['ingress_observed'] and row['model_log_idle'])
        actual, expected = bytes.fromhex(row['actual_frames_hex'][0]), bytes.fromhex(row['expected_hex'])
        self.assertEqual(len(actual), len(expected))
        self.assertEqual([(i, e, a) for i, (e, a) in enumerate(zip(expected, actual)) if e != a],
                         [(39, 6, 175)])
        with self.assertRaisesRegex(ValueError, 'IPv4'):
            diagnostic.inspect_ethernet(actual[16:])
        build = ROOT / 'results/builds/lin_read_padding_functional_11'
        manifest = json.loads((build / 'manifest.json').read_text())
        raw = (build / 'out/p1/read_padding_functional.bfa').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         manifest['artifact_sha256']['p1/read_padding_functional.bfa'])
        bfa = raw.decode()
        self.assertIn('hdr.ip.ttl: TW0(8..15)', bfa)
        self.assertIn('hdr.ip.proto: TW0(0..7)', bfa)
        self.assertIn('17..20: TW0', bfa)
        self.assertIn('TW0: 6  # value 6 -> TW0 bit[7..0]: egress::hdr.ip.proto', bfa)
        self.assertIn('extracted 0x400025ad, updating PHV word 256 to value 0x400025af',
                      (evidence / 'model.out').read_text())

    def test_parser_errors_drop_before_any_packet_field_consumer(self):
        control = construction.block(self.source, r'control x_Egress\([^\{]+')
        apply = construction.block(control, r'apply')
        self.assertIn('else if (eg_prsr_md.parser_err != 16w0) { eg_dprsr_md.drop_ctl = 1; }', apply)
        for consumer in ('hdr.tev.epoch', 'hdr.tev.wgen', 'restore_split_headers_t.apply()',
                         'p1_conn.apply()', 'split_first_profile.apply()', 'split_tail_profile.apply()'):
            self.assertLess(apply.index('eg_prsr_md.parser_err'), apply.index(consumer))

    def test_split_carrier_length_is_exact_before_reconstruction(self):
        apply = construction.block(construction.block(self.source, r'control x_Egress\([^\{]+'),
                                   r'apply')
        for child, length in ((1, 363), (2, 135)):
            guard = ('else if (m.split == 8w%d && eg.pkt_length != 16w%d) '
                     '{ eg_dprsr_md.drop_ctl = 1; }') % (child, length)
            self.assertIn(guard, apply)
            self.assertLess(apply.index('eg_prsr_md.parser_err'), apply.index(guard))
            for consumer in ('hdr.tev.epoch', 'hdr.tev.wgen', 'restore_split_headers_t.apply()',
                             'split_first_profile.apply()', 'split_tail_profile.apply()'):
                self.assertLess(apply.index(guard), apply.index(consumer))

    def test_actual_truncated_carrier_length_and_bad_output_remain_failure_evidence(self):
        evidence = ROOT / 'results/models/lin_read_padding_functional_13_01'
        report = json.loads((evidence / 'read_padding_diagnostic.json').read_text())
        self.assertEqual(report['source_sha256'],
                         '2edbcb74b1bd138f24e236d8e56ff2d57df6d06f86721fe9f3b1339b02782e6e')
        self.assertFalse(report['passed'])
        self.assertEqual(len(report['cases']), 91)
        row = report['cases'][-1]
        self.assertEqual(row['name'], 'truncated-tail-child1-pad0')
        self.assertFalse(row['passed'])
        self.assertTrue(row['ingress_observed'] and row['model_log_idle'])
        self.assertEqual(len(bytes.fromhex(row['input_hex'])), 128)
        actual = bytes.fromhex(row['actual_frames_hex'][0])
        self.assertEqual(len(actual), 164)
        with self.assertRaisesRegex(ValueError, 'IPv4'):
            diagnostic.inspect_ethernet(actual[16:])
        with self.assertRaisesRegex(ValueError, 'CRC'):
            diagnostic.frame_sections(actual[82:])

        def egress_intrinsic_length(row, log):
            section = log[row['log_start']:row['log_end']]
            dumped = section[section.index('Packet to egress parser'):]
            dumped = dumped[:dumped.index('Egress Parser state')]
            raw = b''.join(bytes.fromhex(line.rsplit(':', 1)[-1].strip())
                           for line in dumped.splitlines()
                           if re.fullmatch(r'[0-9a-f]{2}(?: [0-9a-f]{2})*',
                                           line.rsplit(':', 1)[-1].strip()))
            sent = bytes.fromhex(row['input_hex'])
            announced = int(re.search(r'\((\d+) bytes\)', dumped).group(1))
            self.assertEqual(announced, 27 + len(sent) + 4)
            # These retained SDK hex dumps stop after 256 bytes.
            self.assertEqual(len(raw), min(announced, 256))
            self.assertEqual(raw[27:], (sent + b'\0' * 4)[:len(raw) - 27])
            return int.from_bytes(raw[25:27], 'big')

        # Use the actual raw intrinsic dumps, rather than assume the FCS convention.
        self.assertEqual(egress_intrinsic_length(row, (evidence / 'model.out').read_text()), 132)
        valid = ROOT / 'results/models/lin_read_padding_functional_06_01'
        prior = json.loads((valid / 'read_padding_diagnostic.json').read_text())
        log = (valid / 'model.out').read_text()
        for row, length, pkt_length in zip(prior['cases'][:2], (359, 131), (363, 135)):
            self.assertTrue(row['passed'])
            self.assertEqual(len(bytes.fromhex(row['input_hex'])), length)
            self.assertEqual(egress_intrinsic_length(row, log), pkt_length)

    def test_explicit_reject_edges_set_drop_marker_before_control_consumers(self):
        parser = construction.block(self.source, r'parser x_EgParser\([^\{]+')
        prior = construction.block(expected_repair(self.base, drop_parser_errors=True),
                                   r'parser x_EgParser\([^\{]+')
        self.assertEqual(prior.count(': reject;'), 6)
        marked = prior.replace(': reject;', ': split_reject;').replace(
            '    state split_first_mark',
            '    state split_reject { m.split = 8w255; transition accept; }\n'
            '    state split_first_mark')
        self.assertEqual(parser, marked.replace('hdr.ip.setValid(); hdr.ip.proto = 8w6;',
                                               'hdr.ip.setValid();'))
        self.assertNotIn(': reject;', parser)
        apply = construction.block(construction.block(self.source, r'control x_Egress\([^\{]+'),
                                   r'apply')
        self.assertTrue(apply.lstrip().startswith(
            'if (m.split == 8w255) { eg_dprsr_md.drop_ctl = 1; }\n'
            '        else if (eg_prsr_md.parser_err != 16w0) { eg_dprsr_md.drop_ctl = 1; }'))
        for consumer in ('eg_prsr_md.parser_err', 'hdr.tev.epoch', 'hdr.tev.wgen',
                         'restore_split_headers_t.apply()', 'p1_conn.apply()',
                         'split_first_profile.apply()', 'split_tail_profile.apply()'):
            self.assertLess(apply.index('m.split == 8w255'), apply.index(consumer))

    def test_retained_tail_failure_requires_separate_live_fields(self):
        evidence = ROOT / 'results/models/lin_read_padding_functional_02_01'
        report = json.loads((evidence / 'read_padding_diagnostic.json').read_text())
        self.assertEqual(report['source_sha256'],
                         '54962d8910e64a51f9fbfb70b1e42d142c10a8a74d3ebc8185409032a3853dd9')
        self.assertFalse(report['passed'])
        self.assertTrue(report['cases'][0]['passed'])
        row = report['cases'][1]
        self.assertFalse(row['passed'])
        self.assertEqual(row['name'], 'archive0-pad0-child1')
        actual, expected = bytes.fromhex(row['actual_frames_hex'][0]), bytes.fromhex(row['expected_hex'])
        self.assertEqual((expected[128], actual[128]), (0x1c, 0x80))
        self.assertNotEqual(actual, expected)
        # The actual TCP checksum and rebuilt DNP3 CRCs match the corrupted
        # payload. There is no justification to relax either byte assertion.
        packet = diagnostic.inspect_ethernet(actual[16:])
        diagnostic.frame_sections(packet['payload'])
        bfa = (ROOT / 'results/builds/lin_read_padding_functional_02/out/p1/read_padding_functional.bfa').read_text()
        self.assertIn('hdr.sb2c.before.32-39: {  stage 0..2: B20 }', bfa)
        self.assertIn('hdr.tcp.offset: B20(4..7)', bfa)
        self.assertIn('hdr.tcp.reserved: B20(0..3)', bfa)
        self.assertIn('- set B20(0..7), 128', bfa)
        run = ROOT / 'results/models/lin_read_padding_functional_04_01'
        report = json.loads((run / 'read_padding_diagnostic.json').read_text())
        self.assertEqual(report['source_sha256'],
                         '75170d37516cff7946da1eab2cf4bc14760909ee7ab1e1bf24c49e97203d1216')
        self.assertFalse(report['passed'])
        self.assertTrue(report['cases'][0]['passed'])
        row = report['cases'][1]
        self.assertTrue(row['ingress_observed'] and row['model_log_idle'])
        actual, expected = bytes.fromhex(row['actual_frames_hex'][0]), bytes.fromhex(row['expected_hex'])
        self.assertEqual([i for i, (a, b) in enumerate(zip(actual, expected)) if a != b],
                         [66, 67, 128, 144, 145])
        self.assertEqual((expected[128], actual[128]), (0x1c, 0x80))
        diagnostic.inspect_ethernet(actual[16:])
        x = self.source[self.source.index(diagnostic.X_MARKER.decode()):]
        self.assertNotIn('@pa_mutually_exclusive', x)
        self.assertTrue('@pa_no_overlay("p1","egress","hdr.sb2c.before")' in x)
        self.assertNotIn('@pa_no_pack("p1","egress","hdr.sb2c.before"', x)

    def test_retained_packing_hint_did_not_remove_actual_overlay(self):
        evidence = ROOT / 'results/builds/lin_read_padding_functional_04'
        manifest = json.loads((evidence / 'manifest.json').read_text())
        self.assertEqual(manifest['exit_code'], 0)
        self.assertEqual(manifest['source_sha256'],
                         '3ee3af7b16c8492d193da5f9304f1daa600798feb071131670a4c24052bc909d')
        path = 'p1/read_padding_functional.bfa'
        raw = (evidence / 'out' / path).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), manifest['artifact_sha256'][path])
        bfa = raw.decode()
        self.assertIn('hdr.sb2c.before.32-39: {  stage 0..2: B20 }', bfa)
        self.assertIn('hdr.tcp.offset: B20(4..7)', bfa)
        self.assertIn('hdr.tcp.reserved: B20(0..3)', bfa)
        self.assertIn('- set B20(0..7), 128', bfa)

    def test_ingress_matching_preserves_all_observed_input_bytes(self):
        import model_log_view as view
        evidence = ROOT / 'results/models/lin_read_padding_functional_02_01'
        report = json.loads((evidence / 'read_padding_diagnostic.json').read_text())
        log = view.log_path(evidence)
        for row in report['cases']:
            sent = bytes.fromhex(row['input_hex'])
            records = view.records_since(log, row['log_start'])
            self.assertTrue(any(diagnostic.ingress_matches(record, sent) for record in records))
        sent = bytes.fromhex(report['cases'][1]['input_hex'])
        record = dict(pipe=0, port=9, frame=(sent + b'\0' * 4).hex())
        self.assertTrue(diagnostic.ingress_matches(record, sent))
        self.assertTrue(diagnostic.ingress_matches(dict(record, frame=sent.hex()), sent))
        for dumped in (sent[:16], sent[:-1], bytes([sent[0] ^ 1]) + sent[1:] + b'\0' * 4,
                       sent + b'\0' * 3, sent + b'\0' * 5, sent + b'\0\0\0\1'):
            self.assertFalse(diagnostic.ingress_matches(dict(record, frame=dumped.hex()), sent))
        for changes in (dict(pipe=1), dict(port=180)):
            self.assertFalse(diagnostic.ingress_matches(dict(record, **changes), sent))

    def test_wire_layout_and_parser_byte_budget_are_preserved(self):
        widths = {name: sum(map(int, re.findall(r'bit<(\d+)>', fields))) // 8
                  for name, fields in re.findall(r'header\s+(\w+)\s*\{([^}]+)\}', self.source)}
        self.assertEqual((widths['x_split_tcp_h'], widths['x_split_ts_h']), (14, 7))
        overhead = 27 + widths['t_tev_t'] + sum(widths[name] for name in
                    ('x_split_eth_h', 'x_split_ip_h', 'x_split_tcp_h', 'x_split_ts_h'))
        tail = sum(widths[name] for name in ('x_split_b0_h', 'x_split_data_h',
                   'x_split_b2_compact_h', 'x_split_b3_h', 'x_split_tail_h'))
        self.assertEqual(overhead + tail, 158)
        for octet in (0, 1):
            for sample in diagnostic.load_vectors(octet)['samples']:
                for child, piece in enumerate(sample['native_pieces']):
                    carrier, virtual = diagnostic.compact_carrier(bytes.fromhex(piece), child, 0xffffff80)
                    tcp, ts = carrier[46:60], carrier[60:67]
                    self.assertEqual(len(tcp), 14)
                    self.assertEqual(len(ts), 7)
                    restored_tcp = struct.pack('!HH', 20000, 54321) + tcp[:8] + b'\x80' + tcp[8:13] + b'\0\0'
                    self.assertEqual(restored_tcp, virtual[34:54])
                    self.assertEqual(tcp[13:] + ts, virtual[58:66])
                    # The subtract tuple consumes checksum + first TS byte; the
                    # remaining automatic stream starts at odd logical parity.
                    self.assertEqual(tcp[11:14] + ts + carrier[67:],
                                     tcp[11:13] + carrier[59:])

    def test_both_sizing_arms_keep_pinned_images_and_checksum_algebra(self):
        timestamps = bytes.fromhex('0101080a1122334455667788')
        for octet in (0, 1):
            for sample in diagnostic.load_vectors(octet)['samples']:
                native = [bytes.fromhex(piece) for piece in sample['native_pieces']]
                prepared = [bytes.fromhex(piece) for piece in sample['expected_pieces']]
                compact = construction.compact_tail(native[1])
                self.assertEqual(construction.rebuild_first(native[0], octet, self.source), prepared[0])
                self.assertEqual(construction.rebuild_tail(compact, octet, self.source), prepared[1])
                self.assertEqual(construction.rebuild_native_tail(compact, self.source), native[1])
                for old, new, old_head, new_head in (
                    (native[0], prepared[0], native[0][:28], prepared[0][:52]),
                    (compact, prepared[1], compact, prepared[1]),
                    (compact, native[1], compact, native[1]),
                ):
                    old_sum = (~construction.tcp_checksum(old, timestamps)) & 65535
                    subtract_stream = timestamps[4:5] + timestamps[5:] + old_head
                    residual = construction.folded([old_sum] +
                               [65535 - word for word in construction.words(subtract_stream)])
                    updated = (~construction.folded([len(new) - len(old), residual] +
                               list(construction.words(timestamps[4:] + new_head)))) & 65535
                    self.assertEqual(updated, construction.tcp_checksum(new, timestamps))


if __name__ == '__main__':
    unittest.main()
