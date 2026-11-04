"""Local verifier tests; these do not execute an SDK or fabricate SDK results."""
import ast
import copy
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_split_scenarios as driver


if __package__:
    from .test_model_functional_read import packet, prepared, held
else:
    from test_model_functional_read import packet, prepared, held


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.parts = [bytes(i & 255 for i in range(316)), bytes(range(64, 157))]
        self.ack = packet()
        self.rows = [prepared(i, part) for i, part in enumerate(self.parts)]
        self.rows += [dict(pipe=0, port=64, ordinal=2, t_units=100,
                           frame=(self.ack + bytes(4)).hex(), actions=[]),
            dict(pipe=1, port=180, ordinal=3, t_units=100,
                frame=(struct.pack('!IIIBBH', 4, 0x12345678, 9, 10, 128, 0)
                       + self.ack + bytes(4)).hex(), actions=['t_Ingress.hold_ack']),
            dict(pipe=1, port=182, ordinal=4, t_units=102,
                frame=(struct.pack('!BBHI', 14, 0, 33, 4) + self.ack + bytes(4)).hex(),
                actions=['t_Ingress.release_ack_commit'])]
        self.rows += [held(child, self.parts[child]) for child in (0, 1)]

    def proof(self, rows=None, both_ready=False):
        return driver.shared_threshold(self.rows if rows is None else rows,
            self.parts, 10, 256, self.ack, both_ready=both_ready)

    def test_shared_threshold_requires_prepared_both_before_commit(self):
        proof = self.proof(both_ready=True)
        self.assertEqual(proof['first_to_completion_units'], 2)
        self.assertEqual(proof['held_t_generation'], 33)
        self.assertEqual(proof['prepared'][0]['generation'], 0x12345678)
        changed = copy.deepcopy(self.rows)
        changed[1]['ordinal'] = 5
        with self.assertRaisesRegex(AssertionError, 'before ACK'):
            self.proof(changed, both_ready=True)

    def test_clock_wrap_and_one_threshold(self):
        rows = copy.deepcopy(self.rows)
        rows[4]['t_units'], rows[5]['t_units'], rows[6]['t_units'] = 0xfffffff8, 2, 4
        proof = self.proof(rows)
        self.assertEqual(proof['release'][0]['since_ack_units'], 10)
        rows[5]['t_units'] = 0
        with self.assertRaisesRegex(AssertionError, 'before shared'):
            self.proof(rows)

    def test_wrong_epoch_child_and_absent_clock_are_rejected(self):
        for field, value in (('frame', prepared(1, self.parts[1], epoch=5)['frame']),
                             ('t_units', None)):
            rows = copy.deepcopy(self.rows)
            rows[1 if field == 'frame' else 5][field] = value
            with self.assertRaises(AssertionError):
                self.proof(rows)

    def test_unexercised_busy_and_second_delay_do_not_pass(self):
        with self.assertRaises(driver.Unexercised):
            driver.require_busy(self.rows)
        rows = copy.deepcopy(self.rows)
        rewait = dict(rows[-1], ordinal=6, actions=['t_Ingress.rewait_response'])
        rows.insert(6, rewait)
        rows[-1]['ordinal'] = 7
        with self.assertRaisesRegex(AssertionError, 'first eligible'):
            self.proof(rows)

    def test_one_ack_commit_and_order_are_mandatory(self):
        for rows in (self.rows + [self.rows[4]], self.rows[:5] + list(reversed(self.rows[5:]))):
            with self.assertRaises(AssertionError):
                self.proof(rows)

    def test_foreign_release_identity_cannot_borrow_prepared_payload(self):
        rows = copy.deepcopy(self.rows)
        for child in (0, 1):
            rows[5 + child]['frame'] = held(child, self.parts[child], epoch=999,
                                           tag=777, generation=99)['frame']
        with self.assertRaises(AssertionError):
            self.proof(rows)

    def test_each_held_identity_field_is_bound_at_its_exact_offset(self):
        # Outer role/child/T generation/epoch and retained TEV epoch/N wgen/tag/
        # kind/child/magic are independently necessary, not payload substrings.
        for offset in (0, 1, 3, 7, 11, 15, 19, 20, 21, 23):
            with self.subTest(offset=offset):
                rows = copy.deepcopy(self.rows)
                raw = bytearray.fromhex(rows[6]['frame'])
                raw[offset] ^= 1
                rows[6]['frame'] = raw.hex()
                with self.assertRaises(AssertionError):
                    self.proof(rows)

    def test_genuine_ack_scoped_entry_interval_and_capsule_must_all_match(self):
        for row_index, offset in ((2, 40), (3, 11), (3, 15), (3, 16 + 40),
                                  (4, 3), (4, 7), (4, 8 + 40)):
            with self.subTest(row=row_index, offset=offset):
                rows = copy.deepcopy(self.rows)
                raw = bytearray.fromhex(rows[row_index]['frame'])
                raw[offset] ^= 1
                rows[row_index]['frame'] = raw.hex()
                with self.assertRaises(AssertionError):
                    self.proof(rows)
        rows = copy.deepcopy(self.rows)
        raw = bytes.fromhex(rows[0]['frame'])
        rows[0]['frame'] = (raw[:16] + packet(self.parts[0], seq=900002))[:256].hex()
        with self.assertRaisesRegex(AssertionError, 'native TCP interval'):
            self.proof(rows)

    def test_foreign_tail_rewait_cannot_change_matching_transaction_proof(self):
        rows = copy.deepcopy(self.rows)
        foreign = held(1, self.parts[1], generation=34)
        foreign.update(ordinal=6, actions=['t_Ingress.rewait_response'])
        rows.insert(6, foreign)
        rows[-1]['ordinal'] = 7
        self.assertEqual(self.proof(rows)['held_t_generation'], 33)

    def test_short_log_and_payload_decoy_cannot_replace_exact_packet_prefix(self):
        rows = copy.deepcopy(self.rows)
        rows[5]['frame'] = rows[5]['frame'][:244]  # Exact header plus 32 bytes is insufficient.
        with self.assertRaisesRegex(AssertionError, 'shorter'):
            self.proof(rows)
        rows = copy.deepcopy(self.rows)
        raw = bytearray.fromhex(rows[6]['frame'])
        raw[24 + 66 + 40] ^= 1  # Beyond the former 32-byte substring check.
        rows[6]['frame'] = raw.hex()
        with self.assertRaisesRegex(AssertionError, 'identity'):
            self.proof(rows)

    def test_native_size_disabled_images_use_same_identity_proof(self):
        parts = [self.parts[0][:292], self.parts[1][:85]]
        rows = copy.deepcopy(self.rows)
        rows[:2] = [prepared(i, part) for i, part in enumerate(parts)]
        rows[5:] = [held(i, part) for i, part in enumerate(parts)]
        result = driver.shared_threshold(rows, parts, 10, 256, self.ack)
        self.assertEqual(result['prepared'][1]['packet']['payload_octets'], 85)

    def test_duplicate_inputs_require_two_actual_ingress_records(self):
        sent = dict(name='duplicate', port=64, hex=(b'x' * 300).hex())
        rows = [dict(pipe=0, port=64, ordinal=0, frame=(b'x' * 256).hex())]
        self.assertEqual(driver.public_inputs([sent], rows)[0]['compared_prefix_octets'], 256)
        with self.assertRaises(driver.Unexercised):
            driver.public_inputs([sent, sent], rows)
        rows.append(dict(rows[0], ordinal=1))
        self.assertEqual(len(driver.public_inputs([sent, sent], rows)), 2)


class OracleTests(unittest.TestCase):
    def test_frozen_samples_cover_application_15_to_0_without_rewriting_bytes(self):
        functional, _kernel, _support = driver.dependencies()
        for flag in (0, 1):
            samples, std, _ = functional.load_fixtures(flag)
            for image in ('native', 'prepared'):
                self.assertEqual([driver.application_sequence(samples[index]['request'], samples[index][image], std)
                                  for index in (0, 7)], [15, 0])
            with self.assertRaisesRegex(AssertionError, 'application sequence'):
                driver.application_sequence(samples[0]['request'], samples[7]['prepared'], std)

    def test_transport_wrap_preserves_original_objects_and_both_flag_images(self):
        functional, _kernel, _support = driver.dependencies()
        for flag in (0, 1):
            samples, std, _ = functional.load_fixtures(flag)
            sample = driver.transport_wrap(samples[0], std, 63)
            functional.validate_pair(sample['native'], sample['prepared'], flag, std)
            self.assertEqual(functional.application(sample['native'], std)[0],
                             functional.application(samples[0]['native'], std)[0])
            native = [std.deframe(part)[1][0] & 63 for part in sample['native']]
            output = [std.deframe(frame)[1][0] & 63 for part in sample['prepared']
                      for frame in functional.link_frames(part, std)]
            self.assertEqual(native, [63, 0])
            self.assertEqual(output, [63, 0, 1])

    def test_conservative_partial_ack_boundaries_and_wrap(self):
        start = 0xfffffff0
        expected = {1: 0, 315: 0, 316: 292, 317: 292, 408: 292, 409: 377}
        for offset, native in expected.items():
            self.assertEqual(driver.native_ack(start, start, (start + offset) & driver.MASK, True),
                             (start + native) & driver.MASK)
            if offset <= 377:
                self.assertEqual(driver.native_ack(start, start, (start + offset) & driver.MASK, False),
                                 (start + offset) & driver.MASK)
        with self.assertRaises(ValueError):
            driver.native_ack(start, start, (start - 1) & driver.MASK, True)

    def test_python38_and_no_target_import_on_local_load(self):
        ast.parse(Path(driver.__file__).read_text(), feature_version=(3, 8))
        self.assertNotIn('bfrt_grpc.client', sys.modules)

    def test_changed_helper_is_rejected_before_import_or_sdk_setup(self):
        with patch.object(driver, 'sha', return_value='wrong'):
            with self.assertRaisesRegex(ValueError, 'frozen helper'):
                driver.dependencies()

    def test_runtime_guard_failure_cannot_reach_sdk_configuration(self):
        _functional, kernel, support = driver.dependencies()
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(support, 'verify_build', return_value={'required_model_ports': [9, 64]}), \
                    patch.object(support, 'verify_runtime', side_effect=ValueError('private namespace missing')), \
                    patch.object(kernel, 'configure_model') as configure, \
                    patch.dict(driver.os.environ, DEV_PORTS='9 64'):
                with self.assertRaisesRegex(ValueError, 'private namespace'):
                    driver.main(['--build', directory, '--output', directory])
                configure.assert_not_called()

    def test_preflight_lists_new_observables_without_claiming_model_execution(self):
        _functional, kernel, support = driver.dependencies()
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(support, 'verify_build', return_value={'mocked_compiled_identity': True}), \
                    patch.object(kernel, 'configure_model') as configure:
                self.assertEqual(driver.main(['--build', directory, '--output', directory, '--preflight-only',
                    '--case', 'application-wrap', '--case', 'reset-retained']), 0)
            report = json.loads((Path(directory) / 'split_scenarios_preflight.json').read_text())
        self.assertFalse(report['executed_model'])
        self.assertEqual(report['selected_cases'], ['application-wrap', 'reset-retained'])
        self.assertEqual(report['application_wrap_sequences'], [15, 0])
        self.assertTrue(set(report['selected_cases']) <= set(report['expected_observables']))
        configure.assert_not_called()


class RetainedResetEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.parts = [bytes(i & 255 for i in range(316)), bytes(range(64, 157))]
        self.native = [packet(part[:292 if child == 0 else 85], seq=900001 + 292 * child)
                       for child, part in enumerate(self.parts)]
        self.rows = [prepared(child, part) for child, part in enumerate(self.parts)]
        self.rows += [dict(held(child, part), ordinal=2 + child,
                          actions=['t_Ingress.rewait_response']) for child, part in enumerate(self.parts)]
        _functional, kernel, _support = driver.dependencies()
        rst = bytearray(packet(seq=100028, ack=900001))
        rst[26:30], rst[30:34] = rst[30:34], rst[26:30]
        rst[34:36], rst[36:38] = rst[36:38], rst[34:36]
        rst[47], rst[50:52] = 20, b'\0\0'
        rst[50:52] = struct.pack('!H', kernel.checksum(rst[26:34] + struct.pack('!BBH', 0, 6, len(rst) - 34) + rst[34:]))
        self.rst = bytes(rst)

    def retained(self, rows=None):
        return driver.retained_children(self.rows if rows is None else rows, self.parts, self.native)

    def reset_rows(self):
        rows = copy.deepcopy(self.rows)
        rows += [dict(pipe=0, port=9, ordinal=4, frame=(self.rst + bytes(4)).hex(), actions=[]),
                 dict(pipe=1, port=180, ordinal=5,
                      frame=(struct.pack('!IIIBBH', 4, 0x12345679, 0, 13, 1, 0) + self.rst + bytes(4)).hex(),
                      actions=['t_Ingress.close_epoch', 't_Ingress.live_reset_gen'])]
        rows += [dict(self.rows[2 + child], ordinal=6 + child,
                      actions=['t_Ingress.drop_old_epoch']) for child in (0, 1)]
        return rows

    def test_both_prepared_and_retained_capsules_are_required_before_reset(self):
        result = self.retained()
        self.assertEqual(result['held_t_generation'], 33)
        self.assertEqual(result['prepared'][0]['generation'], 0x12345678)
        self.assertEqual([row['ordinal'] for row in result['retained']], [2, 3])
        for absent in range(4):
            rows = copy.deepcopy(self.rows); del rows[absent]
            with self.assertRaises(driver.Unexercised):
                self.retained(rows)
        rows = copy.deepcopy(self.rows)
        rows[0]['actions'] = []
        with self.assertRaises(driver.Unexercised):
            self.retained(rows)

    def test_foreign_or_incomplete_held_children_and_wrong_native_intervals_fail(self):
        for offset in (0, 1, 3, 7, 11, 15, 19, 20, 21, 23, 64, 150):
            with self.subTest(offset=offset):
                rows = copy.deepcopy(self.rows)
                raw = bytearray.fromhex(rows[3]['frame']); raw[offset] ^= 1
                rows[3]['frame'] = raw.hex()
                with self.assertRaises(AssertionError):
                    self.retained(rows)
        rows = copy.deepcopy(self.rows); rows[2]['frame'] = rows[2]['frame'][:244]
        with self.assertRaises(driver.Unexercised):
            self.retained(rows)
        native = [self.native[0], packet(self.parts[1][:85], seq=900294)]
        with self.assertRaisesRegex(AssertionError, 'native TCP interval'):
            driver.retained_children(self.rows, self.parts, native)

    def test_ack_commit_or_first_release_cannot_count_as_before_release(self):
        for action in ('t_Ingress.release_ack_commit', 't_Ingress.release_split_response'):
            rows = copy.deepcopy(self.rows); rows[2]['actions'].append(action)
            with self.assertRaisesRegex(AssertionError, 'before release'):
                self.retained(rows)
        rows = self.rows + [dict(pipe=0, port=64, ordinal=4, t_units=116,
                                actions=[], frame=(packet() + bytes(4)).hex())]
        with self.assertRaisesRegex(AssertionError, 'server ACK observed'):
            self.retained(rows)

    def test_reset_requires_matching_public_rst_t_reset_and_both_old_flushes(self):
        result = driver.retained_reset_proof(self.reset_rows(), self.retained(), self.rst)
        self.assertEqual(result['t_reset_ordinal'], 5)
        self.assertEqual([row['child'] for row in result['flushed']], [0, 1])
        for absent in (4, 5, 6, 7):
            rows = self.reset_rows(); del rows[absent]
            with self.assertRaises(driver.Unexercised):
                driver.retained_reset_proof(rows, self.retained(), self.rst)
        rows = self.reset_rows(); rows[5]['actions'].remove('t_Ingress.live_reset_gen')
        with self.assertRaises(driver.Unexercised):
            driver.retained_reset_proof(rows, self.retained(), self.rst)

    def test_foreign_reset_and_release_after_reset_are_rejected(self):
        for row_index, offset in ((4, 40), (5, 3), (5, 12), (5, 13), (5, 16 + 40), (7, 3), (7, 19)):
            with self.subTest(row=row_index, offset=offset):
                rows = self.reset_rows()
                raw = bytearray.fromhex(rows[row_index]['frame']); raw[offset] ^= 1
                rows[row_index]['frame'] = raw.hex()
                with self.assertRaises(AssertionError):
                    driver.retained_reset_proof(rows, self.retained(), self.rst)
        rows = self.reset_rows(); rows[7]['ordinal'] = 5
        with self.assertRaises(driver.Unexercised):
            driver.retained_reset_proof(rows, self.retained(), self.rst)
        rows = self.reset_rows(); rows[7]['actions'] = ['t_Ingress.release_split_response']
        with self.assertRaisesRegex(AssertionError, 'release'):
            driver.retained_reset_proof(rows, self.retained(), self.rst)


class ApplicationWrapFlowTests(unittest.TestCase):
    def test_same_connection_wrap_completes_both_transactions_and_preserves_mappings(self):
        functional, _kernel, _support = driver.dependencies()
        samples, std, _ = functional.load_fixtures(0)
        for arm in ('off', 'size', 'timing', 'combined'):
            with self.subTest(arm=arm):
                sized, timed = functional.ARMS[arm]
                growth = [0]
                starts = []
                case = SimpleNamespace(phases=[], gate=SimpleNamespace(growth=lambda: growth[0]))
                def begin(sample, flow, enabled):
                    starts.append(dict(flow))
                    image = sample['prepared'] if enabled else sample['native']
                    return dict(flow=flow, sample=sample, image=image,
                                c=(flow['c'] + len(sample['request'])) & driver.MASK,
                                children=[(b'first', image[0]), (b'tail', image[1])])
                case.begin = begin
                case.ack = lambda *_args: None
                case.deliver = lambda *_args, **_kwargs: growth.__setitem__(0, growth[0] + (24 if sized else 0))
                case.mapped_ack = lambda *_args: None
                case.send = lambda *_args: growth.__setitem__(0, growth[0] + (8 if sized else 0))
                case.expect = lambda *_args: None
                case.output = lambda *_args: None
                with patch.object(driver, 'transaction_evidence', create=True) as evidence, \
                        patch.object(case, 'reset', create=True) as reset:
                    evidence.side_effect = [dict(application_sequence=seq, shared_threshold=dict(
                        prepared={0: dict(epoch=4, tag=9 + index)}, held_t_generation=33 + index))
                        for index, seq in enumerate((15, 0))]
                    detail = driver.run_case('application-wrap', case, samples[0], samples[7],
                        dict(c=0xfffffff0, n=0xfffffff0, w=0xfffffff0),
                        SimpleNamespace(arm=arm, padding_octet=0), {}, {}, functional, std)
                self.assertEqual(detail['application_sequence_progression'], [15, 0])
                self.assertEqual(len(detail['transactions']), 2)
                self.assertEqual(starts[1], dict(c=(starts[0]['c'] + len(samples[0]['request'])) & driver.MASK,
                                               n=(starts[0]['n'] + 377) & driver.MASK,
                                               w=(starts[0]['w'] + (409 if sized else 377)) & driver.MASK))
                self.assertEqual(growth[0], 64 if sized else 0)
                self.assertEqual(reset.call_count, 1)
                self.assertTrue(reset.call_args.kwargs['complete'])

    def test_retained_reset_is_explicitly_unexercised_without_timing(self):
        functional, _kernel, _support = driver.dependencies()
        for arm in ('off', 'size'):
            with self.assertRaisesRegex(driver.Unexercised, 'timing'):
                driver.run_case('reset-retained', None, None, None, None,
                                SimpleNamespace(arm=arm), {}, {}, functional, None)

    def test_retained_reset_checks_old_state_before_reconnect_and_new_ack(self):
        functional, _kernel, _support = driver.dependencies()
        samples, std, _ = functional.load_fixtures(0)
        events = []
        old_flow, new_flow = dict(c=100, n=200, w=200), dict(c=10000, n=20000, w=20000)
        def tx(sample, flow):
            return dict(sample=sample, flow=flow, c=flow['c'] + len(sample['request']), image=sample['prepared'],
                        children=[(part, part) for part in sample['native']], ack=(b'oldACK', b'oldACK'))
        old, new = tx(samples[0], old_flow), tx(samples[7], new_flow)
        case = SimpleNamespace(phases=[], live=SimpleNamespace(records=[]))
        def begin(sample, flow, sized):
            events.append(('begin', sample['id'])); return old if sample is samples[0] else new
        case.begin = begin
        case.retain = lambda value: events.append(('retain', value is old)) or {'old': True}
        case.reset = lambda value, **_kwargs: events.append(('reset', value is old)) or b'genuineRST'
        case.handshake = lambda *_args: events.append(('reconnect', True)) or new_flow
        case.pair = lambda *_args, **_kwargs: (b'staleACK', b'staleACK')
        case.send = lambda name, *_args: events.append(('send', name))
        case.expect = lambda *_args: None
        case.records = lambda *_args: []
        case.ack = lambda value, *_args: events.append(('ACK', value is new))
        case.deliver = lambda value, *_args: events.append(('deliver', value is new))
        case.mapped_ack = lambda *_args: None
        with patch.object(driver, 'retained_reset_proof', side_effect=lambda *_args: events.append(('reset-proof', True)) or {}), \
                patch.object(driver, 'transaction_evidence', return_value=dict(application_sequence=0)):
            detail = driver.run_case('reset-retained', case, samples[0], samples[7], old_flow,
                                    SimpleNamespace(arm='combined'), {}, {}, functional, std)
        self.assertEqual(events[:5], [('begin', 0), ('retain', True), ('reset', True),
                                     ('reset-proof', True), ('reconnect', True)])
        self.assertEqual([event for event in events if event[0] == 'ACK'], [('ACK', True)])
        self.assertEqual(events[-1], ('reset', False))
        self.assertEqual(detail['status'], 'passed')


class CaptureBoundaryTests(unittest.TestCase):
    def test_terminal_output_during_close_wait_is_not_discarded(self):
        extra = packet(b'unexpected terminal response')
        class Model:
            pending = True
            def capture(self, ports, timeout, quiet):
                result = {9: [extra] if self.pending else [], 64: []}
                self.pending = False
                return result
        class Gate:
            ports = [9, 64]
            m = Model()
        class Live:
            records = []
            offset = 0
            def poll(self):
                self.records.append(dict(actions=['n_Ingress.first_close']))
        class Packets:
            @staticmethod
            def assert_ip_tcp(frame):
                self.assertIsNotNone(driver.dependencies()[1].tcp_packet(frame))
        raw = io.StringIO()
        case = driver.Case(Gate(), None, Packets(), None, Live(), raw, 1)
        tx = dict(flow={'w': 900001, 'n': 900001}, c=100028, image=[bytes(316), bytes(93)])
        with patch.object(case, 'exchange'), patch.object(case, 'pair', return_value=(b'RST', b'RST')):
            with self.assertRaisesRegex(AssertionError, 'terminal|close'):
                case.reset(tx, complete=True)
        self.assertIn(extra.hex(), raw.getvalue())

    def test_capture_is_durable_before_bad_packet_assertion(self):
        class Model:
            def capture(self, ports, timeout, quiet):
                return {9: [b'bad'], 64: []}
        class Gate:
            ports = [9, 64]
            m = Model()
        class Live:
            records = []
            def poll(self):
                pass
        class Packet:
            @staticmethod
            def assert_ip_tcp(raw):
                raise ValueError('bad packet')
        raw = io.StringIO()
        case = driver.Case(Gate(), None, Packet(), None, Live(), raw, 1)
        with self.assertRaisesRegex(ValueError, 'bad packet'):
            case.poll()
        self.assertEqual(json.loads(raw.getvalue())['hex'], b'bad'.hex())
        self.assertEqual(case.observed, [(9, b'bad')])

    def test_no_private_injection_and_bounded_deadline(self):
        class Gate:
            class E:
                dev_port = 9
            master = E()
            class R:
                dev_port = 64
            relay = R()
        case = driver.Case(Gate(), None, None, None, None, io.StringIO(), 1)
        with self.assertRaisesRegex(ValueError, 'public'):
            case.send('private forbidden', b'x', port=180)
        case.deadline = 0
        with self.assertRaises(driver.Unexercised):
            case.check_deadline('bounded')


if __name__ == '__main__':
    unittest.main()
