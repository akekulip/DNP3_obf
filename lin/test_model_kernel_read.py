"""Local harness tests only: no privileges, SDK, model, BFRT, or live network."""
import ast
import copy
import inspect
import json
import re
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_kernel_read as gate


def frame(payload=b'', reverse=False, seq=100, ack=200, flags=24, header=32, options=None):
    source = bytes((192, 168, 10, 7 if reverse else 1))
    dest = bytes((192, 168, 10, 1 if reverse else 7))
    ports = (20000, 54321) if reverse else (54321, 20000)
    tcp = bytearray(struct.pack('!HHIIBBHHH', *ports, seq, ack, (header // 4) << 4, flags, 4096, 0, 0))
    if options is None:
        if flags == 2 and header == 40:
            options = bytes.fromhex('020405b40402080a000000010000000001030307')
        elif flags == 18 and header == 44:
            options = bytes.fromhex('020405b401030300010104020101080a0000000200000001')
        elif flags == 18 and header == 40:
            options = bytes.fromhex('020405b40402080a000000020000000101030300')
        else:
            options = b'\x01' * (header - 20)
    assert len(options) == header - 20
    tcp += options + payload
    struct.pack_into('!H', tcp, 16, gate.checksum(source + dest + struct.pack('!BBH', 0, 6, len(tcp)) + tcp))
    ip = bytearray(struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0) + source + dest)
    struct.pack_into('!H', ip, 10, gate.checksum(ip))
    return b'\x00' * 12 + b'\x08\x00' + ip + tcp


class Guards(unittest.TestCase):
    def test_endpoint_rejects_parent_netns_and_extra_interface(self):
        spec = dict(model_netns='net:[2]', host_netns='net:[1]', model_userns='user:[3]',
                    master_port=54321, driver_sha256=gate.support.sha(gate.__file__))
        with patch.object(gate.sys, 'platform', 'linux'):
            for names, netns, userns in ((['lo'], 'net:[2]', 'user:[3]'),
                                        (['lo', 'eth0'], 'net:[4]', 'user:[3]'),
                                        (['lo'], 'net:[4]', 'user:[9]')):
                with self.assertRaisesRegex(ValueError, 'subordinate private namespace'):
                    gate.endpoint_guard(spec, 'client', names=names, netns=netns, userns=userns)
            self.assertEqual(gate.endpoint_guard(spec, 'client', names=['lo'], netns='net:[4]',
                                                 userns='user:[3]')['netns'], 'net:[4]')
            spec['master_port'] = 59410
            with self.assertRaisesRegex(ValueError, 'identity mismatch'):
                gate.endpoint_guard(spec, 'client', names=['lo'], netns='net:[4]', userns='user:[3]')

    def test_offload_readback_is_mandatory(self):
        observed = '\n'.join(name + ': off' for name in (
            'tx-checksumming', 'tcp-segmentation-offload', 'generic-segmentation-offload', 'generic-receive-offload'))
        with patch.object(gate, 'command', side_effect=['', observed]):
            gate.disable_offload('veth19', [])
        with patch.object(gate, 'command', side_effect=['', observed.replace('tx-checksumming: off', 'tx-checksumming: on')]):
            with self.assertRaisesRegex(ValueError, 'not verified off'):
                gate.disable_offload('veth19', [])

    def test_fixed_deadline_is_not_relaxed(self):
        with patch.object(gate.time, 'monotonic_ns', return_value=99):
            self.assertEqual(gate.remaining(199), 1e-7)
        with patch.object(gate.time, 'monotonic_ns', return_value=200):
            with self.assertRaises(TimeoutError):
                gate.remaining(199)
        self.assertEqual(gate.BUDGET_NS, 3_000_000_000)

    def test_tcp_info_requires_real_extended_fields(self):
        class Socket:
            def getsockopt(self, *args):
                data = bytearray(136)
                struct.pack_into('=I', data, 24, 1)
                struct.pack_into('=I', data, 100, 23)
                struct.pack_into('=Q', data, 120, 999)
                return bytes(data)
        with patch.object(gate.socket, 'TCP_INFO', 11, create=True):
            info = gate.tcp_info(Socket())
            self.assertEqual((info['unacked'], info['bytes_acked'], info['total_retrans']), (1, 999, 23))
            with patch.object(Socket, 'getsockopt', return_value=bytes(104)):
                with self.assertRaisesRegex(ValueError, 'tcpi_bytes_acked'):
                    gate.tcp_info(Socket())

    def test_ack_wait_checks_bytes_and_outstanding_segments(self):
        values = [dict(bytes_acked=293, unacked=1), dict(bytes_acked=292, unacked=0),
                  dict(bytes_acked=293, unacked=0)]
        with patch.object(gate, 'tcp_info', side_effect=values), patch.object(gate.time, 'sleep'):
            observed = gate.wait_for_ack(object(), 1, 292, gate.time.monotonic_ns() + gate.BUDGET_NS)
        self.assertEqual(len(observed), 3)


class Faults(unittest.TestCase):
    def qdisc(self, case='ack-loss', role='client', drops=1):
        calls = []
        def execute(argv, evidence):
            calls.append(argv)
            if argv[:3] == ['tc', '-j', 'qdisc']:
                return '[{"kind":"noqueue"}]'
            if argv[:4] == ['tc', '-j', '-s', 'qdisc']:
                return json.dumps([dict(kind='prio', handle='1:'), dict(kind='netem', handle='30:', packets=2, drops=drops, qlen=0)])
            return '[]'
        return gate.PacketFault(case, role, {}, []), calls, execute

    def test_fault_only_filters_real_bounded_packets(self):
        for case, role, length in [('ack-delay', 'client', '0x0034'), ('ack-loss', 'client', '0x0034'), ('data-loss', 'server', '0x0158')]:
            fault, calls, execute = self.qdisc(case, role)
            with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command', side_effect=execute):
                fault.install(); fault.release(gate.time.monotonic_ns() + gate.BUDGET_NS)
            filters = [argv for argv in calls if argv[:3] == ['tc', 'filter', 'add']]
            self.assertEqual(len(filters), 1)
            self.assertIn(length, filters[0])
            self.assertIn('0x45', filters[0])
            self.assertIn('0x80', filters[0])
            self.assertEqual('0x10' in filters[0], role == 'client')
            self.assertFalse(fault.active)
            self.assertEqual(fault.record['final_stats']['drops'], 1)
            self.assertEqual(calls[-1], ['tc', 'qdisc', 'delete', 'dev', gate.ENDPOINTS[role]['interface'], 'root'])

    def test_private_guard_and_existing_qdisc_are_not_bypassed(self):
        fault, calls, execute = self.qdisc()
        with patch.object(gate, 'endpoint_guard', side_effect=ValueError('not private')), patch.object(gate, 'command', side_effect=execute):
            with self.assertRaisesRegex(ValueError, 'not private'):
                fault.install()
        self.assertEqual(calls, [])
        with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command', return_value='[{"kind":"fq_codel"}]'):
            with self.assertRaisesRegex(ValueError, 'existing endpoint qdisc'):
                fault.install()

    def test_no_effect_is_a_failed_gate_and_nominal_is_unchanged(self):
        fault, calls, execute = self.qdisc(drops=0)
        with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command', side_effect=execute):
            fault.install()
            with self.assertRaisesRegex(AssertionError, 'did not occur'):
                fault.release()
        with patch.object(gate, 'command') as command:
            gate.PacketFault('nominal', 'client', {}, []).install()
        command.assert_not_called()
        with patch.object(gate.time, 'monotonic_ns', return_value=1), patch.object(gate.time, 'sleep') as sleep:
            with self.assertRaises(TimeoutError):
                gate.bounded_pause(500, 100)
        sleep.assert_not_called()

    def test_changed_qdisc_or_expired_budget_cannot_be_deleted_as_owned(self):
        fault, calls, execute = self.qdisc()
        with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command', side_effect=execute):
            fault.install()
        with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command', return_value='[]') as command:
            with self.assertRaisesRegex(ValueError, 'identity changed'):
                fault.release()
            self.assertEqual(command.call_count, 1)
        with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command') as command:
            with self.assertRaises(TimeoutError):
                fault.release(1)
            command.assert_not_called()

    def test_delay_queue_must_drain_before_owned_qdisc_is_removed(self):
        fault, calls, execute = self.qdisc('ack-delay')
        with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command', side_effect=execute):
            fault.install()
        states = [json.dumps([dict(kind='prio', handle='1:'), dict(kind='netem', handle='30:', packets=2, qlen=value)])
                  for value in (1, 0)] + ['']
        with patch.object(gate, 'endpoint_guard'), patch.object(gate, 'command', side_effect=states) as command, patch.object(gate.time, 'sleep') as sleep:
            fault.release(gate.time.monotonic_ns() + gate.BUDGET_NS)
        sleep.assert_called_once()
        self.assertEqual(command.call_args.args[0][-1], 'root')

    def inputs(self):
        first = dict(first_delivery_ns=1, first_genuine_ack_ns=100_000_001,
                     native_first_transmissions=2, output_first_transmissions=2,
                     output_start=1000, native_start=1000, output_lengths=[316, 93])
        captured = dict(transactions=[first], client_windows=[], mapped_windows=[])
        client = dict(fault=dict(installed=True, final_stats=dict(packets=2, drops=1)), window_constraint=dict(clamp=1152))
        server = dict(fault=client['fault'], transactions=[dict(before_first_tcp_info=dict(total_retrans=5),
                      first_ack_observations=[dict(total_retrans=6)])])
        return client, server, captured

    def test_loss_and_rto_require_real_retransmission_and_prepared_replay(self):
        client, server, captured = self.inputs()
        for case in ('ack-delay', 'ack-loss', 'data-loss'):
            self.assertTrue(gate.validate_case(case, client, server, captured)['effect_verified'])
        server['transactions'][0]['first_ack_observations'][-1]['total_retrans'] = 5
        with self.assertRaisesRegex(AssertionError, 'no genuine kernel retransmission'):
            gate.validate_case('ack-loss', client, server, captured)
        server['transactions'][0]['first_ack_observations'][-1]['total_retrans'] = 6
        captured['transactions'][0]['output_first_transmissions'] = 1
        with self.assertRaisesRegex(AssertionError, 'prepared replay'):
            gate.validate_case('ack-loss', client, server, captured)
        captured['transactions'][0]['first_genuine_ack_ns'] = 2
        with self.assertRaisesRegex(AssertionError, 'did not exhibit'):
            gate.validate_case('ack-delay', client, server, captured)

    def test_zero_window_requires_real_zero_reopen_and_matching_native_ack(self):
        client, server, captured = self.inputs()
        with self.assertRaisesRegex(AssertionError, 'did not occur'):
            gate.validate_case('zero-window', client, server, captured)
        captured['client_windows'] = [dict(ns=2, window=0, ack=1316), dict(ns=5, window=8, ack=1409)]
        captured['mapped_windows'] = [dict(ns=3, window=0, ack=1292), dict(ns=6, window=8, ack=1377)]
        self.assertTrue(gate.validate_case('zero-window', client, server, captured)['effect_verified'])
        self.assertTrue(gate.validate_case('constrained-window', client, server, captured)['effect_verified'])
        captured['mapped_windows'][-1]['ack'] = 999
        with self.assertRaisesRegex(AssertionError, 'did not reopen'):
            gate.validate_case('zero-window', client, server, captured)
        with self.assertRaisesRegex(AssertionError, 'not observed at the server'):
            gate.validate_case('constrained-window', client, server, captured)


class Evidence(unittest.TestCase):
    @staticmethod
    def linux_source(n=True, e=True):
        import linux_synack_compat as proposal
        rows = proposal.sections()
        n_source = (gate.ROOT / rows[0]['input_source']).read_text()
        e_source = (gate.ROOT / rows[1]['input_source']).read_text()
        marker = '/* Generated isolated E protected reconnect candidate. */'
        source = n_source[:n_source.index(marker)] + e_source[e_source.index(marker):]
        for enabled, row in zip((n, e), rows):
            if enabled:
                source = proposal.proposed(source, row)
        return source, rows

    def test_linux40_requires_both_complete_reviewed_parser_paths(self):
        source, _rows = self.linux_source()
        observed = gate.source_tcp_requirements(source)
        self.assertEqual(observed['synack_tcp_header_octets'], [40, 44])
        self.assertTrue(observed['linux40_source_qualified'])
        self.assertEqual(set(observed['linux40_parser_state_sha256']), {'N', 'E'})
        for n, e in ((True, False), (False, True)):
            with self.assertRaises(ValueError):
                gate.source_tcp_requirements(self.linux_source(n, e)[0])

    def test_linux40_rejects_changes_to_new_and_retained_profile_states(self):
        import linux_synack_compat as proposal
        source, rows = self.linux_source()
        for row in rows:
            parser = proposal.block(source, 'parser', row['parser'])
            names = row['new_states'] + row['legacy_states'] + (['read_tcp'] if row['role'] == 'n' else ['tcp'])
            for name in names:
                with self.subTest(role=row['role'], state=name):
                    body = proposal.block(parser, 'state', name)
                    state = re.search(r'\bstate\s+' + re.escape(name) + r'\b', parser)
                    opening = parser.index('{', state.end())
                    self.assertEqual(parser[opening:opening + len(body)], body)
                    altered = parser[:opening] + '{ transition accept; }' + parser[opening + len(body):]
                    self.assertNotEqual(altered, parser)
                    with self.assertRaises(ValueError):
                        gate.source_tcp_requirements(source.replace(parser, altered, 1))

    def test_linux40_profile_review_ignores_only_comments_and_whitespace(self):
        source, _rows = self.linux_source()
        spaced = source.replace('state linux_synack_ws', 'state /* reviewed profile */  linux_synack_ws')
        observed = gate.source_tcp_requirements(spaced)
        self.assertTrue(observed['linux40_source_qualified'])

    def test_original_parser_requires_relay_synack44(self):
        path = gate.ROOT / 'p4/response_only.p4'
        source = path.read_text()
        observed = gate.source_tcp_requirements(source)
        self.assertEqual(observed['synack_tcp_header_octets'], [44])
        self.assertFalse(observed['linux40_source_qualified'])
        self.assertIn('synack_word0', observed['e_parser_states'])
        self.assertIn('32w0x01030300', observed['n_parser_states']['ts_synack_profile'])
        with self.assertRaisesRegex(ValueError, 'explicit source review'):
            gate.source_tcp_requirements(source.replace('(4w11,8w18)', '(4w10,8w18)'))

    def test_capture_parser_checks_checksums_lengths_and_options(self):
        original = frame(b'hello')
        decoded = gate.tcp_packet(original)
        self.assertEqual((decoded['sport'], decoded['dport'], decoded['payload_hex']), (54321, 20000, b'hello'.hex()))
        self.assertEqual(decoded['tcp_header_octets'], 32)
        corrupt = bytearray(original)
        corrupt[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'checksum'):
            gate.tcp_packet(bytes(corrupt))
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            gate.tcp_packet(original[:-1])
        self.assertIsNone(gate.tcp_packet(b'\0' * 64))

    def records(self):
        samples, _std, _oracle = gate.functional.load_fixtures(0)
        records = []
        tick = 1000
        def add(port, outgoing, payload=b'', reverse=False, seq=100, ack=200, flags=24, header=32):
            nonlocal tick
            tick += 10
            records.append(dict(dev_port=port, packet_type=4 if outgoing else 0,
                                kernel_realtime_ns=tick,
                                frame_hex=frame(payload, reverse, seq, ack, flags, header).hex()))
        add(9, False, seq=99, flags=2, header=40)
        add(64, True, seq=99, flags=2, header=40)
        add(64, False, reverse=True, seq=999, ack=100, flags=18, header=44)
        add(9, True, reverse=True, seq=999, ack=100, flags=18, header=44)
        add(9, False, seq=100, ack=1000, flags=16)
        add(64, True, seq=100, ack=1000, flags=16)
        for index, sample_id in enumerate((0, 7)):
            sample = samples[sample_id]
            native, wire = 1000 + index * 377, 1000 + index * 409
            add(9, False, sample['request'])
            add(64, False, sample['native'][0], True, native)
            add(9, True, sample['prepared'][0], True, wire)
            add(9, False, ack=wire + 316, flags=16)
            add(64, True, ack=native + 292, flags=16)
            add(64, False, sample['native'][1], True, native + 292)
            add(9, True, sample['prepared'][1], True, wire + 316)
            add(9, False, ack=wire + 409, flags=16)
            add(64, True, ack=native + 377, flags=16)
        add(9, False, flags=17)
        add(64, False, reverse=True, seq=1754, flags=17)
        add(9, True, reverse=True, seq=1818, flags=17)
        add(9, False, ack=1819, flags=16)
        add(64, True, ack=1755, flags=16)
        return samples, records

    def test_capture_requires_both_real_ack_mappings_and_order(self):
        samples, records = self.records()
        result = gate.capture_evidence(records, samples, 'size', {'synack_tcp_header_octets': [44]})
        self.assertEqual(len(result['transactions']), 2)
        self.assertEqual(result['transactions'][0]['output_lengths'], [316, 93])
        missing = records[:10] + records[11:]
        with self.assertRaisesRegex(AssertionError, 'ACK'):
            gate.capture_evidence(missing, samples, 'size', {'synack_tcp_header_octets': [44]})
        early = copy.deepcopy(records)
        early[11]['kernel_realtime_ns'] = early[8]['kernel_realtime_ns'] + 1
        with self.assertRaisesRegex(AssertionError, 'ordering'):
            gate.capture_evidence(early, samples, 'size', {'synack_tcp_header_octets': [44]})

    def test_linux_style_synack_is_recorded_as_incompatible(self):
        samples, records = self.records()
        records.insert(0, dict(dev_port=64, packet_type=0, kernel_realtime_ns=1,
                               frame_hex=frame(reverse=True, flags=18, header=40).hex()))
        with self.assertRaisesRegex(ValueError, 'genuine kernel SYNACK'):
            gate.capture_evidence(records, samples, 'size', {'synack_tcp_header_octets': [44]})

    def test_exact_handshake_options_and_timestamp_echo_are_required(self):
        for reverse, flags, header, profile in ((False, 2, 40, 'master40'),
                (True, 18, 44, 'relay44'), (True, 18, 40, 'linux40')):
            parsed = gate.tcp_packet(frame(reverse=reverse, flags=flags, header=header))
            self.assertEqual(gate.handshake_profile(parsed, server=reverse)['profile'], profile)
            parsed['options_hex'] = '00' + parsed['options_hex'][2:]
            with self.assertRaisesRegex(ValueError, 'exact profile'):
                gate.handshake_profile(parsed, server=reverse)
        samples, records = self.records()
        for i in (2, 3):
            records[i]['frame_hex'] = frame(reverse=True, seq=999, ack=100, flags=18, header=44,
                options=bytes.fromhex('020405b401030300010104020101080a0000000200000010')).hex()
        with self.assertRaisesRegex(AssertionError, 'acknowledge/echo'):
            gate.capture_evidence(records, samples, 'size', {'synack_tcp_header_octets': [44]})

    def test_python38_and_receive_only_capture(self):
        source = Path(gate.__file__).read_text()
        ast.parse(source, feature_version=(3, 8))
        capture = inspect.getsource(gate.Capture)
        self.assertNotIn('.send(', capture)
        self.assertNotIn('.sendto(', capture)
        self.assertNotIn('--timeout', source)


if __name__ == '__main__':
    unittest.main()
