"""Pure packet/guard unit fixtures, not evidence that a Linux window effect occurred."""
import ast
import copy
import io
import socket
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_window_probe as probe
import model_kernel_read as kernel


def frame(client, seq, ack, flags, payload=b'', options=b'', window=9):
    addresses = (socket.inet_aton('192.168.10.1') + socket.inet_aton('192.168.10.7') if client else
                 socket.inet_aton('192.168.10.7') + socket.inet_aton('192.168.10.1'))
    tcp = struct.pack('!HHIIBBHHH', 54321 if client else 20000, 20000 if client else 54321,
                      seq & 0xffffffff, ack & 0xffffffff, ((20 + len(options)) // 4) << 4,
                      flags, window, 0, 0) + options + payload
    tcp = tcp[:16] + struct.pack('!H', kernel.checksum(addresses + struct.pack('!BBH', 0, 6, len(tcp)) + tcp)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0) + addresses
    ip = ip[:10] + struct.pack('!H', kernel.checksum(ip)) + ip[12:]
    return (b'\0' * 12 + b'\x08\0' + ip + tcp).hex()


class WindowEvidence(unittest.TestCase):
    def setUp(self):
        self.sample, self.oracle = probe.fixture('prepared')
        self.pieces = self.sample['pieces']
        self.client = dict(window_constraint=dict(clamp=1152, receive_buffer=2304),
                           pause=dict(requested_ms=500, start_realtime_ns=500, end_realtime_ns=1500))

    def rows(self, window=0, reopen=9, cs=100, ss=200):
        request, (first, tail) = self.sample['request'], self.pieces
        syn = bytes.fromhex('020405b40402080a556677880000000001030307')
        synack = bytes.fromhex('020405b40402080a112233445566778801030300')
        ca, sa = cs + 1, ss + 1
        data = [
            (True, cs, 0, 2, b'', syn, 512),
            (False, ss, ca, 18, b'', synack, 1000),
            (True, ca, sa, 16, b'', b'', 512),
            (True, ca, sa, 24, request, b'', 512),
            (False, sa, ca + len(request), 24, first, b'', 1000),
            (True, ca + len(request), sa + len(first), 16, b'', b'', window),
            (False, sa + len(first), ca + len(request), 24, tail, b'', 1000),
            (True, ca + len(request), sa + len(first) + len(tail), 16, b'', b'', reopen),
            (True, ca + len(request), sa + len(first) + len(tail), 17, b'', b'', 9),
            (False, sa + len(first) + len(tail), ca + len(request) + 1, 17, b'', b'', 1000),
            (True, ca + len(request) + 1, sa + len(first) + len(tail) + 1, 16, b'', b'', 9)]
        return [dict(frame_hex=frame(*row), packet_type=0 if row[0] else 4,
                     kernel_realtime_ns=100 + i * 200) for i, row in enumerate(data)]

    def result(self, rows=None, case='zero-window'):
        return probe.characterize(self.rows() if rows is None else rows, self.sample, self.client, case)

    def test_actual_post_data_zero_and_nonfin_reopen_are_required(self):
        result = self.result()
        self.assertTrue(result['zero_window_observed'])
        self.assertTrue(result['reopen_observed'])
        self.assertTrue(result['required_effect_observed'])
        self.assertTrue(result['zero_during_read_pause_observed'])
        self.assertEqual(result['reopened_window']['scaled_octets'], 1152)
        self.assertEqual(result['client_window_scale'], 7)
        self.assertTrue(result['write_boundaries_preserved'])

    def test_configured_clamp_or_small_response_does_not_count_as_zero(self):
        result = self.result(self.rows(window=9))
        self.assertFalse(result['zero_window_observed'])
        self.assertFalse(result['required_effect_observed'])
        self.assertTrue(self.result(self.rows(window=9), 'constrained-window')['required_effect_observed'])
        self.assertFalse(self.result(self.rows(window=10, reopen=10), 'constrained-window')['required_effect_observed'])

    def test_small_initial_buffer_readbacks_do_not_substitute_for_wire_effect(self):
        self.client['small_initial_client_buffer'] = True
        self.client['initial_rcvbuf'] = 2048
        self.client['client_initial_tcp_rmem'] = dict(readback=[1024, 2048, 6291456])
        result = self.result(self.rows(window=500, reopen=500), 'constrained-window')
        self.assertFalse(result['required_effect_observed'])
        self.assertTrue(result['prerequisite_blockers'])

    def test_fin_reopen_and_pre_data_zero_are_not_data_progress(self):
        rows = self.rows(window=0, reopen=0)
        result = self.result(rows)
        self.assertTrue(result['zero_window_observed'])
        self.assertFalse(result['reopen_observed'])
        rows = self.rows(window=9)
        rows[2]['frame_hex'] = frame(True, 101, 201, 16, window=0)
        self.assertFalse(self.result(rows)['zero_window_observed'])

    def test_stream_ack_and_checksum_failures_are_not_window_results(self):
        for index in (0, 1, 2, 3, 4, 6, 8, 9, 10):
            rows = self.rows(); del rows[index]
            with self.assertRaises((ValueError, AssertionError)):
                self.result(rows)
        rows = self.rows(); raw = bytearray.fromhex(rows[4]['frame_hex']); raw[-1] ^= 1
        rows[4]['frame_hex'] = raw.hex()
        with self.assertRaises(ValueError):
            self.result(rows)
        rows = self.rows(); rows[5]['frame_hex'] = frame(True, 101 + len(self.sample['request']), 10000, 16, window=0)
        with self.assertRaises((ValueError, AssertionError)):
            self.result(rows)

    def test_sequence_wrap_and_retransmissions_keep_the_same_byte_stream(self):
        rows = self.rows(cs=0xfffffff8, ss=0xfffffff8)
        rows.insert(5, copy.deepcopy(rows[4]))
        self.assertTrue(self.result(rows)['required_effect_observed'])

    def test_both_fixture_images_and_changed_kernel_segmentation_are_reported(self):
        for image, total in (('native', 377), ('prepared', 409)):
            self.sample, _oracle = probe.fixture(image)
            self.pieces = self.sample['pieces']
            result = self.result()
            self.assertEqual(result['response_octets'], total)
            self.assertTrue(result['write_boundaries_preserved'])
        rows = self.rows()
        first = self.pieces[0]
        rows[4]['frame_hex'] = frame(False, 201, 101 + len(self.sample['request']), 24, first[:100], window=1000)
        rows.insert(5, dict(frame_hex=frame(False, 301, 101 + len(self.sample['request']), 24, first[100:], window=1000),
                            packet_type=4, kernel_realtime_ns=950))
        result = self.result(rows)
        self.assertTrue(result['required_effect_observed'])
        self.assertFalse(result['write_boundaries_preserved'])
        self.assertTrue(any('boundaries' in blocker for blocker in result['prerequisite_blockers']))
        for index, offset, case, window in ((5, 0, 'zero-window', 0),
                                            (7, len(first) + 1, 'zero-window', 9),
                                            (5, 0, 'constrained-window', 9)):
            with self.subTest(index=index, offset=offset, case=case):
                rows = self.rows()
                rows[index]['frame_hex'] = frame(True, 101 + len(self.sample['request']), 201 + offset, 16, window=window)
                result = self.result(rows, case)
                self.assertTrue(result['required_effect_observed'])
                self.assertTrue(any('child-end' in blocker for blocker in result['prerequisite_blockers']))

    def test_new_program_is_python38_and_current_helpers_are_pinned(self):
        ast.parse(Path(probe.__file__).read_text(), feature_version=(3, 8))
        probe.verify_helpers()
        self.assertEqual(list(map(len, probe.fixture('native')[0]['pieces'])), [292, 85])
        self.assertEqual(list(map(len, self.pieces)), [316, 93])


class InitialReceiveBuffer(unittest.TestCase):
    def setUp(self):
        self.current = dict(platform='linux', netns='net:[3]', userns='user:[2]',
                            uid_map='0 1000 1', euid=0, interfaces=['lo', 'veth18'])
        self.spec = dict(original=dict(netns='net:[1]', userns='user:[1]'),
                         outer=dict(netns='net:[2]', userns='user:[2]'),
                         small_initial_client_buffer=True, case='constrained-window')

    def test_opt_in_is_client_only_and_default_is_unchanged(self):
        with patch.object(probe.handshake, 'snapshot') as snapshot, \
                patch.object(probe.Path, 'read_text') as read, patch.object(probe.Path, 'write_text') as write:
            for role, enabled in (('client', False), ('server', True), ('server', False)):
                spec = dict(self.spec, small_initial_client_buffer=enabled)
                record = {}
                probe.configure_initial_receive_buffer(role, spec, record)
                self.assertNotIn('client_initial_tcp_rmem', record)
            snapshot.assert_not_called(); read.assert_not_called(); write.assert_not_called()

    def test_each_sysctl_access_is_guarded_and_exact_readback_is_recorded(self):
        record, events = {}, []
        values = iter(['4096 131072 6291456\n', '1024\t2048\t6291456\n'])
        def snapshot():
            events.append('guard'); return self.current
        def read(path):
            self.assertEqual(path.as_posix(), '/proc/sys/net/ipv4/tcp_rmem')
            events.append('read'); return next(values)
        def write(path, value):
            self.assertEqual(path.as_posix(), '/proc/sys/net/ipv4/tcp_rmem')
            self.assertEqual(value, '1024 2048 6291456\n')
            events.append('write'); return len(value)
        with patch.object(probe.handshake, 'snapshot', side_effect=snapshot), \
                patch.object(probe.Path, 'read_text', new=read), patch.object(probe.Path, 'write_text', new=write):
            probe.configure_initial_receive_buffer('client', self.spec, record)
        self.assertEqual(events, ['guard', 'read', 'guard', 'write', 'guard', 'read'])
        evidence = record['client_initial_tcp_rmem']
        self.assertEqual(evidence['before'], [4096, 131072, 6291456])
        self.assertEqual(evidence['readback'], [1024, 2048, 6291456])
        self.assertTrue(evidence['readback_matches'])

    def test_parent_namespace_is_rejected_before_each_sysctl_access(self):
        for failed_access in range(3):
            for namespace in ('netns', 'userns'):
                with self.subTest(access=failed_access, namespace=namespace):
                    bad = dict(self.current, **{namespace: self.spec['original'][namespace]})
                    states = [self.current] * failed_access + [bad]
                    with patch.object(probe.handshake, 'snapshot', side_effect=states), \
                            patch.object(probe.Path, 'read_text', return_value='4096 131072 6291456') as read, \
                            patch.object(probe.Path, 'write_text') as write:
                        with self.assertRaisesRegex(ValueError, 'private user/net namespaces'):
                            probe.configure_initial_receive_buffer('client', self.spec, {})
                        self.assertEqual(read.call_count, 0 if failed_access == 0 else 1)
                        self.assertEqual(write.call_count, int(failed_access == 2))

    def test_readback_mismatch_is_a_failure_with_actual_value_retained(self):
        record = {}
        with patch.object(probe.handshake, 'snapshot', return_value=self.current), \
                patch.object(probe.Path, 'read_text', side_effect=['4096 131072 6291456', '1024 4096 6291456']), \
                patch.object(probe.Path, 'write_text'):
            with self.assertRaisesRegex(ValueError, 'tcp_rmem readback'):
                probe.configure_initial_receive_buffer('client', self.spec, record)
        self.assertEqual(record['client_initial_tcp_rmem']['readback'], [1024, 4096, 6291456])
        self.assertFalse(record['client_initial_tcp_rmem']['readback_matches'])

    def test_small_mode_does_not_lock_socket_receive_buffer(self):
        class Connection:
            def __init__(self):
                self.options = []
            def setsockopt(self, level, name, value):
                self.options.append((level, name, value))
            def getsockopt(self, level, name):
                return 1152 if name == socket.TCP_WINDOW_CLAMP else 2048
        connection = Connection()
        with patch.object(probe.socket, 'TCP_WINDOW_CLAMP', 10, create=True), \
                patch.object(probe.kernel, 'constrain_window', side_effect=AssertionError('SO_RCVBUF helper used')):
            result = probe.constrain_client_window(connection, self.spec)
        self.assertEqual(connection.options, [(socket.IPPROTO_TCP, 10, 1152)])
        self.assertEqual(result['clamp'], 1152)
        self.assertEqual(result['receive_buffer'], 2048)
        with patch.object(probe.kernel, 'constrain_window', return_value={'legacy': True}) as original:
            self.assertEqual(probe.constrain_client_window(connection, dict(self.spec, small_initial_client_buffer=False)),
                             {'legacy': True})
            original.assert_called_once_with(connection, 'constrained-window')

    def test_opt_in_cli_preflight_reports_request_without_sysctl_or_socket_access(self):
        output = io.StringIO()
        with patch.object(probe, 'configure_initial_receive_buffer') as configure, \
                patch.object(probe.handshake, 'snapshot') as snapshot, \
                patch.object(probe.socket, 'socket') as create, patch.object(probe.sys, 'stdout', output):
            self.assertEqual(probe.main(['--preflight-only', '--small-initial-client-buffer', '--image', 'native']), 0)
        import json
        value = json.loads(output.getvalue())
        self.assertFalse(value['executed'])
        self.assertTrue(value['small_initial_client_buffer'])
        self.assertEqual(value['requested_initial_tcp_rmem'], [1024, 2048, 6291456])
        self.assertEqual(value['piece_octets'], [292, 85])
        configure.assert_not_called(); snapshot.assert_not_called(); create.assert_not_called()

    def test_main_configures_and_reads_back_before_client_socket_creation(self):
        events, saved = [], {}
        current = self.current
        class Connection:
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                pass
            def setsockopt(self, level, name, value):
                if level == socket.SOL_SOCKET and name == socket.SO_RCVBUF:
                    raise AssertionError('client receive buffer was user-locked')
            def getsockopt(self, level, name):
                events.append('initial_rcvbuf'); return 2048
            def bind(self, _address):
                pass
            def settimeout(self, _value):
                pass
            def connect(self, _address):
                raise OSError('stop integration test before any exchange')
        class Capture:
            rows, error = [], None
            def __init__(self, _port):
                events.append('capture')
            def start(self):
                pass
            def is_alive(self):
                return False
        spec = dict(self.spec, output='unused-window-test-output', image='prepared',
                    probe_sha256='probe-digest', helpers=probe.PINS)
        values = iter(['4096 131072 6291456', '1024 2048 6291456'])
        def read(_path):
            events.append('read'); return next(values)
        def write(_path, _value):
            events.append('write')
        def create(*_args):
            events.append('socket'); return Connection()
        with patch.object(probe, 'verify_helpers'), patch.object(probe.handshake, 'sha', return_value='probe-digest'), \
                patch.object(probe.kernel.support, 'read_json', return_value=spec), \
                patch.object(probe, 'fixture', return_value=(dict(request=b'', pieces=[b'', b'']), {})), \
                patch.object(probe.handshake, 'snapshot', return_value=current), \
                patch.object(probe.handshake, 'guard', side_effect=lambda state, *_args: state), \
                patch.object(probe.handshake, 'setup', return_value={}), \
                patch.object(probe.Path, 'read_text', new=read), patch.object(probe.Path, 'write_text', new=write), \
                patch.object(probe.kernel, 'Capture', Capture), patch.object(probe.kernel, 'write_pcap'), \
                patch.object(probe.socket, 'socket', side_effect=create), \
                patch.object(probe.handshake, 'save', side_effect=lambda path, value: saved.update({path.name: value})), \
                patch.object(probe.sys, 'stdin', io.StringIO('CONFIGURE\nCONNECT\nRELEASE\n')), \
                patch.object(probe.sys, 'stdout', io.StringIO()):
            self.assertEqual(probe.main(['--child', 'unused-spec.json']), 1)
        self.assertEqual(events, ['read', 'write', 'read', 'capture', 'socket', 'initial_rcvbuf'])
        self.assertEqual(saved['client.json']['initial_rcvbuf'], 2048)
        self.assertEqual(saved['client.json']['client_initial_tcp_rmem']['readback'], [1024, 2048, 6291456])


if __name__ == '__main__':
    unittest.main()
