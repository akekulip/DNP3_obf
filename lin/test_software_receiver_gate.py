import json
import socket
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import software_receiver_gate as gate


class ReceiverFramingTests(unittest.TestCase):
    def setUp(self):
        manifest = json.loads((gate.ARCHIVE / 'read_complete_01__vectors__segmented_vectors.json').read_text())
        sample = manifest['samples'][0]
        wire = bytes.fromhex(sample['native']) if 'native' in sample else bytes.fromhex(sample['native_hex'])
        self.frames = gate.FrameStream().feed(wire)

    def test_tcp_cuts_do_not_determine_frame_boundaries(self):
        stream = gate.FrameStream()
        got = []
        for byte in b''.join(self.frames):
            got += stream.feed(bytes([byte]))
        stream.finish()
        self.assertEqual(got, self.frames)

    def test_child_zero_returns_without_child_one(self):
        transform = gate.SplitTransform()
        first, child, fragment = transform.apply(self.frames[0])
        self.assertEqual(child, 0)
        self.assertIsNone(fragment)
        self.assertEqual(len(first), 316)
        self.assertEqual([len(f) for f in gate.FrameStream().feed(first)], [24, 292])
        with self.assertRaisesRegex(ValueError, 'child 1'):
            transform.finish()

    def test_both_children_and_original_objects(self):
        transform = gate.SplitTransform()
        first, _, _ = transform.apply(self.frames[0])
        second, child, record = transform.apply(self.frames[1])
        transform.finish()
        self.assertEqual(child, 1)
        self.assertEqual([len(first), len(second)], [316, 93])
        self.assertEqual(record['frame_lengths'], [24, 292, 93])
        native = gate.checked_application(self.frames)
        changed = gate.checked_application(gate.FrameStream().feed(first + second))
        self.assertEqual(changed[15:-8], native[4:])
        self.assertTrue(record['original_application_bytes_preserved'])

    def test_transport_wrap(self):
        frames = []
        for frame, seq in zip(self.frames, [63, 0]):
            header, user = gate.std.deframe(frame)
            frames.append(gate.encode(header, bytes([(user[0] & 0xc0) | seq]) + user[1:]))
        transform = gate.SplitTransform()
        first, _, _ = transform.apply(frames[0])
        last, _, _ = transform.apply(frames[1])
        self.assertEqual([gate.std.deframe(f)[1][0] & 63
                          for f in gate.FrameStream().feed(first + last)], [63, 0, 1])

    def test_bad_crc_and_partial_frame_are_rejected(self):
        bad = bytearray(self.frames[0])
        bad[26] ^= 1
        with self.assertRaises(ValueError):
            gate.FrameStream().feed(bad)
        stream = gate.FrameStream()
        stream.feed(self.frames[0][:-1])
        with self.assertRaises(ValueError):
            stream.finish()

    def test_wrong_second_piece_cannot_fall_back_after_release(self):
        transform = gate.SplitTransform()
        transform.apply(self.frames[0])
        with self.assertRaisesRegex(ValueError, 'second frame'):
            transform.apply(self.frames[0])


class NamespaceGuardTests(unittest.TestCase):
    def test_missing_parent_identity_stops_before_network_commands(self):
        with patch.object(gate.sys, 'platform', 'linux'), patch.object(gate.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'identity is required'):
                gate.require_private_namespace(None)
            run.assert_not_called()

    def test_unchanged_namespace_stops_before_network_commands(self):
        with patch.object(gate.sys, 'platform', 'linux'), \
             patch.object(gate.os, 'stat', return_value=SimpleNamespace(st_ino=123)) as stat, \
             patch.object(gate.subprocess, 'check_output') as inspect, \
             patch.object(gate.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'did not change'):
                gate.require_private_namespace(123)
            stat.assert_called_once_with('/proc/self/ns/net')
            inspect.assert_not_called()
            run.assert_not_called()

    def test_private_loopback_is_accepted_without_reading_pid_one(self):
        with patch.object(gate.sys, 'platform', 'linux'), \
             patch.object(gate.os, 'stat', return_value=SimpleNamespace(st_ino=456)) as stat, \
             patch.object(gate.subprocess, 'check_output', return_value='[{"ifname":"lo"}]'), \
             patch.object(gate.subprocess, 'run') as run:
            self.assertEqual(gate.require_private_namespace(123),
                             {'parent_netns': 123, 'private_netns': 456, 'interfaces': ['lo']})
            stat.assert_called_once_with('/proc/self/ns/net')
            run.assert_called_once_with(['ip', 'link', 'set', 'lo', 'up'], check=True)

    def test_private_namespace_with_physical_interface_is_rejected(self):
        with patch.object(gate.sys, 'platform', 'linux'), \
             patch.object(gate.os, 'stat', return_value=SimpleNamespace(st_ino=456)), \
             patch.object(gate.subprocess, 'check_output',
                          return_value='[{"ifname":"lo"},{"ifname":"eth0"}]'), \
             patch.object(gate.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'only loopback'):
                gate.require_private_namespace(123)
            run.assert_not_called()


class ProxyCancellationTests(unittest.TestCase):
    def check_cancellation(self, shutdown_works):
        a, b = socket.socketpair()
        c, d = socket.socketpair()
        stop = threading.Event()
        entered = [threading.Event(), threading.Event()]
        def receive(sock, ready):
            ready.set()
            try:
                gate.recv_or_cancel(sock, stop)
            except OSError:
                pass
        threads = [threading.Thread(target=receive, args=(sock, ready), daemon=True)
                   for sock, ready in zip((a, c), entered)]
        try:
            for thread in threads:
                thread.start()
            for event in entered:
                self.assertTrue(event.wait(1))
            # Both production receive loops must be waiting before cancellation.
            for thread in threads:
                thread.join(timeout=.02)
                self.assertTrue(thread.is_alive())
            stop.set()
            with patch.object(gate, 'shutdown_streams',
                              wraps=gate.shutdown_streams if shutdown_works else lambda sockets: None):
                joiner = threading.Thread(target=gate.join_transfers,
                                          args=(threads, (a, c), stop), daemon=True)
                joiner.start()
                joiner.join(timeout=2)
                self.assertFalse(joiner.is_alive(), 'cancellation join hung')
                self.assertTrue(all(not thread.is_alive() for thread in threads))
        finally:
            gate.shutdown_streams((a, b, c, d))
            for sock in (a, b, c, d):
                sock.close()

    def test_cancel_shuts_down_both_blocked_receive_directions_and_joins(self):
        self.check_cancellation(shutdown_works=True)

    def test_bounded_receive_cancels_even_if_shutdown_does_not_wake_it(self):
        self.check_cancellation(shutdown_works=False)


if __name__ == '__main__':
    unittest.main()
