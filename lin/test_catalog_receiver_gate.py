"""Construction/adaptor tests only; real receiver qualification needs a Linux run."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import catalog_receiver_gate as gate


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        archive = gate.ROOT / 'evidence/archive/read_complete_01__vectors__segmented_vectors.json'
        cls.native = bytes.fromhex(json.loads(archive.read_text())['samples'][0]['native'])
        cls.frames = gate.receiver.FrameStream().feed(cls.native)
        cls.application = gate.receiver.checked_application(cls.frames)

    def expected_tail(self, flag):
        result = b''
        # Explicit independent widths and flagged policies for the frozen catalogue.
        for ordinal, (g, v, width, flagged) in enumerate([
                (1, 2, 1, True), (10, 2, 1, True), (20, 1, 5, True), (20, 2, 3, True),
                (30, 1, 5, True), (30, 2, 3, True), (30, 3, 4, False),
                (30, 4, 2, False), (30, 5, 5, True)]):
            index = (1024 + ordinal).to_bytes(2, 'little')
            value = bytes((flag,)) + bytes(width - 1) if flagged else bytes(width)
            result += bytes((g, v, 1)) + index + index + value
        return result

    def test_both_flag_constructions_are_byte_exact(self):
        for flag in (0, 1):
            with self.subTest(flag=flag):
                output, info = gate.construct(self.native, flag)
                frames = gate.receiver.FrameStream().feed(output)
                app = gate.receiver.checked_application(frames)
                self.assertEqual(app, self.application + self.expected_tail(flag))
                self.assertEqual([len(f) for f in frames], [292, 187])
                self.assertEqual(len(app), 405)
                self.assertEqual(len(output), 479)
                self.assertEqual(len(info['planner_steps']), 9)
                self.assertTrue(all(p['status'] == 'unreachable' for p in info['qualifier00']))

    def test_all_types_have_distinct_receiver_keys(self):
        output, _ = gate.construct(self.native, 0)
        points = gate.point_records(gate.receiver.checked_application(gate.receiver.FrameStream().feed(output)))
        self.assertEqual(len(points), 98)
        extras = [p for p in points.values() if p['index'] >= 1024]
        self.assertEqual(len(extras), 9)
        self.assertEqual({(p['group'], p['variation']) for p in extras}, set(gate.TYPES))
        self.assertTrue(all(p['qualifier'] == 1 and p['value'] == 0 for p in extras))
        noflags = [p for p in extras if p['encoded_flags'] is None]
        self.assertEqual({p['variation'] for p in noflags}, {3, 4})
        self.assertTrue(all(p['group'] == 30 for p in noflags))

    def test_proxy_buffers_until_native_fragment_is_complete(self):
        transform = gate.CatalogTransform({'flag': 1})
        first, child, info = transform.apply(self.frames[0])
        self.assertEqual(first, b'')
        self.assertIsNone(child)
        self.assertIsNone(info)
        with self.assertRaisesRegex(ValueError, 'complete application fragment'):
            transform.finish()
        last, child, info = transform.apply(self.frames[1])
        transform.finish()
        self.assertEqual(len(last), 479)
        self.assertTrue(info['original_application_bytes_preserved'])

    def test_native_adapter_preserves_every_wire_byte(self):
        transform = gate.CatalogTransform(False)
        sent = b''.join(transform.apply(frame)[0] for frame in self.frames)
        transform.finish()
        self.assertEqual(sent, self.native)

    def test_hook_restores_existing_transform_even_on_failure(self):
        original = gate.receiver.SplitTransform
        with self.assertRaisesRegex(RuntimeError, 'deliberate'):
            with gate.transform_hook():
                self.assertIs(gate.receiver.SplitTransform, gate.CatalogTransform)
                raise RuntimeError('deliberate')
        self.assertIs(gate.receiver.SplitTransform, original)

    def test_outside_flag_policy_rejected(self):
        for flag in (-1, 2, None, True):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                gate.construct(self.native, flag)

    def test_missing_parent_namespace_stops_before_identity_or_endpoint_work(self):
        with patch.object(gate.isolation, 'retained_identity') as identity:
            with self.assertRaisesRegex(ValueError, 'namespace identity is required'):
                gate.run_inside(Path('unused'), None, Path('unused'))
            identity.assert_not_called()

    @patch.object(gate.sys, 'platform', 'win32')
    def test_no_nonlinux_host_network_fallback(self):
        with self.assertRaisesRegex(ValueError, 'no host-network fallback'):
            gate.run(Path('unused'), Path('unused'))


if __name__ == '__main__':
    unittest.main()
