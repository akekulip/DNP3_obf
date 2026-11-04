"""Guard/source-construction tests; these do not start an endpoint or a namespace."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import characterize_fragment_series as runner


class RunnerTests(unittest.TestCase):
    def test_only_two_source_insertions(self):
        source = (runner.ARCHIVE / 'endpoint/FullReadGate.cpp').read_text()
        variant = runner.variant_source(source)
        restored = variant.replace('\n    if (role != "outstation") return 64;', '').replace(
            '\n        config.outstation.params.maxTxFragSize = 128;', '')
        self.assertEqual(restored, source)
        self.assertEqual(variant.count('maxTxFragSize = 128;'), 1)

    def test_changed_source_anchor_rejected(self):
        source = (runner.ARCHIVE / 'endpoint/FullReadGate.cpp').read_text()
        with self.assertRaisesRegex(ValueError, 'anchors changed'):
            runner.variant_source(source.replace(runner.CONFIG, ''))

    @patch.object(runner.os, 'readlink', return_value='net:[1]')
    def test_host_namespace_refused_before_commands(self, readlink):
        with patch.object(runner, 'json_command') as command:
            with self.assertRaisesRegex(ValueError, 'original network namespace'):
                runner.namespace_guard('net:[1]')
            command.assert_not_called()

    @patch.object(runner.os, 'readlink', return_value='net:[2]')
    def test_physical_interface_refused(self, readlink):
        with patch.object(runner, 'json_command', return_value=[{'ifname': 'lo'}, {'ifname': 'eth0'}]):
            with self.assertRaisesRegex(ValueError, 'other than lo'):
                runner.namespace_guard('net:[1]')

    @patch.object(runner.os, 'readlink', return_value='net:[2]')
    @patch.object(runner.subprocess, 'run')
    def test_non_loopback_route_refused(self, run, readlink):
        with patch.object(runner, 'json_command', side_effect=[[{'ifname': 'lo'}],
                  [{'ifname': 'lo', 'addr_info': [{'scope': 'host'}]}], [{'dev': 'eth0'}]]):
            with self.assertRaisesRegex(ValueError, 'non-loopback route'):
                runner.namespace_guard('net:[1]')

    @patch.object(runner.os, 'readlink', return_value='net:[2]')
    @patch.object(runner.subprocess, 'run')
    def test_private_loopback_guard_records_evidence(self, run, readlink):
        with patch.object(runner, 'json_command', side_effect=[[{'ifname': 'lo'}],
                  [{'ifname': 'lo', 'addr_info': [{'scope': 'host'}]}], [{'dev': 'lo'}]]):
            proof = runner.namespace_guard('net:[1]')
            self.assertTrue(proof['checked_before_endpoint_start'])
            run.assert_called_once_with(['ip', 'link', 'set', 'lo', 'up'], check=True)

    @patch.object(runner.sys, 'platform', 'win32')
    def test_no_nonlinux_host_network_fallback(self):
        with self.assertRaisesRegex(ValueError, 'no host-network fallback'):
            runner.run(Path('unused'), Path('unused'))


if __name__ == '__main__':
    unittest.main()
