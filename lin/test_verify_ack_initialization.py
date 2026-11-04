import copy
import unittest
from pathlib import Path
from unittest.mock import patch

import verify_ack_initialization as gate


class InitializationComparisonTests(unittest.TestCase):
    def pair(self):
        base = dict(plan=gate.freeze([dict(table='buffer', data=[('buffer', b'\x00' * 60)]),
                                     dict(table='params', data=[('gap', 19534)])]),
                    optional_enable_plan=[{'enabled': True}], ports={'t_in': 180},
                    timing_contract='response_ready_ack_d_no_j_v3',
                    register_init_readback={gate.REMOVED: 0xffffffff, 'p1.t_Ingress.ack_done_reg': 0},
                    compiled_registers={gate.REMOVED: {}, 'p1.t_Ingress.ack_done_reg': {}})
        candidate = copy.deepcopy(base)
        del candidate['register_init_readback'][gate.REMOVED]
        del candidate['compiled_registers'][gate.REMOVED]
        return base, candidate

    def test_only_declared_bank_removal_passes(self):
        self.assertEqual(gate.compare(*self.pair())['status'], 'PASS')

    def test_token_byte_after_displayed_prefix_cannot_change(self):
        reference, candidate = self.pair()
        candidate['plan'][0]['data'][0][1]['bytes_hex'] = (b'\x00' * 59 + b'\x01').hex()
        with self.assertRaisesRegex(ValueError, 'differ in plan'):
            gate.compare(reference, candidate)

    def test_order_and_every_operation_field_are_compared(self):
        for change in ('order', 'priority', 'type', 'bool_vs_int'):
            reference, candidate = self.pair()
            if change == 'order':
                candidate['plan'].reverse()
            elif change == 'priority':
                candidate['plan'][0]['priority'] = 1
            elif change == 'type':
                candidate['plan'][1]['data'][0][1] = '19534'
            else:
                reference['plan'][1]['data'][0][1] = 1
                candidate['plan'][1]['data'][0][1] = True
            with self.assertRaisesRegex(ValueError, 'differ in plan'):
                gate.compare(reference, candidate)

    def test_changed_live_reset_or_alias_inventory_fails(self):
        for change in ('reset', 'alias', 'retained_removed_bank', 'removed_init', 'reset_bool'):
            reference, candidate = self.pair()
            if change == 'reset':
                candidate['register_init_readback']['p1.t_Ingress.ack_done_reg'] = 0xffffffff
            elif change == 'alias':
                candidate['compiled_registers']['p1.t_Ingress.fake_alias'] = {}
            elif change == 'retained_removed_bank':
                candidate['compiled_registers'][gate.REMOVED] = {}
            elif change == 'removed_init':
                reference['register_init_readback'][gate.REMOVED] = 0
            else:
                candidate['register_init_readback']['p1.t_Ingress.ack_done_reg'] = False
            with self.assertRaises(ValueError):
                gate.compare(reference, candidate)

    def test_enable_plan_or_port_change_fails(self):
        for key in ('optional_enable_plan', 'ports', 'timing_contract'):
            reference, candidate = self.pair()
            candidate[key] = None
            with self.assertRaisesRegex(ValueError, 'differ in ' + key):
                gate.compare(reference, candidate)

    def test_platform_and_original_namespace_refused_before_commands(self):
        with patch.object(gate.sys, 'platform', 'win32'), patch.object(gate.subprocess, 'check_output') as command:
            with self.assertRaisesRegex(ValueError, 'Linux'):
                gate.namespace_guard('net:1')
            command.assert_not_called()
        with patch.object(gate.sys, 'platform', 'linux'), patch.object(gate.os, 'readlink', return_value='net:1'), \
                patch.object(gate.subprocess, 'check_output') as command:
            with self.assertRaisesRegex(ValueError, 'original network'):
                gate.namespace_guard('net:1')
            command.assert_not_called()

    def test_environment_and_generated_arguments_have_no_live_authorization(self):
        with patch.dict(gate.os.environ, {'DEFENSE4_HW_AUTHORIZED': '1', 'PYTHONPATH': '/other', 'LD_PRELOAD': '/other'}):
            env = gate.clean_env()
        self.assertNotIn('DEFENSE4_HW_AUTHORIZED', env)
        self.assertNotIn('PYTHONPATH', env)
        self.assertNotIn('LD_PRELOAD', env)
        for _, pad, timing in gate.ARMS:
            for delay in gate.DELAYS_MS:
                argv = gate.dry_arguments(Path('/out'), Path('/schemas'), pad, timing, delay, {'bfrt.json': 'abc'})
                self.assertNotIn('--apply', argv)
                self.assertNotIn('--enable-pktgen', argv)
                self.assertEqual(argv[argv.index('--t-gap') + 1], str(delay * 1000000))


if __name__ == '__main__':
    unittest.main()
