"""Local startup-hook tests: fake SDK/BFRT only, no model or network execution."""
import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'lin')]
import model_profile
import run_model
import functional_model_support as support


def driver_module():
    sdk = types.ModuleType('bfrt_grpc')
    client = types.ModuleType('bfrt_grpc.client')
    sdk.client = client
    spec = importlib.util.spec_from_file_location('_tested_functional_startup_driver',
                                                 ROOT / 'scripts/model/model_driver.py')
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {'bfrt_grpc': sdk, 'bfrt_grpc.client': client}):
        spec.loader.exec_module(module)
    return module


class FakeModel:
    def __init__(self):
        self.operations, self.state = [], {}
        self.wrong = False

    def register_write(self, table, index, fields, pipe):
        self.operations.append(('write', table, index, dict(fields), pipe))
        self.state[table, index, pipe] = {name: [value] for name, value in fields.items()}

    def _register_read(self, table, index, pipe):
        self.operations.append(('raw-read', table, index, pipe))
        return {'unexpected': [0]} if self.wrong else copy.deepcopy(self.state[table, index, pipe])

    def register_read(self, *args, **kwargs):
        raise AssertionError('startup must not use the telemetry observation read adapter')


class Startup(unittest.TestCase):
    def setUp(self):
        self.driver = driver_module()
        commandline = mock.patch.object(self.driver, '_process_commandline',
            return_value=[sys.executable, str(ROOT / 'scripts/model/record_closure.py')])
        commandline.start(); self.addCleanup(commandline.stop)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.build, self.out = self.base / 'build', self.base / 'out'
        self.build.mkdir(); self.out.mkdir()
        self.log = self.out / 'model_20261102_000000.log'
        self.log.write_bytes(b':11-02 00:00:00.000001:    Setting logging fn\n'
                             b':11-02 00:00:00.000002:    Registering handler for tx\n')
        self.inputs = self.build / 'response_only.inputs.json'
        self.inputs.write_text(json.dumps({'supported_profile': {
            'profile_version': model_profile.FUNCTIONAL_PROFILE_VERSION}}))
        self.env = dict(PORT_MAP=str(self.inputs), OUT=str(self.out), PROG='test',
                        MODEL_GRPC='127.0.0.1:50052', DEV_PORTS='9 64',
                        CTL_CLOSURE_REPO=str(ROOT),
                        CTL_CLOSURE_TARGET=str(run_model.DRIVERS['smoke']),
                        CTL_CLOSURE_OUT=str(self.out / 'dependency_closure.json'),
                        POST_DRIVER=str(ROOT / 'scripts/model/record_closure.py'),
                        LIN_PARENT_NETNS='net:[1]')
        self.resets = [
            dict(table='p0.n_Ingress.work.work', size=1, pipe=0,
                 fields={'n_Ingress.work.owner': 0, 'n_Ingress.work.phase': 4}),
            dict(table='p0.r_Egress.epoch', size=2, pipe=0, fields={'r_Egress.epoch.f1': 0}),
            dict(table='p1.t_Ingress.child_seen0_reg', size=1, pipe=1,
                 fields={'t_Ingress.child_seen0_reg.f1': 0xffffffff}),
            dict(table='p1.t_Ingress.child_seen1_reg', size=1, pipe=1,
                 fields={'t_Ingress.child_seen1_reg.f1': 0xffffffff}),
        ]
        self.identity = dict(source_sha256='a' * 64, compile_manifest_sha256='b' * 64,
                             bfrt_sha256='c' * 64, required_model_ports=[9, 64], resets=self.resets)
        self.runtime = dict(netns='net:[2]', parent_netns='net:[1]', binding_sha256='d' * 64)
        self.context = dict(support=support, identity=self.identity, runtime=self.runtime,
                            output=self.out, closure={'target': str(run_model.DRIVERS['smoke'])},
                            program='test', grpc='127.0.0.1:50052',
                            model_driver_sha256=support.sha(self.driver.__file__))

    def test_all17_dispatch_and_strict_checks_precede_client_connection(self):
        checks = []
        checked_support = types.SimpleNamespace(sha=support.sha,
            verify_runtime=lambda *args: checks.append(('runtime', args)) or self.runtime)
        with mock.patch.dict(os.environ, self.env, clear=True), \
                mock.patch.object(model_profile, 'functional_build_evidence',
                                  side_effect=lambda build: checks.append(('build', build)) or self.identity), \
                mock.patch.object(model_profile, '_functional_module', return_value=checked_support):
            for target in run_model.DRIVERS.values():
                with mock.patch.dict(os.environ, CTL_CLOSURE_TARGET=str(target)), mock.patch.object(sys, 'argv', [str(target)]):
                    context = self.driver._functional_legacy_context('test', '127.0.0.1:50052', 0xffff)
                self.assertEqual(context['closure']['target_sha256'], support.sha(target))
            self.assertEqual([name for name, _ in checks], ['build', 'runtime'] * 17)
            self.assertEqual(checks[1][1], (self.build, self.out, 'net:[1]', [9, 64]))

    def test_legacy_one_child_and_focused_callers_do_not_auto_initialize(self):
        for profile, target in (({'t_child_count': 1}, run_model.DRIVERS['smoke']),
                ({'profile_version': model_profile.FUNCTIONAL_PROFILE_VERSION}, ROOT / 'lin/model_functional_read.py'),
                ({'profile_version': model_profile.FUNCTIONAL_PROFILE_VERSION}, ROOT / 'lin/model_kernel_read.py')):
            self.inputs.write_text(json.dumps({'supported_profile': profile}))
            with mock.patch.dict(os.environ, dict(self.env, CTL_CLOSURE_TARGET=str(target)), clear=True), \
                    mock.patch.object(sys, 'argv', [str(target)]), \
                    mock.patch.object(model_profile, 'functional_build_evidence') as build:
                self.assertIsNone(self.driver._functional_legacy_context('test', '127.0.0.1:50052', 0xffff))
            build.assert_not_called()

    def test_forged_closure_endpoint_and_diagnostic_flags_are_rejected_before_bfrt(self):
        variations = ({'CTL_CLOSURE_TARGET': str(run_model.DRIVERS['dup'])},
                      {'CTL_CLOSURE_REPO': str(self.base)}, {'CTL_CLOSURE_OUT': str(self.base / 'wrong.json')},
                      {'POST_DRIVER': str(run_model.DRIVERS['smoke'])}, {'MODEL_EXTRA': '--bad'})
        with mock.patch.object(model_profile, 'functional_build_evidence') as build:
            for override in variations:
                with mock.patch.dict(os.environ, dict(self.env, **override), clear=True), \
                        mock.patch.object(sys, 'argv', [str(run_model.DRIVERS['smoke'])]):
                    with self.assertRaises(ValueError):
                        self.driver._functional_legacy_context('test', '127.0.0.1:50052', 0xffff)
            with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(sys, 'argv', [str(run_model.DRIVERS['smoke'])]):
                for prog, grpc, pipe in (('other', '127.0.0.1:50052', 0xffff),
                                          ('test', '10.0.0.1:50052', 0xffff), ('test', '127.0.0.1:50052', 0)):
                    with self.assertRaises(ValueError):
                        self.driver._functional_legacy_context(prog, grpc, pipe)
        build.assert_not_called()

    def test_actual_recorder_process_command_is_required(self):
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(sys, 'argv', [str(run_model.DRIVERS['smoke'])]), \
                mock.patch.object(self.driver, '_process_commandline', return_value=[sys.executable, str(run_model.DRIVERS['smoke'])]), \
                mock.patch.object(model_profile, 'functional_build_evidence') as build:
            with self.assertRaisesRegex(ValueError, 'recorder closure'):
                self.driver._functional_legacy_context('test', '127.0.0.1:50052', 0xffff)
        build.assert_not_called()

    def test_failed_package_or_runtime_guard_cannot_reach_client_interface(self):
        self.driver.gc.ClientInterface = mock.Mock()
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(sys, 'argv', [str(run_model.DRIVERS['smoke'])]):
            with mock.patch.object(model_profile, 'functional_build_evidence', side_effect=ValueError('compile does not verify')):
                with self.assertRaisesRegex(ValueError, 'compile does not verify'):
                    self.driver.Model()
            checked_support = types.SimpleNamespace(verify_runtime=mock.Mock(side_effect=ValueError('host namespace')))
            with mock.patch.object(model_profile, 'functional_build_evidence', return_value=self.identity), \
                    mock.patch.object(model_profile, '_functional_module', return_value=checked_support):
                with self.assertRaisesRegex(ValueError, 'host namespace'):
                    self.driver.Model()
        self.driver.gc.ClientInterface.assert_not_called()

    def test_exact_constructor_reset_readback_once_without_resetting_scenario_state(self):
        model = FakeModel()
        first = self.driver._initialize_functional_legacy(model, self.context)
        self.assertFalse(first['reused'])
        record = support.read_json(first['path'])
        self.assertTrue(record['complete']); self.assertFalse(record['hardware'])
        self.assertEqual(len(record['initialization']), 5)
        self.assertEqual(len(record['operations']), 10)
        for row in record['initialization']:
            self.assertEqual(row['readback'], {name: [value] for name, value in row['written'].items()})
        self.assertEqual(record['initialization'][0]['written']['n_Ingress.work.phase'], 4)
        self.assertEqual(record['initialization'][-1]['written']['t_Ingress.child_seen1_reg.f1'], 0xffffffff)
        self.assertEqual(record['constructor_log_prefix']['size_bytes'], self.log.stat().st_size)
        self.assertEqual(record['constructor_log_prefix']['sha256'], support.sha(self.log))
        model.state['p0.r_Egress.epoch', 0, 0]['r_Egress.epoch.f1'] = [19]
        before = copy.deepcopy(model.operations)
        second = self.driver._initialize_functional_legacy(model, dict(self.context, identity=copy.deepcopy(self.identity)))
        self.assertTrue(second['reused']); self.assertEqual(second['sha256'], first['sha256'])
        self.assertEqual(model.operations, before)
        self.assertEqual(model.state['p0.r_Egress.epoch', 0, 0]['r_Egress.epoch.f1'], [19])

    def test_stale_tampered_or_changed_binding_never_reinitializes(self):
        model = FakeModel()
        path = self.out / 'functional_constructor_initialization.json'
        path.write_text('{}')
        with self.assertRaises(FileExistsError):
            self.driver._initialize_functional_legacy(model, self.context)
        self.assertEqual(model.operations, [])
        path.unlink()
        self.driver._initialize_functional_legacy(model, self.context)
        before = copy.deepcopy(model.operations)
        for change in ('binding', 'file', 'cache'):
            context = dict(self.context, identity=copy.deepcopy(self.identity))
            if change == 'binding':
                context['identity']['source_sha256'] = 'e' * 64
            elif change == 'file':
                path.write_text(path.read_text() + ' ')
            else:
                self.driver._FUNCTIONAL_INITIALIZED.clear()
            with self.assertRaises((ValueError, FileExistsError)):
                self.driver._initialize_functional_legacy(model, context)
            self.assertEqual(model.operations, before)

    def test_partial_readback_failure_is_retained_and_cannot_be_retried_in_same_out(self):
        model = FakeModel(); model.wrong = True
        with self.assertRaisesRegex(ValueError, 'constructor readback mismatch'):
            self.driver._initialize_functional_legacy(model, self.context)
        record = support.read_json(self.out / 'functional_constructor_initialization.json')
        self.assertFalse(record['complete']); self.assertIn('exception', record)
        self.assertEqual([row['operation'] for row in record['operations']], ['write', 'read'])
        self.assertEqual(record['operations'][-1]['readback'], {'unexpected': [0]})
        before = list(model.operations); model.wrong = False
        with self.assertRaises(FileExistsError):
            self.driver._initialize_functional_legacy(model, self.context)
        self.assertEqual(model.operations, before)

    def test_constructor_readbacks_require_exact_integer_singletons(self):
        row = dict(table='p0.register', size=1, pipe=0, fields={'register.f1': 0})
        malformed = [('boolean', {'register.f1': [False]}),
                     ('float', {'register.f1': [0.0]}),
                     ('wrong-integer', {'register.f1': [1]}),
                     ('empty-list', {'register.f1': []}),
                     ('extra-list-cell', {'register.f1': [0, 0]}),
                     ('tuple', {'register.f1': (0,)}),
                     ('scalar', {'register.f1': 0}),
                     ('nested-list', {'register.f1': [[0]]}),
                     ('string-cell', {'register.f1': ['0']}),
                     ('none-cell', {'register.f1': [None]}),
                     ('missing-field', {}),
                     ('wrong-field', {'other.f1': [0]}),
                     ('extra-field', {'register.f1': [0], 'other.f1': [0]})]
        for name, readback in malformed:
            with self.subTest(name=name):
                model = types.SimpleNamespace(register_write=mock.Mock(),
                                              register_read=mock.Mock(return_value=readback))
                with self.assertRaisesRegex(ValueError, 'constructor readback mismatch'):
                    support.initialize_registers(model, [row])
                model.register_write.assert_called_once_with('p0.register', 0, row['fields'], pipe=0)
        for expected in (0, 1, 4, 0xffffffff):
            row['fields']['register.f1'] = expected
            model = types.SimpleNamespace(register_write=mock.Mock(),
                register_read=mock.Mock(return_value={'register.f1': [expected]}))
            self.assertEqual(support.initialize_registers(model, [row])[0]['readback'],
                             {'register.f1': [expected]})

    def test_boolean_or_float_readback_stops_before_port_enable(self):
        interface = types.SimpleNamespace(bind_pipeline_config=lambda prog: None,
                                          bfrt_info_get=lambda prog: object())
        self.driver.gc.ClientInterface = lambda *args, **kwargs: interface
        self.driver.gc.Target = lambda **kwargs: object()
        for index, cell in enumerate((False, 0.0)):
            with self.subTest(cell_type=type(cell).__name__):
                output = self.out / ('malformed_%d' % index)
                output.mkdir(); (output / self.log.name).write_bytes(self.log.read_bytes())
                context = dict(self.context, output=output,
                               identity=dict(self.identity, resets=[self.resets[0]]))
                readback = {name: [value] for name, value in self.resets[0]['fields'].items()}
                readback['n_Ingress.work.owner'] = [cell]
                with mock.patch.object(self.driver, '_functional_legacy_context', return_value=context), \
                        mock.patch.object(self.driver.Model, 'register_write'), \
                        mock.patch.object(self.driver.Model, '_register_read', return_value=readback), \
                        mock.patch.object(self.driver.Model, 'enable_ports') as enable, \
                        mock.patch.object(self.driver.time, 'sleep'):
                    with self.assertRaisesRegex(ValueError, 'constructor readback mismatch'):
                        self.driver.Model(prog='test', ports=[9])
                    enable.assert_not_called()
                record = support.read_json(output / 'functional_constructor_initialization.json')
                self.assertFalse(record['complete'])
                self.assertEqual([op['operation'] for op in record['operations']], ['write', 'read'])
                self.assertIs(type(record['operations'][-1]['readback']['n_Ingress.work.owner'][0]), type(cell))

    def test_model_orders_guards_connection_initialization_then_port_enable(self):
        events = []
        interface = types.SimpleNamespace(bind_pipeline_config=lambda prog: events.append('bind'),
                                           bfrt_info_get=lambda prog: events.append('info'))
        self.driver.gc.ClientInterface = lambda *a, **k: events.append('connect') or interface
        self.driver.gc.Target = lambda **kwargs: object()
        with mock.patch.object(self.driver, '_functional_legacy_context', side_effect=lambda *a: events.append('guard') or {}), \
                mock.patch.object(self.driver, '_initialize_functional_legacy', side_effect=lambda *a: events.append('initialize') or {}), \
                mock.patch.object(self.driver.Model, 'enable_ports', side_effect=lambda *a: events.append('enable')), \
                mock.patch.object(self.driver.time, 'sleep'):
            self.driver.Model(prog='test', ports=[9])
        self.assertEqual(events, ['guard', 'connect', 'bind', 'info', 'initialize', 'enable'])

    def test_model_log_prefix_requires_recognized_unique_log_and_no_ingress(self):
        original = self.log.read_bytes()
        extra = self.out / 'model_other.log'; extra.write_bytes(original)
        with self.assertRaisesRegex(ValueError, 'one actual model log'):
            self.driver._constructor_log_prefix(self.out)
        extra.unlink(); self.log.unlink()
        with self.assertRaisesRegex(ValueError, 'one actual model log'):
            self.driver._constructor_log_prefix(self.out)
        for content in (b'garbage\n', original[:-1], b'', original + b'unknown format\n'):
            self.log.write_bytes(content)
            with self.assertRaises(ValueError):
                self.driver._constructor_log_prefix(self.out)
        for content in (b':11-02 00:00:00.000003:    :0x1:-:<0,0,0>:========== Ingress Pkt from port 9 (64 bytes)  ==========\n',
                        b':11-02 00:00:00.000003:    :-:-:<0,-,0>:Begin packet processing\n'):
            self.log.write_bytes(original + content)
            with self.assertRaisesRegex(ValueError, 'preceded constructor completion'):
                self.driver._constructor_log_prefix(self.out)

    def test_new_code_is_python38_compatible(self):
        for path in (Path(self.driver.__file__), Path(__file__)):
            ast.parse(path.read_text(), feature_version=(3, 8))


if __name__ == '__main__':
    unittest.main()
