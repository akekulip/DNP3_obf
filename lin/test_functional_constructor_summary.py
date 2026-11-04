"""Constructor-summary unit fixtures only: no SDE compilation, BFRT or model run."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'scripts/hardware'), str(ROOT / 'lin')]
import functional_model_support as support
import model_profile
import model_summary
import record_closure
import run_model


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def write(path, value):
    Path(path).write_text(json.dumps(value), encoding='utf-8')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ConstructorSummary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.build = self.base / 'candidate'
        self.out = self.build / 'compile_local/out'
        self.out.mkdir(parents=True)
        self.runs = self.base / 'runs'
        self.run = self.runs / 'model_smoke_candidate_01'
        self.run.mkdir(parents=True)
        fixtures = load('_constructor_reset_fixture', ROOT / 'lin/test_model_functional_read.py')
        text, schema = fixtures.reset_fixture()
        (self.build / 'response_only.p4').write_text(text, encoding='utf-8')
        write(self.out / 'bfrt.json', schema)
        self.resets = support.register_resets(text, schema)
        self.inputs = dict(supported_profile={'profile_version': model_profile.FUNCTIONAL_PROFILE_VERSION},
                           port_map=dict(master_port=9, relay_port=64, t_in=180,
                                         held_return=182, n_ack_return=196))
        write(self.build / 'response_only.inputs.json', self.inputs)
        write(self.build / 'supported_profile.json', self.inputs['supported_profile'])
        original = {'p4_devices': [{'agent0': 'unit-only', 'p4_programs': [{'program-name': 'unit_only',
                     'bfrt-config': 'original', 'p4_pipelines': [
                         {'p4_pipeline_name': pipe} for pipe in ('p0', 'p1')]}]}]}
        write(self.out / 'unit.conf', original)
        # Deliberately not a successful compiler manifest: the strict adapter is explicitly stubbed below.
        write(self.build / 'compile_local/manifest.json',
              {'artifact_sha256': {'unit.conf': sha(self.out / 'unit.conf')}})
        write(self.out / 'manifest.json', {'programs': [{'pipes': [
            {'pipe_name': pipe, 'files': {'context': {'path': pipe + '/context.json'}}} for pipe in ('p0', 'p1')]}]})
        private = copy.deepcopy(original)
        private['p4_devices'][0].pop('agent0')
        program = private['p4_devices'][0]['p4_programs'][0]
        program['bfrt-config'] = str(self.out / 'bfrt.json')
        for pipe in program['p4_pipelines']:
            name = pipe['p4_pipeline_name']
            pipe.update(context=str(self.out / name / 'context.json'),
                        config=str(self.out / name / 'tofino.bin'), path=str(self.out))
        write(self.run / 'noagent.conf', private)
        self.config_binding = dict(schema='private-model-config-v1',
            source_sha256=sha(self.build / 'response_only.p4'),
            compile_manifest_sha256=sha(self.build / 'compile_local/manifest.json'),
            selected_out=str(self.out), original_config='unit.conf', original_config_sha256=sha(self.out / 'unit.conf'),
            derived_config='noagent.conf', derived_config_sha256=sha(self.run / 'noagent.conf'))
        write(self.run / 'model_config_binding.json', self.config_binding)
        self.identity = dict(schema='unit-fixture-not-compiler-evidence', build=str(self.build),
            source_sha256=sha(self.build / 'response_only.p4'),
            compile_manifest_sha256=sha(self.build / 'compile_local/manifest.json'),
            inputs_sha256=sha(self.build / 'response_only.inputs.json'),
            supported_profile_sha256=sha(self.build / 'supported_profile.json'),
            bfrt_sha256=sha(self.out / 'bfrt.json'), required_model_ports=[9, 64, 180, 182, 196],
            resets=self.resets, original_helper_sha256={'unit-fixture': 'explicitly stubbed'})
        self.ports = run_model.model_ports(self.inputs, 'smoke')
        interfaces = sorted({'lo'} | {'veth%d' % (2 * int(p) + delta)
                                      for p in self.ports.split() for delta in (0, 1)})
        runtime = dict(netns='net:[22]', parent_netns='net:[11]', interfaces=interfaces,
                       interface_inventory_source='socket.if_nameindex in the current network namespace',
                       model_grpc='127.0.0.1:50052', program='unit_only', binding=self.config_binding,
                       binding_sha256=sha(self.run / 'model_config_binding.json'),
                       model_config_helper_sha256=sha(ROOT / 'scripts/model/model_config.py'))
        target, recorder = run_model.DRIVERS['smoke'], ROOT / 'scripts/model/record_closure.py'
        closure = dict(target=str(target), target_sha256=sha(target), recorder_sha256=sha(recorder),
                       process_argv=['python3', str(recorder)], repo=str(ROOT),
                       output=str(self.run / 'dependency_closure.json'))
        self.record = dict(schema='functional-constructor-initialization-v1', complete=True, hardware=False,
            process_id=37, output=str(self.run), position='first-Model-before-port-enable-or-packets',
            binding=dict(identity=copy.deepcopy(self.identity), runtime=runtime, closure=closure,
                         program='unit_only', grpc='127.0.0.1:50052',
                         model_driver_sha256=sha(ROOT / 'scripts/model/model_driver.py')),
            initialization=[], operations=[])
        for row in self.resets:
            for index in range(row['size']):
                key = dict(table=row['table'], index=index, pipe=row['pipe'])
                values = {name: [value] for name, value in row['fields'].items()}
                self.record['initialization'].append(dict(key, written=row['fields'], readback=values))
                self.record['operations'] += [dict(key, operation='write', written=row['fields'], returned=True),
                                               dict(key, operation='read', readback=values)]
        prefix = (b':11-02 00:00:00.000001:    Setting logging fn\n'
                  b':11-02 00:00:00.000002:    Registering handler for tx\n')
        self.log = self.run / 'model_20261102_000000.log'
        self.log.write_bytes(prefix + b':11-02 00:00:00.000003:    :-:-:<0,0,0>:========== Ingress Pkt from port 9 ==========\n')
        self.record['constructor_log_prefix'] = dict(name=self.log.name, size_bytes=len(prefix),
            sha256=hashlib.sha256(prefix).hexdigest(), ingress_records=0,
            parser='model_log_view.rac.ingress_records', startup_format='sde-timestamped-logging-start-v1')
        files = {str(path.relative_to(ROOT)): sha(path) for path in
                 [*list((ROOT / 'scripts/model').glob('*.py')), *list((ROOT / 'scripts/hardware').glob('*.py')),
                  ROOT / 'lin/functional_model_support.py', ROOT / 'lin/package_functional.py',
                  ROOT / 'scripts/profile.py', ROOT / 'scripts/build.py']}
        write(self.run / 'dependency_closure.json', dict(closure_version=record_closure.CLOSURE_VERSION,
              target=str(target.relative_to(ROOT)), target_sha256=sha(target), repo=str(ROOT), files=files))
        self.launch = dict(command=['bash', str(ROOT / 'scripts/model/launch_model.sh'), '-p', str(self.out),
            '-o', str(self.run), '-P', self.ports, '-d', str(recorder)],
            PORT_MAP=str(self.build / 'response_only.inputs.json'), source_sha256=self.identity['source_sha256'],
            supported_profile_sha256=self.identity['inputs_sha256'],
            compile_manifest_sha256=self.identity['compile_manifest_sha256'], hardware=False,
            driver_sha256=sha(target), closure_target=str(target), functional_parent_netns='net:[11]',
            dependency_closure_sha256=sha(self.run / 'dependency_closure.json'))
        self.r = dict(driver='smoke', run=self.run.name, driver_sha256=sha(target))
        self.save()
        for patcher in (mock.patch.object(model_summary, 'model_root', return_value=self.runs),
                        mock.patch.object(model_profile, 'functional_build_evidence', return_value=self.identity)):
            patcher.start(); self.addCleanup(patcher.stop)

    def save(self, repin=True):
        self.record['binding_sha256'] = hashlib.sha256(canonical(self.record['binding'])).hexdigest()
        write(self.run / 'functional_constructor_initialization.json', self.record)
        if repin:
            self.launch['functional_constructor_initialization_sha256'] = sha(self.run / 'functional_constructor_initialization.json')
        write(self.run / 'launch_command.json', self.launch)

    def problems(self):
        return model_summary._functional_constructor_problems(self.build, self.r)

    def test_complete_ordered_source_derived_constructors_allow_later_ingress(self):
        self.assertEqual(self.problems(), [])

    def test_missing_incomplete_unpinned_or_tampered_record_fails(self):
        path = self.run / 'functional_constructor_initialization.json'
        original = path.read_bytes()
        path.unlink()
        self.assertTrue(self.problems())
        path.write_bytes(original)
        for change in ('incomplete', 'pin', 'tamper'):
            with self.subTest(change=change):
                if change == 'incomplete':
                    self.record['complete'] = False
                elif change == 'pin':
                    self.launch['functional_constructor_initialization_sha256'] = None
                else:
                    self.record['process_id'] = 38
                self.save(repin=change == 'incomplete')
                self.assertTrue(self.problems())
                self.record['complete'] = True
                self.record['process_id'] = 37
                self.save()

    def test_declared_completion_cannot_hide_missing_extra_reordered_or_boolean_rows(self):
        original = copy.deepcopy(self.record)
        mutations = [lambda r: r['initialization'].pop(), lambda r: r['initialization'].append(r['initialization'][0]),
                     lambda r: r['operations'].reverse(), lambda r: r['operations'].pop(),
                     lambda r: r['operations'][0].update(returned=1),
                     lambda r: r['operations'][0].update(index=False),
                     lambda r: r['initialization'][0]['readback'].update({next(iter(r['initialization'][0]['readback'])): [False]}),
                     lambda r: r['binding']['identity']['resets'].pop()]
        for mutation in mutations:
            self.record = copy.deepcopy(original)
            mutation(self.record); self.save()
            self.assertTrue(self.problems())

    def test_stale_identity_namespace_config_and_closure_are_rejected_even_if_repinned(self):
        original = copy.deepcopy(self.record)
        mutations = [lambda r: r['binding']['identity'].update(source_sha256='0' * 64),
                     lambda r: r['binding']['runtime'].update(netns='net:[11]'),
                     lambda r: r['binding']['runtime'].update(parent_netns='net:[99]'),
                     lambda r: r['binding']['runtime']['interfaces'].pop(),
                     lambda r: r['binding']['runtime']['binding'].update(derived_config_sha256='0' * 64),
                     lambda r: r['binding']['closure'].update(target=str(run_model.DRIVERS['dup'])),
                     lambda r: r['binding']['closure']['process_argv'].append('--unrecorded'),
                     lambda r: r['binding'].update(model_driver_sha256='0' * 64)]
        for mutation in mutations:
            self.record = copy.deepcopy(original)
            mutation(self.record); self.save()
            self.assertTrue(self.problems())
        self.record = copy.deepcopy(original); self.save()
        config = json.loads((self.run / 'noagent.conf').read_text())
        config['p4_devices'][0]['agent0'] = 'not-private'
        write(self.run / 'noagent.conf', config)
        self.assertTrue(self.problems())

    def test_ingress_or_packet_start_before_completion_cannot_hide_behind_zero_count(self):
        original = self.log.read_bytes()
        for marker in (b':11-02 00:00:00.000003:    :-:-:<0,0,0>:========== Ingress Pkt from port 9 ==========\n',
                       b':11-02 00:00:00.000003:    :-:-:<0,-,0>:Begin packet processing\n'):
            prefix = original[:self.record['constructor_log_prefix']['size_bytes']] + marker
            self.log.write_bytes(prefix)
            self.record['constructor_log_prefix'].update(size_bytes=len(prefix), sha256=hashlib.sha256(prefix).hexdigest())
            self.save()
            self.assertTrue(self.problems())

    def test_missing_wrong_or_changed_log_prefix_and_closure_pins_fail(self):
        original = copy.deepcopy(self.record)
        for mutation in (lambda r: r.pop('constructor_log_prefix'),
                         lambda r: r['constructor_log_prefix'].update(size_bytes=True),
                         lambda r: r['constructor_log_prefix'].update(sha256='0' * 64),
                         lambda r: r['constructor_log_prefix'].update(name='../model_other.log')):
            self.record = copy.deepcopy(original); mutation(self.record); self.save()
            self.assertTrue(self.problems())
        self.record = original; self.save()
        closure = json.loads((self.run / 'dependency_closure.json').read_text())
        closure['target'] = 'scripts/model/model_dup.py'
        write(self.run / 'dependency_closure.json', closure)
        self.launch['dependency_closure_sha256'] = sha(self.run / 'dependency_closure.json')
        self.save()
        self.assertTrue(self.problems())

    def test_all_attempts_retain_constructor_problems_but_only_latest_can_block(self):
        old = dict(self.r, run='model_smoke_candidate_00', attempt=1)
        latest = dict(self.r, attempt=2, supported_profile_sha256=self.identity['inputs_sha256'])
        profile = dict(self.inputs['supported_profile'], reset_restart_required=True)
        base = dict(blocked_reasons=[], required_drivers=['smoke'], runs=[old, latest],
                    latest_by_driver={'smoke': latest['run']}, source_sha256=self.identity['source_sha256'])
        with mock.patch('retained_logs.restore_selected', return_value=[]), \
                mock.patch.object(model_summary, 'summarize_v2', return_value=base), \
                mock.patch.object(model_profile, 'resolve', return_value=profile), \
                mock.patch.object(model_profile, 'functional_register_inventory', return_value={}), \
                mock.patch.object(model_summary, '_closure_problems', return_value=[]), \
                mock.patch.object(model_summary, 'stimulus_coverage', return_value={}), \
                mock.patch.object(model_summary, '_functional_constructor_problems',
                                  side_effect=[['constructor incomplete'], []]) as check:
            result = model_summary.summarize_v3(self.build)
        self.assertEqual(check.call_args_list, [mock.call(self.build, old), mock.call(self.build, latest)])
        self.assertEqual(result['runs'][0]['constructor_initialization_problems'], ['constructor incomplete'])
        self.assertEqual(result['qualification'], 'model_gate_passed')
        with mock.patch('retained_logs.restore_selected', return_value=[]), \
                mock.patch.object(model_summary, 'summarize_v2', return_value=base), \
                mock.patch.object(model_profile, 'resolve', return_value=profile), \
                mock.patch.object(model_profile, 'functional_register_inventory', return_value={}), \
                mock.patch.object(model_summary, '_closure_problems', return_value=[]), \
                mock.patch.object(model_summary, 'stimulus_coverage', return_value={}), \
                mock.patch.object(model_summary, '_functional_constructor_problems', side_effect=[[], ['no record']]):
            result = model_summary.summarize_v3(self.build)
        self.assertEqual(result['qualification'], 'blocked')
        self.assertTrue(any('latest attempt' in reason and 'no record' in reason for reason in result['blocked_reasons']))

    def test_legacy_summary_does_not_require_a_functional_constructor_record(self):
        latest = dict(self.r, attempt=1, supported_profile_sha256=self.identity['inputs_sha256'])
        base = dict(blocked_reasons=[], required_drivers=['smoke'], runs=[latest],
                    latest_by_driver={'smoke': latest['run']}, source_sha256=self.identity['source_sha256'])
        with mock.patch('retained_logs.restore_selected', return_value=[]), \
                mock.patch.object(model_summary, 'summarize_v2', return_value=base), \
                mock.patch.object(model_profile, 'resolve', return_value={'reset_restart_required': True, 't_child_count': 1}), \
                mock.patch.object(model_summary, '_closure_problems', return_value=[]), \
                mock.patch.object(model_summary, 'stimulus_coverage', return_value={}), \
                mock.patch.object(model_summary, '_functional_constructor_problems') as check:
            result = model_summary.summarize_v3(self.build)
        check.assert_not_called()
        self.assertNotIn('constructor_initialization_problems', latest)
        self.assertEqual(result['qualification'], 'model_gate_passed')


class LauncherEnvironment(unittest.TestCase):
    def test_raw_constructor_record_pin_covers_incomplete_and_complete_evidence(self):
        profile = {'profile_version': model_profile.FUNCTIONAL_PROFILE_VERSION}
        with tempfile.TemporaryDirectory() as temp:
            out, env = Path(temp), {'LIN_PARENT_NETNS': 'net:[101]'}
            result = run_model.functional_constructor_launch(out, profile, env)
            self.assertIsNone(result['functional_constructor_initialization_sha256'])
            path = out / 'functional_constructor_initialization.json'
            for complete in (False, True):
                write(path, {'complete': complete})
                result = run_model.functional_constructor_launch(out, profile, env)
                self.assertEqual(result, dict(functional_parent_netns='net:[101]',
                    functional_constructor_initialization_sha256=sha(path)))
            self.assertEqual(run_model.functional_constructor_launch(out, {'t_child_count': 1}, {}), {})

    def test_functional_parent_namespace_is_captured_and_overrides_inherited_value(self):
        profile = {'profile_version': model_profile.FUNCTIONAL_PROFILE_VERSION}
        with mock.patch.dict(os.environ, {'LIN_PARENT_NETNS': 'net:[stale]'}), \
                mock.patch.object(run_model.os, 'readlink', return_value='net:[101]') as readlink:
            env = run_model.gate_environment(Path('inputs'), {'milestone': 'current'}, Path('driver'),
                                             Path('out'), Path('/sdk'), profile=profile)
        self.assertEqual(env['LIN_PARENT_NETNS'], 'net:[101]')
        readlink.assert_called_once_with('/proc/self/ns/net')

    def test_legacy_environment_does_not_read_or_override_parent_namespace(self):
        with mock.patch.dict(os.environ, {'LIN_PARENT_NETNS': 'legacy-inherited'}), \
                mock.patch.object(run_model.os, 'readlink') as readlink:
            env = run_model.gate_environment(Path('inputs'), {'milestone': 'current'}, Path('driver'),
                                             Path('out'), Path('/sdk'), profile={'t_child_count': 1})
        self.assertEqual(env['LIN_PARENT_NETNS'], 'legacy-inherited')
        readlink.assert_not_called()


if __name__ == '__main__':
    unittest.main()
