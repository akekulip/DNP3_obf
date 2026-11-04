"""Offline compatibility tests; no compiler, BFRT import or model launch."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'scripts/hardware')]
import model_profile
import model_response_ready as ready
import model_summary
import sealed_profile
import telemetry_from_log as telemetry


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_json(path, value):
    Path(path).write_text(json.dumps(value), encoding='utf-8')


def ready_method(name):
    tree = ast.parse((ROOT / 'scripts/model/model_response_ready.py').read_text(encoding='utf-8'))
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    gate = next(node for node in main.body if isinstance(node, ast.ClassDef) and node.name == 'ReadyGate')
    method = next(node for node in gate.body if isinstance(node, ast.FunctionDef) and node.name == name)
    namespace = dict(ready.__dict__, no_j=True, contract=model_profile.RESPONSE_READY_NO_J)
    exec(compile(ast.Module(body=[method], type_ignores=[]), '<actual ReadyGate method>', 'exec'), namespace)
    return namespace[name], namespace


def inventory():
    return {'N': ('owner', 'epoch', 'client', 'server', 'split_descriptor'),
            'E': ('epoch', 'mode', 'front', 'acct', 'img_end', 'img_start', 'img_wend', 'split_owner'),
            'T': ('cur_epoch_reg', 'gen_alloc_reg', 'ack_done_reg', 'resp_done_reg',
                  'child_seen0_reg', 'child_seen1_reg', 'request_tag_reg',
                  'ack_commit_at_reg', 'ack_commit_gen_reg')}


def child_matrix(registers):
    state = {role: {name: {field: [9] for field in (names[name] if isinstance(names, dict) else ('f1',))}
                    for name in names} for role, names in registers.items()}
    state['T']['cur_epoch_reg'] = {field: [7] for field in state['T']['cur_epoch_reg']}
    state['T']['outcomes'] = [0] * 25
    cases = [('response', None, child) for child in (1, 2, 255)]
    cases += [('held', role, child) for role in (14, 15) for child in (1, 2, 255)]
    cases += [('blocker', role, child) for role in (11, 12) for child in (0, 1, 2, 255)]
    rows = []
    for kind, role, child in cases:
        port = 180 if kind == 'response' else 182
        header = (struct.pack('!IIIBBH', 7, 0, 0, 11, child, 0) if kind == 'response'
                  else struct.pack('!BBHI', role, child, 9, 240000 if kind == 'blocker' else 7))
        frame = header + bytes(60)
        actions = ['t_Ingress.stop_blocking'] if kind == 'blocker' and child == 0 else []
        rows.append(dict(kind=kind, role=role, child=child, policy_off=kind == 'blocker',
                         epoch=7, read_generation=9, timing_contract=model_profile.RESPONSE_READY_NO_J,
                         before=copy.deepcopy(state), expected_after=copy.deepcopy(state), after=copy.deepcopy(state),
                         output_frames=0, stimulus_port=port, stimulus_frame_hex=frame.hex(),
                         model_ingress=[dict(pipe=1, port=port, frame=(frame + bytes(4)).hex(),
                                             t_units=1000, ordinal=0, actions=actions)]))
    return {'meta': {'timing_contract': model_profile.RESPONSE_READY_NO_J, 'single_child_probes': rows}}


def field_inventory():
    result = {role: {name: ('f1',) for name in names} for role, names in inventory().items()}
    result['N']['split_descriptor'] = ('native_start', 'wire_start')
    result['E']['acct'] = ('lo', 'hi')
    result['E']['split_owner'] = ('original', 'prepared')
    return result


def obsolete_row(registers):
    state = child_matrix(registers)['meta']['single_child_probes'][0]['before']
    header = struct.pack('!BBHI', 16, 0, 9, 7)
    frame = header + bytes(60)
    return dict(name='role16_port182', before=state, after=copy.deepcopy(state), output_frames=0,
                stimulus_port=182, stimulus_frame_hex=frame.hex(),
                model_ingress=[dict(pipe=1, port=182, frame=(frame + bytes(4)).hex(), actions=[])])


class FunctionalProfileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.build = Path(self.temporary.name) / 'build'
        self.package = load('_functional_legacy_original_package', ROOT / 'scripts/profile.py')
        self.inputs = self.package.package(self.build)

    def profile(self, version, count):
        self.inputs['supported_profile'].update(profile_version=version, t_child_count=count)
        write_json(self.build / 'response_only.inputs.json', self.inputs)
        write_json(self.build / 'supported_profile.json', self.inputs['supported_profile'])

    def test_original_one_child_resolver_still_accepts_real_original_package(self):
        result = model_profile.resolve(self.inputs, self.build / 'response_only.p4')
        self.assertEqual(result['t_child_count'], 1)
        self.assertEqual(result['milestone'], 'm10')
        self.assertEqual(self.package.verify_package(self.build),
                         dict(source_matches=True, roles_match=True, profiles_match=True, package_closure_matches=True))

    def test_unknown_two_child_profile_is_rejected(self):
        self.profile('unreviewed-two-child', 2)
        with self.assertRaises(ValueError):
            model_profile.resolve(self.inputs, self.build / 'response_only.p4')

    def test_known_label_on_original_package_does_not_fabricate_functional_manifest_or_compile(self):
        self.profile('lin-two-child-read-377-to-409-v1', 2)
        with self.assertRaises((ValueError, OSError, KeyError)):
            model_profile.resolve(self.inputs, self.build / 'response_only.p4')

    def test_functional_count_cannot_be_bool_or_one(self):
        for count in (True, 1):
            self.profile('lin-two-child-read-377-to-409-v1', count)
            with self.assertRaises(ValueError):
                model_profile.resolve(self.inputs, self.build / 'response_only.p4')

    def test_child_bank_schema_is_explicit_not_generic(self):
        self.assertEqual(sealed_profile.child_registers({'t_child_count': 1}), ('child_seen0_reg',))
        self.assertEqual(sealed_profile.child_registers({'profile_version': 'lin-two-child-read-377-to-409-v1',
                                                        't_child_count': 2}),
                         ('child_seen0_reg', 'child_seen1_reg'))
        for descriptor in ({'t_child_count': 2}, {'profile_version': 'other', 't_child_count': 2},
                           {'profile_version': 'lin-two-child-read-377-to-409-v1', 't_child_count': 3}):
            with self.assertRaises(ValueError):
                sealed_profile.child_registers(descriptor)

    def test_successful_package_check_still_requires_actual_compiler_evidence(self):
        calls = []
        def modules(name, filename):
            if filename == 'package_functional.py':
                return types.SimpleNamespace(verify_package=lambda build: calls.append('package') or {'strict': True})
            def reject(build):
                calls.append('artifacts')
                raise ValueError('successful SDE 9.13.2 compilation required')
            return types.SimpleNamespace(verify_build=reject)
        with mock.patch.object(model_profile, '_functional_module', side_effect=modules):
            with self.assertRaisesRegex(ValueError, 'SDE 9.13.2'):
                model_profile.functional_build_evidence(self.build)
        self.assertEqual(calls, ['package', 'artifacts'])

    def test_failed_strict_package_check_never_reaches_compiler_adapter(self):
        modules = []
        def loader(name, filename):
            modules.append(filename)
            return types.SimpleNamespace(verify_package=lambda build: {'strict': False})
        with mock.patch.object(model_profile, '_functional_module', side_effect=loader):
            with self.assertRaises(ValueError):
                model_profile.functional_build_evidence(self.build)
        self.assertEqual(modules, ['package_functional.py'])

    def test_register_inventory_keeps_source_verified_packed_fields_and_sentinels(self):
        fixtures = load('_functional_register_fixtures', ROOT / 'lin/test_model_functional_read.py')
        support = load('_functional_register_support', ROOT / 'lin/functional_model_support.py')
        text, schema = fixtures.reset_fixture()
        rows = support.register_resets(text, schema)
        for row in rows:
            if row['table'].split('.')[-1] in ('child_seen0_reg', 'child_seen1_reg', 'ack_commit_gen_reg'):
                self.assertEqual(list(row['fields'].values()), [0xffffffff])
        original = copy.deepcopy(rows)
        with mock.patch.object(model_profile, 'functional_build_evidence', return_value={'resets': rows}):
            actual = model_profile.functional_register_inventory(self.build)
        self.assertEqual(actual['E']['acct'], ('r_Egress.acct.hi', 'r_Egress.acct.lo'))
        self.assertEqual(actual['N']['work.work'], ('n_Ingress.work.work.generation', 'n_Ingress.work.work.phase'))
        self.assertEqual(rows, original)
        for mutation in (rows + [rows[0]], rows + [dict(table='p1.unknown.register', fields={'f1': 0})]):
            with mock.patch.object(model_profile, 'functional_build_evidence', return_value={'resets': mutation}):
                with self.assertRaises(ValueError):
                    model_profile.functional_register_inventory(self.build)

    def test_actual_layout_entry_requires_strict_functional_evidence_before_new_bounds(self):
        contexts = {'p0': {'tables': [dict(name='n_Ingress.owner', table_type='stateful', direction='ingress',
                                         stage_tables=[dict(stage_number=10)]),
                                    dict(name='e', direction='egress', stage_tables=[dict(stage_number=10)])]},
                    'p1': {'tables': [dict(name='t_Ingress.child_seen0_reg', table_type='stateful', direction='ingress',
                                         stage_tables=[dict(stage_number=10)]),
                                    dict(name='x', direction='egress', stage_tables=[dict(stage_number=11)])]}}
        for pipe, context in contexts.items():
            path = self.build / 'compile_local/out' / pipe / 'context.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            write_json(path, context)
        legacy = model_profile.compiled_t_state_of_build(self.build, model_profile.RESPONSE_READY_NO_J)
        self.assertEqual(len([p for p in legacy['problems'] if 'exceeds approved limit' in p]), 4)
        self.profile(model_profile.FUNCTIONAL_PROFILE_VERSION, 2)
        # Only dispatch is stubbed here; these unit contexts are not compiler evidence.
        with mock.patch.object(model_profile, 'functional_build_evidence', return_value={}) as verified:
            actual = model_profile.compiled_t_state_of_build(self.build, model_profile.RESPONSE_READY_NO_J)
            self.assertEqual(actual['problems'], [])
            verified.assert_called_once_with(self.build)
        with mock.patch.object(model_profile, 'functional_build_evidence', side_effect=ValueError('missing real artifacts')):
            failed = model_profile.compiled_t_state_of_build(self.build, model_profile.RESPONSE_READY_NO_J)
        self.assertTrue(any('missing real artifacts' in p for p in failed['problems']))
        contexts['p1']['tables'][1]['stage_tables'][0]['stage_number'] = 12
        write_json(self.build / 'compile_local/out/p1/context.json', contexts['p1'])
        with mock.patch.object(model_profile, 'functional_build_evidence', return_value={}):
            overflow = model_profile.compiled_t_state_of_build(self.build, model_profile.RESPONSE_READY_NO_J)
        self.assertTrue(any('exceeds approved limit 11' in p for p in overflow['problems']))

    def test_new_physical_policy_keeps_overflow_and_duplicate_bank_rejection(self):
        support = load('_functional_legacy_physical_support', ROOT / 'lin/functional_model_support.py')
        def context(pipe):
            return {'tables': [dict(name=('n_Ingress.r' if pipe == 'p0' else 't_Ingress.r'),
                                    table_type='stateful', direction='ingress', stage_tables=[dict(stage_number=11)]),
                               dict(name='e', direction='egress', stage_tables=[dict(stage_number=11)])]}
        contexts = {pipe: context(pipe) for pipe in ('p0', 'p1')}
        self.assertEqual(support.physical_layout(contexts)['occupied_stages']['p1/ingress'], [11])
        contexts['p1']['tables'][0]['stage_tables'][0]['stage_number'] = 12
        with self.assertRaises(ValueError):
            support.physical_layout(contexts)
        contexts['p1'] = context('p1')
        contexts['p1']['tables'][0]['stage_tables'].append(dict(stage_number=10))
        with self.assertRaises(ValueError):
            support.physical_layout(contexts)


class NegativeCoverageTests(unittest.TestCase):
    def test_after_only_bool_or_float_cannot_compare_equal_to_integer_snapshot(self):
        registers = field_inventory()
        for original, impostor in ((1, True), (0, False), (1, 1.0)):
            probes = child_matrix(registers)
            row = probes['meta']['single_child_probes'][0]
            for label in ('before', 'expected_after'):
                row[label]['N']['owner']['f1'] = [original]
            row['after']['N']['owner']['f1'] = [impostor]
            self.assertEqual(row['before'], row['after'])  # Python equality alone cannot qualify a readback.
            self.assertTrue(model_summary._single_child_problems(probes, registers))

    def test_unverified_non_list_fields_fail_in_both_snapshot_validators(self):
        registers = field_inventory()
        for extra in (9, None, 'metadata', {'f1': 9}, False):
            probes = child_matrix(registers)
            row = probes['meta']['single_child_probes'][0]
            for label in ('before', 'after', 'expected_after'):
                row[label]['N']['owner']['unverified_field'] = extra
            self.assertTrue(model_summary._single_child_problems(probes, registers))
            obsolete = obsolete_row(registers)
            for label in ('before', 'after'):
                obsolete[label]['N']['owner']['unverified_field'] = extra
            self.assertTrue(ready.removed_operate_token_problems(obsolete, registers))
        # No retained actual register readback supports a metadata exception.
        for name, value in (('action_name', None), ('is_default_entry', False)):
            state = child_matrix(registers)['meta']['single_child_probes'][0]['before']
            state['N']['owner'][name] = value
            self.assertTrue(ready.functional_readback_problems(state, registers))

    def test_actual_capacity_assertion_declares_two_only_for_verified_functional_inventory(self):
        method, namespace = ready_method('invalid_child_ids')
        class StopAfterDeclaration(Exception):
            pass
        for registers, count in ((None, 1), (field_inventory(), 2)):
            observed = []
            def stop(tag):
                raise StopAfterDeclaration()
            gate = types.SimpleNamespace(functional_inventory=registers,
                                         add=lambda *args: observed.append(args), new_connection=stop,
                                         set_timing=lambda *args: None)
            namespace['profile'] = {'t_child_count': count}
            with self.assertRaises(StopAfterDeclaration):
                method(gate)
            self.assertEqual(observed, [('single_child_source_profile_declared', count, count)])

    def test_packed_bank_readbacks_are_exact_in_both_negative_checkers(self):
        registers = field_inventory()
        probes = child_matrix(registers)
        self.assertEqual(model_summary._single_child_problems(probes, registers), [])
        row = obsolete_row(registers)
        self.assertEqual(ready.removed_operate_token_problems(row, registers), [])
        for invalid in ({'native_start': [9]}, {'native_start': [9], 'wire_start': [True]},
                        {'native_start': [9], 'wire_start': [9], 'unverified_field': [9]}):
            changed = copy.deepcopy(probes)
            for label in ('before', 'after', 'expected_after'):
                changed['meta']['single_child_probes'][0][label]['N']['split_descriptor'] = invalid
            self.assertTrue(model_summary._single_child_problems(changed, registers))
            changed_row = copy.deepcopy(row)
            for label in ('before', 'after'):
                changed_row[label]['N']['split_descriptor'] = invalid
            self.assertTrue(ready.removed_operate_token_problems(changed_row, registers))

    def test_full_legacy_invalid_id_matrix_retained_with_new_banks(self):
        registers = field_inventory()
        results = child_matrix(registers)
        self.assertEqual(len(results['meta']['single_child_probes']), 17)
        self.assertEqual(model_summary._single_child_problems(results, registers), [])
        for missing in ('child_seen1_reg', 'request_tag_reg'):
            damaged = copy.deepcopy(results)
            damaged['meta']['single_child_probes'][0]['before']['T'].pop(missing)
            self.assertTrue(model_summary._single_child_problems(damaged, registers))
        damaged = copy.deepcopy(results)
        damaged['meta']['single_child_probes'][0]['after']['E']['split_owner'] = {'f1': [10]}
        self.assertTrue(model_summary._single_child_problems(damaged, registers))

    def test_actual_negative_state_reads_all_candidate_banks(self):
        method, _ = ready_method('negative_state')
        reads = []
        class Model:
            def register_read(self, name, index, pipe):
                reads.append((name, index, pipe))
                return {'f1': [0]}
        gate = types.SimpleNamespace(functional_inventory=inventory(), m=Model(),
                                     h=types.SimpleNamespace(scalar=lambda value: 0))
        state = method(gate)
        for role, names in inventory().items():
            self.assertEqual(set(state[role]) - ({'outcomes'} if role == 'T' else set()), set(names))
        self.assertIn(('p1.t_Ingress.request_tag_reg', 0, 1), reads)
        self.assertIn(('p1.t_Ingress.child_seen1_reg', 0, 1), reads)
        self.assertIn(('p0.r_Egress.split_owner', 0, 0), reads)

    def test_original_negative_state_schema_stays_unchanged(self):
        method, _ = ready_method('negative_state')
        gate = types.SimpleNamespace(m=types.SimpleNamespace(register_read=lambda *args, **kwargs: {'f1': [0]}),
                                     h=types.SimpleNamespace(scalar=lambda value: 0))
        state = method(gate)
        self.assertNotIn('child_seen1_reg', state['T'])
        self.assertNotIn('request_tag_reg', state['T'])
        self.assertEqual(model_summary._single_child_problems(child_matrix({role: tuple(name for name in names)
                            for role, names in {'N': ('owner', 'epoch', 'client', 'server'),
                            'E': ('epoch', 'mode', 'front', 'acct', 'img_end', 'img_start', 'img_wend'),
                            'T': tuple(name for name in inventory()['T'] if name not in ('child_seen1_reg', 'request_tag_reg'))}.items()})), [])


class ObservationIntegrityTests(unittest.TestCase):
    def test_candidate_map_pin_does_not_bypass_exact_action_body_review(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            source = build / 'response_only.p4'
            body = ' md.committed = 1; '
            text = ('control n_Ingress() {}\ncontrol n_IgDeparser() {}\n'
                    'control r_Egress() {}\ncontrol r_EgDeparser() {}\n'
                    'control t_Ingress() { action release_response_counted() {' + body + '} }\n'
                    'control t_IngressDeparser() {}\n')
            source.write_text(text, encoding='utf-8')
            mapping = build / 'functional_observations.json'
            declared = dict(source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                            action_body_sha256={'t_Ingress.release_response_counted':
                                                hashlib.sha256(body.encode()).hexdigest()},
                            actions={'t_Ingress.release_response_counted': ['event', 3]}, egress_results={})
            write_json(mapping, declared)
            inputs = {'supported_profile': {'profile_version': model_profile.FUNCTIONAL_PROFILE_VERSION, 't_child_count': 2},
                      'package_files': {'scripts/model/action_observations_functional.json':
                                        hashlib.sha256(mapping.read_bytes()).hexdigest()}}
            write_json(build / 'response_only.inputs.json', inputs)
            with mock.patch.object(telemetry, 'FUNCTIONAL_OBSERVATIONS', mapping), \
                    mock.patch.object(model_profile, 'resolve', return_value=inputs['supported_profile']):
                self.assertEqual(telemetry.verified_observations(source), declared)
                source.write_text(text.replace(body, ' md.committed = 0; '), encoding='utf-8')
                declared['source_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
                write_json(mapping, declared)
                inputs['package_files']['scripts/model/action_observations_functional.json'] = hashlib.sha256(mapping.read_bytes()).hexdigest()
                write_json(build / 'response_only.inputs.json', inputs)
                with self.assertRaisesRegex(ValueError, 'changed P4 action'):
                    telemetry.verified_observations(source)

    def test_original_map_rejects_a_changed_action_even_when_source_sha_is_rebound(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'response_only.p4'
            text = (ROOT / 'p4/response_only.p4').read_text(encoding='utf-8')
            self.assertIn('action release_response_counted() { release_response(); }', text)
            source.write_text(text.replace('action release_response_counted() { release_response(); }',
                                           'action release_response_counted() { }'), encoding='utf-8')
            declared = json.loads(telemetry.OBSERVATIONS.read_text(encoding='utf-8'))
            declared['source_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
            mapping = Path(directory) / 'observations.json'
            write_json(mapping, declared)
            with mock.patch.object(telemetry, 'OBSERVATIONS', mapping):
                with self.assertRaisesRegex(ValueError, 'changed P4 action'):
                    telemetry.verified_observations(source)

    def test_functional_map_requires_exact_package_pin_and_never_replaces_canonical_map(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            source = build / 'response_only.p4'
            source.write_text('fixture only', encoding='utf-8')
            mapping = build / 'functional_observations.json'
            mapping.write_text('{}', encoding='utf-8')
            inputs = {'supported_profile': {'profile_version': 'lin-two-child-read-377-to-409-v1', 't_child_count': 2},
                      'package_files': {'scripts/model/action_observations_functional.json':
                                        hashlib.sha256(mapping.read_bytes()).hexdigest()}}
            write_json(build / 'response_only.inputs.json', inputs)
            with mock.patch.object(telemetry, 'FUNCTIONAL_OBSERVATIONS', mapping), \
                    mock.patch.object(model_profile, 'resolve', return_value=inputs['supported_profile']):
                self.assertEqual(telemetry.observations_path(source), mapping)
                mapping.write_text('{"tampered":true}', encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'observation map'):
                    telemetry.observations_path(source)
                self.assertNotEqual(telemetry.OBSERVATIONS, mapping)


if __name__ == '__main__':
    unittest.main()
