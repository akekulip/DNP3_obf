"""Local packaging guards; synthetic P4 is never compiled or model-qualified."""
import ast
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        fixed = ['lin/package_functional.py', 'scripts/profile.py', 'scripts/build.py',
                 'p4/profile_template.json', 'lin/functional_model_support.py',
                 'lin/model_functional_read.py', 'lin/padding_planner.py',
                 'lin/split_fixture.py', 'scripts/model/dnp3_std.py',
                 'scripts/hardware/t_config.py']
        fixed += [str(path.relative_to(ROOT)) for directory in
                  ('lin/fixtures', 'tests/fixtures/vectors')
                  for path in (ROOT / directory).glob('*.json')]
        for name in fixed:
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, destination)
        spec = importlib.util.spec_from_file_location(
            '_test_functional_package', str(self.root / 'lin/package_functional.py'))
        self.package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.package)
        # This fixture tests identity and packaging only; it is not a P4 program.
        self.source = self.root / 'p4/response_only_lin_functional.p4'
        self.source.write_text(
            '#include <core.p4>\n#include <tna.p4>\n'
            + self.package.MARKERS['N'] + '\n// N unit fixture\n'
            + self.package.MARKERS['E'] + '\n// E unit fixture\n'
            + self.package.MARKERS['T'] + '\n// T unit fixture\n'
            + self.package.MARKERS['x'] + ' unit fixture */\n// x unit fixture\n'
            'Pipeline(n_IgParser()) p0;\nPipeline(t_IngressParser()) p1;\nSwitch(p0,p1) main;\n',
            encoding='utf-8')
        self.components = self.root / 'lin/functional_components.json'
        self.manifest = dict(
            schema=self.package.COMPONENT_SCHEMA, profile_id=self.package.PROFILE_ID,
            source_path='p4/response_only_lin_functional.p4',
            source_sha256=self.package.sha(self.source),
            component_sha256=self.package.section_hashes(self.source.read_text(encoding='utf-8')),
            component_files={})
        for role in ('N', 'E', 'T', 'x'):
            path = self.root / ('p4/component_%s.p4' % role)
            shutil.copyfile(self.source, path)
            self.manifest['component_files'][role] = dict(
                path=path.relative_to(self.root).as_posix(), sha256=self.package.sha(path))
        write_json(self.components, self.manifest)
        self.output = self.root / 'build/fresh'

    def create(self):
        return self.package.package(self.output, self.source, self.components)

    def test_explicit_profile_and_complete_original_plus_new_closure(self):
        inputs = self.create()
        profile = inputs['supported_profile']
        self.assertEqual(profile['t_child_count'], 2)
        self.assertEqual(profile['encoding']['read_images'], {'91': 141, '134': 158, '377': 409})
        self.assertEqual(profile['encoding']['native_input_octets']['READ'], [91, 134, 377])
        self.assertEqual(profile['encoding']['read_output_octets'], [141, 158, 409])
        self.assertEqual(profile['encoding']['split_read']['native_piece_lengths'], [292, 85])
        self.assertEqual(profile['encoding']['split_read']['prepared_piece_lengths'], [316, 93])
        self.assertEqual(profile['encoding']['split_read']['prepared_frame_lengths'], [24, 292, 93])
        self.assertEqual(profile['construction_order']['SELECT_OPERATE'], 'legacy-reframing-after-T')
        self.assertFalse(profile['qualification']['hardware_qualified'])
        self.assertFalse(inputs['runnable'])
        self.assertEqual(profile['candidate']['artifact_sha256'], {})
        required = {'scripts/profile.py', 'scripts/build.py', 'p4/profile_template.json',
                    'p4/response_only.p4', 'lin/package_functional.py',
                    'lin/functional_components.json', 'lin/fixtures/split409_manifest_01.json',
                    'lin/functional_model_support.py', 'scripts/model/dnp3_std.py'}
        self.assertTrue(required <= set(inputs['package_files']))
        self.assertTrue(all(self.package.base_profile().verify_package(self.output).values()))
        self.assertTrue(all(self.package.verify_package(self.output).values()))

    def test_exclusive_creation_preserves_existing_directory(self):
        self.output.mkdir(parents=True)
        sentinel = self.output / 'keep.txt'
        sentinel.write_text('unchanged', encoding='utf-8')
        with self.assertRaises(FileExistsError):
            self.create()
        self.assertEqual(sentinel.read_text(encoding='utf-8'), 'unchanged')

    def test_bad_manifest_or_source_is_rejected_before_creating_output(self):
        mutations = [
            lambda d: d.update(schema='wrong'),
            lambda d: d.update(profile_id='single-child'),
            lambda d: d.update(source_sha256='0' * 64),
            lambda d: d.update(source_path='../escape.p4'),
            lambda d: d['component_sha256'].pop('x'),
            lambda d: d['component_files']['N'].update(path='C:/outside.p4'),
            lambda d: d['component_files']['N'].update(path='p4/../escape.p4'),
            lambda d: d['component_files']['N'].update(sha256='invalid'),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                changed = json.loads(json.dumps(self.manifest))
                mutate(changed)
                write_json(self.components, changed)
                with self.assertRaises(ValueError):
                    self.create()
                self.assertFalse(self.output.exists())

    def test_duplicate_json_keys_are_rejected(self):
        self.components.write_text('{"schema":"a","schema":"b"}', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.create()

    def test_section_tamper_even_with_updated_whole_source_hash_is_rejected(self):
        self.source.write_text(self.source.read_text(encoding='utf-8').replace(
            '// T unit fixture', '// changed T'), encoding='utf-8')
        self.manifest['source_sha256'] = self.package.sha(self.source)
        write_json(self.components, self.manifest)
        with self.assertRaisesRegex(ValueError, 'section'):
            self.create()

    def test_component_file_must_contain_the_declared_joined_section(self):
        record = self.manifest['component_files']['E']
        path = self.root / record['path']
        path.write_text(path.read_text(encoding='utf-8').replace('// E unit fixture', '// different E'),
                        encoding='utf-8')
        record['sha256'] = self.package.sha(path)
        write_json(self.components, self.manifest)
        with self.assertRaisesRegex(ValueError, 'component section'):
            self.create()

    def test_construction_target_drift_is_rejected(self):
        path = self.root / 'lin/fixtures/split409_manifest_01.json'
        fixture = json.loads(path.read_text(encoding='utf-8'))
        fixture['target'] = 401
        write_json(path, fixture)
        with self.assertRaisesRegex(ValueError, 'construction'):
            self.create()

    def test_changed_source_or_manifest_copy_fails_verification(self):
        self.create()
        source = self.output / 'response_only.p4'
        original = source.read_bytes()
        source.write_bytes(original + b'// tamper\n')
        with self.assertRaises(ValueError):
            self.package.verify_package(self.output)
        source.write_bytes(original)
        (self.output / 'functional_components.json').write_text('{}', encoding='utf-8')
        with self.assertRaises(ValueError):
            self.package.verify_package(self.output)

    def test_canonical_edits_do_not_replace_snapshot_but_component_edits_fail(self):
        self.create()
        (self.root / 'p4/response_only.p4').write_text('// later canonical edit\n', encoding='utf-8')
        self.assertTrue(all(self.package.verify_package(self.output).values()))
        component = self.root / self.manifest['component_files']['N']['path']
        component.write_bytes(component.read_bytes() + b'// changed component\n')
        with self.assertRaisesRegex(ValueError, 'original source package'):
            self.package.verify_package(self.output)

    def test_inline_and_separate_profile_tamper_is_rejected(self):
        self.create()
        inputs_path = self.output / 'response_only.inputs.json'
        original = inputs_path.read_text(encoding='utf-8')
        for key, value in [('t_child_count', 1), ('profile_version', 'legacy'),
                           ('construction_order', {'SELECT_OPERATE': 'before-T'})]:
            with self.subTest(key=key):
                inputs = json.loads(original)
                inputs['supported_profile'][key] = value
                write_json(inputs_path, inputs)
                write_json(self.output / 'supported_profile.json', inputs['supported_profile'])
                self.assertTrue(all(self.package.base_profile().verify_package(self.output).values()))
                with self.assertRaisesRegex(ValueError, 'profile'):
                    self.package.verify_package(self.output)

    def test_closure_omission_rejected_even_when_its_digest_is_recomputed(self):
        inputs = self.create()
        del inputs['package_files']['lin/functional_model_support.py']
        inputs['package_sha256'] = hashlib.sha256(json.dumps(
            inputs['package_files'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        write_json(self.output / 'response_only.inputs.json', inputs)
        self.assertTrue(all(self.package.base_profile().verify_package(self.output).values()))
        with self.assertRaisesRegex(ValueError, 'profile|closure'):
            self.package.verify_package(self.output)

    def test_observation_map_is_pinned_and_tampering_fails(self):
        observation = self.root / 'scripts/model/action_observations_functional.json'
        write_json(observation, {'unit_fixture': True})
        inputs = self.create()
        self.assertEqual(inputs['package_files'].get(
            'scripts/model/action_observations_functional.json'), self.package.sha(observation))
        write_json(observation, {'unit_fixture': 'changed'})
        with self.assertRaises(ValueError):
            self.package.verify_package(self.output)

    def test_fabricated_compile_manifest_does_not_create_artifact_pins(self):
        self.create()
        compiled = self.output / 'compile_local'
        compiled.mkdir()
        write_json(compiled / 'manifest.json', dict(exit_code=0, compiler='p4c 9.13.2',
                   source_sha256=self.package.sha(self.source), artifact_sha256={}))
        with self.assertRaises((ValueError, KeyError)):
            self.package.record_artifacts(self.output)
        inputs = json.loads((self.output / 'response_only.inputs.json').read_text(encoding='utf-8'))
        self.assertEqual(inputs['supported_profile']['candidate']['artifact_sha256'], {})

    def test_cli_package_verify_and_python38_syntax(self):
        helper = self.root / 'lin/package_functional.py'
        ast.parse(helper.read_text(encoding='utf-8'), feature_version=(3, 8))
        commands = [[sys.executable, str(helper), str(self.output), '--source', str(self.source),
                     '--components', str(self.components)],
                    [sys.executable, str(helper), str(self.output), '--verify']]
        for command in commands:
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIsInstance(json.loads(result.stdout), dict)


if __name__ == '__main__':
    unittest.main()
