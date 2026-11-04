#!/usr/bin/env python3
"""Package a supplied, source-bound offline candidate; never compose P4 or qualify it."""
import argparse
import hashlib
import importlib.util
import json
import re
import shutil
from pathlib import Path, PurePosixPath, PureWindowsPath


ROOT = Path(__file__).resolve().parents[1]
PROFILE_ID = 'lin-two-child-read-377-to-409-v1'
COMPONENT_SCHEMA = 'lin-functional-components-v1'
MARKERS = {
    'N': '/* Generated isolated N protected reconnect candidate. */',
    'E': '/* Generated isolated E protected reconnect candidate. */',
    'T': '/* Generated isolated T reconnect candidate. */',
    'x': '/* ==== pipe-1 egress:',
}
C72_SHA256 = '97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e'
FIXED_FILES = (
    'lin/package_functional.py', 'lin/functional_model_support.py',
    'lin/model_functional_read.py', 'lin/padding_planner.py', 'lin/split_fixture.py',
    'scripts/model/dnp3_std.py', 'scripts/hardware/t_config.py',
)
SCOPE = ('Offline unqualified candidate: legacy READ91->141 and134->158 plus one '
         'application fragment in exactly two whole-frame TCP pieces377->409; '
         'READ sizing before T; SBO49->60 retains legacy reframing after T. '
         'One genuine-ACK+D threshold; no proxy ACK/CONFIRM, deployment or fresh '
         'hardware qualification. Compiler/model/receiver/progress gates are separate.')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _read_json(path):
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError('non-JSON number: ' + value)

    return json.loads(Path(path).read_text(encoding='utf-8'),
                      object_pairs_hook=unique, parse_constant=invalid_constant)


def _root_path(name):
    if (not isinstance(name, str) or not name or '\\' in name
            or PurePosixPath(name).is_absolute() or PureWindowsPath(name).drive
            or any(part in ('.', '..') for part in name.split('/'))
            or PurePosixPath(name).as_posix() != name):
        raise ValueError('nonportable ROOT-relative path: ' + repr(name))
    path = (ROOT / name).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError:
        raise ValueError('path escapes ROOT: ' + name)
    return path


def _relative(path):
    try:
        return Path(path).resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        raise ValueError('input must be inside ROOT: ' + str(path))


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def base_profile():
    spec = importlib.util.spec_from_file_location('_lin_existing_profile', ROOT / 'scripts/profile.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def section_hashes(text):
    """Hash exact normalized-text role slices; whole-file SHA also binds prelude/bindings."""
    positions = []
    for role in ('N', 'E', 'T', 'x'):
        if text.count(MARKERS[role]) != 1:
            raise ValueError('exactly one section marker required: ' + role)
        positions.append(text.index(MARKERS[role]))
    end = text.find('\nPipeline(')
    if positions != sorted(positions) or end <= positions[-1]:
        raise ValueError('source section order or binding boundary differs')
    return {role: hashlib.sha256(text[start:stop].encode('utf-8')).hexdigest()
            for role, start, stop in zip(('N', 'E', 'T', 'x'), positions, positions[1:] + [end])}


def _manifest(source, path, creation=False):
    manifest = _read_json(path)
    if (not isinstance(manifest, dict) or manifest.get('schema') != COMPONENT_SCHEMA
            or manifest.get('profile_id') != PROFILE_ID
            or not _digest(manifest.get('source_sha256'))):
        raise ValueError('unsupported component manifest schema/profile/source hash')
    original = _root_path(manifest.get('source_path'))
    if original.suffix != '.p4' or (creation and original != Path(source).resolve()):
        raise ValueError('manifest source path does not name the supplied P4 source')
    if sha(source) != manifest['source_sha256']:
        raise ValueError('manifest source SHA-256 mismatch')
    sections, files = manifest.get('component_sha256'), manifest.get('component_files')
    roles = {'N', 'E', 'T', 'x'}
    if (not isinstance(sections, dict) or set(sections) != roles
            or any(not _digest(value) for value in sections.values())
            or not isinstance(files, dict) or set(files) != roles):
        raise ValueError('component manifest must declare exactly N/E/T/x hashes and files')
    if section_hashes(Path(source).read_text(encoding='utf-8')) != sections:
        raise ValueError('joined source section hashes differ from manifest')
    for role, record in files.items():
        if (not isinstance(record, dict) or set(record) != {'path', 'sha256'}
                or not _digest(record.get('sha256'))):
            raise ValueError('malformed component file record: ' + role)
        component = _root_path(record['path'])
        if component.suffix != '.p4' or sha(component) != record['sha256']:
            raise ValueError('component full-file SHA-256 mismatch: ' + role)
        if section_hashes(component.read_text(encoding='utf-8'))[role] != sections[role]:
            raise ValueError('component section does not match joined source: ' + role)
    return manifest


def _construction():
    """Check declared fixture geometry; this does not rerun receiver/model validation."""
    for flag in ('00', '01'):
        manifest = _read_json(ROOT / ('lin/fixtures/split409_manifest_%s.json' % flag))
        vectors = _read_json(ROOT / ('lin/fixtures/split409_vectors_%s.json' % flag))
        if (manifest.get('status') != 'valid' or manifest.get('target') != 409
                or manifest.get('native_total') != 377 or manifest.get('output_total') != 409
                or manifest.get('native_piece_lengths') != [292, 85]
                or manifest.get('output_piece_lengths') != [316, 93]
                or [frame.get('wire_octets') for frame in manifest.get('frames', [])] != [24, 292, 93]
                or vectors.get('target') != 409 or vectors.get('native_total') != 377
                or vectors.get('native_piece_lengths') != [292, 85]
                or vectors.get('prepared_piece_lengths') != [316, 93]
                or vectors.get('prepared_frame_lengths') != [24, 292, 93]
                or vectors.get('padding_octet') != flag):
            raise ValueError('split construction fixture target/geometry mismatch: ' + flag)


def _closure(source_hash, manifest_path, manifest):
    files = [ROOT / 'scripts/profile.py', ROOT / 'scripts/build.py',
             ROOT / 'p4/profile_template.json', Path(manifest_path)]
    files.extend(ROOT / name for name in FIXED_FILES)
    files.extend(_root_path(row['path']) for row in manifest['component_files'].values())
    for directory, pattern in (('tests/fixtures/vectors', '*.json'), ('lin/fixtures', '*.json'),
                               ('scripts/model', '*.py'), ('scripts/model', '*.json'),
                               ('scripts/hardware', '*.py'),
                               ('scripts/checks', '*.py')):
        files.extend(sorted((ROOT / directory).glob(pattern)))
    closure = {_relative(path): sha(path) for path in files}
    # Preserve profile.py's snapshot rule: future canonical edits do not replace this source.
    closure['p4/response_only.p4'] = source_hash
    return closure


def _inputs(output, source_hash, role_hashes, manifest_path, manifest, artifacts):
    inputs = _read_json(ROOT / 'p4/profile_template.json')
    profile = inputs['supported_profile']
    encoding = profile['encoding']
    if (inputs.get('read_images') != {'91': 141, '134': 158}
            or encoding.get('read_images') != {'91': 141, '134': 158}
            or encoding.get('output_octets') != 60
            or encoding.get('native_input_octets', {}).get('SELECT') != 49
            or encoding.get('native_input_octets', {}).get('OPERATE') != 49):
        raise ValueError('legacy profile image targets differ')
    policy = inputs['policy']
    if sha(_root_path(policy['constants_file'])) != policy['constants_sha256']:
        raise ValueError('legacy profile constants identity differs')
    _construction()
    inputs.update(milestone='lin-functional-offline-candidate', scope=SCOPE,
                  full_target=False, runnable=False,
                  intermediate_note='Source/profile packaging only; passing behavioral gates is required.')
    profile.update(profile_version=PROFILE_ID, t_child_count=2, _note=SCOPE,
                   qualification=dict(status='candidate-unqualified', hardware_qualified=False,
                                      package_is_behavioral_evidence=False,
                                      required_gates=['SDE9.13.2 integrated compilation',
                                                      'public-path model regression',
                                                      'independent receiver validation',
                                                      'isolated genuine TCP progress']),
                   measured_reference=dict(build='c72', source_sha256=C72_SHA256),
                   construction_order=dict(READ='size-before-T',
                                           SELECT_OPERATE='legacy-reframing-after-T'),
                   configurations=['off', 'timing', 'size', 'combined'])
    split = dict(native_piece_lengths=[292, 85], prepared_piece_lengths=[316, 93],
                 prepared_frame_lengths=[24, 292, 93], native_total=377, prepared_total=409,
                 application_fragments=1, application_headers=1,
                 objects_may_continue_across_complete_frames=True,
                 original_application_bytes_move_between_children=False,
                 arbitrary_tcp_cuts_within_link_frames='unsupported',
                 confirmation_dependent_fragment_series='characterize-only; unsupported',
                 timing='one matching genuine ACK commitment plus D; no second D',
                 completion_at_D_guaranteed=False,
                 transaction_deadline_ms=3000, deadline_enforced_by='existing master; no autonomous T timer')
    encoding['native_input_octets']['READ'] = [91, 134, 377]
    encoding.update(read_images={'91': 141, '134': 158, '377': 409},
                    read_output_octets=[141, 158, 409], split_read=split,
                    read_construction='legacy byte-exact images plus pinned split409 fixtures; no general planner admission')
    inputs['read_images'] = dict(encoding['read_images'])
    inputs['read_shapes']['split_two_piece'] = dict(split, target=409, added=32)
    inputs['output_lengths']['READ']['split_two_piece'] = 409
    profile['candidate'] = dict(build=Path(output).name, milestone=inputs['milestone'],
                                source_sha256=source_hash, segment_sha256=role_hashes,
                                artifact_sha256=artifacts)
    closure = _closure(source_hash, manifest_path, manifest)
    inputs.update(source_sha256=source_hash, segment_sha256=role_hashes,
                  package_files=closure,
                  package_sha256=hashlib.sha256(_canonical(closure).encode('utf-8')).hexdigest(),
                  functional_package=dict(schema=PROFILE_ID,
                                          component_manifest_path=_relative(manifest_path),
                                          component_manifest_sha256=sha(manifest_path),
                                          component_sha256=manifest['component_sha256']))
    return inputs


def package(output, source, components):
    """Validate before exclusive creation, then use the existing source packager."""
    output, source, components = Path(output).resolve(), Path(source).resolve(), Path(components).resolve()
    _relative(components)
    manifest = _manifest(source, components, creation=True)
    existing = base_profile()
    roles = existing.role_hashes(source.read_text(encoding='utf-8'))
    inputs = _inputs(output, sha(source), roles, components, manifest, {})
    existing.package(output, source=source)
    shutil.copyfile(components, output / 'functional_components.json')
    existing._write(output, inputs)
    verify_package(output)
    return inputs


def _artifact_pins(output, inputs, existing):
    pins = inputs['supported_profile']['candidate']['artifact_sha256']
    if pins == {}:
        return
    if not isinstance(pins, dict) or set(pins) != {'compile_local'} or not pins['compile_local']:
        raise ValueError('invalid compiler artifact pins')
    compiled = output / 'compile_local'
    report = _read_json(compiled / 'manifest.json')
    if (report.get('exit_code') != 0 or report.get('source_sha256') != inputs['source_sha256']
            or re.match(r'^p4c\s+9\.13\.2(?:\s|$)', report.get('compiler', '')) is None
            or not existing.compiler_module().verify_evidence(
                compiled, source_root=output)['compiled_artifacts_verified']):
        raise ValueError('compiler artifact evidence does not verify')
    expected = dict(report['artifact_sha256'])
    expected['response_only.p4pp'] = sha(compiled / 'out/response_only.p4pp')
    if pins['compile_local'] != expected:
        raise ValueError('profile compiler artifact pins differ from actual evidence')


def verify_package(output):
    """Raise on a malformed/tampered package; return only verified boolean claims."""
    output = Path(output).resolve()
    existing = base_profile()
    checks = existing.verify_package(output)
    if not all(checks.values()):
        raise ValueError('original source package verification failed: ' + repr(checks))
    inputs = _read_json(output / 'response_only.inputs.json')
    profile = _read_json(output / 'supported_profile.json')
    if _canonical(profile) != _canonical(inputs.get('supported_profile')):
        raise ValueError('separate/inline profile mismatch')
    metadata = inputs.get('functional_package') or {}
    original_manifest = _root_path(metadata.get('component_manifest_path'))
    copied_manifest = output / 'functional_components.json'
    if copied_manifest.read_bytes() != original_manifest.read_bytes():
        raise ValueError('component manifest copy differs')
    source = output / 'response_only.p4'
    manifest = _manifest(source, copied_manifest)
    roles = existing.role_hashes(source.read_text(encoding='utf-8'))
    expected = _inputs(output, sha(source), roles, original_manifest, manifest,
                       profile['candidate']['artifact_sha256'])
    if _canonical(inputs) != _canonical(expected):
        raise ValueError('functional profile or complete closure differs from its fixed contract')
    _artifact_pins(output, inputs, existing)
    checks.update(functional_profile_matches=True, component_sections_match=True,
                  complete_closure_matches=True, artifact_pin_state_valid=True)
    return checks


def record_artifacts(output):
    verify_package(output)
    result = base_profile().record_artifacts(output)
    verify_package(output)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--components', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--record-artifacts', action='store_true')
    mode.add_argument('--compile', action='store_true')
    parser.add_argument('--event-logger', action='store_true')
    args = parser.parse_args(argv)
    if not (args.verify or args.record_artifacts) and (args.source is None or args.components is None):
        parser.error('new packages require --source and --components')
    try:
        if args.verify:
            print(json.dumps(verify_package(args.output), indent=2))
            return 0
        if args.record_artifacts:
            record_artifacts(args.output)
        else:
            package(args.output, args.source, args.components)
            if args.compile:
                result = base_profile().compiler_module().compile_candidate(
                    args.output.resolve() / 'response_only.p4',
                    args.output.resolve() / 'compile_local', event_logger=args.event_logger)
                if result['exit_code'] != 0:
                    return result['exit_code']
                record_artifacts(args.output)
        print(json.dumps(dict(build=str(args.output), profile_id=PROFILE_ID,
                              source_sha256=sha(args.output / 'response_only.p4'),
                              status='candidate-unqualified')))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps(dict(status='rejected', error=str(error))))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
