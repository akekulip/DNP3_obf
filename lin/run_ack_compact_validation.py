#!/usr/bin/env python3
"""Run the ACK-bank experiment in a new, explicitly adapted offline gate copy."""
import argparse
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


REFERENCE_SHA256 = '97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e'
CANDIDATE_SHA256 = '8118721fb5c23ebfc73a7bb5430e62805f2854e47b7b814236a3eca151c732d8'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inventory(root):
    return {str(p.relative_to(root)): sha(p)
            for folder in ('scripts', 'tests', 'p4')
            for p in sorted((root / folder).rglob('*'))
            if p.is_file() and '__pycache__' not in p.parts}


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def derive_observations(work, evidence):
    """Rebind identical observed actions only for this independently reviewed source."""
    path = work / 'scripts/model/action_observations.json'
    original = path.read_bytes()
    declared = json.loads(original)
    reference = work / 'p4/response_only.p4'
    candidate = work / 'p4/response_only_ack_compact.p4'
    if sha(reference) != REFERENCE_SHA256:
        raise ValueError('reference is not the pinned c72 source')
    if declared['source_sha256'] != sha(reference):
        raise ValueError('original observation map does not bind the c72 reference')
    telemetry = load_module('ack_telemetry_review', work / 'scripts/model/telemetry_from_log.py')
    text, actions = candidate.read_text(), {}
    for role, end in (('n_Ingress', 'n_IgDeparser'), ('r_Egress', 'r_EgDeparser'),
                      ('t_Ingress', 't_IngressDeparser')):
        region = text[text.index('control ' + role + '('):text.index('control ' + end + '(')]
        actions.update(telemetry._actions(region, role))
    checked = {}
    for name, expected in declared['action_body_sha256'].items():
        actual = hashlib.sha256(actions[name].encode()).hexdigest() if name in actions else None
        if actual != expected:
            raise ValueError('observed action changed or removed: ' + name)
        checked[name] = actual
    # Wrapper-body hashes alone cannot establish helper/table equivalence.
    # Keep this derivation specific to the complete, independently reviewed diff.
    if sha(candidate) != CANDIDATE_SHA256:
        raise ValueError('candidate is not the approved ACK reduction source')
    declared['source_sha256'] = sha(candidate)
    path.write_text(json.dumps(declared, indent=2) + '\n')
    diff = ''.join(difflib.unified_diff(reference.read_text().splitlines(True),
                                      candidate.read_text().splitlines(True),
                                      fromfile='c72/response_only.p4', tofile='ack_compact/response_only.p4'))
    (evidence / 'candidate.p4.diff').write_text(diff)
    record = dict(schema='lin-ack-observation-derivation-v1', hardware=False,
                  scope='same log-event action bodies, explicitly rebound to reviewed ACK-bank candidate',
                  source_sha256=sha(candidate), reference_sha256=sha(reference),
                  approved_source_sha256=CANDIDATE_SHA256,
                  original_map_sha256=hashlib.sha256(original).hexdigest(),
                  derived_map_sha256=sha(path), unchanged_action_body_sha256=checked,
                  p4_diff_sha256=sha(evidence / 'candidate.p4.diff'),
                  changed_json_fields=['source_sha256'])
    (evidence / 'observation_derivation.json').write_text(json.dumps(record, indent=2) + '\n')
    telemetry.verified_observations(candidate)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--workspace', type=Path, required=True)
    args = parser.parse_args()
    source, work = args.source.resolve(), args.workspace.resolve()
    work.mkdir(parents=True, exist_ok=False)
    evidence = work / 'evidence'
    evidence.mkdir()
    executed_runner = Path(__file__).read_bytes()
    (evidence / 'runner.py').write_bytes(executed_runner)
    report_path = evidence / 'validation.json'
    source_before = inventory(source)
    reference = source / 'results/builds/c72'
    assert sha(reference / 'response_only.p4') == REFERENCE_SHA256
    assert sha(source / 'p4/response_only_ack_compact.p4') == CANDIDATE_SHA256
    report = dict(schema='lin-ack-compact-validation-v1', hardware=False,
                  scope='private namespace model and compiler; no physical testbed traffic',
                  source=str(source), workspace=str(work), reference=str(reference),
                  source_sha256=sha(source / 'p4/response_only_ack_compact.p4'),
                  runner_sha256=hashlib.sha256(executed_runner).hexdigest(),
                  commands=[], complete=False, passed=False)

    def save():
        report_path.write_text(json.dumps(report, indent=2) + '\n')

    def run(label, command, env=None):
        log_path = evidence / (label + '.console.log')
        start = time.monotonic()
        entry = dict(label=label, command=list(map(str, command)), cwd=str(work),
                     console=str(log_path), started_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
        report['commands'].append(entry)
        save()
        with log_path.open('x') as log:
            result = subprocess.run(command, cwd=str(work), env=env, stdout=log, stderr=subprocess.STDOUT)
        entry.update(exit_code=result.returncode, elapsed_seconds=round(time.monotonic() - start, 3),
                     console_sha256=sha(log_path))
        save()
        print(label, result.returncode, flush=True)
        return result.returncode

    try:
        for folder in ('scripts', 'tests'):
            shutil.copytree(str(source / folder), str(work / folder),
                            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        (work / 'p4').mkdir()
        for name in ('response_only.p4', 'response_only_ack_compact.p4', 'profile_template.json'):
            shutil.copyfile(str(source / 'p4' / name), str(work / 'p4' / name))
        adapter = load_module('ack_validation_adapter', work / 'scripts/model/driver_ack_compact.py')
        patch = evidence / 'validation_only.patch'
        patch_manifest = adapter.write_gate_patch(work, patch)
        for name, (before, after) in adapter.validation_changes(work).items():
            path = work / name
            assert path.read_text() == before
            path.write_text(after)
        for entry in patch_manifest['files']:
            assert sha(work / entry['path']) == entry['adapted_sha256']
        report['validation_patch'] = patch_manifest
        report['observation_derivation'] = derive_observations(work, evidence)
        frozen_copy = inventory(work)
        (evidence / 'validation_source_sha256.json').write_text(json.dumps(frozen_copy, indent=2) + '\n')
        save()
        build = work / 'results/builds/ack_compact'
        if run('compile', [sys.executable, str(work / 'scripts/profile.py'), str(build),
                           '--source', str(work / 'p4/response_only_ack_compact.p4'), '--compile']):
            raise RuntimeError('candidate gate-package compile failed')
        profile = load_module('ack_model_profile', work / 'scripts/model/model_profile.py')
        audit = profile.compiled_t_state_of_build(build, 'response_ready_ack_d_no_j_v3')
        report['compiled_state_audit'] = audit
        if audit['problems']:
            raise RuntimeError('compiled state/resource gate failed')
        env = dict(os.environ)
        for name in ('PORT_MAP', 'MODEL_EXTRA', 'MODEL_INT_PORT_LOOP', 'MODEL_NO_PORTMAP',
                     'MODEL_ENABLE_PORTS', 'PYTHONPATH'):
            env.pop(name, None)
        for name, selected, extra in (('reference', reference, ['--', '--reference']),
                                      ('candidate', build, [])):
            output = work / 'results/models' / ('focused_' + name)
            output.parent.mkdir(parents=True, exist_ok=True)
            command = ['bash', str(work / 'scripts/model/launch_model.sh'),
                       '-p', str(selected / 'compile_local/out'), '-o', str(output),
                       '-P', '9 64 180 182', '-d', str(work / 'scripts/model/driver_ack_compact.py')] + extra
            run('focused_' + name, command, env=env)
        gate = load_module('ack_model_gate', work / 'scripts/model/run_model.py')
        report['required_drivers'] = list(gate.REQUIRED)
        for driver in gate.REQUIRED:
            run('gate_' + driver, [sys.executable, str(work / 'scripts/model/run_model.py'),
                                   str(build), driver, '1'])
        report['validation_source_unchanged'] = inventory(work) == frozen_copy
        # Concurrent independent candidate files may be added in the source tree;
        # verify the source files this run actually copied, rather than all later files.
        copied = [name for name in source_before if name.startswith(('scripts/', 'tests/'))]
        copied += ['p4/response_only.p4', 'p4/response_only_ack_compact.p4', 'p4/profile_template.json']
        report['original_copied_files_unchanged'] = all(sha(source / name) == source_before[name] for name in copied)
        report['complete'] = True
        report['passed'] = (all(entry['exit_code'] == 0 for entry in report['commands'])
                            and report['validation_source_unchanged']
                            and report['original_copied_files_unchanged'])
    except Exception as error:
        report['error'] = '%s: %s' % (type(error).__name__, error)
    finally:
        save()
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
