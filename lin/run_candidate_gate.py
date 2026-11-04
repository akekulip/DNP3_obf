#!/usr/bin/env python3
"""Run the 17-driver model gate on any pinned candidate in a fresh validation copy.

Generalizes lin/run_ack_compact_validation.py (which stays unchanged as the record of
the ACK-bank run). The candidate is named by path and SHA-256; CRLF sources are
normalized to LF in the copy and both hashes are recorded. Observation-map changes are
derived only from an explicit review file: observed action bodies may gain statements
that assign listed fields and nothing else, and a new action may be mapped exactly like
a named existing action. Every accepted body change is written to the evidence.
"""
import argparse
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

REFERENCE_SHA256 = '97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e'
ROLES = (('n_Ingress', 'n_IgDeparser'), ('r_Egress', 'r_EgDeparser'), ('t_Ingress', 't_IngressDeparser'))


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


def hugepages_free():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('HugePages_Free:'):
            return int(line.split()[1])
    return 0


def wait_hugepages(report, save, need=80, limit=3600):
    start = time.monotonic()
    while hugepages_free() < need:
        if time.monotonic() - start > limit:
            raise RuntimeError('hugepages stayed below %d for %d s' % (need, limit))
        time.sleep(10)
    waited = round(time.monotonic() - start, 1)
    if waited:
        report.setdefault('hugepage_waits', []).append(dict(seconds=waited, free=hugepages_free()))
        save()


def statements(body):
    return [' '.join(s.split()) for s in body.split(';') if s.strip()]


def derive_observations(work, evidence, candidate, review):
    """Rebind the observation map to the candidate under the explicit review rules."""
    path = work / 'scripts/model/action_observations.json'
    original = path.read_bytes()
    declared = json.loads(original)
    reference = work / 'p4/response_only.p4'
    if sha(reference) != REFERENCE_SHA256 or declared['source_sha256'] != REFERENCE_SHA256:
        raise ValueError('observation map or reference is not the pinned c72 source')
    telemetry = load_module('gate_telemetry_review', work / 'scripts/model/telemetry_from_log.py')
    text, ref_text = candidate.read_text(), reference.read_text()
    actions, ref_actions = {}, {}
    for role, end in ROLES:
        actions.update(telemetry._actions(text[text.index('control ' + role + '('):text.index('control ' + end + '(')], role))
        ref_actions.update(telemetry._actions(ref_text[ref_text.index('control ' + role + '('):
                                                       ref_text.index('control ' + end + '(')], role))
    allowed = set(review.get('allowed_added_fields', []))
    unchanged, changed = {}, {}
    removed = {}
    for name in review.get('removed_actions', []):
        control, short = name.split('.', 1)
        region = ref_text[ref_text.index('control ' + control + '('):]
        if name in actions or len(re.findall(r'\b%s\b' % re.escape(short), region)) != 1:
            raise ValueError('removed action is still present or was referenced in c72: ' + name)
        for key in ('actions', 'egress_results', 'action_body_sha256'):
            declared[key].pop(name, None)
        removed[name] = 'declared but never referenced in c72'
    for name, expected in declared['action_body_sha256'].items():
        if name not in actions:
            raise ValueError('observed action removed: ' + name)
        actual = hashlib.sha256(actions[name].encode()).hexdigest()
        if actual == expected:
            unchanged[name] = actual
            continue
        if ''.join(ref_actions[name].split()) == ''.join(actions[name].split()):
            changed[name] = dict(from_sha256=expected, to_sha256=actual, added=[], whitespace_only=True)
            declared['action_body_sha256'][name] = actual
            continue
        old, new = statements(ref_actions[name]), statements(actions[name])
        removed = [s for s in old if s not in new]
        added = [s for s in new if s not in old]
        lhs = [re.match(r'^([A-Za-z_][\w.\[\]:]*)\s*=(?!=)', s) for s in added]
        if removed or not added or any(m is None or m.group(1) not in allowed for m in lhs):
            raise ValueError('observed action changed outside the review rules: %s removed=%r added=%r'
                             % (name, removed, added))
        if [s for s in new if s in old] != old:
            raise ValueError('observed action reordered its original statements: ' + name)
        changed[name] = dict(from_sha256=expected, to_sha256=actual, added=added)
        declared['action_body_sha256'][name] = actual
    mapped = {}
    for name, rule in review.get('added_actions', {}).items():
        like = rule['maps_like']
        if name not in actions or name in declared['action_body_sha256']:
            raise ValueError('added action absent or already observed: ' + name)
        if like in declared['actions']:
            declared['actions'][name] = declared['actions'][like]
        elif like in declared['egress_results']:
            declared['egress_results'][name] = declared['egress_results'][like]
        else:
            raise ValueError('maps_like is not an observed action: ' + like)
        declared['action_body_sha256'][name] = hashlib.sha256(actions[name].encode()).hexdigest()
        mapped[name] = dict(rule, body=actions[name])
    declared['source_sha256'] = sha(candidate)
    path.write_text(json.dumps(declared, indent=2) + '\n')
    diff = ''.join(difflib.unified_diff(ref_text.splitlines(True), text.splitlines(True),
                                        fromfile='c72/response_only.p4', tofile='candidate/response_only.p4'))
    (evidence / 'candidate.p4.diff').write_text(diff)
    record = dict(schema='lin-candidate-observation-derivation-v1', hardware=False,
                  source_sha256=sha(candidate), reference_sha256=REFERENCE_SHA256,
                  review=review, original_map_sha256=hashlib.sha256(original).hexdigest(),
                  derived_map_sha256=sha(path), unchanged_action_body_sha256=unchanged,
                  accepted_body_changes=changed, added_action_mappings=mapped, removed_actions=removed,
                  p4_diff_sha256=sha(evidence / 'candidate.p4.diff'))
    (evidence / 'observation_derivation.json').write_text(json.dumps(record, indent=2) + '\n')
    telemetry.verified_observations(candidate)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='lane root holding scripts/, tests/, p4/')
    parser.add_argument('--workspace', type=Path, required=True, help='new directory for this gate')
    parser.add_argument('--candidate', type=Path, required=True, help='candidate P4 source file')
    parser.add_argument('--candidate-sha256', required=True, help='SHA-256 of the candidate file as given')
    parser.add_argument('--name', required=True, help='build name inside the workspace')
    parser.add_argument('--review', type=Path, help='observation review JSON (omit for c72 itself)')
    parser.add_argument('--adapter', help='module path (relative to scripts/model) with validation_changes/write_gate_patch')
    parser.add_argument('--focused-driver', help='extra launch_model.sh driver (relative to scripts/model)')
    parser.add_argument('--drivers', nargs='*', help='subset of run_model.REQUIRED (default: all)')
    parser.add_argument('--derive-only', action='store_true', help='stop after the observation derivation')
    parser.add_argument('--profile', type=Path, help='profile template packaged as p4/profile_template.json '
                                                     '(default: SOURCE/p4/profile_template.json)')
    args = parser.parse_args()
    source, work = args.source.resolve(), args.workspace.resolve()
    work.mkdir(parents=True, exist_ok=False)
    evidence = work / 'evidence'
    evidence.mkdir()
    runner = Path(__file__).read_bytes()
    (evidence / 'runner.py').write_bytes(runner)
    report_path = evidence / 'validation.json'
    given = args.candidate.resolve()
    profile_source = (args.profile or source / 'p4/profile_template.json').resolve()
    if sha(given) != args.candidate_sha256:
        raise SystemExit('candidate does not match --candidate-sha256')
    raw = given.read_bytes()
    normalized = raw.replace(b'\r\n', b'\n')
    report = dict(schema='lin-candidate-gate-v1', hardware=False,
                  scope='private namespace SDK model and compiler; no physical testbed traffic',
                  source=str(source), workspace=str(work), candidate=str(given),
                  candidate_sha256=args.candidate_sha256,
                  gated_source_sha256=hashlib.sha256(normalized).hexdigest(),
                  crlf_normalized=normalized != raw, review=str(args.review) if args.review else None,
                  runner_sha256=hashlib.sha256(runner).hexdigest(), profile_template=str(profile_source),
                  profile_template_sha256=sha(profile_source), commands=[], complete=False, passed=False)
    source_before = inventory(source)

    def save():
        report_path.write_text(json.dumps(report, indent=2) + '\n')

    def run(label, command, env=None):
        log_path = evidence / (label + '.console.log')
        start = time.monotonic()
        entry = dict(label=label, command=list(map(str, command)), cwd=str(work), console=str(log_path),
                     started_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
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
        shutil.copyfile(str(source / 'p4/response_only.p4'), str(work / 'p4/response_only.p4'))
        shutil.copyfile(str(profile_source), str(work / 'p4/profile_template.json'))
        candidate = work / 'p4' / ('candidate_' + args.name + '.p4')
        candidate.write_bytes(normalized)
        if args.adapter:
            adapter = load_module('gate_adapter', work / 'scripts/model' / args.adapter)
            report['validation_patch'] = adapter.write_gate_patch(work, evidence / 'validation_only.patch')
            for name, (before, after) in adapter.validation_changes(work).items():
                assert (work / name).read_text() == before
                (work / name).write_text(after)
        if hashlib.sha256(normalized).hexdigest() == REFERENCE_SHA256:
            if args.review:
                raise ValueError('c72 itself needs no observation review')
            report['observation_derivation'] = 'canonical map (candidate is c72)'
        else:
            if not args.review:
                raise ValueError('a non-c72 candidate needs an observation review file')
            review = json.loads(args.review.read_text())
            (evidence / 'observation_review.json').write_text(json.dumps(review, indent=2) + '\n')
            report['observation_derivation'] = derive_observations(work, evidence, candidate, review)
        if args.derive_only:
            # passed = the observation derivation only; no compile and no model driver ran
            report['derive_only'] = True
            report['complete'] = report['passed'] = True
            return 0
        frozen = inventory(work)
        (evidence / 'validation_source_sha256.json').write_text(json.dumps(frozen, indent=2) + '\n')
        save()
        build = work / 'results/builds' / args.name
        if run('compile', [sys.executable, str(work / 'scripts/profile.py'), str(build),
                           '--source', str(candidate), '--compile']):
            raise RuntimeError('candidate gate-package compile failed')
        profile = load_module('gate_model_profile', work / 'scripts/model/model_profile.py')
        audit = profile.compiled_t_state_of_build(build, 'response_ready_ack_d_no_j_v3')
        report['compiled_state_audit'] = audit
        save()
        if audit['problems']:
            raise RuntimeError('compiled state/resource gate failed')
        # intrinsic deparser metadata sharing PHV bits with another field drops or misroutes packets on paths that
        # never write it (b5: m.has_mss on eg drop_ctl dropped every SYN); fail before any model starts
        overlays = load_module('overlay_audit', Path(__file__).with_name('overlay_audit.py')).overlaps(
            build / 'compile_local/out')
        report['intrinsic_overlays'] = overlays
        save()
        if overlays:
            raise RuntimeError('intrinsic deparser metadata overlaid: %s' % overlays)
        env = dict(os.environ)
        for name in ('PORT_MAP', 'MODEL_EXTRA', 'MODEL_INT_PORT_LOOP', 'MODEL_NO_PORTMAP',
                     'MODEL_ENABLE_PORTS', 'PYTHONPATH', 'LIN_PROFILE_SOURCE'):
            env.pop(name, None)
        if args.focused_driver:
            output = work / 'results/models/focused_candidate'
            output.parent.mkdir(parents=True, exist_ok=True)
            run('focused_candidate', ['bash', str(work / 'scripts/model/launch_model.sh'),
                                      '-p', str(build / 'compile_local/out'), '-o', str(output),
                                      '-P', '9 64 180 182', '-d', str(work / 'scripts/model' / args.focused_driver)],
                env=env)
        gate = load_module('gate_run_model', work / 'scripts/model/run_model.py')
        drivers = list(args.drivers) if args.drivers else list(gate.REQUIRED)
        unknown = [d for d in drivers if d not in gate.REQUIRED]
        if unknown:
            raise ValueError('unknown drivers: %r' % unknown)
        report['required_drivers'], report['drivers_run'] = list(gate.REQUIRED), drivers
        for driver in drivers:
            # Each bf_switchd model takes ~72 of the host's 196 hugepages; a third concurrent model cannot start
            # (console: "bf_switchd gRPC (50052) never came up"), which is no verdict. Wait for pages, and retry
            # once only for that start failure; both attempts stay in the record.
            for attempt in ('1', '2'):
                wait_hugepages(report, save)
                label = 'gate_' + driver + ('' if attempt == '1' else '_attempt2')
                run(label, [sys.executable, str(work / 'scripts/model/run_model.py'), str(build), driver, attempt])
                entry = report['commands'][-1]
                entry['switchd_start_failure'] = 'never came up' in Path(entry['console']).read_text(errors='replace')
                save()
                if not entry['switchd_start_failure']:
                    break
        report['verdicts'] = {}
        for entry in report['commands']:
            if entry['label'].startswith('gate_') and not entry.get('switchd_start_failure'):
                report['verdicts'][entry['label'].replace('_attempt2', '')] = entry['exit_code']
        report['validation_source_unchanged'] = inventory(work) == frozen
        copied = [n for n in source_before if n.startswith(('scripts/', 'tests/'))]
        copied += ['p4/response_only.p4']
        report['original_copied_files_unchanged'] = (all(sha(source / n) == source_before[n] for n in copied)
                                                     and sha(profile_source) == report['profile_template_sha256'])
        report['complete'] = True
        report['all_drivers'] = drivers == list(gate.REQUIRED)
        report['passed'] = (all(e['exit_code'] == 0 for e in report['commands'] if not e.get('switchd_start_failure'))
                            and len(report['verdicts']) == len(drivers)
                            and report['validation_source_unchanged']
                            and report['original_copied_files_unchanged'])
    except Exception as error:
        report['error'] = '%s: %s' % (type(error).__name__, error)
    finally:
        save()
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
