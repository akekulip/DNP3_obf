#!/usr/bin/env python3
"""Inventory actual compiler attempts; compilation does not qualify behavior."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.build import verify_evidence


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def stage_counts(manifest):
    return {name: value['stages'] for name, value in
            manifest.get('resources', {}).get('pipes', {}).items()}


def inventory(output):
    baseline_path = ROOT / 'results/builds/c72/compile_local/manifest.json'
    baseline = json.loads(baseline_path.read_text())
    limits = stage_counts(baseline)
    if set(limits) != {'p0', 'p1'}:
        raise ValueError('baseline lacks both final pipeline resource reports')
    paths = [baseline_path] + sorted((ROOT / 'results/builds').glob('*/manifest.json'))
    attempts = []
    for path in paths:
        report = json.loads(path.read_text())
        directory = path.parent
        log = directory / 'compile.log'
        snapshots = report.get('source_files', {})
        snapshot_verified = bool(snapshots) and all(
            (directory / 'source' / name).is_file()
            and sha(directory / 'source' / name) == expected
            for name, expected in snapshots.items())
        item = {
            'manifest': str(path.relative_to(ROOT)),
            'manifest_sha256': sha(path),
            'source_sha256': report['source_sha256'],
            'source_snapshot_verified': snapshot_verified,
            'command': report['command'],
            'compiler': report.get('compiler'),
            'compiler_sha256': report.get('compiler_sha256'),
            'exit_code': report['exit_code'],
            'compile_log_verified': log.is_file() and sha(log) == report.get('compile_log_sha256'),
            'stages': stage_counts(report),
            'stage_gate': 'not_reached',
        }
        if report['exit_code'] == 0:
            item['compiled_evidence_verification'] = verify_evidence(
                directory, source_root=directory / 'source')
            actual = item['stages']
            item['stage_gate'] = 'pass' if (
                set(actual) == set(limits)
                and all(set(actual[p]) == set(limits[p])
                        and all(actual[p][d] <= limits[p][d] for d in limits[p])
                        for p in limits)
            ) else 'fail'
            item['stateful_tables'] = report.get('resources', {}).get('stateful_tables', [])
            item['tables_by_type'] = report.get('resources', {}).get('tables_by_type', {})
        attempts.append(item)
    result = {
        'schema': 'lin-compiler-inventory-v1',
        'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'generator_sha256': sha(__file__),
        'scope': 'compiler evidence and final resource comparison; not model or hardware qualification',
        'baseline_manifest_sha256': sha(baseline_path),
        'stage_limits_from_baseline': limits,
        'attempts': attempts,
    }
    with Path(output).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'attempts': len(attempts), 'output': str(output)}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='new JSON file; never replaces earlier evidence')
    inventory(parser.parse_args().output)
