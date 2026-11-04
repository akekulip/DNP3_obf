#!/usr/bin/env python3
"""Compare the frames two gate runs actually received, case by case.

Usage: compare_gate_frames.py REF_GATE[,REF_GATE...] CAND_GATE[,CAND_GATE...] OUT_JSON
Each gate is a workspace written by lin/run_candidate_gate.py; with several, a later gate's driver result
replaces an earlier one (for drivers rerun after a model start failure). For every driver result file
(results/models/<build>/model_<driver>_<build>_NN/*_results.json) the received frames of each named
case are compared byte for byte. A driver whose latest attempt is missing on either side is listed,
not compared. Exit 0 only when every compared case is byte-identical and both sides passed it.
"""
import glob
import hashlib
import json
import re
import sys
from pathlib import Path


def by_driver(gate):
    record = json.loads((Path(gate) / 'evidence/validation.json').read_text())
    build = Path(record['commands'][0]['command'][2]).name  # profile.py <build> ...
    result = {}
    for path in sorted(glob.glob(str(Path(gate) / 'results/models' / build / 'model_*' / '*_results.json'))):
        directory = Path(path).parent.name
        m = re.match(r'model_(.+)_%s_(\d+)$' % re.escape(build), directory)
        if not m:
            continue
        driver, attempt = m.group(1), int(m.group(2))
        if driver not in result or attempt > result[driver][0]:
            result[driver] = (attempt, path)
    return build, {d: p for d, (a, p) in result.items()}


def frames(path):
    """{key: (ok, received)}; a repeated case name gets '#2', '#3', ... in order, so every occurrence is compared."""
    data = json.loads(Path(path).read_text())
    cases, seen = {}, {}
    for case in data.get('cases', []):
        if isinstance(case, dict) and 'received' in case:
            name = case['name']
            seen[name] = seen.get(name, 0) + 1
            key = name if seen[name] == 1 else '%s#%d' % (name, seen[name])
            cases[key] = (case.get('ok'), json.dumps(case['received'], sort_keys=True))
    return cases


def main():
    ref, cand, out = sys.argv[1:4]
    def merged(gates):
        builds, files = [], {}
        for gate in gates.split(','):
            build, found = by_driver(gate)
            builds.append(build)
            files.update(found)
        return ','.join(builds), files

    ref_build, ref_files = merged(ref)
    cand_build, cand_files = merged(cand)
    report = dict(schema='lin-gate-frame-comparison-v1', reference=ref, candidate=cand,
                  reference_build=ref_build, candidate_build=cand_build, drivers={}, missing=[])
    clean = True
    for driver in sorted(set(ref_files) | set(cand_files)):
        if driver not in ref_files or driver not in cand_files:
            report['missing'].append(driver)
            clean = False
            continue
        a, b = frames(ref_files[driver]), frames(cand_files[driver])
        same = sorted(n for n in a if n in b and a[n][1] == b[n][1])
        differ = sorted(n for n in a if n in b and a[n][1] != b[n][1])
        only = sorted(set(a) ^ set(b))
        not_ok = sorted(n for n in a if n in b and not (a[n][0] and b[n][0]))
        report['drivers'][driver] = dict(reference=ref_files[driver], candidate=cand_files[driver],
                                         compared=len(same) + len(differ), identical=len(same),
                                         differ=differ, only_one_side=only, not_ok_on_a_side=not_ok,
                                         reference_sha256=hashlib.sha256(Path(ref_files[driver]).read_bytes()).hexdigest(),
                                         candidate_sha256=hashlib.sha256(Path(cand_files[driver]).read_bytes()).hexdigest())
        clean = clean and not differ and not only and not not_ok
    report['byte_identical'] = clean
    Path(out).write_text(json.dumps(report, indent=2) + '\n')
    for driver, r in report['drivers'].items():
        print('%-18s compared=%4d identical=%4d differ=%d one_side=%d not_ok=%d'
              % (driver, r['compared'], r['identical'], len(r['differ']), len(r['only_one_side']), len(r['not_ok_on_a_side'])))
    print('missing:', report['missing'], 'byte_identical:', clean)
    return 0 if clean else 1


if __name__ == '__main__':
    raise SystemExit(main())
