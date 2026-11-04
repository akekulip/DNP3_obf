#!/usr/bin/env python3
"""Is a source edit invisible to the compiler? Compare two bf-p4c outputs' assembly and BFRT schema.

Usage: compiled_equivalence.py OUT_A OUT_B
Each OUT is a bf-p4c -o directory with p0/p1/<prog>.bfa and bfrt.json. Normalizes only what a source edit that
leaves the program unchanged can alter: the per-run `run_id`, compiler-generated table/action names that embed
the source line number (`tbl_<prog>NNNN`, `<prog>NNNN`), and the program/file name. Exit 0 when the normalized
assembly of both pipes and the normalized BFRT schema are identical (same tables, actions, PHV, stages, binary
layout), i.e. the edit cannot change behaviour or resources.
"""
import json
import re
import sys
from pathlib import Path

GENERATED = re.compile(r'\b(tbl_)?(?:response_only\w*?)(\d{3,4})(_\d+)?\b')


def normalize(text):
    text = re.sub(r'run_id: "[0-9a-f]+"', 'run_id: "-"', text)
    names = {}

    def rename(match):
        key = match.group(0)
        if key not in names:
            names[key] = 'GEN%d' % len(names)
        return names[key]

    return GENERATED.sub(rename, text)


def schema(path):
    """BFRT tables sorted by name. Snapshot tables are excluded: bf-p4c emits them in a run-dependent order
    with run-dependent ids (observed on two compiles of the same c72 source)."""
    data = json.loads(path.read_text())
    tables = sorted((t for t in data['tables'] if '.snapshot.' not in t['name']), key=lambda t: t['name'])
    return dict(data, tables=tables)


def program(out, pipe):
    files = sorted(Path(out, pipe).glob('*.bfa'))
    if len(files) != 1:
        raise SystemExit('expected one .bfa in %s/%s' % (out, pipe))
    return files[0]


def main():
    a, b = sys.argv[1:3]
    same = True
    for pipe in ('p0', 'p1'):
        ta, tb = normalize(program(a, pipe).read_text()), normalize(program(b, pipe).read_text())
        if ta != tb:
            same = False
            la, lb = ta.splitlines(), tb.splitlines()
            diff = [i for i in range(min(len(la), len(lb))) if la[i] != lb[i]]
            print('%s: assembly differs (%d vs %d lines; first differing line %s)'
                  % (pipe, len(la), len(lb), diff[0] + 1 if diff else 'beyond common length'))
        else:
            print('%s: normalized assembly identical' % pipe)
    ja, jb = (normalize(json.dumps(schema(Path(x, 'bfrt.json')), sort_keys=True)) for x in (a, b))
    print('bfrt.json: %s' % ('identical' if ja == jb else 'differs'))
    same = same and ja == jb
    print('EQUIVALENT' if same else 'NOT EQUIVALENT')
    return 0 if same else 1


if __name__ == '__main__':
    raise SystemExit(main())
