#!/usr/bin/env python3
"""Find const-entry rows that can never match because an earlier row covers them (usage: shadowed_rows.py FILE.p4 [--remove OUT.p4]).

A row j is shadowed when an earlier row i matches every key value that j matches: per field, i is a wildcard,
or both are exact/masked values with i's mask a subset of j's mask and equal values under i's mask. Const
tables use first-match (entry order) priority, so removing j cannot change any lookup. Range keys and
unparsed values are never treated as covering.
"""
import importlib.util
import re
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location('rc', str(Path(__file__).with_name('row_coverage.py')))
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)
FULL = (1 << 128) - 1


def as_mask(v):
    if v[0] == 'any':
        return 0, 0
    if v[0] == 'exact':
        return v[1], FULL
    if v[0] == 'mask':
        return v[1], v[2]
    return None


def covers(i, j):
    for a, b in zip(i, j):
        ma, mb = as_mask(a), as_mask(b)
        if ma is None or mb is None:
            return False
        (va, ka), (vb, kb) = ma, mb
        if ka & ~kb:              # i constrains a bit that j leaves free
            return False
        if (va ^ vb) & ka:        # disagreement on a bit i constrains
            return False
    return True


def shadowed(text):
    out = {}
    for name, t in rc.tables(rc.strip_comments(text)).items():
        rows = t['rows']
        dead = [j for j in range(len(rows)) if any(len(rows[i]['values']) == len(rows[j]['values'])
                                                  and covers(rows[i]['values'], rows[j]['values'])
                                                  for i in range(j))]
        if dead:
            out[name] = dead
    return out


def main():
    text = Path(sys.argv[1]).read_text()
    found = shadowed(text)
    for name, rows in sorted(found.items()):
        print('%-36s %d shadowed rows: %s' % (name, len(rows), rows[:12]))
    print('total', sum(len(v) for v in found.values()))
    if len(sys.argv) > 3 and sys.argv[2] == '--remove':
        lines = text.split('\n')
        for name, dead in found.items():
            table = name.split('.', 1)[1]
            start = next(i for i, l in enumerate(lines) if re.search(r'\btable\s+%s\s*\{' % re.escape(table), l))
            first = next(i for i in range(start, len(lines)) if 'const entries' in lines[i]) + 1
            rows = []
            i = first
            while not lines[i].strip().startswith('}'):
                if lines[i].strip():
                    rows.append(i)
                i += 1
            assert len(rows) == len(rc.tables(rc.strip_comments(text))[name]['rows']), 'one row per line expected'
            for idx in sorted(dead, reverse=True):
                del lines[rows[idx]]
        text = '\n'.join(lines)
        assert not shadowed(text)
        Path(sys.argv[3]).write_text(text)
        print('wrote', sys.argv[3])

if __name__ == '__main__':
    main()
