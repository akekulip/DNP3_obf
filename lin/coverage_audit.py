#!/usr/bin/env python3
"""Which compiled tables and actions the model actually used across a set of gate runs.

Usage: coverage_audit.py BUILD_OUT OUT_JSON GATE_MODELS_DIR [GATE_MODELS_DIR ...]
BUILD_OUT is a compile_local/out with p0/p1 context.json; each GATE_MODELS_DIR holds model_<driver>_* dirs with
model_*.log (or .log.xz). Counts every "Table X is hit|miss" and "Execute [Default ]Action: X" line, and
lists compiled tables never applied and declared actions never executed. A table never applied in the full
regression is dead or untested; the report does not decide which.
"""
import collections
import glob
import json
import lzma
import re
import sys
from pathlib import Path

# <chip,pipe,stage>; a table is 'hit', 'miss', 'inhibited by a gateway condition' or 'not active(...)'
TABLE = re.compile(r':<\d+,(\d+),(\d+)>:(?:Ingress|Egress) : Table (\S+) is (hit|miss|inhibited|not active)')
ACTION = re.compile(r':<\d+,(\d+),(\d+)>:Execute (Default )?Action: (\S+)')


def lines(path):
    opener = lzma.open if str(path).endswith('.xz') else open
    with opener(path, 'rt', errors='replace') as stream:
        for line in stream:
            yield line


def main():
    out, report_path, dirs = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:]
    compiled = {}
    for pipe in ('p0', 'p1'):
        ctx = json.loads((out / pipe / 'context.json').read_text())
        for t in ctx['tables']:
            if t.get('table_type') != 'match':
                continue
            compiled[(pipe, t['name'])] = dict(direction=t.get('direction'),
                                              actions=[a['name'] for a in t.get('actions', [])],
                                              stages=sorted({s.get('stage_number') for s in t.get('stage_tables', [])}))
    applied, hit, executed, logs = collections.Counter(), collections.Counter(), collections.Counter(), []
    for d in dirs:
        for run in sorted(glob.glob(str(Path(d) / 'model_*'))):
            raw = sorted(glob.glob(run + '/model_*.log'))
            path = raw[0] if raw else (sorted(glob.glob(run + '/model_*.log.xz')) or [None])[0]
            if path is None:
                continue
            logs.append(path)
            for line in lines(path):
                m = TABLE.search(line)
                if m:
                    key = ('p%s' % m.group(1), m.group(3))
                    if m.group(4) in ('hit', 'miss'):
                        applied[key] += 1
                    if m.group(4) == 'hit':
                        hit[key] += 1
                    continue
                m = ACTION.search(line)
                if m:
                    executed[('p%s' % m.group(1), m.group(4))] += 1
    tables = {}
    for (pipe, name), info in sorted(compiled.items()):
        short = name.split('.')[-1]
        tables['%s:%s' % (pipe, name)] = dict(
            info, applied=applied.get((pipe, name), 0), hit=hit.get((pipe, name), 0),
            actions_executed={a: executed.get((pipe, a), 0) + executed.get((pipe, a.split('.')[-1]), 0)
                              for a in info['actions']})
    never_applied = [k for k, v in tables.items() if v['applied'] == 0]
    never_hit = [k for k, v in tables.items() if v['applied'] and v['hit'] == 0]
    dead_actions = sorted({(k.split(':')[0], a) for k, v in tables.items() for a, n in v['actions_executed'].items()
                           if n == 0 and a not in ('NoAction',)})
    report = dict(schema='lin-coverage-audit-v1', build_out=str(out), logs=logs, tables=tables,
                  never_applied=never_applied, applied_never_hit=never_hit,
                  actions_never_executed=['%s:%s' % x for x in dead_actions])
    report_path.write_text(json.dumps(report, indent=1) + '\n')
    print('logs', len(logs), 'compiled match tables', len(tables), 'never applied', len(never_applied),
          'applied but never hit', len(never_hit), 'declared actions never executed', len(dead_actions))


if __name__ == '__main__':
    main()
