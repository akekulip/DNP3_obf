#!/usr/bin/env python3
"""Row-level coverage of const-entries tables: which rows ever matched in the model regression.

Usage: row_coverage.py SOURCE.p4 OUT_JSON GATE_MODELS_DIR [...]
For every "Table X is hit|miss" in the model logs the following "Key:" lines give the looked-up values. Each
lookup is replayed against the table's const entries in source order (TCAM priority = entry order for these
const tables) and the first matching row is counted. Rows never matched are candidates for removal; removal is
then gated, since the regression is the specification and a never-matched row may still be a guard.
"""
import collections
import glob
import json
import lzma
import re
import sys
from pathlib import Path

HDR = re.compile(r':<\d+,(\d+),(\d+)>:(?:Ingress|Egress) : Table (\S+) is (hit|miss)')
KEY = re.compile(r':<\d+,\d+,\d+>:\t(?:--validity_check--)?(\S+?)(?:\[(\d+):(\d+)\])? = (0x[0-9A-Fa-f]+|\d+)')


def strip_comments(text):
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
    return re.sub(r'//[^\n]*', ' ', text)


def number(token):
    token = token.strip()
    m = re.match(r'^(?:(\d+)w)?(0x[0-9a-fA-F]+|\d+)$', token)
    if not m:
        return None
    return int(m.group(2), 0)


def parse_value(token):
    """('any',) | ('mask', value, mask) | ('range', lo, hi) | ('bool', v)"""
    token = token.strip()
    if token == '_':
        return ('any',)
    if token in ('true', 'false'):
        return ('mask', int(token == 'true'), 1)
    if '&&&' in token:
        v, m = token.split('&&&')
        return ('mask', number(v), number(m))
    if '..' in token:
        lo, hi = token.split('..')
        return ('range', number(lo), number(hi))
    v = number(token)
    if v is None:
        return ('unknown', token)
    return ('exact', v)


def split_top(text, sep=','):
    parts, depth, cur = [], 0, ''
    for c in text:
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        if c == sep and depth == 0:
            parts.append(cur)
            cur = ''
        else:
            cur += c
    parts.append(cur)
    return [p.strip() for p in parts]


def tables(text):
    out = {}
    ctrl = [(m.start(), m.group(1)) for m in re.finditer(r'^(?:control|parser)\s+(\w+)', text, re.M)]
    for m in re.finditer(r'\btable\s+(\w+)\s*\{', text):
        depth, pos = 1, m.end()
        while depth:
            depth += {'{': 1, '}': -1}.get(text[pos], 0)
            pos += 1
        body = text[m.end():pos - 1]
        if 'const entries' not in body:
            continue
        owner = [n for s, n in ctrl if s <= m.start()][-1]
        key = re.search(r'key\s*=\s*\{([^}]*)\}', body)
        fields = [f.split(':')[0].strip() for f in key.group(1).split(';') if f.strip()] if key else []
        ent = body[body.index('const entries'):]
        ent = ent[ent.index('{') + 1:]
        depth, i = 1, 0
        while depth:
            depth += {'{': 1, '}': -1}.get(ent[i], 0)
            i += 1
        ent = ent[:i - 1]
        rows = []
        for raw in [r for r in split_top(ent, ';') if r.strip()]:
            if ':' not in raw:
                continue
            lhs, action = raw.rsplit(':', 1) if raw.strip().startswith('(') is False else raw.split(':', 1)
            if raw.strip().startswith('('):
                close, depth = 0, 0
                for j, c in enumerate(raw):
                    depth += {'(': 1, ')': -1}.get(c, 0)
                    if depth == 0 and c == ')':
                        close = j
                        break
                lhs, action = raw[raw.index('(') + 1:close], raw[close + 1:].split(':', 1)[1]
            values = [parse_value(v) for v in split_top(lhs)]
            rows.append(dict(values=values, action=action.strip(), text=raw.strip()[:160]))
        out['%s.%s' % (owner, m.group(1))] = dict(fields=fields, rows=rows)
    return out


def matches(spec, value, width_mask=None):
    if spec[0] == 'any':
        return True
    if value is None:
        return None
    if spec[0] == 'exact':
        return value == spec[1]
    if spec[0] == 'mask':
        return (value & spec[2]) == (spec[1] & spec[2])
    if spec[0] == 'range':
        return spec[1] <= value <= spec[2]
    return None


def field_value(slices, name):
    """Reassemble a key field from logged slices; None if absent (the compiler may drop a key field)."""
    if name.endswith('.isValid()'):
        name = name[:-len('.isValid()')] + '.$valid'
    parts = slices.get(name)
    if not parts:
        return None
    value = 0
    for hi, lo, v in parts:
        value |= v << lo
    return value


def lines(path):
    opener = lzma.open if str(path).endswith('.xz') else open
    with opener(path, 'rt', errors='replace') as stream:
        yield from stream


def main():
    source, out_path, dirs = sys.argv[1], Path(sys.argv[2]), sys.argv[3:]
    text = strip_comments(Path(source).read_text().replace('\r\n', '\n'))
    tabs = tables(text)
    counts = {name: [0] * len(t['rows']) for name, t in tabs.items()}
    unresolved, lookups, logs = collections.Counter(), collections.Counter(), []

    def resolve(name, slices):
        t = tabs[name]
        values = [field_value(slices, f) for f in t['fields']]
        for i, row in enumerate(t['rows']):
            ok = True
            for spec, v in zip(row['values'], values):
                r = matches(spec, v)
                if r is None:
                    ok = None
                    break
                if not r:
                    ok = False
                    break
            if ok is None:
                unresolved[name] += 1
                return
            if ok:
                counts[name][i] += 1
                return

    for d in dirs:
        for run in sorted(glob.glob(str(Path(d) / 'model_*'))):
            raw = sorted(glob.glob(run + '/model_*.log'))
            path = raw[0] if raw else (sorted(glob.glob(run + '/model_*.log.xz')) or [None])[0]
            if path is None:
                continue
            logs.append(path)
            current, slices = None, None
            for line in lines(path):
                if current is not None:
                    k = KEY.search(line)
                    if k and ':Key:' not in line:
                        hi = int(k.group(2)) if k.group(2) else 0
                        lo = int(k.group(3)) if k.group(3) else 0
                        slices.setdefault(k.group(1), []).append((hi, lo, int(k.group(4), 0)))
                        continue
                    if ':Key:' in line:
                        continue
                    resolve(current, slices)
                    current = None
                m = HDR.search(line)
                if m and m.group(3) in tabs:
                    current, slices = m.group(3), {}
                    lookups[m.group(3)] += 1
            if current is not None:
                resolve(current, slices)
    report = dict(schema='lin-row-coverage-v1', source=source, logs=logs, tables={})
    total_rows = dead_rows = 0
    for name, t in sorted(tabs.items()):
        dead = [i for i, n in enumerate(counts[name]) if n == 0]
        total_rows += len(t['rows'])
        dead_rows += len(dead)
        report['tables'][name] = dict(fields=t['fields'], rows=len(t['rows']), lookups=lookups[name],
                                      unresolved=unresolved[name], matched_rows=len(t['rows']) - len(dead),
                                      never_matched=[dict(index=i, action=t['rows'][i]['action'],
                                                          text=t['rows'][i]['text']) for i in dead],
                                      counts=counts[name])
    report['total_rows'], report['never_matched_rows'] = total_rows, dead_rows
    out_path.write_text(json.dumps(report, indent=1) + '\n')
    print('const tables', len(tabs), 'rows', total_rows, 'never matched', dead_rows, 'logs', len(logs))
    for name, r in sorted(report['tables'].items(), key=lambda x: -len(x[1]['never_matched'])):
        print('%-40s rows %4d matched %4d lookups %7d unresolved %d' % (name, r['rows'], r['matched_rows'],
                                                                         r['lookups'], r['unresolved']))


if __name__ == '__main__':
    main()
