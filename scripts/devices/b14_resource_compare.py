#!/usr/bin/env python3
"""Tofino-1 resources of bf-p4c builds, per pipe and gress, side by side (b13 vs the SBO-free b14 probes).

  python3 scripts/devices/b14_resource_compare.py LABEL=OUT [LABEL=OUT ...] [--json FILE]

OUT is a bf-p4c -o directory. Every number comes from the compiler's own output; the log lines are printed:
  stages      p*/logs/table_summary.log, the last 'Table allocation done' block (stages per gress, critical path)
  MAU totals  p*/logs/mau.resources.log, the "Totals" row (both gresses of the pipe; Meter ALU = stateful ALUs)
  PHV         the last p*/logs/phv_allocation_summary_*.log: the "Usage for 8b/16b/32b" and "Overall PHV Usage" rows,
              the tagalong "Total" row, and normal/tagalong containers per gress counted from the allocation table's
              Gress column
  per gress   p*/logs/resources.json units (SRAM, TCAM, hash distribution units, meter ALUs, logical table IDs), each
              unit's user mapped to ingress/egress by p*/context.json "direction". On Tofino 1 pipe 0 ingress is N,
              pipe 0 egress E, pipe 1 ingress T, pipe 1 egress x; compiler-generated tables count with their gress.
              The per-gress sums are checked against the Totals row.
"""
import collections
import json
from pathlib import Path
import re
import sys

LABEL = {('p0', 'ingress'): 'N', ('p0', 'egress'): 'E', ('p1', 'ingress'): 'T', ('p1', 'egress'): 'x'}
TOTAL_COLS = ('Exact Match Input xbar', 'Ternary Match Input xbar', 'Hash Bit', 'Hash Dist Unit', 'Gateway', 'SRAM',
              'Map RAM', 'TCAM', 'VLIW Instr', 'Meter ALU', 'Logical TableID')
UNITS = (('sram', 'rams', 'srams', 'SRAM'), ('tcam', 'tcams', 'tcams', 'TCAM'),
         ('hash_dist', 'hash_distribution_units', 'units', 'Hash Dist Unit'), ('salu', 'meter_alus', 'meters', 'Meter ALU'))


def cite(path, lineno, line):
    return '%s:%d: %s' % (path, lineno, re.sub(r'\s+', ' ', line.strip()))


def gress(name, direction, stage_tables):
    """ingress/egress of a resource user: its table's context.json direction (hash users carry mangled short names
    such as rc_t_sel751_8, so those are matched by prefix to a logical table of the same stage)."""
    for n in (name, name.split('$')[0]):
        if n in direction:
            return direction[n]
    short = re.sub(r'_\d+$', '', name)
    hits = {direction.get(t) for t in stage_tables if t.split('.')[-1].startswith(short) or t.endswith('.' + name)}
    return hits.pop() if len(hits) == 1 else 'unknown'


def pipe_report(out, pipe):
    logs = Path(out, pipe, 'logs')
    rep, lines = {}, []
    ts = logs / 'table_summary.log'
    tl = ts.read_text().split('\n')
    last = max(i for i, l in enumerate(tl) if l.startswith('Table allocation done'))   # the final allocation round
    lines += [cite(ts, i + 1, tl[i]) for i in range(last, last + 5)]
    grab = lambda pat: int(re.search(pat, '\n'.join(tl[last:last + 6])).group(1))
    rep['stages'] = grab(r'Number of stages in table allocation: (\d+)')
    rep['stages_ingress'] = grab(r'stages for ingress table allocation: (\d+)')
    rep['stages_egress'] = grab(r'stages for egress table allocation: (\d+)')
    rep['critical_path'] = grab(r'Critical path length through the table dependency graph: (\d+)')

    mr = logs / 'mau.resources.log'
    ml = mr.read_text().split('\n')
    header = next(i for i, l in enumerate(ml) if l.startswith('| Stage Number'))
    cols = [c.strip() for c in ml[header].strip().strip('|').split('|')]
    tot = next(i for i in range(header, len(ml)) if ml[i].lstrip('| ').startswith('Totals'))
    lines += [cite(mr, header + 1, ml[header]), cite(mr, tot + 1, ml[tot])]
    vals = [c.strip() for c in ml[tot].strip().strip('|').split('|')]
    rep['mau_totals'] = {c: int(v) for c, v in zip(cols, vals) if c in TOTAL_COLS}
    rep['per_stage'] = collections.defaultdict(list)
    for l in ml[header + 2:tot]:
        f = [c.strip() for c in l.strip().strip('|').split('|')]
        if f and f[0].isdigit():
            for c in ('Hash Dist Unit', 'Meter ALU', 'SRAM', 'TCAM'):
                rep['per_stage'][c].append(int(f[cols.index(c)]))
    rep['per_stage'] = dict(rep['per_stage'])

    ps = max(logs.glob('phv_allocation_summary_*.log'), key=lambda f: int(f.stem.rsplit('_', 1)[1]))   # final round
    pl = ps.read_text().split('\n')
    phv = {}
    for i, l in enumerate(pl):
        m = re.match(r'\|\s*(Usage for (8b|16b|32b)|Overall PHV Usage)\s*\|\s*(\d+)\s*\(([\d. e+]+)%\)\s*\|\s*(\d+)[^|]*\|'
                     r'\s*(\d+)[^|]*\|\s*(\d+)', l)
        if m:
            phv[m.group(2) or 'all'] = dict(containers=int(m.group(3)), percent=float(m.group(4)), bits=int(m.group(5)),
                                            bits_ingress=int(m.group(6)), bits_egress=int(m.group(7)))
            lines.append(cite(ps, i + 1, l))
        m = re.match(r'\|\s*Total\|\s*\|\s*(\d+)[^|]*\|\s*(\d+)[^|]*\|\s*(\d+)', l)
        if m:
            phv['tagalong_containers_8_16_32'] = [int(m.group(k)) for k in (1, 2, 3)]
            lines.append(cite(ps, i + 1, l))
        m = re.match(r'\|\s*(\d+)\|\s*([IE]?)\|', l)
        if m and int(m.group(1)) < 8:
            phv.setdefault('tagalong_collections', {})[m.group(1)] = m.group(2) or '-'
    seen = set()
    for l in pl:
        m = re.match(r'\|(T?[BHW])(\d+)\s*\|([IE])[-A-Z]*\s*\|', l)
        if m:
            seen.add((m.group(3), m.group(1), m.group(2)))
    per = collections.Counter((g, k) for g, k, _ in seen)
    phv['containers_by_gress'] = {g: {k: per[(g, k)] for k in ('B', 'H', 'W', 'TB', 'TH', 'TW')} for g in 'IE'}
    rep['phv'] = phv

    direction = {t['name']: t['direction'] for t in json.loads(Path(out, pipe, 'context.json').read_text())['tables']}
    stages = json.loads((logs / 'resources.json').read_text())['resources']['mau']['mau_stages']
    use = collections.defaultdict(collections.Counter)
    users = collections.defaultdict(set)
    for s in stages:
        names = [t['table_name'] for t in s['logical_tables']['ids']]
        for t in names:
            use[gress(t, direction, names)]['logical'] += 1
        for label, kind, key, _ in UNITS:
            for unit in s[kind][key]:
                owners = {gress(u['used_by'], direction, names) for u in unit['usages']}
                use['/'.join(sorted(owners))][label] += 1             # a unit is counted once
                if label == 'salu':
                    users['/'.join(sorted(owners))].update(u['used_by'] for u in unit['usages'])
    rep['per_gress'] = {g: dict(use[g]) for g in sorted(use)}
    rep['stateful_users'] = {g: sorted(u) for g, u in users.items()}
    check = {}
    for label, _, _, col in UNITS + (('logical', None, None, 'Logical TableID'),):
        check[col] = (sum(use[g][label] for g in use), rep['mau_totals'][col])
    rep['per_gress_check'] = {c: dict(per_gress_sum=a, totals_row=b, ok=a == b) for c, (a, b) in check.items()}
    return rep, lines


def report(out):
    reps, lines = {}, []
    for pipe in ('p0', 'p1'):
        reps[pipe], l = pipe_report(Path(out), pipe)
        lines += l
    return reps, lines


def main():
    args = [a for a in sys.argv[1:] if '=' in a and not a.startswith('--')]
    js = sys.argv[sys.argv.index('--json') + 1] if '--json' in sys.argv else None
    builds = collections.OrderedDict((a.split('=', 1)[0], report(a.split('=', 1)[1])) for a in args)
    for label, (reps, lines) in builds.items():
        print('== %s' % label)
        for l in lines:
            print('  ' + l)
        for pipe in ('p0', 'p1'):
            bad = {c: v for c, v in reps[pipe]['per_gress_check'].items() if not v['ok']}
            print('  %s per-gress sums vs Totals: %s' % (pipe, 'all equal' if not bad else 'MISMATCH %s' % bad))
    print()
    print('| build | pipe | stages ig/eg (crit) | PHV containers 8/16/32 (all, %) | PHV bits ig/eg | tagalong 8/16/32 '
          '| SRAM | TCAM | hash dist | hash bits | SALU | gateways | logical IDs |')
    print('|' + '---|' * 13)
    for label, (reps, _) in builds.items():
        for pipe in ('p0', 'p1'):
            r, p = reps[pipe], reps[pipe]['phv']
            t = r['mau_totals']
            print('| %s | %s | %d/%d (%d) | %s (%d, %.1f%%) | %d/%d | %s | %d | %d | %d | %d | %d | %d | %d |' % (
                label, pipe, r['stages_ingress'], r['stages_egress'], r['critical_path'],
                '/'.join('%d' % p[k]['containers'] for k in ('8b', '16b', '32b')), p['all']['containers'],
                p['all']['percent'], p['all']['bits_ingress'], p['all']['bits_egress'],
                '/'.join(map(str, p['tagalong_containers_8_16_32'])), t['SRAM'], t['TCAM'], t['Hash Dist Unit'],
                t['Hash Bit'], t['Meter ALU'], t['Gateway'], t['Logical TableID']))
    print()
    print('| build | gress | stages | PHV normal B/H/W | PHV tagalong TB/TH/TW | SRAM | TCAM | hash dist | SALU | logical IDs |')
    print('|' + '---|' * 10)
    for label, (reps, _) in builds.items():
        for (pipe, g), c in LABEL.items():
            r = reps[pipe]
            u = r['per_gress'].get(g, {})
            cg = r['phv']['containers_by_gress'][g[0].upper()]
            print('| %s | %s (%s %s) | %d | %d/%d/%d | %d/%d/%d | %d | %d | %d | %d | %d |' % (
                label, c, pipe, g, r['stages_' + g], cg['B'], cg['H'], cg['W'], cg['TB'], cg['TH'], cg['TW'],
                u.get('sram', 0), u.get('tcam', 0), u.get('hash_dist', 0), u.get('salu', 0), u.get('logical', 0)))
        for pipe in ('p0', 'p1'):
            r = reps[pipe]
            other = {g: v for g, v in r['per_gress'].items() if g not in ('ingress', 'egress')}
            print('|   %s per stage: hash dist %s, SALU %s; tagalong collections %s%s' % (
                pipe, r['per_stage']['Hash Dist Unit'], r['per_stage']['Meter ALU'], r['phv'].get('tagalong_collections'),
                '; UNATTRIBUTED %s' % other if other else ''))
    if js:
        Path(js).write_text(json.dumps({k: v[0] for k, v in builds.items()}, indent=1) + '\n')


if __name__ == '__main__':
    main()
