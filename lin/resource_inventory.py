#!/usr/bin/env python3
"""Per-control resources, placed stages and dependency depth of a bf-p4c build (usage: resource_inventory.py OUT [OUT2]).

OUT is a bf-p4c -o directory. Resources come from p*/logs/resources.json, placement from table_summary.log,
dependency depth from the final section of table_dependency_graph.log (match, action and output edges cost one
stage; control and anti edges cost none). With OUT2 the second build is printed under the first.
"""
import collections
import json
import re
import sys
from pathlib import Path

CONTROLS = (('n_Ingress', 'N'), ('r_Egress', 'E'), ('t_Ingress', 'T'), ('x_Egress', 'x'))
COST = {'IXBAR_READ': 1, 'ACTION_READ': 1, 'OUTPUT': 1}
KEYS = ('stages', 'depth', 'logical', 'sram', 'tcam', 'salu', 'xbar_ex', 'xbar_tern')


def control(name):
    return next((c for prefix, c in CONTROLS if name.startswith(prefix)), None)


def inventory(out):
    rows = {}
    for pipe in ('p0', 'p1'):
        logs = Path(out, pipe, 'logs')
        use = collections.defaultdict(collections.Counter)
        for s in json.loads((logs / 'resources.json').read_text())['resources']['mau']['mau_stages']:
            for kind, key, label in (('rams', 'srams', 'sram'), ('tcams', 'tcams', 'tcam'),
                                     ('meter_alus', 'meters', 'salu')):
                for unit in s[kind][key]:
                    for u in unit['usages']:
                        use[control(u['used_by'])][label] += 1
            for b in s['xbar_bytes']['bytes']:
                for u in b['usages']:
                    use[control(u['used_by'])]['xbar_ex' if b['byte_type'] == 'exact' else 'xbar_tern'] += 1
            for t in s['logical_tables']['ids']:
                use[control(t['table_name'])]['logical'] += 1
        summary = (logs / 'table_summary.log').read_text().split('Critical path length through the table dependency graph: ')[-1]
        for stage, name in re.findall(r'\|\s*(\d+)\s*\|\s*\[[^\]]*\]\s*\|\s*(\S+)\s*\|', summary.split('Number of tables allocated')[1]):
            c = control(name)
            use[c]['stages'] = max(use[c]['stages'], int(stage) + 1)
        lines = (logs / 'table_dependency_graph.log').read_text().split('\n')
        start = max(i for i, l in enumerate(lines) if l.strip() == 'Stage #0')
        preds, names, cur = collections.defaultdict(list), {}, None
        for l in lines[start:]:
            m = re.match(r'\s{4,}(\S+) \((\S+)\)', l)
            if m and not l.strip().startswith('-'):
                cur, names[m.group(1)] = m.group(1), m.group(2)
                continue
            m = re.match(r'\s*- Edge (\S+) (\S+) \(', l)
            if m and cur:
                preds[cur].append((m.group(2), COST.get(m.group(1), 0)))
        depth = {}

        def d(n):
            if n not in depth:
                depth[n] = 0
                depth[n] = max([d(p) + w for p, w in preds.get(n, [])] or [0])
            return depth[n]
        for n in names:
            c = control(names[n])
            use[c]['depth'] = max(use[c]['depth'], d(n) + 1)
        phv = [(x['bit_width'], x['containers_occupied'])
               for x in json.loads((logs / 'metrics.json').read_text())['phv']['normal']]
        for c in ('N', 'E') if pipe == 'p0' else ('T', 'x'):
            rows[c] = {k: use[c][k] for k in KEYS}
        rows[pipe + '_phv'] = phv
    return rows


def show(label, rows):
    print(label)
    print('  %-3s' % '' + ''.join('%10s' % k for k in KEYS))
    for c in ('N', 'E', 'T', 'x'):
        print('  %-3s' % c + ''.join('%10d' % rows[c][k] for k in KEYS))
    print('  PHV 8/16/32-bit containers  p0 %s  p1 %s' % (rows['p0_phv'], rows['p1_phv']))


def main():
    for out in sys.argv[1:]:
        show(out, inventory(out))


if __name__ == '__main__':
    main()
