"""Headline resources per build and pipe from resource_compare.json (scripts/devices/b14_resource_compare.py output)."""
import json
import sys
from pathlib import Path
d = json.loads((Path(__file__).parent / 'resource_compare.json').read_text())
cols = ('stages_ingress', 'stages_egress', 'critical_path')
mau = ('SRAM', 'TCAM', 'Meter ALU', 'Logical TableID', 'VLIW Instr', 'Hash Dist Unit', 'Gateway')
print('| build | pipe | ingress stages | egress stages | critical path | PHV 32b containers | PHV all | ' + ' | '.join(mau) + ' |')
print('|' + '---|' * (7 + len(mau)))
for build, pipes in d.items():
    for pipe in ('p0', 'p1'):
        p = pipes[pipe]
        print('| %s | %s | %s | %s | %s | %d (%.1f%%) | %d (%.1f%%) | %s |' % (
            build, pipe, *(p[c] for c in cols), p['phv']['32b']['containers'], p['phv']['32b']['percent'],
            p['phv']['all']['containers'], p['phv']['all']['percent'], ' | '.join(str(p['mau_totals'][m]) for m in mau)))
