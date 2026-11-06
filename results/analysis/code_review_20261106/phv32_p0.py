"""What occupies pipe 0's 32-bit normal PHV containers in b13 (from p0/logs/phv.json): per container, its gress, the
field slices it holds, how many bits are used, and how many slices are only written and never read in the MAU."""
import collections
import json
import sys
from pathlib import Path
out = Path(sys.argv[1] if len(sys.argv) > 1 else 'results/builds/b13/compile_local/out')
d = json.loads((out / 'p0/logs/phv.json').read_text())
rows = []
for c in d['containers']:
    if c['bit_width'] != 32 or c['container_type'] != 'normal':
        continue
    used = sum(s['slice_info']['msb'] - s['slice_info']['lsb'] + 1 for s in c['slices'])
    fields = sorted({s['field_slice']['field_name'] for s in c['slices']})
    mau_reads = sum(1 for s in c['slices'] for r in s.get('reads', []) if r['location']['type'] == 'mau')
    rows.append((c['gress'], c['phv_number'], used, fields, mau_reads))
print('32-bit normal containers in p0: %d' % len(rows))
by_gress = collections.Counter(r[0] for r in rows)
print('by gress: %s' % dict(by_gress))
print('bits used: %d of %d' % (sum(r[2] for r in rows), 32 * len(rows)))
for gress, n, used, fields, reads in sorted(rows, key=lambda r: (r[0], r[2])):
    print('%-7s W%-3d %2d/32 bits  mau-reads %-2d %s' % (gress, n, used, reads, ', '.join(fields)[:150]))
