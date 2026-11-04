#!/usr/bin/env python3
"""Flag deparser-read intrinsic metadata that shares PHV bits with another field (usage: overlay_audit.py OUT...).

bf-p4c may overlay a field on intrinsic deparser metadata (drop_ctl, mirror_type, ...) when it thinks the intrinsic is
dead before its first write. On a path that never writes it, the deparser then reads the other field's bits: b5's
m.has_mss (parser-set 1 on SYN) landed on eg drop_ctl bit 0 and every SYN was dropped. OUT is a bf-p4c -o directory.
"""
import json
import sys
from pathlib import Path

PREFIXES = ('eg_intr_md_for_dprsr.', 'ig_intr_md_for_dprsr.', 'eg_intr_md_for_oport.', 'ig_intr_md_for_tm.')


def overlaps(out):
    found = []
    pipes = sorted(p.name for p in Path(out).iterdir() if p.name.startswith('p') and (p / 'logs' / 'phv.json').is_file())
    if not pipes:
        raise FileNotFoundError('%s has no p*/logs/phv.json: not a bf-p4c output, nothing was audited' % out)
    for pipe in pipes:
        for c in json.loads(Path(out, pipe, 'logs', 'phv.json').read_text())['containers']:
            slices = [(s['field_slice']['field_name'], s['slice_info']['lsb'], s['slice_info']['msb']) for s in c['slices']]
            for name, lo, hi in slices:
                if not name.startswith(PREFIXES):
                    continue
                for other, olo, ohi in slices:
                    if other != name and olo <= hi and lo <= ohi:
                        found.append((pipe, c['phv_number'], name, other))
    return found


def main():
    bad = False
    for out in sys.argv[1:]:
        hits = overlaps(out)
        print('%s: %d intrinsic overlays' % (out, len(hits)))
        for h in hits:
            print('   %s PHV %d  %s  <->  %s' % h)
        bad |= bool(hits)
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
