#!/usr/bin/env python3
"""Derive the switch's READ padding constants from the planner manifests (Dr. Lin's procedure -> P4).

usage: derive_boundary.py SOURCE.p4 OUT.p4 [--x-only] [--manifests DIR]

DIR (default evidence/boundary_01) holds manifest_mixed.json and manifest_integrity.json written by
lin/boundary_evidence.py. x's prefix construction (both shapes) is rewritten from the manifests' `switch` blocks;
without --x-only, E's image-length constants are rewritten too. Refuses (exit 2) on any manifest this generator
does not support: odd prefix, non-zero prefix blocks after block 0, a block CRC other than 0xFFFF, or a prefix whose
block 0 is not full. Every anchor in SOURCE must match exactly once.
"""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent


class Refused(Exception):
    pass


def load(directory):
    shapes = {}
    for name in ('mixed', 'integrity'):
        manifest = json.loads((directory / ('manifest_%s.json' % name)).read_text())
        if manifest.get('status') != 'valid' or manifest.get('construction') != 'prefix-switch':
            raise Refused('%s: not a valid prefix-switch manifest' % name)
        sw = manifest['switch']
        if not sw['parity_ok'] or sw['prefix_octets'] % 2:
            raise Refused('%s: odd prefix' % name)
        if sw['prefix_user_octets'] < 16:
            raise Refused('%s: prefix block 0 is not full (16 user octets); not this generator\'s layout' % name)
        blocks = sw['prefix_blocks']
        if not blocks or any(not b['all_zero'] or b['crc_field'] != 0xffff for b in blocks):
            raise Refused('%s: prefix blocks after block 0 must be zero data with CRC 0xFFFF' % name)
        if any(len(b['data_hex']) != 32 for b in blocks[:-1]):
            raise Refused('%s: only the last prefix block may be partial' % name)
        if sw['continuation_slot_hex'] != '00000000':
            raise Refused('%s: the native header slot must be four zero octets (x writes 32w0)' % name)
        header = bytes.fromhex(sw['block0_synthetic_hex'])
        if len(header) != 11 or any(header[7:]):
            raise Refused('%s: block 0 synthetic octets must be a 7-octet header + 4 zero octets' % name)
        last = len(blocks[-1]['data_hex']) // 2
        shapes[name] = dict(link_len=sw['prefix_link_len'], native_link_len=sw['native_link_len'],
                            crc_delta=sw['link_crc_delta'], padobj=int.from_bytes(header[:7], 'big'),
                            full_blocks=len(blocks) - (last != 16), partial=0 if last == 16 else last,
                            ip_len=sw['image_ip_len'], native_ip_len=sw['native_ip_len'], len_delta=sw['len_delta'],
                            image=sw['image_total'], native=sw['image_total'] - sw['prefix_octets'],
                            e_first_object=bytes.fromhex(sw['e_first_object_hex']))
    if shapes['mixed']['native'] != 91 or shapes['integrity']['native'] != 134:
        raise Refused('manifests are not the 91/134-octet relay READ shapes')
    return shapes


class Source:
    def __init__(self, text):
        self.text = text

    def sub(self, old, new):
        if self.text.count(old) != 1:
            raise Refused('anchor matched %d times: %r' % (self.text.count(old), old[:90]))
        self.text = self.text.replace(old, new)


def derive_x(src, m, i):
    stack = max(m['full_blocks'], i['full_blocks'])

    def partial_header(tag, octets):
        return 'header x_zp%s_h { bit<%d> d; bit<16> crc; }' % (tag, 8 * octets) if octets else ''

    src.sub('bit<56> padobj; bit<32> padobj2; }   // mixed prefix block 0 (16 B)',
            'bit<56> padobj; bit<32> padobj2; }   // READ prefix block 0 (16 B, both shapes)')
    src.sub('''header x_pl_u2_h { bit<2> tp_ff; bit<6> tp_seq; bit<32> app; bit<56> padobj; }                   // full prefix block 0 (12 B)
header x_pl_z_h {
    bit<64> w0;
    bit<64> w1;
    bit<48> w2;
}
// mixed prefix blocks 1-2 (22 B)
''', '''/* READ prefix after block 0 (derived from the planner manifests by lin/derive_boundary.py): zero data blocks with
   CRC 0xFFFF; their words sum to 0 in the TCP checksum, so they are not listed there. d is only ever 0, so bf-p4c
   keeps it in the zero container. */
header x_zb_h { bit<128> d; bit<16> crc; }
%s
%s
''' % (partial_header('m', m['partial']), partial_header('i', i['partial'])))
    src.sub('''    x_pl_u_h plu;
    x_pl_u2_h plu2;
                     x_crc_h pluc;
                     x_pl_z_h plz;
''', '''    x_pl_u_h plu;
                     x_crc_h pluc;
                     x_zb_h[%d] zb;
%s%s''' % (stack, '                     x_zpm_h zpm;\n' if m['partial'] else '',
            '                     x_zpi_h zpi;\n' if i['partial'] else ''))
    src.sub('m.pl_uc = hash_pl_uc.get({2w1, hdr.rh.tp_seq, hdr.rh.app_ff, hdr.rh.app_seq, hdr.rh.func, hdr.rh.iin, '
            '56w283678295202052, 32w0});',
            'm.pl_uc = hash_pl_uc.get({2w1, hdr.rh.tp_seq, hdr.rh.app_ff, hdr.rh.app_seq, hdr.rh.func, hdr.rh.iin, '
            '56w0x%014x, 32w0});' % m['padobj'])
    src.sub('m.pl_uc2 = hash_pl_uc2.get({2w1, hdr.rh.tp_seq, hdr.rh.app_ff, hdr.rh.app_seq, hdr.rh.func, hdr.rh.iin, '
            '56w283678295196420});',
            'm.pl_uc2 = hash_pl_uc2.get({2w1, hdr.rh.tp_seq, hdr.rh.app_ff, hdr.rh.app_seq, hdr.rh.func, hdr.rh.iin, '
            '56w0x%014x, 32w0});' % i['padobj'])
    src.sub('    action pad_full() { m.pad = 1; m.full = 1; m.fl = 1; m.p1_res = 2w1; }',
            '    action pad_full() { m.pad = 1; m.full = 1; m.mx = 1; m.p1_res = 2w1; }')

    def zeros(shape, tag):
        lines = ['        hdr.zb[%d].setValid(); hdr.zb[%d].d = 0; hdr.zb[%d].crc = 16w0xffff;' % (k, k, k)
                 for k in range(shape['full_blocks'])]
        if shape['partial']:
            lines.append('        hdr.zp%s.setValid(); hdr.zp%s.d = 0; hdr.zp%s.crc = 16w0xffff;' % (tag, tag, tag))
        return '\n'.join(lines)

    def prefix(name, shape, tag, hash_field):
        return '''    action %s() {   // %d -> %d octets: prefix frame %d (LEN %d) + native frame %d
        hdr.pll.setValid(); hdr.pll.start = 16w0x0564; hdr.pll.len = 8w%d; hdr.pll.ctrl = hdr.dl.ctrl;
        hdr.pll.dst = hdr.dl.dst; hdr.pll.src = hdr.dl.src; hdr.pll.crc = hdr.dl.crc ^ 16w%d;
        hdr.plu.setValid(); hdr.plu.tp_ff = 2w1; hdr.plu.tp_seq = hdr.rh.tp_seq;
        hdr.plu.app = hdr.rh.app_ff ++ hdr.rh.app_seq ++ hdr.rh.func ++ hdr.rh.iin;
        hdr.plu.padobj = 56w0x%014x; hdr.plu.padobj2 = 32w0;
        hdr.pluc.setValid(); hdr.pluc.crc = m.%s[7:0] ++ m.%s[15:8];
%s
        hdr.rh.tp_ff = 2w2; hdr.rh.tp_seq = m.co_seq; hdr.rh.app_ff = 4w0; hdr.rh.app_seq = 4w0;
        hdr.rh.func = 8w0; hdr.rh.iin = 16w0;
        hdr.c0.crc = m.co_c0[7:0] ++ m.co_c0[15:8];
        hdr.ip.len = 16w%d; m.len_delta = 16w%d;
    }''' % (name, shape['native'], shape['image'], shape['len_delta'], shape['link_len'], shape['native'],
            shape['link_len'], shape['crc_delta'], shape['padobj'], hash_field, hash_field, zeros(shape, tag),
            shape['ip_len'], shape['len_delta'])

    text = src.text
    start = text.index('    action prefix_mx() {')
    end = text.index('    table prefix_mx_t {')
    src.text = text[:start] + prefix('prefix_mx', m, 'm', 'pl_uc') + '\n' + text[end:]
    text = src.text
    start = text.index('    action prefix_full() {')
    end = text.index('    table prefix_full_t {')
    src.text = text[:start] + prefix('prefix_full', i, 'i', 'pl_uc2') + '\n' + text[end:]

    src.sub('    Checksum() ip_new; Checksum() tcp_mx; Checksum() tcp_full; Checksum() tcp_ctl;',
            '    Checksum() ip_new; Checksum() tcp_mx; Checksum() tcp_ctl;')
    src.sub('''        if (m.mx == 1w1) {   // mixed: 50-B prefix (the 22-B constant remainder is folded into m.len_delta)''',
            '''        if (m.mx == 1w1) {   // READ prefix (both shapes): the zero blocks after block 0 add nothing to the sum''')
    text = src.text
    start = text.index('        if (m.fl == 1w1) {  // full: 24-B prefix')
    end = text.index('        if (m.ctl == 1w1) {')
    src.text = text[:start] + text[end:]
    src.sub('        pkt.emit(hdr.pll); pkt.emit(hdr.plu); pkt.emit(hdr.plu2); pkt.emit(hdr.pluc); pkt.emit(hdr.plz);',
            '        pkt.emit(hdr.pll); pkt.emit(hdr.plu); pkt.emit(hdr.pluc); pkt.emit(hdr.zb);%s%s' % (
                ' pkt.emit(hdr.zpm);' if m['partial'] else '', ' pkt.emit(hdr.zpi);' if i['partial'] else ''))
    src.sub('                  bit<1> fl;\n', '')
    src.sub('        m.fl = 0;\n', '')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--x-only', action='store_true')
    parser.add_argument('--manifests', type=Path, default=ROOT / 'evidence/boundary_01')
    args = parser.parse_args()
    try:
        shapes = load(args.manifests)
        src = Source(args.source.read_text())
        derive_x(src, shapes['mixed'], shapes['integrity'])
        if not args.x_only:
            derive_e(src, shapes['mixed'], shapes['integrity'])
    except Refused as error:
        print('REFUSED:', error, file=sys.stderr)
        return 2
    args.out.write_text(src.text)
    print('wrote', args.out, '(x%s)' % ('' if args.x_only else ' + E'))
    return 0


def u32(value):
    return value & 0xffffffff


def negative_range_cover(n):
    """Fewest aligned ternary (value, mask) pairs covering the 32-bit two's-complement range [-n, -1]."""
    low, out = u32(-n), []
    while low <= 0xffffffff:
        size = 1
        while low % (size * 2) == 0 and low + size * 2 - 1 <= 0xffffffff:
            size *= 2
        out.append((low, u32(~(size - 1))))
        low += size
    return out


# c72's prepared READ images, as E knows them: first-frame LEN and image length per relay native length
C72 = {91: dict(len=0x27, image=141), 134: dict(len=0x11, image=158)}
C72_FIRST_OBJECT = (0x01, 0x02, 0x01, 0x00, 0x04)   # G1V2, qualifier 01, start 1024


def derive_e(src, m, i):
    """E recognises a prepared image by its first frame (LEN + first object header) and maps sequence space by the
    image length; every such constant is rewritten from the manifest. Rows keyed on native lengths stay."""
    for shape in (m, i):
        old, new = C72[shape['native']], shape
        obj = tuple(new['e_first_object'])
        anchor = '8w0x%02x:read_pp;' % old['len']
        if src.text.count(anchor) != 2:              # parser states dl and dl_mid
            raise Refused('E parser: %s matched %d times, expected 2' % (anchor, src.text.count(anchor)))
        src.text = src.text.replace(anchor, '8w0x%02x:read_pp;' % new['link_len'])
        for fin, flags in ((1, '8w0x01 &&& 8w0x01'), (0, '8w0x00 &&& 8w0x01')):   # leff = ip.len - 52 - growth [+ FIN]
            src.sub('(%s, true, 8w0x%02x, true, 8w0x%02x, 8w0x%02x, 8w0x%02x, 4w8) : leff_off(32w0x%08x);'
                    % ((flags, old['len']) + C72_FIRST_OBJECT[:3] + (u32(shape['native'] - old['image'] - 52 + fin),)),
                    '(%s, true, 8w0x%02x, true, 8w0x%02x, 8w0x%02x, 8w0x%02x, 4w8) : leff_off(32w0x%08x);'
                    % ((flags, new['link_len']) + obj[:3] + (u32(-new['len_delta'] - 52 + fin),)))
        src.sub('(16w0x0564,8w0x%02x,8w0x40&&&8w0xC0,8w0xC0&&&8w0xF0,8w0x81,%s):read_shape();'
                % (old['len'], ','.join('8w0x%02x' % b for b in C72_FIRST_OBJECT)),
                '(16w0x0564,8w0x%02x,8w0x40&&&8w0xC0,8w0xC0&&&8w0xF0,8w0x81,%s):read_shape();'
                % (new['link_len'], ','.join('8w0x%02x' % b for b in obj)))
        src.sub('(1, 0, 8w0x%02x) : set_ina(%d);' % (old['len'], old['image']),
                '(1, 0, 8w0x%02x) : set_ina(%d);' % (new['link_len'], new['image']))
        src.sub('(1, _, 8w0x%02x): fwd_prep_read(32w0x%08x, 32w%d);' % (old['len'], u32(-old['image']), old['image']),
                '(1, _, 8w0x%02x): fwd_prep_read(32w0x%08x, 32w%d);' % (new['link_len'], u32(-new['image']), new['image']))
        src.sub('(_, _, 32w0x%08x, 0, 32w0, _, _, _, _, _, _): out_zero_img_%d();' % (u32(-shape['native']), old['image']),
                '(_, _, 32w0x%08x, 0, 32w0, _, _, _, _, _, _): out_zero_img_%d();' % (u32(-shape['native']), new['image']))
        # classify_rev withholds r in [-image, -1]; c72's rows are exactly the cover of [-old image, -1]
        rows = lambda image: '\n'.join('            (32w0x%08x &&& 32w0x%08x, 8w%d) : rev_withhold_open();'
                                       % (value, mask, shape['native']) for value, mask in negative_range_cover(image))
        src.sub(rows(old['image']) + '\n', rows(new['image']) + '\n')
    added = ''.join('    action out_zero_img_%d() { m.qx = 32w0x%08x; m.result = r_OUT_ZERO; m.changed = 1; }\n'
                    % (s['image'], u32(-s['image'])) for s in (m, i))
    last = '    action out_zero_img_158() { m.qx = 32w0xffffff62; m.result = r_OUT_ZERO; m.changed = 1; }\n'
    src.sub(last, last + '    // boundary images (lin/derive_boundary.py); _141/_158 stay declared: the c72 observation map '
                         'names them\n' + added)
    src.sub('            out_zero_img_158;\n', '            out_zero_img_158;\n' +
            ''.join('            out_zero_img_%d;\n' % s['image'] for s in (m, i)))
    for stale in ('out_zero_img_141();', 'out_zero_img_158();'):
        if stale in src.text:
            raise Refused('a const entry still selects ' + stale)
    body = src.text[src.text.index('    table classify_rev {'):]
    body = body[:body.index('\n        }\n')]
    if body.count(': rev_') > int(re.search(r'size = (\d+);', body).group(1)):
        raise Refused('classify_rev needs %d rows, more than its size' % body.count(': rev_'))


if __name__ == '__main__':
    raise SystemExit(main())
