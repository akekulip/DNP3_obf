#!/usr/bin/env python3
"""Derive p4/response_only_b13.p4 from b12: both profiled relays' READs, each with its own prefix image.

  python3 scripts/devices/derive_b13.py            # writes p4/response_only_b13.p4

Philip (4 Nov 2026): "only READ and no SBO using the 2 profiled devices"; prefix images first (docs/B13_PLAN.md).
b12 already serves the SEL-751: mixed 91 -> 293 and integrity 134 -> 294. Every SEL-751 integrity literal in N, E
and x gets a SEL-787 twin, from the SEL-787 device file through the same formula that gives b12's SEL-751 value
(tests/devices/test_derive_b13.py checks the formulas against b12). Mixed is shared; SBO code is unchanged and
unused. Every edit must match exactly once (or the stated count).
"""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
B12, B13 = ROOT / 'p4/response_only_b12.p4', ROOT / 'p4/response_only_b13.p4'
SEL787 = ROOT / 'devices/schweitzer_0030a7232fea.json'


def constants(device):
    """The integrity-shape constants b12 compiles for the SEL-751, computed from a device file."""
    sw = device['images']['integrity']['switch']
    blocks = [len(b['data_hex']) // 2 for b in sw['prefix_blocks']]
    assert blocks[:7] == [16] * 7 and blocks[7:] in ([], [4]), blocks     # b12's zb[0..6] + optional zpi
    growth = sw['len_delta']
    return dict(native=device['identity']['natives']['integrity']['wire_octets'], native_ip=sw['native_ip_len'],
                native_len=sw['native_link_len'], prefix_len=sw['prefix_link_len'], crc_delta=sw['link_crc_delta'],
                padobj=int(sw['block0_synthetic_hex'][:14], 16), growth=growth, image_ip=sw['image_ip_len'],
                tail4=blocks[7:] == [4],
                leff_odd=-(growth + 51) & 0xffffffff, leff_even=-(growth + 52) & 0xffffffff,   # as b12's leff_t
                neg_native=-device['identity']['natives']['integrity']['wire_octets'] & 0xffffffff)


def derive(text, c):
    def once(old, new, count=1):
        nonlocal text
        assert text.count(old) == count, (old[:70], text.count(old))
        text = text.replace(old, new)

    def after(line, twin, count=1):
        once(line, line + twin, count)

    def resize(table, old, new):
        nonlocal text
        start = text.index('table %s' % table)
        at = text.index(old, start)
        text = text[:at] + new + text[at + len(old):]

    ln, ip, nat = '8w0x%02x' % c['native_len'], '16w%d' % c['native_ip'], c['native']
    pl, neg = '8w0x%02x' % c['prefix_len'], '32w0x%08x' % c['neg_native']
    # N: parser accepts the native shape; next sequence; READ input class; every -134 lifecycle entry
    after('         (4w4,4w5,8w6,16w186):rx_response_ip_flags;\n', '         (4w4,4w5,8w6,%s):rx_response_ip_flags;\n' % ip)
    after('         (8w0x73,16w186):read_response_fb;\n', '         (%s,%s):read_response_fb;\n' % (ln, ip))
    after('         (8w11,8w0x73):next_read_len(134);\n', '         (8w11,%s):next_read_len(%d);\n' % (ln, nat))
    after('        (8w11,false,false,8w0x73):read_response_input(32w0x100);\n',
          '        (8w11,false,false,%s):read_response_input(32w0x100);\n' % ln)
    lines = []
    for line in text.split('\n'):
        lines.append(line)
        if '32w0xffffff7a' in line:                                  # N first_event, E classify_fwd: -134 -> -140
            lines.append(line.replace('32w0xffffff7a', neg).replace('(32w134,', '(32w%d,' % nat))
    text = '\n'.join(lines)
    # E: the prepared prefix frame's LEN, growth, image, accounting and reverse withholding
    once('            8w0x89:read_pp;\n', '            8w0x89:read_pp;\n            %s:read_pp;\n' % pl, count=2)
    for parity, value in (('0x01', c['leff_odd']), ('0x00', c['leff_even'])):
        old = re.search(r'.*\(8w%s &&& 8w0x01, true, 8w0x89, true, 8w0x1e, 8w0x04, 8w0x01, 4w8\) : leff_off\(32w0x[0-9a-f]+\);\n'
                        % parity, text).group(0)
        after(old, re.sub(r'leff_off\(32w0x[0-9a-f]+\)', 'leff_off(32w0x%08x)' % value, old.replace('8w0x89', pl)))
    resize('leff_t', 'size = 10', 'size = 12')
    old = '         (16w0x0564,8w0x89,8w0x40&&&8w0xC0,8w0xC0&&&8w0xF0,8w0x81,8w0x1e,8w0x04,8w0x01,8w0x00,8w0x04):read_shape();\n'
    after(old, old.replace('8w0x89', pl))
    once('actions={read_shape;ctl_shape;NoAction;}size=3;', 'actions={read_shape;ctl_shape;NoAction;}size=4;')
    after('            (1, 0, 8w0x89) : set_ina(294);\n', '            (1, 0, %s) : set_ina(294);\n' % pl)
    after('            (_, 1, 3w4 &&& 3w7, 0, 1, 8w0 &&& 8w0x07, 134, 1, _, 0): do_acct_try();\n',
          '            (_, 1, 3w4 &&& 3w7, 0, 1, 8w0 &&& 8w0x07, %d, 1, _, 0): do_acct_try();\n' % nat)
    after('            (1, _, 8w0x89): fwd_prep_read(32w0xfffffeda, 32w294);\n',
          '            (1, _, %s): fwd_prep_read(32w0xfffffeda, 32w294);\n' % pl)
    for mask in ('32w0xfffffeda &&& 32w0xfffffffe', '32w0xfffffedc &&& 32w0xfffffffc', '32w0xfffffee0 &&& 32w0xffffffe0',
                 '32w0xffffff00 &&& 32w0xffffff00'):
        after('            (%s, 8w134) : rev_withhold_open();\n' % mask,
              '            (%s, 8w%d) : rev_withhold_open();\n' % (mask, nat))
    resize('classify_rev', 'size = 19', 'size = 22')
    # x: accept the shape; a SEL-787 prefix action selected by its own read_profile row
    once('16w186: ip_frag; 16w101: ip_frag;', '16w186: ip_frag; %s: ip_frag; 16w101: ip_frag;' % ip)
    after('            8w0x73: dl_start;\n', '            %s: dl_start;\n' % ln)
    after('    bit<16> pl_uc2;\n', '    bit<16> pl_uc3;\n')
    after('                  bit<1> full;\n', '                  bit<1> full787;\n')
    after('        m.full = 0;\n', '        m.full787 = 0;\n')
    after('    action pad_full() { m.pad = 1; m.full = 1; m.mx = 1; m.p1_res = 2w1; }\n',
          '    action pad_full787() { m.pad = 1; m.full = 1; m.full787 = 1; m.mx = 1; m.p1_res = 2w1; }\n')
    once('actions = { pad_mx; pad_full; NoAction; } size = 2;', 'actions = { pad_mx; pad_full; pad_full787; NoAction; } size = 3;')
    pad = '56w0x%014x' % c['padobj']
    after('    table crc_pl_uc2_t { actions = { crc_pl_uc2; } size = 1; const default_action = crc_pl_uc2(); }\n',
          '    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash_pl_uc3;\n'
          '    action crc_pl_uc3() {\n'
          '        m.pl_uc3 = hash_pl_uc3.get({2w1, hdr.rh.tp_seq, hdr.rh.app_ff, hdr.rh.app_seq, hdr.rh.func, hdr.rh.iin, %s, 32w0});\n'
          '    }\n'
          '    table crc_pl_uc3_t { actions = { crc_pl_uc3; } size = 1; const default_action = crc_pl_uc3(); }\n' % pad)
    body = re.search(r'    action prefix_full\(\) \{.*?\n    \}\n', text, re.S).group(0)
    twin = (body.replace('action prefix_full()', 'action prefix_full787()')
            .replace('8w137', '8w%d' % c['prefix_len']).replace('16w54922', '16w%d' % c['crc_delta'])
            .replace('56w0x1e040100043d04', pad).replace('m.pl_uc2', 'm.pl_uc3')
            .replace('m.len_delta = 16w160', 'm.len_delta = 16w%d' % c['growth'])
            .replace('16w346', '16w%d' % c['image_ip']))
    if not c['tail4']:
        twin = twin.replace('        hdr.zpi.setValid(); hdr.zpi.d = 0; hdr.zpi.crc = 16w0xffff;\n', '')
    after('    table prefix_full_t { actions = { prefix_full; } size = 1; const default_action = prefix_full(); }\n',
          twin.replace('// 134 -> 294 octets: prefix frame 160 (LEN 137)', '// %d -> 294 octets: prefix frame %d (LEN %d)'
                       % (nat, c['growth'], c['prefix_len']))
          + '    table prefix_full787_t { actions = { prefix_full787; } size = 1; const default_action = prefix_full787(); }\n')
    once('if (m.full == 1w0) { prefix_mx_t.apply(); } else { prefix_full_t.apply(); }',
         'if (m.full == 1w0) { prefix_mx_t.apply(); } else if (m.full787 == 1w1) { prefix_full787_t.apply(); } '
         'else { prefix_full_t.apply(); }')
    after('                crc_pl_uc2_t.apply();\n', '                crc_pl_uc3_t.apply();\n')
    return text


if __name__ == '__main__':
    B13.write_text(derive(B12.read_text(), constants(json.loads(SEL787.read_text()))))
    print('wrote', B13)
