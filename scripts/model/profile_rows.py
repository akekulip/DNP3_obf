"""Device-profile rows for N's and x's profile tables, written by the control plane instead of compiled in.

One semantic profile (`device_profile.json`) describes what the outstation and master exchange: DNP3 link header,
function codes, the CROB pair of SELECT/OPERATE and the READ object ranges. Each message's object bytes are
serialized from it and sliced at the P4 header field widths, so a different relay profile is a different JSON
file, not a recompile. Rows use cp_base's form: (table, key, action, data, priority), fully qualified.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROFILE = HERE / 'device_profile.json'
TCP_IP_HEADERS = 52            # IPv4 20 + TCP 20 + timestamps 12: N's and x's parsers require exactly this layout
DNP3_CRC_RESIDUE = 0x993a      # CRC-DNP over a block plus its own CRC: a property of the algorithm, not the device
READ_IMAGE_ACTIONS = {'mixed': 'x_Egress.pad_mx', 'integrity': 'x_Egress.pad_full'}   # x's prefix actions


def load(path=PROFILE):
    return json.loads(Path(path).read_text())


def num(v):
    return int(v, 0) if isinstance(v, str) else v


def crob(c, status=0):
    """CROB object: index, code, count, on-time and off-time (ms, little-endian), status."""
    return bytes([c['index'], c['code'], c['count']]) + c['on_ms'].to_bytes(4, 'little') + \
        c['off_ms'].to_bytes(4, 'little') + bytes([status])


def fields(data, widths):
    """Slice a byte string into big-endian integers of the given bit widths (each a multiple of 8)."""
    out, pos = [], 0
    for w in widths:
        out.append(int.from_bytes(data[pos:pos + w // 8], 'big'))
        pos += w // 8
    assert pos == len(data), (pos, len(data))
    return out


def frame_len(user_octets):
    """Wire length of a DNP3 frame carrying user_octets: 10-byte header, 16-byte blocks, 2 CRC octets per block."""
    return 10 + user_octets + 2 * -(-user_octets // 16)


def rows(profile=None):
    p = profile or load()
    link, ff = p['link'], p['fir_fin']
    start, ctrl_m, ctrl_o = num(link['start']), num(link['ctrl_master']), num(link['ctrl_outstation'])
    tp_ff, app_ff = ff['transport'], num(ff['application'])
    sbo = p['select_operate']
    obj = sbo['object']
    header = bytes([obj['group'], obj['variation'], num(obj['qualifier']), obj['count']])
    crobs = b''.join(crob(c) for c in sbo['crobs'])
    out = []

    # N profile: SELECT/OPERATE request. Block 0 after tp/app/func: object header + CROB 1 up to off[1]; the tail
    # header (n_tail_h) holds the rest of CROB 1 and all of CROB 2.
    req = header + crobs
    grp, b4, b5, b6, b7, w2, w3 = fields(req[:13], (8, 8, 8, 8, 8, 32, 32))
    t_off, t_status, idx2, code2, cnt2, on2, off2, status2 = fields(req[13:], (16, 8, 8, 8, 8, 32, 32, 8))
    req_len = 5 + 3 + len(req)                                  # link user octets: link body 5 + tp/app/func 3
    for func in sbo['request_funcs']:
        out.append(('p0.n_Ingress.profile',
                    (('hdr.dl.magic', start), ('hdr.dl.len', req_len), ('hdr.dl.ctrl', ctrl_m),
                     ('hdr.first.tp_ff', tp_ff), ('hdr.first.app_ff', app_ff), ('hdr.first.func', func),
                     ('hdr.first.grp', grp), ('hdr.first.b4', b4), ('hdr.first.b5', b5), ('hdr.first.b6', b6),
                     ('hdr.first.b7', b7), ('hdr.first.w2', w2), ('hdr.first.w3', w3),
                     ('hdr.tail.off', t_off), ('hdr.tail.status', t_status), ('hdr.tail.index2', idx2),
                     ('hdr.tail.code2', code2), ('hdr.tail.count2', cnt2), ('hdr.tail.on2', on2),
                     ('hdr.tail.off2', off2), ('hdr.tail.status2', status2)),
                    'n_Ingress.eligible', (), None))

    # N response_profile: the outstation's echo. IIN (2 octets) is free; the last CROB status is in its own block.
    rsp = header + crobs[:-1]
    r_b5, r_b6, r_b7, r_w2, r_w3 = fields(rsp[:11], (8, 8, 8, 32, 32))
    r_off, _status, r_idx2, r_code2, r_cnt2, r_on2, r_off2 = fields(rsp[11:], (32, 8, 8, 8, 8, 32, 32))
    rsp_len = 5 + 3 + 2 + len(rsp) + 1
    out.append(('p0.n_Ingress.response_profile',
                (('hdr.dl.magic', start), ('hdr.dl.len', rsp_len), ('hdr.dl.ctrl', ctrl_o),
                 ('hdr.first.tp_ff', tp_ff), ('hdr.first.app_ff', app_ff), ('hdr.first.func', num(sbo['response_func'])),
                 ('hdr.first.b5', r_b5), ('hdr.first.b6', r_b6), ('hdr.first.b7', r_b7), ('hdr.first.w2', r_w2),
                 ('hdr.first.w3', r_w3), ('hdr.rtail.off', r_off), ('hdr.rtail.index2', r_idx2),
                 ('hdr.rtail.code2', r_code2), ('hdr.rtail.count2', r_cnt2), ('hdr.rtail.on2', r_on2),
                 ('hdr.rtail.off2', r_off2)),
                'n_Ingress.eligible', (), None))

    # x ctl_profile: the same response, block 0 parsed as rh/robj/p03/p45; both tail blocks CRC-valid (residue).
    p03, p45 = fields(rsp[5:11], (32, 16))
    native = frame_len(rsp_len - 5)
    out.append(('p1.x_Egress.ctl_profile',
                (('hdr.ip.len', TCP_IP_HEADERS + native), ('hdr.dl.len', rsp_len), ('hdr.rh.tp_ff', tp_ff),
                 ('hdr.rh.app_ff', app_ff), ('hdr.rh.func', num(sbo['response_func'])),
                 ('hdr.robj.g_group', obj['group']), ('hdr.robj.g_var', obj['variation']),
                 ('hdr.robj.g_qual', num(obj['qualifier'])), ('hdr.robj.g_start', obj['count']),
                 ('hdr.robj.g_stop', sbo['crobs'][0]['index']), ('hdr.p03.d', p03), ('hdr.p45.d', p45),
                 ('hdr.ctn.off', r_off), ('hdr.ctn.index2', r_idx2), ('hdr.ctn.code2', r_code2),
                 ('hdr.ctn.count2', r_cnt2), ('hdr.ctn.on2', r_on2), ('hdr.ctn.off2', r_off2),
                 ('m.in_ct', DNP3_CRC_RESIDUE), ('m.in_rt', DNP3_CRC_RESIDUE)),
                'x_Egress.pad_ctl', (), None))

    # READ requests: object headers of the two request forms (class poll, and the explicit range pair)
    rd = p['read']
    full = [bytes([o['group'], o['variation'], num(o['qualifier'])]) for o in rd['request_full']]
    out.append(('p0.n_Ingress.read_request_full_profile',
                (('hdr.dl.magic', start), ('hdr.dl.len', 5 + 3 + 3 * len(full)), ('hdr.dl.ctrl', ctrl_m),
                 ('hdr.rd_req_full.tp[7:6]', tp_ff), ('hdr.rd_req_full.app[7:4]', app_ff),
                 ('hdr.rd_req_full.func', rd['func'])) +
                tuple(('hdr.rd_req_full.o%d' % (i + 1), int.from_bytes(o, 'big')) for i, o in enumerate(full)),
                'n_Ingress.eligible', (), None))
    ranges = [bytes([o['group'], o['variation'], num(o['qualifier']), o['start'], o['stop']]) for o in rd['request_ranges']]
    out.append(('p0.n_Ingress.read_request_mx_profile',
                (('hdr.dl.magic', start), ('hdr.dl.len', 5 + 3 + 5 * len(ranges)), ('hdr.dl.ctrl', ctrl_m),
                 ('hdr.rd_req_mx.tp[7:6]', tp_ff), ('hdr.rd_req_mx.app[7:4]', app_ff),
                 ('hdr.rd_req_mx.func', rd['func'])) +
                tuple(('hdr.rd_req_mx.o%d' % (i + 1), int.from_bytes(o, 'big')) for i, o in enumerate(ranges)),
                'n_Ingress.eligible', (), None))

    # READ responses: first object header of each supported response; N matches it, x pads it (prefix frame). Each
    # response is paired with its image action by name; an unnamed or unknown response is refused, never dropped.
    first = rd['response_first_object']
    for prio, shape in enumerate(rd['responses']):
        if shape.get('name') not in READ_IMAGE_ACTIONS:
            raise ValueError('READ response %r has no image action (known: %s)'
                             % (shape.get('name'), ', '.join(sorted(READ_IMAGE_ACTIONS))))
        action = READ_IMAGE_ACTIONS[shape['name']]
        dl_len = 5 + shape['user_octets']              # link LEN: 5 link-body octets + user data
        out.append(('p0.n_Ingress.read_response_profile',
                    (('hdr.dl.magic', start), ('hdr.dl.len', dl_len), ('hdr.dl.ctrl', ctrl_o),
                     ('hdr.first.tp_ff', (tp_ff, 0x3)), ('hdr.first.app_ff', (app_ff, 0xf)),
                     ('hdr.first.func', num(rd['response_func'])), ('hdr.first.b5', first['group']),
                     ('hdr.first.b6', first['variation']), ('hdr.first.b7', num(first['qualifier'])),
                     ('hdr.first.w2[31:24]', first['start']), ('hdr.first.w2[23:16]', first['stop'])),
                    'n_Ingress.eligible', (), prio + 1))
        out.append(('p1.x_Egress.read_profile',
                    (('hdr.ip.len', TCP_IP_HEADERS + frame_len(shape['user_octets'])),
                     ('hdr.dl.len', dl_len), ('hdr.rh.tp_ff', tp_ff), ('hdr.rh.app_ff', app_ff),
                     ('hdr.rh.func', num(rd['response_func'])), ('hdr.robj.g_group', first['group']),
                     ('hdr.robj.g_var', first['variation']), ('hdr.robj.g_qual', num(first['qualifier'])),
                     ('hdr.robj.g_start', first['start']), ('hdr.robj.g_stop', first['stop'])),
                    action, (), None))
    return out


def build_text(source=None):
    """Source text of the build under test: `source`; else LIN_PROFILE_SOURCE (the hardware installer sets it to its
    --build-out's response_only.p4pp); else the response_only.p4 beside PORT_MAP's inputs.json (model drivers).
    Refuses rather than guess."""
    import os
    if source is None and os.environ.get('LIN_PROFILE_SOURCE'):
        source = Path(os.environ['LIN_PROFILE_SOURCE'])
    if source is None and os.environ.get('PORT_MAP'):
        source = Path(os.environ['PORT_MAP']).with_name('response_only.p4')
    if source is None or not Path(source).exists():
        raise RuntimeError('profile_rows: no build source (%s) to decide which rows the control plane writes; '
                           'set PORT_MAP or LIN_PROFILE_SOURCE' % source)
    return Path(source).read_text()


def runtime_tables(source=None):
    """Profile tables the build under test declares WITHOUT const entries, i.e. tables the control plane must fill.

    The build is found by build_text(). An older build such as c72 compiles these rows in, gets none here, and so
    never sees a write to a const table."""
    import re
    text = build_text(source)
    out = set()
    for table in {t for t, *_ in rows()}:
        control = 'control n_Ingress' if table.startswith('p0.n_') else 'control x_Egress('
        body = text[text.index(control):]
        m = re.search(r'table %s\s*\{' % table.rsplit('.', 1)[1], body)
        if m is None:                       # the build has no such table (c72's x has no ctl_profile)
            continue
        depth, i = 0, m.end() - 1
        for j in range(i, len(body)):
            depth += (body[j] == '{') - (body[j] == '}')
            if depth == 0:
                break
        if 'const entries' not in body[i:j]:
            out.add(table)
    return out


def n_rows(profile=None, source=None):
    """N's rows in cp_base's unqualified form ('Ingress.profile', ..., 'Ingress.eligible'), as drivers install N rows."""
    live = runtime_tables(source)
    return [(t[len('p0.n_'):], k, a[len('n_'):], d, p) for t, k, a, d, p in rows(profile)
            if t.startswith('p0.n_') and t in live]


def x_rows(profile=None, source=None):
    """x's rows, fully qualified like cp.p1_pad_rows."""
    live = runtime_tables(source)
    return [r for r in rows(profile) if r[0].startswith('p1.') and r[0] in live]
