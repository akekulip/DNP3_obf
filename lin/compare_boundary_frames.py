#!/usr/bin/env python3
"""Compare a boundary-image gate (b12) with c72's gates frame by frame, explaining every difference.

usage: compare_boundary_frames.py REF_GATE[,REF_GATE...] CAND_GATE[,CAND_GATE...] OUT_JSON

The READ images change length (91 -> 141 becomes 293, 134 -> 158 becomes 294), so frames after a READ carry shifted
sequence numbers on the master side. A received frame that differs from c72's is EXPLAINED only when:
  - Ethernet, IPv4 and TCP headers are equal except IPv4 total length and checksum, TCP seq, ack and checksum;
  - the IPv4 length changes by exactly the TCP payload's change;
  - the payloads are equal, or c72's payload is read_policy_expect.construct(the case's sent native, c72 shape) and
    the candidate's is construct(the same native, boundary shape) - the oracle the planner equals;
  - the candidate frame's IPv4 and TCP checksums are valid;
  - from the outstation (TCP source port 20000) only seq may shift, by a*152 + b*136 (a, b >= 0, mod 2^32: whole
    READ-image growth differences); the ack, and both fields from the master, are unchanged;
  - on N's ACK-return port (profile port_map.n_ack_return) the 16-octet N envelope (epoch, work_generation,
    expected_cell, event) is equal except work_generation, which may shift the same way.
A case that did not send the READ native has it recovered from c72's image (inverse of the c72 construction, kept
only if construct() gives the image back exactly). Case names that carry c72's image lengths (+-1) are paired with
the boundary lengths.
The shift is bounded, not tied to the READs earlier in the case: the drivers' own byte-exact comparison with the
boundary oracle (case `ok`) pins the exact value. Drivers whose case set is a sweep around the image lengths (PARAMETERIZED: rearm sweeps distances and windows near
each image, and b12's two images are one octet apart) cannot be paired by name; they are reported separately and
pass only if every candidate case passed the driver's own byte-exact oracle.
Everything else is UNEXPLAINED. Exit 0 only when no case is unexplained, missing or not ok on a side.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'lin')]
import compare_gate_frames as frames_tool  # noqa: E402
import read_policy_expect as rp  # noqa: E402

VECTORS = ROOT / 'tests/fixtures/vectors'
C72 = {s['native_total']: s for s in json.loads((VECTORS / 'constants_two_read_relay.json').read_text())['shapes'].values()}
NEW = {s['native_total']: s for s in json.loads((VECTORS / 'constants_two_read_relay_boundary.json').read_text())
       ['shapes'].values()}
STEPS = sorted({NEW[n]['target'] - C72[n]['target'] for n in NEW})          # 136, 152
OUTSTATION_PORT = 20000                                                      # DNP3 TCP port (IEEE 1815)
ACK_RETURN_PORT = str(json.loads((ROOT / 'p4/profile_boundary.json').read_text())['port_map']['n_ack_return'])
ENVELOPE_OCTETS = 16                       # n_envelope_h, n_work_generation_h, n_expected_cell_h, n_event_h
PARAMETERIZED = {'rearm': 'case names are distances/windows around each image length; no pairing across lengths'}
SHIFTS = {(a * STEPS[0] + b * STEPS[1]) & 0xffffffff for a in range(129) for b in range(129)}


def parse(hexframe):
    f = bytes.fromhex(hexframe)
    ip = 14
    tcp = ip + (f[ip] & 15) * 4
    data = tcp + (f[tcp + 12] >> 4) * 4
    return f, ip, tcp, data


def payload(hexframe):
    f, _, _, data = parse(hexframe)
    return f[data:]


def ones(data):
    data = data + b'\0' * (len(data) & 1)
    total = sum(int.from_bytes(data[k:k + 2], 'big') for k in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total


def checksums_ok(frame, ip, tcp):
    length = int.from_bytes(frame[ip + 2:ip + 4], 'big')
    segment = frame[tcp:ip + length]
    pseudo = frame[ip + 12:ip + 20] + bytes([0, 6]) + len(segment).to_bytes(2, 'big')
    return ones(frame[ip:tcp]) == 0xffff and ones(pseudo + segment) == 0xffff


def native_of_c72_image(payload):
    """The READ native a c72 image was built from (prefix frame + continuation), or None."""
    try:
        frames = rp.split_frames(payload)
        if len(frames) != 2:
            return None
        hdr0, user0 = rp._std().deframe(frames[0])
        hdr1, user1 = rp._std().deframe(frames[1])
        th = 0x40 | (user1[0] & 0x80) | (user0[0] & 63)
        native = rp._std().frame(hdr1, bytes([th]) + user0[1:5] + user1[5:])
    except Exception:                                  # not a framed DNP3 image
        return None
    shape = C72.get(len(native))
    return native if shape and rp.construct(native, shape) == payload else None


def explain(ref_hex, cand_hex, native, port='9'):
    """None if the difference is explained, else the reason."""
    if port == ACK_RETURN_PORT:
        ea, eb = bytes.fromhex(ref_hex[:2 * ENVELOPE_OCTETS]), bytes.fromhex(cand_hex[:2 * ENVELOPE_OCTETS])
        shift = (int.from_bytes(eb[4:8], 'big') - int.from_bytes(ea[4:8], 'big')) & 0xffffffff
        if ea[:4] + ea[8:] != eb[:4] + eb[8:] or shift not in SHIFTS:
            return 'N envelope differs beyond a work_generation shift'
        ref_hex, cand_hex = ref_hex[2 * ENVELOPE_OCTETS:], cand_hex[2 * ENVELOPE_OCTETS:]
    a, ip, tcp, data = parse(ref_hex)
    b, ip2, tcp2, data2 = parse(cand_hex)
    if (ip, tcp, data) != (ip2, tcp2, data2):
        return 'header lengths differ'
    if a[:ip + 2] != b[:ip + 2] or a[ip + 4:ip + 10] != b[ip + 4:ip + 10] or a[ip + 12:tcp + 4] != b[ip + 12:tcp + 4]:
        return 'ethernet/ip fields other than length and checksum differ'
    if a[tcp + 12:tcp + 16] != b[tcp + 12:tcp + 16] or a[tcp + 18:data] != b[tcp + 18:data]:
        return 'tcp fields other than seq, ack and checksum differ'
    if int.from_bytes(b[ip + 2:ip + 4], 'big') - int.from_bytes(a[ip + 2:ip + 4], 'big') != len(b) - len(a):
        return 'ipv4 length change is not the payload change'
    if not checksums_ok(b, ip, tcp):
        return 'candidate ipv4/tcp checksum invalid'
    for lo, field in ((tcp + 4, 'seq'), (tcp + 8, 'ack')):
        shift = (int.from_bytes(b[lo:lo + 4], 'big') - int.from_bytes(a[lo:lo + 4], 'big')) & 0xffffffff
        from_outstation = int.from_bytes(b[tcp:tcp + 2], 'big') == OUTSTATION_PORT
        allowed = SHIFTS if from_outstation and field == 'seq' else {0}
        if shift not in allowed:
            return '%s shift %d not allowed (%s)' % (field, shift, 'from outstation' if from_outstation else 'from master')
    pa, pb = a[data:], b[data:]
    if pa == pb:
        return None
    if native is None or len(native) not in NEW:
        native = native_of_c72_image(pa)
    if native is None:
        return 'payload differs and is not a c72 READ image'
    if pa != rp.construct(native, C72[len(native)]) or pb != rp.construct(native, NEW[len(native)]):
        return 'payload differs and is not the c72 -> boundary image of the sent native'
    return None


RENAME = {C72[n]['target'] + d: NEW[n]['target'] + d for n in NEW for d in (-1, 0, 1)}   # names carrying lengths


def case_records(path, rename=False):
    """{key: case} of the cases that carry received frames. A repeated name gets '#2', '#3', ... in order, so every
    occurrence is compared. A renamed name that another original name already produced raises: a silent merge would
    pair unrelated cases."""
    out, origin, seen = {}, {}, {}
    for case in json.loads(Path(path).read_text()).get('cases', []):
        if isinstance(case, dict) and 'received' in case:
            name = case['name']
            if rename:
                name = re.sub(r'(?<=[A-Za-z_])(\d+)(?!\d)', lambda m: str(RENAME.get(int(m.group(1)), m.group(1))), name)
            if origin.setdefault(name, case['name']) != case['name']:
                raise ValueError('renaming merges %r and %r into %r' % (origin[name], case['name'], name))
            seen[name] = seen.get(name, 0) + 1
            out[name if seen[name] == 1 else '%s#%d' % (name, seen[name])] = case
    return out


def all_cases(path):
    """Every case of a results file (with or without received frames)."""
    return [c for c in json.loads(Path(path).read_text()).get('cases', []) if isinstance(c, dict) and 'name' in c]


def received(case):
    value = case['received']
    return value if isinstance(value, dict) else {'': value}


def main():
    ref, cand, out = sys.argv[1:4]
    merged = lambda gates: {d: p for g in gates.split(',') for d, p in frames_tool.by_driver(g)[1].items()}
    ref_files, cand_files = merged(ref), merged(cand)
    report = dict(schema='lin-boundary-frame-comparison-v1', reference=ref, candidate=cand, steps=STEPS,
                  drivers={}, missing=sorted(set(ref_files) ^ set(cand_files)))
    clean = not report['missing']
    for driver in sorted(set(ref_files) & set(cand_files)):
        if driver in PARAMETERIZED:
            cases = all_cases(cand_files[driver])
            failed = sorted(c['name'] for c in cases if str(c.get('ok')) != 'True')
            report['drivers'][driver] = dict(paired=False, reason=PARAMETERIZED[driver], candidate=cand_files[driver],
                                             candidate_cases=len(cases), candidate_not_ok=failed)
            clean = clean and not failed
            continue
        a, b = case_records(ref_files[driver], rename=True), case_records(cand_files[driver])
        identical, explained, unexplained = 0, 0, {}
        not_ok = sorted(n for n in set(a) & set(b) if not (str(a[n].get('ok')) == 'True' and str(b[n].get('ok')) == 'True'))
        for name in sorted(set(a) & set(b)):
            ra, rb = received(a[name]), received(b[name])
            if json.dumps(ra, sort_keys=True) == json.dumps(rb, sort_keys=True):
                identical += 1
                continue
            sent = a[name].get('sent')
            native = payload(sent) if isinstance(sent, str) and sent else None
            if native != (payload(b[name]['sent']) if isinstance(b[name].get('sent'), str) and b[name]['sent'] else None):
                unexplained[name] = 'the two runs sent different frames'
                continue
            reasons = []
            for port in sorted(set(ra) | set(rb)):
                fa, fb = ra.get(port, []), rb.get(port, [])
                if len(fa) != len(fb):
                    reasons.append('port %s: %d vs %d frames' % (port, len(fa), len(fb)))
                    continue
                reasons += ['port %s frame %d: %s' % (port, k, r) for k, (x, y) in enumerate(zip(fa, fb))
                            if x != y and (r := explain(x, y, native, port))]
            if reasons:
                unexplained[name] = reasons
            else:
                explained += 1
        only = sorted(set(a) ^ set(b))
        report['drivers'][driver] = dict(reference=ref_files[driver], candidate=cand_files[driver],
                                         compared=len(set(a) & set(b)), identical=identical, explained=explained,
                                         unexplained=unexplained, only_one_side=only, not_ok_on_a_side=not_ok,
                                         candidate_sha256=hashlib.sha256(Path(cand_files[driver]).read_bytes()).hexdigest())
        clean = clean and not unexplained and not only and not not_ok
    report['all_explained'] = clean
    Path(out).write_text(json.dumps(report, indent=2) + '\n')
    for driver, r in report['drivers'].items():
        if not r.get('paired', True):
            print('%-18s not paired (%s): candidate cases=%d not_ok=%d' % (driver, r['reason'], r['candidate_cases'],
                                                                        len(r['candidate_not_ok'])))
            continue
        print('%-18s compared=%4d identical=%4d explained=%4d unexplained=%d one_side=%d not_ok=%d'
              % (driver, r['compared'], r['identical'], r['explained'], len(r['unexplained']),
                 len(r['only_one_side']), len(r['not_ok_on_a_side'])))
    print('missing:', report['missing'], 'all_explained:', clean)
    return 0 if clean else 1


if __name__ == '__main__':
    raise SystemExit(main())
