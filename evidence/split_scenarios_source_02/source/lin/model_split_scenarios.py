#!/usr/bin/env python3
"""Additional public-port split READ scenarios, inside launch_model.sh only.

Raw TCP fixture traffic, not real kernel endpoint or hardware qualification.
--check-fixtures is local; --preflight-only verifies a compiled core without SDK.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MASK = 0xffffffff
# Wrap must run first: a near-wrap SYN after a low-ISN lifetime is serially stale.
CASES = ('wrap', 'response-first', 'tail-first', 'retry-busy',
         'reset-before-release', 'reset-after-partial', 'partial-ack', 'missing-tail')
FROZEN_IMPORTS = {
    'lin/model_functional_read.py': '17501d075678602ab80e5ea9bac3a8602a35317807f570ccbdd56d9341962e0d',
    'lin/model_kernel_read.py': '1d535e279fa7a67758a58ec26e03285b22335cf06492a7a298860fa9defe859c',
    'lin/functional_model_support.py': '8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72',
}


class Unexercised(AssertionError):
    """The required phase/action was not observed; this is not a PASS."""


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def dependencies():
    for name, digest in FROZEN_IMPORTS.items():
        if sha(ROOT / name) != digest:
            raise ValueError('frozen helper identity changed: ' + name)
    if __package__:
        from . import model_functional_read as functional
        from . import model_kernel_read as kernel
        from . import functional_model_support as support
    else:
        import model_functional_read as functional
        import model_kernel_read as kernel
        import functional_model_support as support
    return functional, kernel, support


def packet_prefix(raw, limit=256):
    """Decode an actual log prefix; the IPv4 length excludes model FCS zeros."""
    if len(raw) < 54 or raw[12:14] != b'\x08\x00' or raw[14] >> 4 != 4 or raw[23] != 6:
        raise AssertionError('timing evidence lacks inner IPv4/TCP')
    ihl = (raw[14] & 15) * 4
    total = int.from_bytes(raw[16:18], 'big')
    tcp = 14 + ihl
    if (ihl < 20 or len(raw) < tcp + 20 or total < ihl + 20
            or int.from_bytes(raw[20:22], 'big') & 0x3fff):
        raise AssertionError('timing evidence has incomplete/fragmented header')
    header = (raw[tcp + 12] >> 4) * 4
    start, end = tcp + header, 14 + total
    if header < 20 or len(raw) < start or start > end:
        raise AssertionError('timing evidence has invalid TCP header length')
    if len(raw) < min(end, limit):
        raise AssertionError('timing evidence is shorter than the actual model log prefix')
    if len(raw) > end and raw[end:] != bytes(4):
        raise AssertionError('timing evidence has unexpected bytes after IPv4 packet')
    sport, dport, seq, ack = struct.unpack_from('!HHII', raw, tcp)
    return dict(prefix=raw[:end].hex(), header=raw[:start].hex(),
                payload=raw[start:end].hex(), payload_octets=end - start,
                flow=(raw[26:34].hex(), sport, dport), seq=seq, ack=ack,
                flags=raw[tcp + 13], reserved=raw[tcp + 12] & 15,
                urgent=int.from_bytes(raw[tcp + 18:tcp + 20], 'big'))


def prepared_rows(records, payloads):
    """Decode scoped T entries at their exact TEV/Ethernet boundaries."""
    found = {}
    for row in records:
        if row.get('pipe') != 1 or row.get('port') != 180:
            continue
        raw = bytes.fromhex(row['frame'])
        if len(raw) < 82 or raw[12] != 11 or raw[13] not in (128, 129) or raw[14:16] != b'LS':
            continue
        epoch, generation, tag = struct.unpack_from('!III', raw)
        packet = packet_prefix(raw[16:], 240)
        child = raw[13] - 128
        payload = bytes.fromhex(packet['payload'])
        if (not epoch or not tag or packet['payload_octets'] != len(payloads[child])
                or len(payload) < 32 or payload != payloads[child][:len(payload)]
                or packet['flags'] != 24 or packet['reserved'] or packet['urgent']):
            raise AssertionError('prepared T entry has wrong child bytes or zero epoch/tag')
        found.setdefault(child, dict(epoch=epoch, tag=tag, generation=generation,
            ordinal=row['ordinal'], t_units=row['t_units'], tev=raw[:16].hex(), packet=packet))
    if len(found) == 2 and (found[0]['epoch'], found[0]['tag']) != (found[1]['epoch'], found[1]['tag']):
        raise AssertionError('prepared children do not share transaction epoch/tag')
    return found


def shared_threshold(records, payloads, gap, unit_ns, ack_frame, both_ready=False):
    prepared = prepared_rows(records, payloads)
    if set(prepared) != {0, 1}:
        raise Unexercised('both actual prepared T entries were not observed')
    rows = [row for row in records if row['pipe'] == 1]
    commits = [row for row in rows if 't_Ingress.release_ack_commit' in row['actions']]
    released = [row for row in rows if 't_Ingress.release_split_response' in row['actions']]
    if len(commits) != 1 or len(released) != 2:
        raise AssertionError('need one actual ACK commitment and exactly two split releases')
    # N's prepared wgen is not T's generation. Bind the genuine public ACK to
    # its scoped T entry, then obtain T's generation from that held ACK capsule.
    ack = packet_prefix(ack_frame)
    decoded = dependencies()[1].tcp_packet(ack_frame)
    if (decoded is None or ack['payload_octets'] or ack['flags'] != 16
            or ack['reserved'] or ack['urgent'] or ack['flow'][1:] != (20000, 54321)):
        raise AssertionError('threshold requires the matching genuine server ACK')
    public = [row for row in records if row['pipe'] == 0 and row['port'] == 64
              and packet_prefix(bytes.fromhex(row['frame']))['prefix'] == ack['prefix']]
    held_entry = []
    for row in rows:
        if row['port'] != 180 or 't_Ingress.hold_ack' not in row['actions']:
            continue
        raw = bytes.fromhex(row['frame'])
        if (len(raw) >= 82 and raw[12:16] == b'\x0a\x80\x00\x00'
                and struct.unpack_from('!III', raw)[::2] == (prepared[0]['epoch'], prepared[0]['tag'])
                and packet_prefix(raw[16:], 240)['prefix'] == ack['prefix']):
            held_entry.append(row)
    if len(public) != 1 or len(held_entry) != 1:
        raise AssertionError('matching public ACK and scoped held T entry were not observed once')
    commit = commits[0]
    raw = bytes.fromhex(commit['frame'])
    if commit['port'] != 182 or len(raw) < 74:
        raise AssertionError('ACK commitment lacks its held ACK capsule')
    role, child, t_generation, epoch = struct.unpack_from('!BBHI', raw)
    if ((role, child, epoch) != (14, 0, prepared[0]['epoch']) or not t_generation
            or packet_prefix(raw[8:], 248)['prefix'] != ack['prefix']
            or not public[0]['ordinal'] < held_entry[0]['ordinal'] < commit['ordinal']
            or prepared[0]['ordinal'] >= commit['ordinal']):
        raise AssertionError('ACK commitment is not bound to the prepared response and genuine ACK')
    for child in (0, 1):
        packet = prepared[child]['packet']
        if (packet['flow'] != ack['flow'] or packet['ack'] != ack['ack']
                or packet['seq'] != ((ack['seq'] + (292 if child else 0)) & MASK)):
            raise AssertionError('prepared child does not match genuine ACK native TCP interval')

    def held_child(row, child):
        raw = bytes.fromhex(row['frame'])
        if row['port'] != 182 or len(raw) < 106:
            return False
        if struct.unpack_from('!BBHI', raw) != (16, 128 + child, t_generation, epoch):
            return False
        if raw[8:24].hex() != prepared[child]['tev']:
            return False
        packet, original = packet_prefix(raw[24:], 232), prepared[child]['packet']
        return (packet['header'] == original['header']
                and len(bytes.fromhex(packet['payload'])) >= 32
                and original['prefix'].startswith(packet['prefix']))

    if both_ready and any(child['ordinal'] >= commits[0]['ordinal'] for child in prepared.values()):
        raise AssertionError('both children were not prepared before ACK commitment')
    if type(commits[0]['t_units']) is not int:
        raise AssertionError('ACK commitment lacks actual T clock')
    anchor = commits[0]['t_units'] & ~1
    proof = []
    for child, row in enumerate(released):
        if (not held_child(row, child) or type(row['t_units']) is not int
                or row['ordinal'] <= max(commit['ordinal'], prepared[child]['ordinal'])
                or (child and row['ordinal'] <= released[0]['ordinal'])):
            raise AssertionError('actual split release identity/order/child/clock differs')
        age = ((row['t_units'] & ~1) - anchor) & MASK
        if not gap <= age < (1 << 31) or (child and age < proof[0]['since_ack_units']):
            raise AssertionError('release occurred before shared ACK+D threshold')
        proof.append(dict(child=child, t_units=row['t_units'] & ~1,
                          since_ack_units=age, since_ack_ns=age * unit_ns, ordinal=row['ordinal']))
    # First eligible tail return after predecessor release must release immediately.
    # This detects a per-child D restart without demanding host-time precision.
    eligible = [row for row in rows if row['ordinal'] > released[0]['ordinal']
                and held_child(row, 1)
                and type(row['t_units']) is int
                and gap <= (((row['t_units'] & ~1) - anchor) & MASK) < (1 << 31)]
    if not eligible or 't_Ingress.release_split_response' not in eligible[0]['actions']:
        raise AssertionError('tail did not release on first eligible return; second delay not excluded')
    return dict(prepared=prepared, ack_commit_t_units=anchor, ack_public_ordinal=public[0]['ordinal'],
                ack_t_entry_ordinal=held_entry[0]['ordinal'], held_t_generation=t_generation,
                gap_units=gap, release=proof,
                first_to_completion_units=(proof[1]['t_units'] - proof[0]['t_units']) & MASK,
                clock_scope='actual SDK model T clock; no hardware or host-time precision claim')


def require_busy(records):
    actions = sorted({action for row in records for action in row['actions']
                      if action.startswith('n_Ingress.busy_retry')})
    if not actions:
        raise Unexercised('public burst did not exercise an actual N busy_retry action')
    return actions


def public_inputs(sends, records):
    """Attribute each injection once, including duplicate input copies.

    The retained launcher logs at most 256 packet octets. Full inputs remain in
    the separate raw capture; only the actual logged prefix is claimed here.
    """
    used, observed = set(), []
    for sent in sends:
        prefix = sent['hex'][:512]
        match = next((row for row in records if row['pipe'] == 0
            and row['port'] == sent['port'] and row['ordinal'] not in used
            and row['frame'].startswith(prefix)), None)
        if match is None:
            raise Unexercised('actual public input not observed once: ' + sent['name'])
        used.add(match['ordinal'])
        observed.append(dict(name=sent['name'], port=sent['port'], ordinal=match['ordinal'],
                             compared_prefix_octets=len(prefix) // 2))
    return observed


def native_ack(native_start, wire_start, ack, sized):
    distance = (ack - wire_start) & MASK
    if distance > (409 if sized else 377):
        raise ValueError('ACK is outside this response interval')
    if sized:
        distance = 0 if distance < 316 else 292 if distance < 409 else 377
    return (native_start + distance) & MASK


def transport_wrap(sample, std, first=63):
    functional, _kernel, _support = dependencies()
    result = dict(sample)
    for name in ('native', 'prepared'):
        sequence, pieces = first, []
        for part in sample[name]:
            frames = []
            for frame in functional.link_frames(part, std):
                head, user = std.deframe(frame)
                frames.append(std.frame(head, bytes([(user[0] & 0xc0) | (sequence & 63)]) + user[1:]))
                sequence += 1
            pieces.append(b''.join(frames))
        result[name] = pieces
    head, user = std.deframe(sample['request'])
    result['request'] = std.frame(head, bytes([(user[0] & 0xc0) | first]) + user[1:])
    return result


class Case:
    """One bounded case. Capture is persisted before any packet assertion."""
    def __init__(self, gate, helpers, packets, kernel, live, raw, timeout):
        self.gate, self.h, self.mp, self.kernel = gate, helpers, packets, kernel
        self.live, self.raw = live, raw
        self.deadline = time.monotonic() + timeout
        self.observed, self.cursor, self.phases, self.sends = [], 0, [], []

    def check_deadline(self, phase):
        if time.monotonic() >= self.deadline:
            raise Unexercised('case collection deadline before phase: ' + phase)

    def save(self, row):
        row['case'] = getattr(self, 'name', None)
        self.raw.write(json.dumps(row, sort_keys=True) + '\n')
        self.raw.flush()

    def send(self, name, frame, reverse=False, port=None):
        endpoint = self.gate.relay.dev_port if reverse else self.gate.master.dev_port
        if port is not None and port != endpoint:
            raise ValueError('only the declared public endpoint ports may be injected')
        self.check_deadline(name)
        row = dict(direction='sent', name=name, port=endpoint, hex=frame.hex(), host_ns=time.time_ns())
        self.save(row)
        self.sends.append(row)
        self.gate.m.send(endpoint, frame)

    def poll(self):
        self.check_deadline('capture')
        got = self.gate.m.capture(self.gate.ports, timeout=.003, quiet=.001)
        for port, frames in got.items():
            for frame in frames:
                self.save(dict(direction='received', port=port, hex=frame.hex(), host_ns=time.time_ns()))
                self.observed.append((port, frame))
        self.live.poll()
        self.check_deadline('model-log observation')
        for _port, frame in self.observed[self.cursor:]:
            self.mp.assert_ip_tcp(frame)

    def wait(self, predicate, phase):
        while True:
            self.poll()
            if predicate():
                self.phases.append(phase)
                return

    def expect(self, expected, phase):
        if expected:
            self.wait(lambda: len(self.observed) - self.cursor >= len(expected), 'capture count for ' + phase)
        # Short bounded collection checks late extra outputs; no D override.
        until = time.monotonic() + .015
        while time.monotonic() < until:
            self.poll()
        actual = self.observed[self.cursor:]
        self.cursor = len(self.observed)
        if len(actual) != len(expected) or any(
                port != wanted_port or not self.h.same_frame(frame, wanted, original)
                for (port, frame), (wanted_port, wanted, original) in zip(actual, expected)):
            raise AssertionError(phase + ': public output count/bytes/port/order differ')
        self.phases.append(phase)
        return actual

    def pair(self, flags, seq, ack, out_seq=None, out_ack=None, reverse=False,
             native=b'', image=None, mss=None):
        sent = self.gate.v.packet(flags, seq & MASK, ack & MASK, reverse=reverse, payload=native, mss=mss)
        wanted = self.gate.v.packet(flags, (seq if out_seq is None else out_seq) & MASK,
            (ack if out_ack is None else out_ack) & MASK, reverse=reverse,
            payload=native if image is None else image, mss=mss)
        wanted = self.mp.rp.preserve_options(sent, wanted)
        self.mp.rp.advance_timestamp()
        return sent, wanted

    def output(self, pair, reverse=False):
        return (self.gate.master.dev_port if reverse else self.gate.relay.dev_port, pair[1], pair[0])

    def exchange(self, phase, pair, reverse=False):
        self.send(phase, pair[0], reverse)
        return self.expect([self.output(pair, reverse)], phase)

    def handshake(self, client, server):
        self.exchange('SYN', self.pair(2, client, 0, mss=1460))
        self.exchange('SYNACK', self.pair(18, server, client + 1, reverse=True, mss=1460), True)
        self.exchange('handshake ACK', self.pair(16, client + 1, server + 1))
        return dict(c=(client + 1) & MASK, n=(server + 1) & MASK, w=(server + 1) & MASK)

    def begin(self, sample, flow, sized):
        offset = len(self.live.records)
        request = self.pair(24, flow['c'], flow['w'], out_ack=flow['n'], native=sample['request'])
        self.exchange('READ request', request)
        end = (flow['c'] + len(sample['request'])) & MASK
        image = sample['prepared'] if sized else sample['native']
        ack = self.pair(16, flow['n'], end, out_seq=flow['w'], reverse=True)
        children = [self.pair(24, flow['n'] + (292 if child else 0), end,
            out_seq=flow['w'] + (len(image[0]) if child else 0), reverse=True,
            native=sample['native'][child], image=image[child]) for child in (0, 1)]
        return dict(flow=flow, sample=sample, image=image, request=request, c=end, ack=ack,
                    children=children, record_offset=offset, output_offset=len(self.observed))

    def records(self, tx):
        return self.live.records[tx['record_offset']:]

    def prepare(self, tx, children):
        self.wait(lambda: set(children) <= set(prepared_rows(self.records(tx), tx['image'])),
                  'actual prepared T child ' + ','.join(map(str, children)))

    def ack(self, tx, timed):
        self.send('genuine server ACK fixture', tx['ack'][0], True)
        if timed:
            self.wait(lambda: any('t_Ingress.hold_ack' in row['actions']
                                 for row in self.records(tx)), 'actual held ACK')
            self.expect([], 'ACK held pending response')
        else:
            self.expect([self.output(tx['ack'], True)], 'server ACK delivered')

    def deliver(self, tx, timed, first_only=False):
        before = len(self.observed)
        self.send('native first child', tx['children'][0][0], True)
        wanted = ([self.output(tx['ack'], True)] if timed else []) + [self.output(tx['children'][0], True)]
        self.expect(wanted, 'first child release')
        if not first_only:
            self.send('native tail child', tx['children'][1][0], True)
            self.expect([self.output(tx['children'][1], True)], 'tail child release')
        return before

    def mapped_ack(self, tx, offset, sized, partial=False):
        flow = tx['flow']
        pair = self.pair(16, tx['c'], flow['w'] + offset,
                         out_ack=native_ack(flow['n'], flow['w'], (flow['w'] + offset) & MASK, sized))
        if not partial:
            return self.exchange('mapped ACK %d' % offset, pair)
        # Partial ACK windows are conservatively widened by E. Check every decoded
        # TCP field except that window, and record it without claiming window qualification.
        self.send('partial ACK %d' % offset, pair[0])
        self.wait(lambda: len(self.observed) > self.cursor, 'partial ACK observed at relay')
        got = self.observed[self.cursor:]
        self.cursor = len(self.observed)
        if len(got) != 1 or got[0][0] != self.gate.relay.dev_port:
            raise AssertionError('partial ACK emitted incorrect count/port')
        actual, expected = self.kernel.tcp_packet(got[0][1]), self.kernel.tcp_packet(pair[1])
        if actual is None or expected is None:
            raise AssertionError('partial ACK is not complete checksummed IPv4/TCP')
        window = actual.pop('window')
        expected.pop('window')
        if actual != expected:
            raise AssertionError('partial ACK translated fields differ')
        self.phases.append('partial ACK mapping %d, observed window %d' % (offset, window))
        return got

    def reset(self, tx, first_released=False, complete=False):
        flow = tx['flow']
        delta = sum(map(len, tx['image'])) if complete else len(tx['image'][0]) if first_released else 0
        native = 377 if complete else 292 if first_released else 0
        pair = self.pair(20, tx['c'], flow['w'] + delta, out_ack=flow['n'] + native)
        offset = len(self.live.records)
        self.exchange('genuine endpoint RST fixture', pair)
        self.wait(lambda: any(action.startswith('n_Ingress.first_close')
                    for row in self.live.records[offset:] for action in row['actions']), 'actual N close action')
        last, quiet_since = self.live.offset, time.monotonic()
        while time.monotonic() - quiet_since < .05:
            self.poll()
            if self.live.offset != last:
                last, quiet_since = self.live.offset, time.monotonic()
        self.expect([], 'no terminal output after close and model idle')
        if self.cursor != len(self.observed):
            raise AssertionError('terminal public outputs remain unconsumed after close')


def run_case(name, case, sample, fresh, flow, args, identity, written, functional, std):
    sized, timed = functional.ARMS[args.arm]
    tx = case.begin(sample, flow, sized)
    detail = dict(name=name, status='running', phases=case.phases)
    if name in ('reset-before-release', 'reset-after-partial', 'missing-tail'):
        partial = name != 'reset-before-release'
        if partial:
            case.ack(tx, timed)
            case.deliver(tx, timed, first_only=True)
            case.mapped_ack(tx, len(tx['image'][0]), sized)
            blocked = case.pair(24, tx['c'], flow['w'] + len(tx['image'][0]),
                                native=fresh['request'])
            case.send('new READ while tail missing', blocked[0])
            case.expect([], 'new READ blocked until completion/teardown')
        case.reset(tx, first_released=partial)
        recovered = case.handshake((tx['c'] + 10000) & MASK, (flow['n'] + 10000) & MASK)
        new = case.begin(fresh, recovered, sized)
        marker = len(case.live.records)
        for child in (0, 1):
            case.send('stale old native child %d' % child, tx['children'][child][0], True)
        case.send('stale old server ACK', tx['ack'][0], True)
        old_ack = case.pair(16, tx['c'], flow['w'] + sum(map(len, tx['image'])))
        case.send('stale old client ACK', old_ack[0])
        case.expect([], 'old epoch children and ACKs rejected after genuine reconnect')
        if any(action in ('t_Ingress.release_ack_commit', 't_Ingress.release_split_response')
               for row in case.live.records[marker:] for action in row['actions']):
            raise AssertionError('stale packets committed/released the new response')
        case.ack(new, timed)
        case.deliver(new, timed)
        case.mapped_ack(new, sum(map(len, new['image'])), sized)
        tx = new
        detail['partial_release_before_reset'] = partial
    elif name in ('response-first', 'tail-first'):
        order = (1, 0) if name == 'tail-first' else (0, 1)
        case.send('response-first native child %d' % order[0], tx['children'][order[0]][0], True)
        case.prepare(tx, [order[0]])
        if timed or name == 'tail-first':
            case.expect([], 'no release before ACK/first-child readiness')
        case.send('response-first native child %d' % order[1], tx['children'][order[1]][0], True)
        case.prepare(tx, [0, 1])
        if timed:
            case.expect([], 'both children prepared before genuine ACK')
        case.send('late genuine server ACK fixture', tx['ack'][0], True)
        outputs = ([case.output(tx['ack'], True)] if timed else [])
        outputs += [case.output(pair, True) for pair in tx['children']]
        if not timed:
            outputs.append(case.output(tx['ack'], True))
        case.expect(outputs, 'both child releases in native order')
        case.mapped_ack(tx, sum(map(len, tx['image'])), sized)
    else:
        if name == 'retry-busy':
            for index in range(3):
                case.send('identical waiting READ retry %d' % index, tx['request'][0])
            case.expect([case.output(tx['request'])] * 3, 'waiting retries forwarded exactly')
            busy = case.pair(24, tx['c'], flow['w'], native=fresh['request'])
            case.send('different READ while transaction busy', busy[0])
            case.expect([], 'different READ blocked while transaction busy')
        case.ack(tx, timed)
        before = case.gate.growth()
        if name == 'retry-busy':
            # Two real response inputs overlap N work naturally; do not seed a
            # work/owner cell or enlarge D to manufacture contention coverage.
            for child in (0, 1):
                case.send('public response burst child %d' % child, tx['children'][child][0], True)
            wanted = ([case.output(tx['ack'], True)] if timed else [])
            wanted += [case.output(pair, True) for pair in tx['children']]
            case.expect(wanted, 'public response burst released in child order')
        else:
            case.deliver(tx, timed, first_only=True)
        if name == 'partial-ack':
            case.mapped_ack(tx, len(tx['image'][0]) - 1, sized, partial=True)
            case.send('first retransmission after partial release', tx['children'][0][0], True)
            case.expect([case.output(tx['children'][0], True)], 'first replay bytes unchanged')
            if case.gate.growth() != (before + (24 if sized else 0)) & MASK:
                raise AssertionError('partial-release replay accounted expansion twice')
        if name != 'retry-busy':
            case.mapped_ack(tx, len(tx['image'][0]), sized)
            case.send('native tail child', tx['children'][1][0], True)
            case.expect([case.output(tx['children'][1], True)], 'tail child release')
        if name == 'partial-ack':
            case.mapped_ack(tx, sum(map(len, tx['image'])) - 1, sized, partial=True)
            case.send('completed first retransmission', tx['children'][0][0], True)
            case.expect([case.output(tx['children'][0], True)], 'completed first replay bytes unchanged')
            case.send('completed tail retransmission', tx['children'][1][0], True)
            case.expect([case.output(tx['children'][1], True)], 'completed tail replay bytes unchanged')
        if case.gate.growth() != (before + (32 if sized else 0)) & MASK:
            raise AssertionError('aggregate expansion differs from exactly one commitment per child')
        case.mapped_ack(tx, sum(map(len, tx['image'])), sized)
        if name == 'retry-busy':
            detail['actual_busy_actions'] = require_busy(case.records(tx))
            if not any('t_Ingress.passthrough_request_dup' in row['actions'] for row in case.records(tx)):
                raise Unexercised('forwarded retry lacked actual T duplicate-request branch')
    # Actual delivered output bytes, never an expected image substituted as output.
    delivered = [case.mp.tcp_payload(frame) for port, frame in case.observed[tx['output_offset']:]
                 if port == case.gate.master.dev_port and case.mp.tcp_payload(frame)]
    if len(delivered) < 2 or delivered[0] != tx['image'][0] or delivered[-1] != tx['image'][1]:
        raise AssertionError('actual response children not observed completely')
    if sized:
        functional.validate_pair(tx['sample']['native'], [delivered[0], delivered[-1]], args.padding_octet, std)
    else:
        functional.application([delivered[0], delivered[-1]], std)
    if timed:
        detail['shared_threshold'] = shared_threshold(case.records(tx), tx['image'], written['gap'],
            identity['t_time']['unit_ns'], tx['ack'][0],
            both_ready=name in ('response-first', 'tail-first'))
    else:
        detail['timing'] = 'disabled; shared D assertion not applicable'
    case.reset(tx, complete=True)
    detail['status'] = 'passed'
    return detail


def run(args, identity, runtime, samples, std, oracle, functional, kernel, support):
    report = dict(schema='public-split-scenarios-v1', hardware=False, passed=False,
        driver_sha256=sha(__file__), frozen_imports=FROZEN_IMPORTS, arm=args.arm,
        D_ms=args.delay_ms, padding_octet=args.padding_octet, build=identity, runtime=runtime,
        oracle=oracle, selected_cases=args.cases, cases=[], model_execution_started=False,
        not_proven=['real kernel TCP progress and retransmission timers',
            '3000ms master deadline/quarantine behavior', 'physical relay/hardware behavior',
            'hardware timing precision/capacity', 'partial-ACK window correctness',
            'unselected arm/D/padding policy/case combinations'])
    report['capture_timestamp_scope'] = 'host injection/collection times; timing assertions use model T clock only'
    raw = (args.output / 'split_scenarios_packets.jsonl').open('x')
    gate, case = None, None
    try:
        h, gate, report['configuration'] = kernel.configure_model(args, identity)
        if gate.ports != [9, 64]:
            raise ValueError('scenario runner requires its reviewed public endpoint ports 9 and 64')
        import model_packets as mp
        import model_log_view as view
        from model_response_ready import LiveIngress
        log = view.log_path(args.output)
        if log is None:
            raise ValueError('one actual SDK model log is required')
        report['raw_model_log'] = str(log)
        report['model_execution_started'] = True
        written = report['configuration']['t_parameter_operations'][-1]['written']
        for index, name in enumerate(args.cases):
            start_offset = view.size(log)
            live = LiveIngress(log, start_offset)
            case = Case(gate, h, mp, kernel, live, raw, args.case_timeout)
            case.name = name
            row = dict(name=name, status='running', phases=case.phases,
                       model_log_start_offset=start_offset)
            report['cases'].append(row)
            try:
                # Open both capture sockets before the first injection. Retain
                # and reject queued packets rather than silently draining them.
                case.expect([], 'public capture sockets ready and initially empty')
                client, server = ((0xfffffff0, 0xfffffff0) if name == 'wrap'
                                  else (100000 + index * 100000, 900000 + index * 100000))
                flow = case.handshake(client, server)
                sample = transport_wrap(samples[0], std) if name == 'wrap' else samples[0]
                row.update(run_case(name, case, sample, samples[7], flow, args,
                                    identity, written, functional, std))
                live.poll()
                row['actual_public_inputs'] = public_inputs(case.sends, live.records)
            except Exception as error:
                row.update(status='unexercised' if isinstance(error, Unexercised) else 'failed',
                           exception=traceback.format_exc())
                break
            finally:
                live.poll()
                row['sent_packets'] = len(case.sends)
                row['captured_packets'] = len(case.observed)
                row['actions_observed'] = sorted({action for record in live.records for action in record['actions']})
                row['actual_ingress_record_count'] = len(live.records)
                row['model_log_end_offset'] = live.offset
        report['loop_type_violations'] = h.loop_type_violations(gate.reflectors)
        report['helper_changes'] = [name for name, digest in identity['original_helper_sha256'].items()
                                    if sha(ROOT / name) != digest]
        dependencies()
        report['passed'] = (len(report['cases']) == len(args.cases)
            and all(row['status'] == 'passed' for row in report['cases'])
            and not report['loop_type_violations'] and not report['helper_changes'])
    except Exception:
        report['exception'] = traceback.format_exc()
    finally:
        raw.close()
        report['raw_capture_sha256'] = sha(args.output / 'split_scenarios_packets.jsonl')
        report['unrun_cases'] = args.cases[len(report['cases']):]
        report['unselected_cases'] = [name for name in CASES if name not in args.cases]
        with (args.output / 'split_scenarios_results.json').open('x') as stream:
            json.dump(report, stream, indent=2)
            stream.write('\n')
    return 0 if report['passed'] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--arm', choices=('off', 'size', 'timing', 'combined'), default='combined')
    parser.add_argument('--delay-ms', type=int, choices=(5, 10, 15, 20), default=5)
    parser.add_argument('--padding-octet', type=int, choices=(0, 1), default=0)
    parser.add_argument('--case', action='append', choices=CASES)
    parser.add_argument('--case-timeout', type=float, default=45,
                        help='host collection bound (0,60]; does not alter D or protocol deadline')
    parser.add_argument('--parent-netns', default=os.environ.get('LIN_PARENT_NETNS'))
    parser.add_argument('--check-fixtures', action='store_true')
    parser.add_argument('--preflight-only', action='store_true')
    args = parser.parse_args(argv)
    functional, kernel, support = dependencies()
    samples, std, oracle = functional.load_fixtures(args.padding_octet)
    wrapped = transport_wrap(samples[0], std)
    functional.validate_pair(wrapped['native'], wrapped['prepared'], args.padding_octet, std)
    args.cases = [name for name in CASES if args.case is None or name in args.case]
    if args.check_fixtures:
        print(json.dumps(dict(oracle=oracle, selected_cases=args.cases, executed_model=False,
                              wrap_validated=True, frozen_imports=FROZEN_IMPORTS), indent=2))
        return 0
    if args.build is None or args.output is None or not 0 < args.case_timeout <= 60:
        parser.error('--build, --output and --case-timeout in (0,60] required')
    identity = support.verify_build(args.build)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    preflight = dict(build=identity, oracle=oracle, driver_sha256=sha(__file__),
                     frozen_imports=FROZEN_IMPORTS, executed_model=False)
    if args.preflight_only:
        with (args.output / 'split_scenarios_preflight.json').open('x') as stream:
            json.dump(preflight, stream, indent=2)
            stream.write('\n')
        return 0
    ports = [int(port) for port in os.environ.get('DEV_PORTS', '').split()]
    if (len(set(ports)) != len(ports) or not all(0 <= port < 256 for port in ports)
            or not set(identity['required_model_ports']) <= set(ports)):
        raise ValueError('invalid declared private-model ports')
    runtime = support.verify_runtime(args.build, args.output, args.parent_netns, ports)
    preflight['runtime'] = runtime
    with (args.output / 'split_scenarios_preflight.json').open('x') as stream:
        json.dump(preflight, stream, indent=2)
        stream.write('\n')
    return run(args, identity, runtime, samples, std, oracle, functional, kernel, support)


if __name__ == '__main__':
    raise SystemExit(main())
