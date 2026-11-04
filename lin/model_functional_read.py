#!/usr/bin/env python3
"""Focused PUBLIC-PORT two-piece READ gate; run inside launch_model.sh only.

Local --check-fixtures runs independent byte/structure checks, not a model.
--preflight-only verifies a compiled package without BFRT or raw sockets.
No existing script is modified. Compatible with the SDE's Python 3.8.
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

if __package__:
    from . import functional_model_support as support
else:
    import functional_model_support as support

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = {
    0: 'aa98ed4c8bdea04128b7ea53a03ca2ab3f8f6d0c9c2859bcff1faab161feed71',
    1: '05670be4433cfc833e3ceef2127f3fd44c83ead3123a6e45143d2f0f51072054',
}
ARMS = {'off': (False, False), 'size': (True, False),
        'timing': (False, True), 'combined': (True, True)}
MASK = 0xffffffff


def link_frames(stream, std):
    result, offset = [], 0
    while offset < len(stream):
        if stream[offset:offset + 2] != b'\x05\x64' or len(stream) - offset < 10:
            raise ValueError('incomplete or non-DNP3 link frame')
        user_length = stream[offset + 2] - 5
        if not 2 <= user_length <= 250:
            raise ValueError('invalid link user length')
        length = std.frame_length(user_length)
        frame = stream[offset:offset + length]
        std.deframe(frame)
        result.append(frame)
        offset += length
    return result


def application(parts, std):
    frames = [frame for part in parts for frame in link_frames(part, std)]
    fragments, errors = std.reassemble(frames)
    if errors or len(fragments) != 1:
        raise ValueError('response is not exactly one complete application fragment: ' + repr(errors))
    app = fragments[0][0]
    _, points = std.check_read_response(std.fragment_user(app))
    return app, points, [len(frame) for frame in frames]


def validate_pair(native, prepared, padding_octet, std):
    if list(map(len, native)) != [292, 85] or list(map(len, prepared)) != [316, 93]:
        raise ValueError('unexpected native/prepared TCP payload lengths')
    original, original_points, native_lengths = application(native, std)
    changed, changed_points, changed_lengths = application(prepared, std)
    if (native_lengths != [292, 85] or changed_lengths != [24, 292, 93]
            or len(original) != 313 or len(changed) != 332 or changed[:4] != original[:4]
            or changed[15:15 + len(original) - 4] != original[4:]):
        raise ValueError('application header/original object bytes or framing changed')
    expected_points = ([(1, 2, index, bytes([padding_octet])) for index in range(1024, 1028)]
                       + original_points + [(1, 2, 1028, bytes([padding_octet]))])
    if changed_points != expected_points:
        raise ValueError('original points/flags or synthetic point construction changed')
    return dict(native_application_octets=len(original), prepared_application_octets=len(changed),
                native_frames=native_lengths, prepared_frames=changed_lengths,
                original_points=len(original_points), synthetic_indices=list(range(1024, 1029)))


def load_fixtures(padding_octet):
    std_path = ROOT / 'scripts/model/dnp3_std.py'
    std = support.load('_functional_independent_std', std_path)
    path = ROOT / ('lin/fixtures/split409_vectors_%02x.json' % padding_octet)
    if support.sha(path) != FIXTURES[padding_octet]:
        raise ValueError('fixed independent fixture identity changed')
    provenance_path = ROOT / 'lin/fixtures/construction_provenance.json'
    provenance = support.read_json(provenance_path)
    if support.sha(std_path) != provenance['checker_sha256']:
        raise ValueError('independent checker differs from retained construction provenance')
    document = support.read_json(path)
    samples = {}
    validations = []
    for row in document['samples']:
        native = [bytes.fromhex(part) for part in row['native_pieces']]
        prepared = [bytes.fromhex(part) for part in row['expected_pieces']]
        if (b''.join(native).hex() != row['native'] or b''.join(prepared).hex() != row['expected']
                or hashlib.sha256(b''.join(native)).hexdigest() != row['native_sha256']
                or hashlib.sha256(b''.join(prepared)).hexdigest() != row['expected_sha256']
                or row['id'] in samples):
            raise ValueError('fixture sample identity/concatenation mismatch')
        request = bytes.fromhex(row['request'])
        _, request_user = std.deframe(request)
        detail = validate_pair(native, prepared, padding_octet, std)
        app = application(native, std)[0]
        if request_user[2] != 1 or request_user[1] != app[0]:
            raise ValueError('fixture request/response application identity mismatch')
        samples[row['id']] = dict(id=row['id'], request=request, native=native, prepared=prepared)
        validations.append(dict(sample=row['id'], **detail))
    return samples, std, dict(fixture=str(path.relative_to(ROOT)), fixture_sha256=support.sha(path),
                              checker_sha256=support.sha(std_path),
                              construction_provenance_sha256=support.sha(provenance_path),
                              historical_construction_provenance=provenance,
                              current_planner_used=False, validations=validations)


class TimingUnexercised(AssertionError):
    """Required actual timing evidence is missing; this is not a PASS."""


def checksum(data):
    if len(data) & 1:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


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
        # LiveIngress may have read only the first complete hex-dump lines.
        # Such an entry is not ready; the final proof still requires both.
        if len(raw) < min(256, 30 + int.from_bytes(raw[32:34], 'big')):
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


def timing_proof(records, payloads, gap, unit_ns, ack_frame, both_ready=False):
    records = [dict(row, ordinal=row.get('ordinal', index)) for index, row in enumerate(records)]
    prepared = prepared_rows(records, payloads)
    if set(prepared) != {0, 1}:
        raise TimingUnexercised('both actual prepared T entries were not observed')
    rows = [row for row in records if row['pipe'] == 1]
    commits = [row for row in rows if 't_Ingress.release_ack_commit' in row['actions']]
    released = [row for row in rows if 't_Ingress.release_split_response' in row['actions']]
    if len(commits) != 1 or len(released) != 2:
        raise AssertionError('need one actual ACK commitment and exactly two split releases')
    # N's prepared wgen is not T's generation. Bind the genuine public ACK to
    # its scoped T entry, then obtain T's generation from that held ACK capsule.
    ack = packet_prefix(ack_frame)
    ihl = (ack_frame[14] & 15) * 4
    end = 14 + int.from_bytes(ack_frame[16:18], 'big')
    tcp = ack_frame[14 + ihl:end]
    if (checksum(ack_frame[14:14 + ihl])
            or checksum(ack_frame[26:34] + struct.pack('!BBH', 0, 6, len(tcp)) + tcp)):
        raise AssertionError('genuine ACK IPv4/TCP checksum failed')
    if (ack['payload_octets'] or ack['flags'] != 16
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
                          since_ack_units=age, since_ack_ns=age * unit_ns, ordinal=row['ordinal'],
                          port=row['port'], actions=row['actions']))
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
                gap_units=gap, configured_gap_units=gap, release=proof,
                first_to_completion_units=(proof[1]['t_units'] - proof[0]['t_units']) & MASK,
                first_to_completion_ns=((proof[1]['t_units'] - proof[0]['t_units']) & MASK) * unit_ns,
                scope='actual model T clock/actions, not hardware latency',
                clock_scope='actual SDK model T clock; no hardware or host-time precision claim')


class SizeRows:
    """Forward unchanged row builders, selecting size consistently at E and x."""
    def __init__(self, original, enabled):
        self.original, self.enabled = original, enabled
        self.operations = []

    def __getattr__(self, name):
        return getattr(self.original, name)

    def e_conn_rows(self, slot, outstation, master, **kwargs):
        kwargs['pad_enable'] = self.enabled
        rows = self.original.e_conn_rows(slot, outstation, master, **kwargs)
        self.operations.extend(rows)
        return rows

    def p1_pad_rows(self, outstation, master, pad_enable=True):
        rows = self.original.p1_pad_rows(outstation, master, self.enabled)
        self.operations.extend(rows)
        return rows


def run(args, identity, samples, std, oracle):
    # These imports can load the SDK client; every network/environment guard
    # above must succeed before this function is called.
    sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'scripts/checks'),
                    str(ROOT / 'scripts/hardware')]
    import model_packets as mp
    import model_drive_composite as h
    import model_log_view as view
    import t_config
    output = args.output.resolve()
    sized, timed = ARMS[args.arm]
    report = h.Report(os.environ['PROG'], physical=False,
                      scope='public-port integrated two-piece READ functional model',
                      arm=args.arm, D_ms=args.delay_ms, build_identity=identity, oracle=oracle,
                      protocol_transaction_deadline_ms=3000,
                      transaction_deadline_qualification=False,
                      host_collection_timeout_seconds=args.timeout,
                      not_proven=['unchanged receiver acceptance of captured candidate bytes',
                                  'real end-to-end TCP retransmission/window progress',
                                  '3000ms master deadline/quarantine behavior',
                                  'complete legacy17 regression gate and remaining negative cases',
                                  'hardware behavior'])

    class FunctionalModel(h.Model):
        def set_default(self, table, action, data=None):
            if action != 't_Ingress.set_params':
                return super().set_default(table, action, data)
            if table != 'p1.t_Ingress.params':
                raise ValueError('unexpected T parameter table')
            # PacketGate supplies historical, unused fields. Select the actual
            # three-field ABI only after source/profile/BFRT verification.
            supplied = dict(data)
            values = {key: supplied[key] for key in ('gap', 'budget', 'enabled')}
            if t_config.check_params(values, t_config.RESPONSE_READY_NO_J_CONTRACT):
                raise ValueError('invalid T parameter values')
            written = t_config.t_units(values, **identity['t_time'])
            target = self.table(table)
            target.default_entry_set(self.target, target.make_data(
                [h.gc.DataTuple(key, value) for key, value in written.items()], action))
            report.record['meta'].setdefault('t_parameter_operations', []).append(
                dict(table=table, action=action, supplied_ns=supplied,
                     discarded_unused_fields=sorted(set(supplied) - set(values)), written=written))
            self.written = written

    model = FunctionalModel(ports=[], enable=False)
    report.record['meta']['constructor_initialization'] = support.initialize_registers(model, identity['resets'])
    rows = SizeRows(h.cp, sized)
    gate = mp.PacketGate(report, model, h, rows)
    # configure_helpers intentionally selects59410 for legacy SEL751 tests.
    # Override it explicitly with the compiled N/x port before installing rows.
    h.vectors.CLIENT_PORT = identity['master_tcp_port']
    h.vectors.FLOW_PORTS = (h.vectors.CLIENT_PORT, h.vectors.SERVER_PORT)
    h.MASTER = h.rp.Endpoint(h.MASTER.ip, h.vectors.CLIENT_PORT, h.MASTER.dev_port)
    gate.master = h.MASTER
    report.record['meta']['endpoint_profile']['master_tcp_port'] = gate.master.port
    report.record['meta']['functional_endpoint'] = dict(master_ip=gate.master.ip,
        relay_ip=gate.relay.ip, master_port=gate.master.port, relay_port=gate.relay.port,
        master_dev=gate.master.dev_port, relay_dev=gate.relay.dev_port,
        legacy_helper_default_master_port=59410, explicit_compiled_port_override=True)
    gate.configure()
    model.set_default('p1.t_Ingress.params', 't_Ingress.set_params',
                      dict(gap=args.delay_ms * 1_000_000, budget=240000, enabled=int(timed)))
    report.record['meta']['size_rows'] = rows.operations
    # The unchanged Model helper records rejected internal $PORT entries: those
    # are not front-panel ports. Preserve its behavior and retain every error;
    # exact public endpoint delivery below remains mandatory.
    report.record['meta']['model_port_enable_errors'] = model.port_errors
    mirror = model.table('$mirror.cfg', raw=True)
    mirror.entry_add(h.gc.Target(device_id=0, pipe_id=0xffff),
        [mirror.make_key([h.gc.KeyTuple('$sid', 7)])],
        [mirror.make_data([h.gc.DataTuple('$direction', str_val='INGRESS'),
                          h.gc.DataTuple('$ucast_egress_port', h.PKTGEN_RETURN),
                          h.gc.DataTuple('$ucast_egress_port_valid', bool_val=True),
                          h.gc.DataTuple('$session_enable', bool_val=True)], '$normal')])
    log = view.log_path()
    if log is None:
        raise ValueError('one real model action log is required')
    timing_rows = []
    sequence = []

    def exchange(name, sent, expected, reverse=False, wait=None):
        unexpected = model.capture(gate.ports, timeout=.02, quiet=.01)
        if any(unexpected.values()):
            raise AssertionError(name + ': unexpected late endpoint output before injection: ' + repr(unexpected))
        start = time.time_ns()
        gate.captures['sent'].append((start // 1000, sent))
        model.send(gate.relay.dev_port if reverse else gate.master.dev_port, sent)
        got = model.capture(gate.ports, timeout=args.timeout if wait is None else wait, quiet=.15)
        end = time.time_ns()
        for frames in got.values():
            gate.captures['received'].extend((end // 1000, frame) for frame in frames)
        expected_by_port = {port: [] for port in gate.ports}
        for port, frame in expected:
            expected_by_port[port].append(frame)
        valid = all(len(got[port]) == len(expected_by_port[port])
                    and all(h.same_frame(actual, wanted, sent) for actual, wanted in
                            zip(got[port], expected_by_port[port])) for port in gate.ports)
        report.add(name, {str(p): [f.hex() for f in fs] for p, fs in expected_by_port.items()},
                   {str(p): [f.hex() for f in fs] for p, fs in got.items()}, ok=valid)
        sequence.append(dict(name=name, input_port=gate.relay.dev_port if reverse else gate.master.dev_port,
                             sent_wall_ns=start, collection_return_wall_ns=end,
                             output_payload_lengths={str(p): [len(mp.tcp_payload(f)) for f in fs]
                                                     for p, fs in got.items()}))
        if not valid:
            raise AssertionError(name + ': actual endpoint bytes/port/order mismatch')
        for frames in got.values():
            for frame in frames:
                mp.assert_ip_tcp(frame)
        return got

    def packet(flags, seq, ack, reverse=False, payload=b''):
        sent = gate.v.packet(flags, seq & MASK, ack & MASK, reverse=reverse, payload=payload)
        return sent

    def pair(flags, native_seq, native_ack, wire_seq, wire_ack, reverse=False, native=b'', image=b''):
        sent = packet(flags, native_seq, native_ack, reverse, native)
        expected = packet(flags, wire_seq, wire_ack, reverse, image)
        expected = mp.rp.preserve_options(sent, expected)
        mp.rp.advance_timestamp()
        return sent, expected

    def read_one(sample, cseq, native_start, wire_start, label):
        offset = view.size(log)
        image = sample['prepared'] if sized else sample['native']
        request = sample['request']
        sent, expected = pair(24, cseq, wire_start, cseq, native_start,
                              native=request, image=request)
        exchange(label + '_request', sent, [(gate.relay.dev_port, expected)])
        cseq = (cseq + len(request)) & MASK
        ack, ack_expected = pair(16, native_start, cseq, wire_start, cseq, reverse=True)
        exchange(label + '_genuine_server_ack', ack,
                 [] if timed else [(gate.master.dev_port, ack_expected)], reverse=True,
                 wait=.05 if timed else None)
        before = gate.growth()
        first, expected_first = pair(24, native_start, cseq, wire_start, cseq, reverse=True,
                                      native=sample['native'][0], image=image[0])
        got = exchange(label + '_first_before_tail', first,
                       ([(gate.master.dev_port, ack_expected)] if timed else [])
                       + [(gate.master.dev_port, expected_first)], reverse=True)
        first_payload = mp.tcp_payload(got[gate.master.dev_port][-1])
        if gate.growth() != (before + (24 if sized else 0)) & MASK:
            raise AssertionError(label + ': first-child E expansion not exactly once')
        if args.replay:
            exchange(label + '_first_replay_before_tail', first,
                     [(gate.master.dev_port, expected_first)], reverse=True)
            if gate.growth() != (before + (24 if sized else 0)) & MASK:
                raise AssertionError(label + ': replay grew first expansion')
        ack_first, expected_ack_first = pair(16, cseq, wire_start + len(image[0]), cseq, native_start + 292)
        exchange(label + '_first_mapped_ack', ack_first, [(gate.relay.dev_port, expected_ack_first)])
        tail, expected_tail = pair(24, native_start + 292, cseq, wire_start + len(image[0]), cseq,
                                    reverse=True, native=sample['native'][1], image=image[1])
        got = exchange(label + '_tail_after_first_ack', tail, [(gate.master.dev_port, expected_tail)], reverse=True)
        tail_payload = mp.tcp_payload(got[gate.master.dev_port][0])
        if sized:
            validate_pair(sample['native'], [first_payload, tail_payload], args.padding_octet, std)
        elif [first_payload, tail_payload] != sample['native']:
            raise AssertionError(label + ': size-off changed native application bytes')
        if gate.growth() != (before + (32 if sized else 0)) & MASK:
            raise AssertionError(label + ': aggregate E expansion not exactly32')
        if args.replay:
            exchange(label + '_first_replay_after_tail', first, [(gate.master.dev_port, expected_first)], reverse=True)
            exchange(label + '_tail_replay', tail, [(gate.master.dev_port, expected_tail)], reverse=True)
            if gate.growth() != (before + (32 if sized else 0)) & MASK:
                raise AssertionError(label + ': completed replay grew expansion')
        final, expected_final = pair(16, cseq, wire_start + sum(map(len, image)), cseq, native_start + 377)
        exchange(label + '_final_mapped_ack', final, [(gate.relay.dev_port, expected_final)])
        if timed:
            proof = timing_proof(view.records_since(log, offset), image,
                                 model.written['gap'], identity['t_time']['unit_ns'], ack)
            timing_rows.append(dict(sample=sample['id'], **proof))
        return cseq, (native_start + 377) & MASK, (wire_start + sum(map(len, image))) & MASK

    try:
        cseq, nsq, wsq = gate.handshake(100000, 900000, 'functional_')
        for index, sample_id in enumerate((0, 7)):
            cseq, nsq, wsq = read_one(samples[sample_id], cseq, nsq, wsq, 'read%d' % index)
        gate.close(cseq, nsq, wsq, 'functional_close')
        gate.handshake(cseq + 10000, nsq + 10000, 'functional_reconnect_')
        bad = h.loop_type_violations(gate.reflectors)
        report.add('unchanged_loop_reflectors_keep_valid_ethertypes', {}, bad)
        changed = [name for name, digest in identity['original_helper_sha256'].items()
                   if support.sha(ROOT / name) != digest]
        report.add('original_helpers_unchanged_during_execution', [], changed)
    except Exception:
        report.add('exception', 'none', traceback.format_exc(), ok=False)
    finally:
        import pcaptk
        for name, packets in gate.captures.items():
            path = output / ('functional_' + name + '.pcap')
            pcaptk.write_pcap(str(path), packets)
        report.record['meta'].update(sequence=sequence, timing_proofs=timing_rows,
            raw_model_log=str(log), reflector_summaries=[r.summary() for r in gate.reflectors],
            capture_timestamp_scope='host injection and collection-return timestamps; no packet-latency claim',
            imported_source_sha256={str(Path(module.__file__).resolve().relative_to(ROOT)): support.sha(module.__file__)
                for module in list(sys.modules.values()) if getattr(module, '__file__', None)
                and str(Path(module.__file__).resolve()).startswith(str(ROOT) + os.sep)
                and Path(module.__file__).suffix == '.py'})
    return 0 if report.finish(output / 'functional_read_results.json') else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--arm', choices=sorted(ARMS), default='size')
    parser.add_argument('--delay-ms', type=int, choices=(5, 10, 15, 20), default=5)
    parser.add_argument('--padding-octet', type=int, choices=(0, 1), default=0)
    parser.add_argument('--parent-netns', default=os.environ.get('LIN_PARENT_NETNS'))
    parser.add_argument('--timeout', type=float, default=15.0,
                        help='host collection safety bound; does not change the protocol transaction deadline')
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--preflight-only', action='store_true')
    parser.add_argument('--check-fixtures', action='store_true')
    args = parser.parse_args(argv)
    samples, std, oracle = load_fixtures(args.padding_octet)
    if args.check_fixtures:
        print(json.dumps(oracle, indent=2))
        return 0
    if args.build is None or args.output is None or not 0 < args.timeout <= 60:
        parser.error('--build, --output and timeout in (0,60] are required')
    identity = support.verify_build(args.build)
    args.output.mkdir(parents=True, exist_ok=True)
    if args.preflight_only:
        with (args.output / 'functional_preflight.json').open('x') as stream:
            json.dump(dict(build=identity, oracle=oracle, executed_model=False), stream, indent=2)
            stream.write('\n')
        return 0
    ports = [int(port) for port in os.environ.get('DEV_PORTS', '').split()]
    if (len(set(ports)) != len(ports) or not all(0 <= port < 256 for port in ports)
            or not set(identity['required_model_ports']) <= set(ports)):
        raise ValueError('invalid declared model device ports')
    runtime = support.verify_runtime(args.build, args.output, args.parent_netns, ports)
    with (args.output / 'functional_preflight.json').open('x') as stream:
        json.dump(dict(build=identity, oracle=oracle, runtime=runtime,
                       driver_sha256=support.sha(__file__), support_sha256=support.sha(support.__file__)), stream, indent=2)
        stream.write('\n')
    try:
        return run(args, identity, samples, std, oracle)
    except Exception:
        with (args.output / 'functional_read_results.json').open('x') as stream:
            json.dump(dict(schema='lin-functional-initialization-failure-v1',
                           hardware=False, build_identity=identity,
                           summary=dict(passed=False), exception=traceback.format_exc()), stream, indent=2)
            stream.write('\n')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
