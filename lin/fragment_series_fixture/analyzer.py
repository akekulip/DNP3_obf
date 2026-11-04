"""Decode an isolated confirmation-dependent READ series without changing endpoints."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/model')]
import wire_check as wire
import dnp3_std as std


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def expected_points(source):
    """Use the retained source's fixed values; no acceptance changes to the master."""
    match = re.search(r'static const int32_t ANALOG\[42\]\s*=\s*\{([^}]+)\}', source)
    if not match:
        raise ValueError('retained analog fixture declaration changed')
    analog = [int(x.strip()) for x in match.group(1).split(',') if x.strip()]
    if len(analog) != 42:
        raise ValueError('expected the retained large database with 42 analogs')
    for anchor in ('return (i % 3) == 0;', 'return (i % 2) == 0;',
                   'return 1000u * (i + 1) + 7u;',
                   'Binary(biValue(i), Flags(0x01))',
                   'BinaryOutputStatus(bosValue(i), Flags(0x01))',
                   'Analog(ANALOG[i], Flags(0x01))', 'Counter(counterValue(i), Flags(0x01))'):
        if anchor not in source:
            raise ValueError('retained fixture value/flag rule changed: ' + anchor)
    expected = {}
    for i in range(16):
        value = int(i % 3 == 0)
        expected['bi:%d' % i] = [value, 1 | (value << 7)]
    for i in range(23):
        value = int(i % 2 == 0)
        expected['bos:%d' % i] = [value, 1 | (value << 7)]
    expected.update({'ai:%d' % i: [v, 1] for i, v in enumerate(analog)})
    expected.update({'ctr:%d' % i: [1000 * (i + 1) + 7, 1] for i in range(8)})
    return expected


def tcp_frames(packets, origin, direction):
    """In-order byte stream with exact retransmission checks and capture attribution."""
    stream, records = bytearray(), []
    overlap_bytes = 0
    for packet in packets:
        payload = packet['payload']
        if not payload:
            continue
        offset = (packet['seq'] - origin) & 0xffffffff
        if offset >= 0x80000000 or offset > len(stream):
            raise ValueError('out-of-order/gapped data outside this fixture analyzer scope')
        overlap = min(len(payload), len(stream) - offset)
        if bytes(stream[offset:offset + overlap]) != payload[:overlap]:
            raise ValueError('conflicting TCP retransmission')
        overlap_bytes += overlap
        stream.extend(payload[overlap:])
        records.extend([packet] * (len(payload) - overlap))
    frames, offset = [], 0
    while offset < len(stream):
        if len(stream) - offset < 10 or stream[offset:offset + 2] != b'\x05\x64':
            raise ValueError('incomplete/non-DNP3 link stream')
        user_bytes = stream[offset + 2] - 5
        if not 0 <= user_bytes <= 250:
            raise ValueError('invalid link LEN')
        end = offset + std.frame_length(user_bytes)
        if end > len(stream):
            raise ValueError('truncated link frame')
        raw = bytes(stream[offset:end])
        head, user = std.deframe(raw)
        expected_addresses = (10, 1) if direction == 'master_to_outstation' else (1, 10)
        if struct.unpack('<HH', head[4:8]) != expected_addresses:
            raise ValueError('link addresses differ from the retained endpoint pair')
        used = records[offset:end]
        frames.append(dict(direction=direction, stream_interval=[offset, end], frame_hex=raw.hex(),
                           frame_octets=len(raw), header_hex=head.hex(), user_hex=user.hex(),
                           first_timestamp_ns=used[0]['timestamp_ns'], complete_timestamp_ns=used[-1]['timestamp_ns'],
                           first_record=used[0]['index'], complete_record=used[-1]['index'],
                           tcp_records=sorted({p['index'] for p in used}),
                           seq_start=(origin + offset) & 0xffffffff, seq_end=(origin + end) & 0xffffffff,
                           header_and_data_crcs_valid=True))
        offset = end
    return frames, overlap_bytes


def application_messages(frames):
    messages, series = [], []
    for frame in frames:
        user = bytes.fromhex(frame['user_hex'])
        if not user:
            continue  # A link-layer ACK is not an application CONFIRM.
        if user[0] & std.FIR:
            if series:
                raise ValueError('transport FIR before the previous fragment completed')
        elif not series:
            raise ValueError('transport continuation without FIR')
        if series and (user[0] & 63) != ((bytes.fromhex(series[-1]['user_hex'])[0] + 1) & 63):
            raise ValueError('transport sequence discontinuity')
        series.append(frame)
        if not user[0] & std.FIN:
            continue
        app = b''.join(bytes.fromhex(f['user_hex'])[1:] for f in series)
        if len(app) < 2:
            raise ValueError('application header shorter than two bytes')
        ac, fc = app[:2]
        messages.append(dict(direction=frame['direction'], application_hex=app.hex(), application_octets=len(app),
                             app_sequence=ac & 15, fir=bool(ac & 0x80), fin=bool(ac & 0x40),
                             con=bool(ac & 0x20), uns=bool(ac & 0x10), function=fc,
                             first_timestamp_ns=series[0]['first_timestamp_ns'],
                             complete_timestamp_ns=series[-1]['complete_timestamp_ns'],
                             first_record=series[0]['first_record'], complete_record=series[-1]['complete_record'],
                             tcp_seq_start=series[0]['seq_start'], tcp_seq_end=series[-1]['seq_end'],
                             link_frames=[f['frame_octets'] for f in series],
                             transport=[bytes.fromhex(f['user_hex'])[0] for f in series],
                             frame_records=[f['complete_record'] for f in series]))
        series = []
    if series:
        raise ValueError('incomplete transport series at capture end')
    return messages


def wire_points(fragments):
    result = {}
    for fragment in fragments:
        app = bytes.fromhex(fragment['application_hex'])
        if len(app) < 4 or app[1] != 0x81:
            raise ValueError('expected solicited response application header and IIN')
        for group, variation, qualifier, points in std.parse_objects(app[4:], response=True):
            for index, data in points:
                if (group, variation) in ((1, 2), (10, 2)):
                    value, name = int(bool(data[0] & 0x80)), 'bi' if group == 1 else 'bos'
                elif (group, variation) == (20, 1):
                    value, name = int.from_bytes(data[1:], 'little'), 'ctr'
                elif (group, variation) == (30, 1):
                    value, name = int.from_bytes(data[1:], 'little', signed=True), 'ai'
                else:
                    raise ValueError('object type outside the frozen endpoint profile')
                key = '%s:%d' % (name, index)
                if key in result:
                    raise ValueError('duplicate delivered point across application fragments')
                result[key] = [value, data[0]]
    return result


def response_series(messages, packets):
    """Record real CONFIRM ordering; do not infer its latency cause from capture order."""
    reads = [m for m in messages if m['direction'] == 'master_to_outstation' and m['function'] == 1]
    if len(reads) != 1:
        raise ValueError('this fixture requires exactly one captured READ request')
    request = reads[0]
    responses = [m for m in messages if m['direction'] == 'outstation_to_master' and m['function'] == 0x81
                 and m['first_record'] > request['complete_record']]
    if not responses or not responses[0]['fir'] or responses[0]['app_sequence'] != request['app_sequence']:
        raise ValueError('first response does not match the READ sequence/FIR')
    if not responses[-1]['fin'] or any(m['fin'] for m in responses[:-1]) or any(m['fir'] for m in responses[1:]):
        raise ValueError('not one complete multi-fragment application response series')
    confirms = [m for m in messages if m['direction'] == 'master_to_outstation' and m['function'] == 0]
    matched, gaps = [], []
    for index, response in enumerate(responses):
        next_response = responses[index + 1] if index + 1 < len(responses) else None
        candidates = [m for m in confirms if m['application_octets'] == 2 and m['fir'] and m['fin']
                      and m['app_sequence'] == response['app_sequence'] and m['uns'] == response['uns']
                      and m['first_record'] > response['complete_record']
                      and (next_response is None or m['complete_record'] < next_response['first_record'])]
        confirm = candidates[0] if candidates else None
        matched.append(dict(fragment=index, confirmation_requested=response['con'],
                            matching_confirm=confirm, matching_confirm_before_next=bool(confirm) if next_response else None))
        if next_response:
            gaps.append(dict(previous_fragment=index, next_fragment=index + 1,
                             gap_ns=next_response['first_timestamp_ns'] - response['complete_timestamp_ns'],
                             confirm_after_fragment_ns=(confirm['first_timestamp_ns'] - response['complete_timestamp_ns']) if confirm else None,
                             next_after_confirm_ns=(next_response['first_timestamp_ns'] - confirm['complete_timestamp_ns']) if confirm else None))
    ack_packets = [p for p in packets if p['direction'] == 'outstation_to_master' and p['flags'] & 0x10
                   and not p['flags'] & 0x06 and p['index'] >= request['complete_record']
                   and ((p['ack'] - request['tcp_seq_end']) & 0xffffffff) < 0x80000000]
    if not ack_packets:
        raise ValueError('no captured genuine TCP ACK covering the request')
    ack = ack_packets[0]
    first, complete = responses[0]['first_timestamp_ns'], responses[-1]['complete_timestamp_ns']
    if not ack['timestamp_ns'] <= first <= complete:
        raise ValueError('capture timestamps do not establish ACK/first/completion order')
    return dict(request=request, fragments=responses, confirmations=matched, inter_fragment_gaps=gaps,
                genuine_request_ack=dict(record=ack['index'], timestamp_ns=ack['timestamp_ns'], ack=ack['ack'],
                                         piggybacked=bool(ack['payload'])),
                first_response_clrt_ns=first - ack['timestamp_ns'], complete_response_clrt_ns=complete - ack['timestamp_ns'],
                request_to_first_response_ns=first - request['first_timestamp_ns'],
                request_to_complete_response_ns=complete - request['first_timestamp_ns'],
                all_nonfinal_fragments_request_confirm=all(m['con'] for m in responses[:-1]),
                all_nonfinal_matching_confirms_before_next=all(m['matching_confirm_before_next'] for m in matched[:-1]))


def analyze(pcap, master_log, original_source):
    raw = pcap.read_bytes()
    endian = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    if len(raw) < 24 or raw[:4] not in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        raise ValueError('expected classic PCAP')
    if struct.unpack(endian + 'I', raw[20:24])[0] != 1:
        raise ValueError('expected Ethernet link type')
    records, resolution = wire.read_pcap_records(pcap)
    if 24 + sum(16 + p['captured_len'] for p in records) != len(raw) or any(p['captured_len'] != p['original_len'] for p in records):
        raise ValueError('truncated PCAP/frame')
    packets, _ = wire.parse(pcap)
    packets = [p for p in packets if p['sport'] == 20000 or p['dport'] == 20000]
    if not packets or any(p['src'] != '127.0.0.1' or p['dst'] != '127.0.0.1' for p in packets):
        raise ValueError('capture is not the frozen loopback endpoint pair')
    flows = {(min(p['sport'], p['dport']), max(p['sport'], p['dport'])) for p in packets}
    if len(flows) != 1:
        raise ValueError('multiple TCP connections outside this fixture scope')
    syns = [p for p in packets if p['flags'] & 0x02 and not p['flags'] & 0x10 and p['dport'] == 20000]
    if not syns or len({p['seq'] for p in syns}) != 1:
        raise ValueError('missing or multiple TCP incarnations')
    syn = syns[0]
    synacks = [p for p in packets if p['sport'] == 20000 and p['flags'] & 0x12 == 0x12
               and p['ack'] == (syn['seq'] + 1) & 0xffffffff]
    if not synacks or len({p['seq'] for p in synacks}) != 1:
        raise ValueError('no unique matching SYN/ACK')
    frames, messages, overlaps = [], [], {}
    for direction, port, origin in (('master_to_outstation', syn['sport'], (syn['seq'] + 1) & 0xffffffff),
                                    ('outstation_to_master', 20000, (synacks[0]['seq'] + 1) & 0xffffffff)):
        directional = [p for p in packets if p['sport'] == port]
        for p in directional:
            p['direction'] = direction
        decoded, overlaps[direction] = tcp_frames(directional, origin, direction)
        frames.extend(decoded)
        messages.extend(application_messages(decoded))
    messages.sort(key=lambda m: (m['first_record'], m['complete_record']))
    series = response_series(messages, packets)
    lines = [line for line in master_log.read_text(errors='replace').splitlines() if line.startswith('{')]
    if len(lines) != 1:
        raise ValueError('expected one unchanged-master JSON record')
    master = json.loads(lines[0])
    collected = {}
    for scan in master['scans']:
        if not scan['completed']:
            raise ValueError('original master reports an incomplete fragment callback')
        for key, value in scan['points'].items():
            if key in collected:
                raise ValueError('original master records a duplicate point')
            collected[key] = value
    expected = expected_points(original_source.read_text())
    received = wire_points(series['fragments'])
    checks = dict(at_least_two_application_fragments=len(series['fragments']) >= 2,
                  nonfinal_fragments_request_confirm=series['all_nonfinal_fragments_request_confirm'],
                  genuine_matching_confirms_before_following_fragments=series['all_nonfinal_matching_confirms_before_next'],
                  original_wire_points_preserved=received == expected,
                  unchanged_master_points_equal_wire=collected == received,
                  unchanged_master_requested_one_integrity_read=master.get('reads_requested') == 1 and master.get('mode') == 'integrity',
                  unchanged_master_has_task_success=master.get('tasks', {}).get('SUCCESS', 0) > 0,
                  no_master_task_failure=all(name == 'SUCCESS' or count == 0 for name, count in master.get('tasks', {}).items()),
                  no_unconfigured_master_types=not any(master.get('other_types', {}).values()),
                  no_response_iin2_bits=all(bytes.fromhex(m['application_hex'])[3] == 0 for m in series['fragments']))
    clean_packets = [dict(((key, p[key]) for key in ('index', 'timestamp_ns', 'direction', 'seq', 'ack', 'flags', 'len')),
                          payload_hex=p['payload'].hex()) for p in packets]
    return dict(schema='lin-confirmation-fragment-series-v1', status='PASS' if all(checks.values()) else 'FAIL',
                hardware=False, capture_resolution=resolution, checks=checks, response_series=series,
                input_sha256={str(p.name): sha(p) for p in (pcap, master_log, original_source)},
                tcp_packets=clean_packets, link_frames=frames, application_messages=messages,
                retransmitted_overlap_bytes=overlaps, expected_points=expected, wire_points=received,
                unchanged_master_record=master,
                interpretation='Real isolated software endpoints with the original master. Captured matching CONFIRM precedes the following fragment; ordering alone does not identify the cause of an observed delay. This is characterization, not P4 support or hardware timing qualification.')
