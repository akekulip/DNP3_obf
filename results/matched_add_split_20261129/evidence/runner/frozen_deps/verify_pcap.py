"""Verify native and protected mixed READ observations against the untouched Vision capture."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict
import json
import math
from pathlib import Path
from statistics import median
import sys

from capture import inspect_pcap
from matrix import decode_read_request, measure_native_shape
from native_probe import MASTER_IP, PORT, PROTECTED_CASES, PROTECTED_TARGETS, RELAYS, measure_protected_shape
from dnp3_codec import TransportAssembler, TransportError, parse_frame


CHECKS = Path(__file__).resolve().parents[1] / 'live_read_20261107' / 'worktree' / 'scripts' / 'checks'
if CHECKS.is_dir():
    sys.path.insert(0, str(CHECKS))
import wire_check


SEQ_MASK = (1 << 32) - 1
FIN, SYN, RST, ACK = wire_check.FIN, wire_check.SYN, wire_check.RST, wire_check.ACK


def reassemble(packets):
    """Return a TCP byte stream and the first capture record carrying each byte."""
    syn = {packet['seq'] for packet in packets if packet['flags'] & SYN}
    if len(syn) > 1:
        raise ValueError('multiple TCP connections reused the same four-tuple')
    base = (next(iter(syn)) + 1) & SEQ_MASK if syn else None
    data_packets = [packet for packet in packets if packet['payload']]
    if not data_packets:
        return b'', [], base, 0
    if base is None:
        raise ValueError('payload direction lacks its TCP SYN')
    total_payload = sum(len(packet['payload']) for packet in data_packets)
    data = bytearray(total_payload)
    owners = [None] * total_payload
    end = 0
    retransmissions = 0
    for packet in data_packets:
        payload = packet['payload']
        start = (packet['seq'] + bool(packet['flags'] & SYN) - base) & SEQ_MASK
        stop = start + len(payload)
        if stop > total_payload:
            raise ValueError('missing TCP bytes or invalid sequence progression')
        end = max(end, stop)
        overlaps = False
        for offset, byte in enumerate(payload, start):
            if owners[offset] is None:
                owners[offset] = packet
                data[offset] = byte
            else:
                overlaps = True
                if data[offset] != byte:
                    raise ValueError('TCP retransmission changes previously captured bytes')
        retransmissions += overlaps
    if any(owner is None for owner in owners[:end]):
        raise ValueError('TCP stream has a capture gap')
    return bytes(data[:end]), owners[:end], base, retransmissions


def read_frames(stream):
    """Decode all outgoing payload so extra or forbidden requests cannot be missed."""
    result = []
    while stream:
        frame, stream = parse_frame(stream)
        if frame is None:
            raise ValueError('incomplete request link frame')
        case, sequence, source, destination = decode_read_request(frame.wire)
        if (source, destination) != (1, 0):
            raise ValueError('unexpected request link addresses')
        result.append((frame.wire, case, sequence))
    return result


def decode_response(stream, sequence):
    assembler = TransportAssembler()
    lengths = []
    while stream:
        frame, stream = parse_frame(stream)
        if frame is None:
            break
        if (frame.source, frame.destination) != (0, 1):
            raise ValueError('unexpected response link addresses')
        lengths.append(frame.total)
        application = assembler.add(frame.user_data)
        if application is not None:
            if len(application) < 4 or application[:2] != bytes((0xC0 | sequence, 0x81)):
                raise ValueError('invalid or mismatched solicited response')
            if stream:
                raise ValueError('extra bytes within the recorded response boundary')
            return application, lengths
    raise ValueError('incomplete DNP3 response')


def timing(sent_bytes, received_bytes, inbound, request_end, response_start):
    request_final = max(sent_bytes, key=lambda packet: packet['index'])
    response_first = min(received_bytes, key=lambda packet: packet['index'])
    response_final = max(received_bytes, key=lambda packet: packet['index'])
    standalone = next((packet for packet in inbound
                       if request_final['index'] < packet['index'] < response_first['index']
                       and not packet['payload'] and packet['flags'] & (FIN | SYN | RST | ACK) == ACK
                       and packet['ack'] == request_end and packet['seq'] == response_start), None)
    gap = None
    if standalone and response_first['timestamp_ns'] >= standalone['timestamp_ns']:
        gap = (response_first['timestamp_ns'] - standalone['timestamp_ns']) / 1e6
    return {
        'last_request_packet': request_final['index'],
        'first_response_packet': response_first['index'],
        'last_response_packet': response_final['index'],
        'standalone_request_ack_packet': standalone['index'] if standalone else None,
        'ack_to_first_response_ms': gap,
    }


def teardown(sender, receiver):
    fins = [packet for packet in sender if packet['flags'] & FIN]
    acknowledged = set()
    for packet in fins:
        fin_end = (packet['seq'] + len(packet['payload']) + 1) & SEQ_MASK
        if any(peer['index'] > packet['index'] and peer['flags'] & ACK and peer['ack'] == fin_end for peer in receiver):
            acknowledged.add(fin_end)
    return {
        'syn_packets': [packet['index'] for packet in sender if packet['flags'] & SYN],
        'fin_packets': [packet['index'] for packet in fins],
        'fin_acknowledged': bool(acknowledged),
        'reset_packets': [packet['index'] for packet in sender if packet['flags'] & RST],
    }


def verify_flow(outbound, inbound, rows, frame_target=None):
    to_relay, sent, master_base, master_retransmissions = reassemble(outbound)
    from_relay, received, relay_base, relay_retransmissions = reassemble(inbound)
    requests = read_frames(to_relay)
    request_offset = response_offset = request_index = 0
    failures = []
    checked = []
    for row in rows:
        result = {key: row[key] for key in ('relay', 'case', 'attempt', 'status', 'master_port')}
        checked.append(result)
        if row.get('problem'):
            result['probe_problem'] = row['problem']
        expected_request = bytes.fromhex(row['request_hex'])
        if request_index == len(requests) or requests[request_index][0] != expected_request:
            result['request_seen'] = False
            if row['status'] != 'exchange-error':
                failures.append(f"{row['case']} attempt {row['attempt']} lacks a matching captured request")
            continue
        request, case, sequence = requests[request_index]
        request_index += 1
        next_request = request_offset + len(request)
        sent_bytes = sent[request_offset:next_request]
        request_offset = next_request
        result['request_seen'] = True
        if case.id != row['case'] or json.loads(json.dumps(case.ranges)) != row['requested']:
            failures.append('decoded request disagrees with the recorded case')
        if 'response_hex' not in row:
            continue
        expected_response = bytes.fromhex(row['response_hex'])
        next_response = response_offset + len(expected_response)
        response = from_relay[response_offset:next_response]
        if response != expected_response:
            failures.append(f"{row['case']} attempt {row['attempt']} differs from captured response bytes")
            continue
        result['response_verified'] = True
        application, lengths = decode_response(response, sequence)
        if (lengths != row['frame_lengths'] or len(application) != row['application_bytes']
                or application.hex() != row['application_hex'] or int.from_bytes(application[2:4], 'little') != row['iin']):
            failures.append('decoded response disagrees with application or frame metadata')
        if row['status'] == 'accepted':
            identity = f"{row['relay']}/{case.id}/{row['attempt']}"
            if frame_target:
                shape, details = measure_protected_shape(application, lengths, case, identity, frame_target)
                if any(row.get(field) != value for field, value in details.items()):
                    failures.append('decoded original bytes or padding disagree with the recorded shape')
                result.update(details)
            else:
                shape = measure_native_shape(application, case, identity)
            if json.loads(json.dumps(asdict(shape))) != row['shape']:
                failures.append('decoded response shape disagrees with the recorded shape')
        result.update(application_bytes=len(application), frame_lengths=lengths, iin=row['iin'])
        result.update(timing(sent_bytes, received[response_offset:next_response], inbound,
                             (master_base + next_request) & SEQ_MASK, (relay_base + response_offset) & SEQ_MASK))
        response_offset = next_response
    if request_index != len(requests):
        failures.append(f'{len(requests) - request_index} captured READ requests have no master observation')
    remaining = len(from_relay) - response_offset
    if remaining and not any(row['status'] == 'exchange-error' for row in rows):
        failures.append(f'{remaining} captured response bytes have no master observation')
    return {
        'requests_decoded': len(requests), 'unmatched_inbound_bytes': remaining, 'rows': checked, 'errors': failures,
        'master': teardown(outbound, inbound), 'relay': teardown(inbound, outbound),
        'retransmitted_payload_segments': {'master': master_retransmissions, 'relay': relay_retransmissions},
    }


def protected_checks(plan, raw_rows, flows, verified, errors):
    allowed = {case.id for case in PROTECTED_CASES}
    cases = plan.get('cases', ())
    repeats = plan.get('repeats')
    relay, port = plan.get('relay'), plan.get('master_port')
    if (not cases or not set(cases) <= allowed or len(set(cases)) != len(cases)
            or repeats not in (1, 3, 5) or relay not in RELAYS or not isinstance(port, int) or not 1024 <= port <= 65535):
        errors.append('invalid protected capture plan')
        return None
    want = Counter((relay, port, case, attempt) for case in cases for attempt in range(1, repeats + 1))
    have = Counter((row['relay'], row.get('master_port'), row['case'], row['attempt'])
                   for row in raw_rows if row['status'] == 'accepted')
    if have != want or len(raw_rows) != sum(want.values()) or len(verified) != sum(want.values()):
        errors.append('protected capture lacks a verified target response for every planned READ')
    if {(flow['relay_name'], flow['master_port']) for flow in flows} != {(relay, port)}:
        errors.append('protected capture does not contain exactly the planned TCP flow')
    for flow in flows:
        for side in ('master', 'relay'):
            teardown_state = flow.get(side, {})
            if not teardown_state.get('syn_packets') or not teardown_state.get('fin_acknowledged') or teardown_state.get('reset_packets'):
                errors.append(f'{side} TCP setup or teardown is incomplete in the protected capture')
    gaps = sorted(row['ack_to_first_response_ms'] for row in verified if row['ack_to_first_response_ms'] is not None)
    if len(gaps) != sum(want.values()):
        errors.append('protected capture lacks a complete standalone ACK-to-response timing sample set')
    if not gaps:
        return None
    return dict(samples=len(gaps), min_ms=gaps[0], median_ms=median(gaps), p95_ms=gaps[math.ceil(len(gaps) * 0.95) - 1],
                max_ms=gaps[-1], under_5_ms=sum(gap < 5 for gap in gaps))


def verify(directory, expected_target=None):
    pcap = directory / 'native.pcap'
    packet_count, digest = inspect_pcap(pcap)
    errors = []
    stats = pcap.with_suffix('.pcap.json')
    if stats.exists():
        report = json.loads(stats.read_text(encoding='utf-8'))
        if not report['ok'] or report['sha256'] != digest or report['packet_count'] != packet_count:
            errors.append('PCAP hash, packet count or capture status differs from collector metadata')
    observations = json.loads((directory / 'observations.json').read_text(encoding='utf-8'))
    plan = observations.get('protected_plan')
    frame_target = plan.get('frame_bytes') if plan else None
    if plan and frame_target not in PROTECTED_TARGETS:
        errors.append('invalid protected target in the observations')
        frame_target = None
    if expected_target is not None and frame_target != expected_target:
        errors.append('capture did not declare the expected protected target')
    if plan and not stats.exists():
        errors.append('protected capture lacks collector metadata')
    capture, resolution = wire_check.parse(pcap)
    relay_by_ip = {ip: name for name, ip in RELAYS.items()}
    streams = defaultdict(lambda: ([], []))
    for packet in capture:
        if packet['src'] == MASTER_IP and packet['dst'] in relay_by_ip and packet['dport'] == PORT:
            streams[relay_by_ip[packet['dst']], packet['sport']][0].append(packet)
        elif packet['dst'] == MASTER_IP and packet['src'] in relay_by_ip and packet['sport'] == PORT:
            streams[relay_by_ip[packet['src']], packet['dport']][1].append(packet)
        else:
            continue
        if len(packet['payload']) != packet['tcp_payload_declared_len']:
            errors.append(f"truncated TCP payload at capture record {packet['index']}")
        if plan:
            ip_ok, tcp_ok, offloaded = wire_check.ip_tcp_checksum(packet)
            if not ip_ok or not (tcp_ok or (packet['src'] == MASTER_IP and offloaded)):
                errors.append(f"invalid IPv4 or TCP checksum at capture record {packet['index']}")
    grouped = defaultdict(list)
    unconnected = []
    for row in observations['rows']:
        if 'master_port' in row:
            grouped[row['relay'], row['master_port']].append(row)
        else:
            unconnected.append({key: row.get(key) for key in ('relay', 'case', 'attempt', 'status', 'problem')})
    flows = []
    for relay, port in sorted(streams.keys() | grouped.keys()):
        flow = dict(relay_name=relay, master_port=port)
        flows.append(flow)
        try:
            flow.update(verify_flow(*streams[relay, port], grouped[relay, port], frame_target))
        except (ValueError, TransportError) as error:
            flow['errors'] = [str(error)]
        errors.extend(f'{relay}/{port}: {error}' for error in flow['errors'])
    rows = [row for flow in flows for row in flow.get('rows', ())]
    verified = [row for row in rows if row.get('response_verified')]
    if not verified:
        errors.append('no completed READ responses verified')
    group_counts = Counter(row['status'] for row in observations['rows'])
    gap_summary = protected_checks(plan, observations['rows'], flows, verified, errors) if plan else None
    result = dict(ok=not errors, errors=errors, pcap_sha256=digest, packet_count=packet_count,
                  timestamp_resolution=resolution, observations=dict(group_counts),
                  verified_responses=len(verified), captured_read_requests=sum(flow.get('requests_decoded', 0) for flow in flows),
                  standalone_ack_samples=sum(row['ack_to_first_response_ms'] is not None for row in verified),
                  admitted=observations['admitted'], target=observations['target'], no_connection=unconnected, flows=flows,
                  timing_scope='Vision master NIC, reverse standalone TCP ACK covering the complete request, then first response data')
    if plan:
        result.update(protected_plan=plan, protected_gap_summary=gap_summary)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--target-frame-bytes', type=int, choices=PROTECTED_TARGETS,
                        help='require an independently verified protected capture at this target')
    args = parser.parse_args()
    result = verify(args.directory, args.target_frame_bytes)
    with args.output.open('x', encoding='utf-8') as report:
        json.dump(result, report, indent=2)
        report.write('\n')
    print(json.dumps({key: result[key] for key in ('ok', 'packet_count', 'captured_read_requests', 'verified_responses', 'standalone_ack_samples', 'errors')}))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
