"""Verify untouched integrity READ captures and compare the two hardware arms."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import median
import sys

from integrity_probe import (MASTER_IP, PARENT, POLLS, RELAY_IPS, RELAY_PORT, TARGET_FRAME_BYTES,
                             integrity_read_frame, native_lengths, validate_integrity)
from capture import inspect_pcap
from dnp3_codec import TransportError
from verify_pcap import ACK, RST, SEQ_MASK, SYN, decode_response, reassemble, teardown, timing, wire_check


INTERVALS = ('request_to_ack_ms', 'ack_to_first_response_ms', 'request_to_first_response_ms',
             'request_to_complete_response_ms')


def capture_scope(directory, master_port, relay_ip):
    pcap = directory / 'integrity.pcap'
    count, digest = inspect_pcap(pcap)
    sidecar = json.loads((directory / 'integrity.pcap.json').read_text(encoding='utf-8'))
    offloads = json.loads((directory / 'capture_offloads.json').read_text(encoding='utf-8'))
    errors = []
    expected_capture = ['tcpdump', '--immediate-mode', '-i', PARENT, '-Q', 'inout', '-s', '0', '-U', '-n', '-w', '-']
    if sidecar.get('tcpdump_argv') != expected_capture:
        errors.append('capture command differs from the unfiltered, full-snaplen Vision command')
    if digest != sidecar['sha256'] or count != sidecar['packet_count']:
        errors.append('capture hash or packet count differs from its sidecar')
    if not sidecar['ok']:
        errors.extend(sidecar['errors'])
    if not offloads['restore_ok']:
        errors.append('Vision capture offloads were not verified restored')
    packets, resolution = wire_check.parse(pcap)
    master_endpoint = (MASTER_IP, master_port)
    relay_endpoint = (relay_ip, RELAY_PORT)
    flows = {pair: [] for pair in ((master_endpoint, relay_endpoint), (relay_endpoint, master_endpoint))}
    for packet in packets:
        pair = ((packet['src'], packet['sport']), (packet['dst'], packet['dport']))
        if pair in flows:
            if len(packet['payload']) != packet['tcp_payload_declared_len']:
                errors.append(f"TCP payload is truncated at packet {packet['index']}")
            flows[pair].append(packet)
    return flows[master_endpoint, relay_endpoint], flows[relay_endpoint, master_endpoint], dict(
        sha256=digest, packets=count, resolution=resolution, tcpdump_stats=sidecar.get('tcpdump_stats'),
        offloads_restored=offloads['restore_ok']), errors


def verify_teardown(outbound, inbound, client_base, server_base):
    master = teardown(outbound, inbound)
    relay = teardown(inbound, outbound)
    problems = []
    setup = next((packet for packet in inbound if packet['flags'] & (SYN | ACK | RST) == SYN | ACK
                  and packet['ack'] == client_base), None)
    if not master['syn_packets'] or not setup or not any(
            packet['index'] > setup['index'] and packet['flags'] & ACK and packet['ack'] == server_base
            for packet in outbound):
        problems.append('capture does not contain the complete TCP handshake')
    for name, connection in (('master', master), ('relay', relay)):
        if not connection['fin_acknowledged'] or connection['reset_packets']:
            problems.append(f'{name} TCP teardown was incomplete or reset')
    return dict(master=master, relay=relay), problems


def durations(report, packets):
    request = packets[report['last_request_packet']]['timestamp_ns']
    first = packets[report['first_response_packet']]['timestamp_ns']
    complete = packets[report['last_response_packet']]['timestamp_ns']
    ack = report['standalone_request_ack_packet']
    acknowledged = packets[ack]['timestamp_ns'] if ack is not None else None
    if not request <= first <= complete or (acknowledged is not None and not request <= acknowledged <= first):
        raise ValueError('capture timestamps violate READ event ordering')
    report['request_to_ack_ms'] = (acknowledged - request) / 1e6 if acknowledged is not None else None
    report['request_to_first_response_ms'] = (first - request) / 1e6
    report['request_to_complete_response_ms'] = (complete - request) / 1e6


def timing_summary(rows):
    result = {}
    for key in INTERVALS:
        values = sorted(row[key] for row in rows if row[key] is not None)
        result[key] = dict(samples=len(values))
        if values:
            result[key].update(min_ms=values[0], median_ms=median(values),
                               p95_ms=values[math.ceil(0.95 * len(values)) - 1], max_ms=values[-1])
    return result


def verify_arm(directory):
    observation = json.loads((directory / 'observations.json').read_text(encoding='utf-8'))
    arm, relay, port = (observation[key] for key in ('arm', 'relay', 'master_port'))
    if arm not in ('baseline', 'combined') or relay not in RELAY_IPS or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError('invalid integrity READ observation identity')
    outbound, inbound, capture, errors = capture_scope(directory, port, RELAY_IPS[relay])
    if not observation['ok'] or observation['polls'] != POLLS:
        errors.append('Vision did not report five accepted integrity READs and complete teardown')
    expected_target = TARGET_FRAME_BYTES if arm == 'combined' else None
    if observation['target_frame_bytes'] != expected_target:
        errors.append('the declared response target disagrees with the campaign arm')
    packet_by_index = {packet['index']: packet for packet in outbound + inbound}
    raw_rows = observation['rows']
    rows = []
    connection = {}
    retransmissions = None
    try:
        to_relay, sent, master_base, master_retx = reassemble(outbound)
        from_relay, received, relay_base, relay_retx = reassemble(inbound)
        retransmissions = dict(master=master_retx, relay=relay_retx)
        connection, setup_and_close_errors = verify_teardown(outbound, inbound, master_base, relay_base)
        errors.extend(setup_and_close_errors)
        requests = [integrity_read_frame(sequence) for sequence in range(POLLS)]
        if to_relay != b''.join(requests):
            errors.append('capture does not contain exactly the five unmodified four-class READ requests')
        request_offset = response_offset = 0
        _, native_frame_bytes = native_lengths(relay)
        frame_bytes = expected_target or native_frame_bytes
        for sequence, (request, raw) in enumerate(zip(requests, raw_rows)):
            next_request = request_offset + len(request)
            next_response = response_offset + frame_bytes
            try:
                if raw.get('status') != 'accepted' or raw['attempt'] != sequence + 1 or raw['app_sequence'] != sequence:
                    raise ValueError(raw.get('problem', 'master did not accept the expected response'))
                if to_relay[request_offset:next_request] != request or raw['request_hex'] != request.hex():
                    raise ValueError('captured request bytes differ from the frozen request or the master record')
                response = from_relay[response_offset:next_response]
                application, lengths = decode_response(response, sequence)
                expected = dict(response_hex=response.hex(), frame_lengths=lengths, application_hex=application.hex(),
                                application_bytes=len(application), iin=int.from_bytes(application[2:4], 'little'))
                if any(expected[key] != raw[key] for key in expected):
                    raise ValueError('captured response bytes differ from the master record')
                layout = validate_integrity(application, lengths, relay, arm)
                if any(value != raw[key] for key, value in layout.items()):
                    raise ValueError('captured original point layout or padding differs from the master record')
                pair = timing(sent[request_offset:next_request], received[response_offset:next_response], inbound,
                              (master_base + next_request) & SEQ_MASK, (relay_base + response_offset) & SEQ_MASK)
                durations(pair, packet_by_index)
                rows.append(dict(attempt=sequence + 1, frame_bytes=frame_bytes, frame_lengths=lengths,
                                 application_bytes=len(application), original_frame_bytes=native_frame_bytes,
                                 original_application_bytes=layout['original_application_bytes'],
                                 original_point_counts=[len(obj['points']) for obj in layout['original_objects']],
                                 padding=layout['padding'], **pair))
            except (ValueError, TransportError, KeyError) as error:
                errors.append(f'poll {sequence + 1}: {error}')
            request_offset, response_offset = next_request, next_response
        if len(rows) != POLLS or len(raw_rows) != POLLS or len(from_relay) != frame_bytes * POLLS:
            errors.append('capture does not contain exactly five verified integrity READ responses')
    except (ValueError, TransportError) as error:
        errors.append(str(error))
    summary = timing_summary(rows)
    if arm == 'combined' and summary['ack_to_first_response_ms']['samples'] != POLLS:
        errors.append('combined capture lacks a separate request ACK for every verified READ')
    return dict(ok=not errors, errors=errors, directory=str(directory), relay=relay, arm=arm, master_port=port,
                capture=capture, connection=connection, retransmitted_payload_segments=retransmissions,
                rows=rows, timing=summary)


def compare(arms):
    by_key = {(arm['relay'], arm['arm']): arm for arm in arms if arm['ok']}
    result = {}
    for relay in RELAY_IPS:
        if (relay, 'baseline') not in by_key or (relay, 'combined') not in by_key:
            continue
        baseline = by_key[relay, 'baseline']
        combined = by_key[relay, 'combined']
        before = baseline['rows'][0]
        after = combined['rows'][0]
        base_link, combined_link = before['frame_bytes'], after['frame_bytes']
        differences = {}
        for interval in INTERVALS:
            base_time = baseline['timing'][interval]
            combined_time = combined['timing'][interval]
            diff = {'baseline': base_time, 'combined': combined_time}
            if base_time['samples'] and combined_time['samples']:
                diff['median_difference_ms'] = combined_time['median_ms'] - base_time['median_ms']
            differences[interval] = diff
        result[relay] = dict(baseline_application_bytes=before['application_bytes'],
                             combined_application_bytes=after['application_bytes'], baseline_frame_bytes=base_link,
                             combined_frame_bytes=combined_link, added_frame_bytes=combined_link - base_link,
                             link_overhead_percent=(combined_link - base_link) / base_link * 100,
                             padding=after['padding'], timing=differences)
    return result


def verify(directory, require_complete=False):
    if (directory / 'integrity.pcap').is_file():
        capture_dirs = [directory]
    else:
        capture_dirs = sorted({path.parent for path in directory.rglob('integrity.pcap')})
    if not capture_dirs:
        raise ValueError('no integrity.pcap was found')
    arms = [verify_arm(path) for path in capture_dirs]
    identities = {(arm['relay'], arm['arm']) for arm in arms}
    errors = ['multiple captures use the same relay and arm'] if len(identities) != len(arms) else []
    valid_identities = {(arm['relay'], arm['arm']) for arm in arms if arm['ok']}
    missing = sorted({(relay, mode) for relay in RELAY_IPS for mode in ('baseline', 'combined')} - valid_identities)
    if require_complete and missing:
        errors.append('campaign lacks a verified baseline and combined arm for each relay')
    return dict(ok=not errors and all(arm['ok'] for arm in arms), errors=errors, arms=arms, comparison=compare(arms),
                missing_verified_arms=missing,
                timing_scope='Vision master-facing NIC. Request time is the last new request byte. ACK is a matching '
                             'standalone reverse TCP ACK. Response first/complete uses first/last new response byte.',
                original_scope='The response parser verifies preservation of the native object layout and point indices. '
                               'Separate live polls may contain changing values.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--require-complete', action='store_true', help='require verified baseline and combined arms for each relay')
    args = parser.parse_args()
    result = verify(args.directory, args.require_complete)
    with args.output.open('x', encoding='utf-8') as report:
        json.dump(result, report, indent=2)
        report.write('\n')
    for arm in result['arms']:
        print(json.dumps({key: arm[key] for key in ('relay', 'arm', 'ok', 'errors', 'timing')}))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
