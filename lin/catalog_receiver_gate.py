#!/usr/bin/env python3
"""Bounded catalogue receiver check, using unchanged endpoints in private loopback.

Buffers one application fragment in a two-connection software proxy. It does
not qualify P4 streaming/TCP progress or claim that extra points are ignored.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys

# Import the planner first so the existing receiver shares its current checker.
import padding_planner as planner
import software_receiver_gate as receiver
import characterize_fragment_series as isolation
from fragment_series_fixture import analyzer

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'evidence/archive/full_read_endpoint/endpoint/FullReadGate.cpp'
MANIFEST = ROOT / 'evidence/archive/full_read_endpoint/retained_build_manifest.json'
TYPES = tuple(sorted(planner.CATALOGUE))


def encoded_size(application_octets):
    return sum(planner.std.frame_length(1 + min(249, application_octets - n))
               for n in range(0, application_octets, 249))


def construct(native, flag):
    """Nine one-point planner calls, with globally distinct reserved indices."""
    if type(flag) is not int or flag not in (0, 1):
        raise ValueError('only the declared 00/01 flag policies are permitted')
    original = receiver.checked_application(receiver.FrameStream().feed(native))
    current, steps, unavailable = native, [], []
    for ordinal, gv in enumerate(TYPES):
        index = 1024 + ordinal
        size, flagged = planner.CATALOGUE[gv]
        app = receiver.checked_application(receiver.FrameStream().feed(current))
        options = dict(reserved_range=(index, index), permitted_types=(gv,), max_points=1,
                       max_headers=1, padding_octet=flag)
        target = encoded_size(len(app) + 7 + size)
        result = planner.plan_padding(current, target, qualifiers=(1,), **options)
        if result['status'] != 'valid':
            raise ValueError('catalogue construction failed: %s %r' % (gv, result))
        insertions = result['insertions']
        if (len(insertions) != 1 or any(insertions[0][k] != v for k, v in
                dict(group=gv[0], variation=gv[1], qualifier=1, first_index=index,
                     last_index=index, point_count=1).items())):
            raise ValueError('planner did not create the requested one-point insertion')
        # Qualifier00 has only one index octet and cannot express the reservation.
        q0_target = encoded_size(len(app) + 5 + size)
        q0 = planner.plan_padding(current, q0_target, qualifiers=(0,), **options)
        if q0['status'] != 'unreachable':
            raise ValueError('qualifier00 unexpectedly encodes a reserved index above255')
        unavailable.append(dict(group=gv[0], variation=gv[1], qualifier=0, index=index,
                                flag=flag if flagged else None, status=q0['status'], reason=q0['reason']))
        steps.append(result)
        current = bytes.fromhex(result['output_hex'])
    application = receiver.checked_application(receiver.FrameStream().feed(current))
    if application[:len(original)] != original:
        raise ValueError('native application octets are not an unchanged prefix')
    return current, dict(planner_steps=steps, qualifier00=unavailable,
                         original_application_bytes_preserved=True,
                         native_application_octets=len(original), output_application_octets=len(application))


class CatalogTransform:
    """Existing proxy hook: retain a whole native fragment, then emit one response."""
    def __init__(self, config):
        self.config, self.pending = config, []

    def apply(self, frame):
        _, user = planner.std.deframe(frame)
        if not user:
            return frame, None, None
        self.pending.append(frame)
        if not user[0] & planner.std.FIN:
            return b'', None, None
        native = b''.join(self.pending)
        receiver.checked_application(self.pending)
        self.pending = []
        if self.config is False:
            output, info = native, dict(original_application_bytes_preserved=True)
        else:
            output, info = construct(native, self.config['flag'])
        return output, None, dict(native_hex=[native.hex()], sent_hex=[output.hex()], **info)

    def finish(self):
        if self.pending:
            raise ValueError('connection ended before a complete application fragment')


@contextmanager
def transform_hook():
    """Process-local adapter; preserve the existing receiver module and its source."""
    previous = receiver.SplitTransform
    receiver.SplitTransform = CatalogTransform
    try:
        yield
    finally:
        receiver.SplitTransform = previous


def point_records(application):
    result = {}
    for group, variation, qualifier, points in planner.std.parse_objects(application[4:], response=True):
        for index, data in points:
            if (group, variation) not in planner.CATALOGUE:
                raise ValueError('point outside catalogue')
            flagged = planner.CATALOGUE[(group, variation)][1]
            flags = data[0] if flagged else None
            if group in (1, 10):
                kind, value = ('bi' if group == 1 else 'bos'), int(bool(data[0] & 0x80))
            elif group == 20:
                kind, value = 'ctr', int.from_bytes(data[1:], 'little')
            elif variation == 5:
                kind, value = 'ai', struct.unpack('<f', data[1:])[0]
            else:
                kind, value = 'ai', int.from_bytes(data[1:] if flagged else data, 'little', signed=True)
            key = '%s:%d' % (kind, index)
            if key in result:
                raise ValueError('semantic point index reused across variations')
            result[key] = dict(group=group, variation=variation, qualifier=qualifier, index=index,
                               value=value, encoded_flags=flags, encoded_hex=data.hex())
    return result


def captured_application(pcap, port):
    """Use exact native TCP intervals on each leg, never proxy send boundaries."""
    raw = pcap.read_bytes()
    records, _ = analyzer.wire.read_pcap_records(pcap)
    if (len(raw) < 24 or 24 + sum(16 + r['captured_len'] for r in records) != len(raw)
            or any(r['captured_len'] != r['original_len'] for r in records)):
        raise ValueError('truncated PCAP or capture record')
    endian = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    if struct.unpack(endian + 'I', raw[20:24])[0] != 1:
        raise ValueError('Ethernet capture format required')
    packets, resolution = analyzer.wire.parse(pcap)
    packets = [p for p in packets if p['sport'] == port or p['dport'] == port]
    if not packets or any(p['src'] != '127.0.0.1' or p['dst'] != '127.0.0.1' for p in packets):
        raise ValueError('capture is not the frozen loopback pair')
    syn = [p for p in packets if p['dport'] == port and p['flags'] & 0x12 == 2]
    synack = [p for p in packets if p['sport'] == port and p['flags'] & 0x12 == 0x12]
    if len(syn) != 1 or len(synack) != 1 or synack[0]['ack'] != (syn[0]['seq'] + 1) & 0xffffffff:
        raise ValueError('expected one complete TCP incarnation on each proxy leg')
    messages, frames = [], []
    for direction, sport, origin in (('master_to_outstation', syn[0]['sport'], (syn[0]['seq'] + 1) & 0xffffffff),
                                    ('outstation_to_master', port, (synack[0]['seq'] + 1) & 0xffffffff)):
        directional = [p for p in packets if p['sport'] == sport]
        decoded, _ = analyzer.tcp_frames(directional, origin, direction)
        frames.extend(decoded)
        messages.extend(analyzer.application_messages(decoded))
    reads = [m for m in messages if m['direction'] == 'master_to_outstation' and m['function'] == 1]
    responses = [m for m in messages if m['direction'] == 'outstation_to_master' and m['function'] == 0x81]
    if len(reads) != 1 or len(responses) != 1:
        raise ValueError('expected one READ and one complete response application fragment on each leg')
    response = responses[0]
    if not response['fir'] or not response['fin'] or response['con'] or response['uns']:
        raise ValueError('application fragment/confirmation series outside this gate')
    if response['app_sequence'] != reads[0]['app_sequence']:
        raise ValueError('response sequence does not match request')
    return dict(request_hex=reads[0]['application_hex'], response_hex=response['application_hex'],
                response_frames=response['link_frames'], resolution=resolution, link_frames=frames)


def verify_case(output, flag):
    endpoint = output / 'endpoint'
    rows = [json.loads(line) for line in (endpoint / 'proxy.jsonl').read_text().splitlines()]
    fragments = [row for row in rows if row['event'] == 'fragment']
    if any(row['event'] == 'error' for row in rows) or len(fragments) != 1:
        raise ValueError('proxy error or incomplete response construction')
    native = captured_application(output / 'capture_ns.pcap', 20000)
    sent = captured_application(output / 'capture_ns.pcap', 20001)
    native_app, sent_app = bytes.fromhex(native['response_hex']), bytes.fromhex(sent['response_hex'])
    fragment = fragments[0]
    if receiver.checked_application(receiver.FrameStream().feed(bytes.fromhex(fragment['native_hex'][0]))) != native_app:
        raise ValueError('proxy native log differs from outstation-facing capture')
    if receiver.checked_application(receiver.FrameStream().feed(bytes.fromhex(fragment['sent_hex'][0]))) != sent_app:
        raise ValueError('proxy output log differs from master-facing capture')
    master = receiver.master_record(endpoint)
    if (master.get('mode') != 'integrity' or master.get('reads_requested') != 1 or master.get('opens') != 1
            or len(master['scans']) != 1 or not master['scans'][0]['completed']
            or master['tasks'] != {'SUCCESS': 1} or any(master['other_types'].values())):
        raise ValueError('unchanged master did not complete one successful integrity READ')
    expected = analyzer.expected_points(SOURCE.read_text())
    original, delivered = point_records(native_app), point_records(sent_app)
    if {key: [p['value'], p['encoded_flags']] for key, p in original.items()} != expected:
        raise ValueError('native captured points differ from retained source')
    if native['request_hex'] != sent['request_hex'] or sent_app[:len(native_app)] != native_app:
        raise ValueError('request or original application bytes changed')
    if any(key not in delivered or delivered[key] != point for key, point in original.items()):
        raise ValueError('original point records changed')
    synthetic = set(delivered) - set(original)
    requested = set()
    for ordinal, gv in enumerate(TYPES if flag is not None else ()):
        kind = {1: 'bi', 10: 'bos', 20: 'ctr', 30: 'ai'}[gv[0]]
        key = '%s:%d' % (kind, 1024 + ordinal)
        requested.add(key)
        row = delivered.get(key)
        flagged = planner.CATALOGUE[gv][1]
        if row is None or (row['group'], row['variation'], row['qualifier']) != (*gv, 1):
            raise ValueError('requested catalogue type/index not captured')
        if row['value'] != 0 or row['encoded_flags'] != (flag if flagged else None):
            raise ValueError('synthetic value or transmitted flags differ from construction')
    if synthetic != requested or set(master['scans'][0]['points']) != set(delivered):
        raise ValueError('master point set differs from captured native plus declared catalogue points')
    observations = []
    for key, wire in delivered.items():
        received = master['scans'][0]['points'][key]
        if received[0] != wire['value'] or (wire['encoded_flags'] is not None and received[1] != wire['encoded_flags']):
            raise ValueError('master value/explicit flags differ from captured point: ' + key)
        if key in synthetic:
            observations.append(dict(point_key=key, wire=wire, receiver_value=received[0],
                                     receiver_flags=received[1], flags_transmitted=wire['encoded_flags'] is not None))
    if sent_app[3] or any(int(key, 16) & 255 for key in master['iin']):
        raise ValueError('response reports IIN2 errors')
    return dict(status='PASS', flag_policy=flag, hardware=False, original_points_preserved=True,
                unchanged_master_task=master['tasks'], iin=master['iin'], native=native, sent=sent,
                catalogue_observations=observations, qualifier00=fragment.get('qualifier00', []),
                planner_steps=fragment.get('planner_steps', []),
                input_sha256={p.name: analyzer.sha(p) for p in (output / 'capture_ns.pcap', endpoint / 'master.log', endpoint / 'proxy.jsonl')})


def run_inside(output, host_netns, manifest):
    if not host_netns:
        raise ValueError('parent network namespace identity is required')
    original, binary, _, _, identity = isolation.retained_identity(manifest)
    if os.environ.get('LD_LIBRARY_PATH') or os.environ.get('LD_PRELOAD'):
        raise ValueError('refusing inherited dynamic-loader overrides')
    namespace = isolation.namespace_guard(host_netns)
    isolation.save(output / 'namespace.json', namespace)
    results = []
    with transform_hook():
        for name, flag in (('native', None), ('catalogue00', 0), ('catalogue01', 1)):
            case = output / name
            capture = None
            try:
                case.mkdir()
                with (case / 'capture_ns.pcap').open('wb') as pcap, (case / 'dumpcap.log').open('w') as log:
                    command = ['dumpcap', '-q', '-i', 'lo', '-F', 'pcap', '-f',
                               'tcp port 20000 or tcp port 20001', '-w', '-']
                    capture = subprocess.Popen(command, stdout=pcap, stderr=log)
                    isolation.time.sleep(.5)
                    if capture.poll() is not None:
                        raise ValueError('dumpcap exited before endpoint start')
                    outcome = receiver.run_case(binary, case / 'endpoint', 1, False if flag is None else {'flag': flag})
                    isolation.time.sleep(.2)
                    capture_rc = isolation.finish_process(capture, signal.SIGINT)
                    capture = None
                if capture_rc != 0 or outcome['master_exit_code'] or outcome['outstation_exit_code']:
                    raise ValueError('capture or endpoint process returned nonzero')
                result = verify_case(case, flag)
                result['commands'] = outcome['commands']
                result['capture_command'] = command
                results.append(result)
                isolation.save(case / 'verification.json', result)
            except Exception as error:
                isolation.save(case / 'failure.json', dict(status='FAIL', error='%s: %s' % (type(error).__name__, error)))
                raise
            finally:
                isolation.finish_process(capture, signal.SIGINT)
    _, _, _, _, identity_after = isolation.retained_identity(manifest)
    verdict = dict(status='PASS', hardware=False, namespace=namespace, original_identity_before=identity,
                   original_identity_after=identity_after, original_binary_sha256=original['binary_sha256'],
                   original_library_sha256=original['library_sha256'], cases=results,
                   interpretation='Additional points accepted by one unchanged OpenDNP3 master; they are visible to the receiver. '
                                  'Qualifier01 at reserved indices only. No P4, transport-mapping, timing or transparency qualification.')
    if any(result['iin'] != results[0]['iin'] for result in results[1:]):
        verdict['status'], verdict['failure'] = 'FAIL', 'prepared response introduces IIN outcomes beyond the native run'
    isolation.save(output / 'verification.json', verdict)
    print(json.dumps(dict(status=verdict['status'], cases=len(results), qualifier01_types=len(TYPES),
                          explicit_flag_policies=[0, 1], qualifier00='not encodable at reserved indices1024–4095'), indent=2))
    return 0 if verdict['status'] == 'PASS' else 1


def run(output, manifest):
    if sys.platform != 'linux':
        raise ValueError('Linux namespace execution required; no host-network fallback')
    isolation.retained_identity(manifest)
    sources = [Path(__file__), ROOT / 'lin/padding_planner.py', ROOT / 'lin/software_receiver_gate.py',
               ROOT / 'lin/characterize_fragment_series.py', ROOT / 'lin/fragment_series_fixture/analyzer.py',
               Path(planner.std.__file__), Path(receiver.fullread.__file__), SOURCE, Path(manifest)]
    before = {str(p): analyzer.sha(p) for p in sources}
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()),
               '_inside', '--output', str(output), '--manifest', str(Path(manifest).resolve()),
               '--host-netns', os.readlink('/proc/self/ns/net')]
    process = subprocess.Popen(command, start_new_session=True)
    try:
        rc = process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)
        rc = 124
    after = {str(p): analyzer.sha(p) for p in sources}
    if before != after:
        rc = rc or 1
    isolation.save(output / 'run.json', dict(hardware=False, command=command, exit_code=rc,
                                            source_sha256_before=before, source_sha256_after=after,
                                            source_hashes_unchanged=before == after))
    return rc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('run', '_inside'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, default=MANIFEST)
    parser.add_argument('--host-netns', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    return run_inside(args.output, args.host_netns, args.manifest) if args.command == '_inside' else run(args.output, args.manifest)


if __name__ == '__main__':
    sys.exit(main())
