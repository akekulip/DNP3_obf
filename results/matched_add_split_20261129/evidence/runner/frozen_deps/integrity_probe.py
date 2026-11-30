"""Run five sequential legacy DNP3 integrity READs on Vision, with full capture."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time


RESEARCH = Path(__file__).resolve().parents[1]
HARDWARE = RESEARCH / 'live_read_20261107' / 'worktree' / 'scripts' / 'hardware'
for dependency in (RESEARCH / 'mixed_read_hardware_20261120', HARDWARE / 'active_harness', HARDWARE):
    if dependency.is_dir():
        sys.path.append(str(dependency))

from capture import capture_workload
from capture_observation import PARENT, offload_capture_context
from dnp3_codec import IIN_ERROR_MASK, TransportAssembler, TransportError, parse_application_response, parse_frame
from read_requests import INTEGRITY_OBJECTS, integrity_read_frame


MASTER_IP = '192.168.10.1'
RELAY_PORT = 20000
RELAY_IPS = {'sel751': '192.168.10.7', 'sel787': '192.168.10.8'}
ANALOG_COUNTS = {'sel751': 21, 'sel787': 23}
POLLS = 5
RESPONSE_DEADLINE_S = 3
TARGET_APP_BYTES = 155
TARGET_FRAME_BYTES = 186
PADDING_START = 1024


def point_layout(obj):
    return (obj['group'], obj['variation'], obj['qualifier'], tuple(point['index'] for point in obj['points']))


def native_lengths(relay):
    application = 4 + (5 + 16) + (5 + 32) + (5 + 2 * ANALOG_COUNTS[relay])
    frame = 11 + application + 2 * ((application + 16) // 16)
    return application, frame


def validate_integrity(application, frame_lengths, relay, arm):
    """Verify relay inventory and one same-G/V zero-filled padding object where expected."""
    parsed = parse_application_response(application)
    if parsed.problems or parsed.iin & IIN_ERROR_MASK:
        raise ValueError(f'invalid READ response IIN 0x{parsed.iin:04x}: {parsed.problems}')
    expected = [(1, 2, 0, tuple(range(16))), (10, 2, 0, tuple(range(32))),
                (30, 4, 0, tuple(range(ANALOG_COUNTS[relay])))]
    native_app, native_link = native_lengths(relay)
    padding = None
    originals = parsed.objects
    if arm == 'combined':
        if frame_lengths != [TARGET_FRAME_BYTES] or len(application) != TARGET_APP_BYTES:
            raise ValueError('expected one 186-byte link frame carrying 155 application bytes')
        start = [index for index, obj in enumerate(originals)
                 if obj['points'] and obj['points'][0]['index'] == PADDING_START]
        if len(start) != 1 or start[0] not in (0, len(originals) - 1):
            raise ValueError('expected one padding block preceding or following the original objects')
        position = start[0]
        pad = originals[position]
        points = TARGET_APP_BYTES - native_app - 7
        want_pad = (1, 2, 1, tuple(range(PADDING_START, PADDING_START + points)))
        if point_layout(pad) != want_pad or any(point['raw_hex'] != '00' for point in pad['points']):
            raise ValueError('incorrect reserved-range G1V2 padding object')
        pad_start = 4 if position == 0 else native_app
        application = application[:pad_start] + application[pad_start + 7 + points:]
        originals = originals[:position] + originals[position + 1:]
        padding = dict(group=1, variation=2, qualifier=1, first_index=PADDING_START,
                       last_index=PADDING_START + points - 1, point_count=points,
                       application_bytes=7 + points, position='first' if position == 0 else 'last')
    elif frame_lengths != [native_link]:
        raise ValueError(f'expected the native {native_link}-byte link frame')
    if [point_layout(obj) for obj in originals] != expected or len(application) != native_app:
        raise ValueError('the response differs from this relay’s native integrity READ layout')
    return dict(original_application_hex=application.hex(), original_application_bytes=native_app,
                original_frame_bytes=native_link, original_objects=originals, padding=padding)


def receive_response(conn, wire, sequence):
    started = time.monotonic()
    conn.settimeout(RESPONSE_DEADLINE_S)
    conn.sendall(wire)
    pending = b''
    frames = []
    assembler = TransportAssembler()
    while True:
        budget = started + RESPONSE_DEADLINE_S - time.monotonic()
        if budget <= 0:
            raise TimeoutError('integrity READ exceeded its deadline')
        conn.settimeout(budget)
        chunk = conn.recv(4096)
        if not chunk:
            raise EOFError('relay closed before a complete integrity READ response')
        pending += chunk
        while pending:
            frame, rest = parse_frame(pending)
            if frame is None:
                break
            pending = rest
            if (frame.source, frame.destination) != (0, 1):
                raise ValueError('unexpected response link addresses')
            frames.append(frame)
            application = assembler.add(frame.user_data)
            if application is not None:
                if len(application) < 4 or application[:2] != bytes((0xC0 | sequence, 0x81)) or pending:
                    raise ValueError('unexpected solicited response control, function, sequence or trailing bytes')
                return frames, application, 1e3 * (time.monotonic() - started)


def probe(args):
    rows = []
    failure = None
    finished = False
    try:
        source = (MASTER_IP, args.master_port)
        with socket.create_connection((RELAY_IPS[args.relay], RELAY_PORT), RESPONSE_DEADLINE_S, source_address=source) as conn:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                for sequence in range(POLLS):
                    request = integrity_read_frame(sequence)
                    parsed, extra = parse_frame(request)
                    if parsed is None or extra or parsed.user_data != bytes((0xC0, 0xC0 | sequence, 1)) + INTEGRITY_OBJECTS:
                        raise ValueError('frozen request differed from the four-class READ contract')
                    row = dict(attempt=sequence + 1, app_sequence=sequence, request_hex=request.hex())
                    rows.append(row)
                    try:
                        frames, application, elapsed = receive_response(conn, request, sequence)
                        lengths = [frame.total for frame in frames]
                        row.update(response_hex=''.join(frame.wire.hex() for frame in frames), frame_lengths=lengths,
                                   application_hex=application.hex(), application_bytes=len(application),
                                   iin=int.from_bytes(application[2:4], 'little'), socket_completion_ms=elapsed)
                        row.update(validate_integrity(application, lengths, args.relay, args.arm))
                    except (ValueError, TransportError, OSError, EOFError) as error:
                        row.update(status='rejected', problem=str(error))
                        break
                    row['status'] = 'accepted'
                    time.sleep(0.025)
            finally:
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(0.75)
                try:
                    finished = conn.recv(1) == b''
                except TimeoutError:
                    pass
    except (ValueError, TransportError, OSError, EOFError) as error:
        failure = str(error)
    ok = failure is None and finished and len(rows) == POLLS and all(row.get('status') == 'accepted' for row in rows)
    with (args.output_dir / 'observations.json').open('x', encoding='utf-8') as output:
        json.dump(dict(ok=ok, relay=args.relay, master_port=args.master_port, arm=args.arm, polls=POLLS,
                       target_frame_bytes=TARGET_FRAME_BYTES if args.arm == 'combined' else None,
                       socket_teardown_complete=finished, failure=failure, rows=rows), output, indent=2)
        output.write('\n')
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--relay', required=True, choices=RELAY_IPS)
    parser.add_argument('--arm', required=True, choices=('baseline', 'combined'))
    parser.add_argument('--master-port', required=True, type=int)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--target-frame-bytes', choices=(TARGET_FRAME_BYTES,), default=TARGET_FRAME_BYTES, type=int)
    parser.add_argument('--probe-child', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1024 <= args.master_port <= 65535:
        parser.error('master port must be from 1024 to 65535')
    if not args.apply or socket.gethostname().split('.')[0] != 'vision':
        parser.error('live capture requires the authorized hardware-run context on Vision')
    if args.probe_child:
        if os.environ.get('DEFENSE4_HW_AUTHORIZED') != '1':
            parser.error('live probe requires the capture context')
        return probe(args)
    relay_ip = RELAY_IPS[args.relay]
    route = subprocess.check_output(['ip', 'route', 'get', relay_ip], text=True).split()
    if route[route.index('dev') + 1] != PARENT or route[route.index('src') + 1] != MASTER_IP:
        raise SystemExit('unexpected Vision data route')
    existing = subprocess.check_output(['ss', '-Htn', 'state', 'established', 'dport', '=', f':{RELAY_PORT}'], text=True)
    if any(f'{ip}:{RELAY_PORT}' in existing for ip in RELAY_IPS.values()):
        raise SystemExit('Vision has another open TCP connection to a test relay')
    args.output_dir.mkdir()
    os.environ['DEFENSE4_HW_AUTHORIZED'] = '1'
    command = [sys.executable, '-B', str(Path(__file__).resolve()), *sys.argv[1:], '--probe-child']
    with offload_capture_context(args.output_dir, PARENT):
        result = capture_workload(PARENT, args.output_dir / 'integrity.pcap', command, 1)
    if not result['ok']:
        raise SystemExit('\n'.join(result['errors']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
