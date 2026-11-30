"""Run the approved static READ matrix from the Vision master."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import socket
import time

from matrix import (CASES, FIRST_PADDING_INDEX, PAD_HEADER_BYTES, build_read_frame, measure_native_shape,
                    point_data_bytes, select_common_target)
from dnp3_codec import FUNC_RESPONSE, TransportAssembler, TransportError, parse_frame


MASTER_IP = '192.168.10.1'
RELAYS = {'sel751': '192.168.10.7', 'sel787': '192.168.10.8'}
PORT = 20000
DEADLINE_S = 3
PROTECTED_TARGETS = {186: 155, 292: 249}
PROTECTED_CASES = tuple(case for case in CASES if case.ranges[1][:2] == (10, 2))


def measure_protected_shape(application, frame_lengths, case, identity, frame_target):
    """Verify the fixed native layout and the exact appended G10V2 padding."""
    if frame_lengths != [frame_target] or len(application) != PROTECTED_TARGETS[frame_target]:
        raise ValueError(f'expected one {frame_target}-byte protected link frame')
    if case not in PROTECTED_CASES:
        raise ValueError('READ case is outside the protected matrix')
    native_length = 4 + sum(5 + point_data_bytes(group, variation, last - first + 1)
                            for group, variation, first, last in case.ranges)
    original = application[:native_length]
    shape = measure_native_shape(original, case, identity)
    expected = tuple((group, variation, tuple(range(first, last + 1)))
                     for group, variation, first, last in case.ranges)
    if shape.objects != expected or shape.qualifiers != (0, 0, 0):
        raise ValueError('protected response changed the native range-object layout')
    count = len(application) - native_length - PAD_HEADER_BYTES
    last = FIRST_PADDING_INDEX + count - 1
    header = bytes((10, 2, 1)) + FIRST_PADDING_INDEX.to_bytes(2, 'little') + last.to_bytes(2, 'little')
    if count < 1 or application[native_length:] != header + bytes(count):
        raise ValueError('expected one appended zero-filled G10V2 block at index 1024')
    return shape, {
        'original_application_hex': original.hex(),
        'padding': {'group': 10, 'variation': 2, 'qualifier': 1, 'first_index': FIRST_PADDING_INDEX,
                    'last_index': last, 'point_count': count, 'application_bytes': PAD_HEADER_BYTES + count},
    }


def exchange(conn, request, sequence):
    started = time.monotonic()
    conn.sendall(request)
    pending = b''
    frames = []
    transport = TransportAssembler()
    while True:
        remaining = started + DEADLINE_S - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('READ response exceeded deadline')
        conn.settimeout(remaining)
        chunk = conn.recv(4096)
        if not chunk:
            raise EOFError('relay closed before a complete response')
        pending += chunk
        while pending:
            frame, rest = parse_frame(pending)
            if frame is None:
                break
            pending = rest
            if (frame.source, frame.destination) != (0, 1):
                raise ValueError('unexpected response link addresses')
            frames.append(frame)
            application = transport.add(frame.user_data)
            if application is None:
                continue
            if len(application) < 4 or application[1] != FUNC_RESPONSE or (application[0] & 0xDF) != (0xC0 | sequence):
                raise ValueError('expected a complete solicited response with the READ sequence')
            if application[0] & 0x20 or pending:
                raise ValueError('unexpected application confirmation request or extra bytes')
            return frames, application, (time.monotonic() - started) * 1000


def probe_relay(relay, selected, repeats, rows, shapes, master_port=0, frame_target=None):
    conn = None
    sequence = 0
    try:
        for case in selected:
            for attempt in range(1, repeats + 1):
                identity = f'{relay}/{case.id}/{attempt}'
                row = dict(relay=relay, case=case.id, attempt=attempt, requested=case.ranges)
                rows.append(row)
                request = build_read_frame(case, sequence % 16, transport_seq=sequence % 64)
                row['request_hex'] = request.hex()
                try:
                    if conn is None:
                        conn = socket.create_connection((RELAYS[relay], PORT), DEADLINE_S,
                                                        source_address=(MASTER_IP, master_port))
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    row['master_port'] = conn.getsockname()[1]
                    frames, application, elapsed_ms = exchange(conn, request, sequence % 16)
                except (OSError, EOFError, ValueError, TransportError) as error:
                    row.update(status='exchange-error', problem=str(error), error_type=type(error).__name__)
                    if conn is None or frame_target:
                        return
                    conn.close()
                    conn = None
                    sequence = 0
                    continue
                sequence += 1
                row.update(response_hex=''.join(frame.wire.hex() for frame in frames),
                           frame_lengths=[frame.total for frame in frames], application_hex=application.hex(),
                           application_bytes=len(application), iin=int.from_bytes(application[2:4], 'little'),
                           request_to_complete_ms=elapsed_ms)
                try:
                    if frame_target:
                        shape, details = measure_protected_shape(application, row['frame_lengths'], case,
                                                                 identity, frame_target)
                        row.update(details)
                    else:
                        shape = measure_native_shape(application, case, identity)
                except ValueError as error:
                    row.update(status='shape-rejected', problem=str(error))
                    if frame_target:
                        return
                else:
                    row.update(status='accepted', shape=asdict(shape))
                    shapes.append(shape)
                time.sleep(0.025)
    finally:
        if conn is not None:
            with conn:
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(0.75)
                try:
                    conn.recv(4096)
                except TimeoutError:
                    pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--relay', choices=tuple(RELAYS), action='append')
    parser.add_argument('--case', choices=[case.id for case in CASES], action='append')
    parser.add_argument('--repeats', type=int, choices=(1, 3, 5))
    parser.add_argument('--target-frame-bytes', type=int, choices=PROTECTED_TARGETS)
    parser.add_argument('--master-port', type=int)
    args = parser.parse_args()
    frame_target = args.target_frame_bytes
    relays = tuple(dict.fromkeys(args.relay or RELAYS))
    repeats = args.repeats or (5 if frame_target else 3)
    choices = PROTECTED_CASES if frame_target and not args.case else CASES
    selected = [case for case in choices if not args.case or case.id in args.case]
    if args.master_port is not None and (not 1024 <= args.master_port <= 65535 or len(relays) != 1):
        parser.error('--master-port requires a port from 1024 to 65535 and exactly one --relay')
    if frame_target and (args.master_port is None or any(case not in PROTECTED_CASES for case in selected)):
        parser.error('protected mode requires --master-port and cases admitted by the native hardware baseline')
    if socket.gethostname().split('.')[0] != 'vision' or os.environ.get('DEFENSE4_HW_AUTHORIZED') != '1':
        parser.error('live probes require Vision and the authorized hardware-run context')
    rows, shapes = [], []
    with args.output.open('x', encoding='utf-8') as report:
        try:
            for relay in relays:
                probe_relay(relay, selected, repeats, rows, shapes, args.master_port or 0, frame_target)
        finally:
            counts = {}
            for row in rows:
                if row.get('status') == 'accepted':
                    key = (row['relay'], row['case'])
                    counts[key] = counts.get(key, 0) + 1
            stable = {key for key, count in counts.items() if count == repeats}
            admitted = [shape for shape in shapes if tuple(shape.id.split('/')[:2]) in stable]
            target = select_common_target(admitted) if admitted and not frame_target else None
            result = dict(rows=rows, admitted=sorted(stable), target=asdict(target) if target else None)
            if frame_target:
                result['protected_plan'] = dict(frame_bytes=frame_target, relay=relays[0], master_port=args.master_port,
                                                cases=[case.id for case in selected], repeats=repeats)
            json.dump(result, report, indent=2)
            report.write('\n')
    if frame_target and len(admitted) != len(selected) * repeats:
        raise SystemExit('protected arm did not deliver every requested READ at the target frame size')


if __name__ == '__main__':
    main()
