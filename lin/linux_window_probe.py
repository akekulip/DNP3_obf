#!/usr/bin/env python3
"""Characterize real Linux TCP windows over a private veth; no P4/SDK/proxy.

Run under unshare -Urn, supplying the original namespace IDs. Exit 2 means a
completed characterization found a window-effect or fixed-piece prerequisite blocker.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import traceback

if __package__:
    from . import linux_handshake_probe as handshake
    from . import model_kernel_read as kernel
else:
    import linux_handshake_probe as handshake
    import model_kernel_read as kernel

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    'lin/linux_handshake_probe.py': '599b4a41c77e718abad2720fe37d4fe4644320a28f04ee3414f873c542bc01fe',
    'lin/model_kernel_read.py': '381ba7b4bf60e9171a381779837978fdc890cfdd21744ac9b099490cbeab3a08',
    'lin/model_functional_read.py': '7cea6b90c78f122d151a12b0e3ba5af047bb847d8899312d83ca44d958d45e66',
    'lin/functional_model_support.py': '8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72',
}
SMALL_INITIAL_TCP_RMEM = (1024, 2048, 6291456)


def verify_helpers():
    for relative, expected in PINS.items():
        if handshake.sha(ROOT / relative) != expected:
            raise ValueError('current helper identity mismatch: ' + relative)


def configure_initial_receive_buffer(role, spec, record):
    """Opt in before creating sockets; every sysctl access needs a fresh guard."""
    if role != 'client' or not spec.get('small_initial_client_buffer', False):
        return
    path = Path('/proc/sys/net/ipv4/tcp_rmem')
    evidence = dict(sysctl='net.ipv4.tcp_rmem', requested=list(SMALL_INITIAL_TCP_RMEM),
                    phase='before capture and TCP socket creation', readback_matches=False)
    record['client_initial_tcp_rmem'] = evidence
    def private_client():
        return handshake.guard(handshake.snapshot(), spec['original'], spec['outer'], ('lo', 'veth18'))
    evidence['before_namespace'] = private_client()
    evidence['before_text'] = path.read_text().strip()
    evidence['before'] = [int(value) for value in evidence['before_text'].split()]
    if len(evidence['before']) != 3:
        raise ValueError('private tcp_rmem initial readback is not a three-value vector')
    evidence['write_namespace'] = private_client()
    path.write_text(' '.join(map(str, SMALL_INITIAL_TCP_RMEM)) + '\n')
    evidence['readback_namespace'] = private_client()
    evidence['readback_text'] = path.read_text().strip()
    evidence['readback'] = [int(value) for value in evidence['readback_text'].split()]
    evidence['readback_matches'] = evidence['readback'] == list(SMALL_INITIAL_TCP_RMEM)
    if not evidence['readback_matches']:
        raise ValueError('private tcp_rmem readback differs from the requested initial buffer vector')


def constrain_client_window(connection, spec):
    if not spec.get('small_initial_client_buffer', False):
        return kernel.constrain_window(connection, spec['case'])
    # Retain the post-handshake clamp without SO_RCVBUF's user lock. The
    # pre-socket tcp_rmem default controls the initial buffer in this mode.
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP, 1152)
    return dict(requested_clamp=1152,
                clamp=connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP),
                receive_buffer=connection.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                receive_buffer_user_locked=False, requires_observed_wire_effect=True)


def fixture(image):
    if image not in ('native', 'prepared'):
        raise ValueError('unsupported fixed image')
    samples, _std, oracle = kernel.functional.load_fixtures(0)
    sample = samples[0]
    return dict(request=sample['request'], pieces=sample[image], image=image), oracle


def characterize(rows, sample, client, case):
    """Interpret captured bytes, never infer an advertised window from socket settings."""
    packets = []
    for row in rows:
        tcp = kernel.tcp_packet(bytes.fromhex(row['frame_hex']))
        if tcp is None:
            continue
        if ((tcp['src'], tcp['sport'], tcp['dst'], tcp['dport']) not in (
                ('192.168.10.1', 54321, '192.168.10.7', 20000),
                ('192.168.10.7', 20000, '192.168.10.1', 54321)) or tcp['flags'] & 4):
            raise ValueError('unexpected TCP flow/reset in isolated capture')
        packets.append(dict(ns=row['kernel_realtime_ns'], tcp=tcp))
    def find(predicate):
        value = next((row for row in packets if predicate(row['tcp'])), None)
        if value is None:
            raise ValueError('missing genuine handshake/data/close packet')
        return value
    syn = find(lambda p: p['sport'] == 54321 and p['flags'] == 2)
    synack = find(lambda p: p['sport'] == 20000 and p['flags'] == 18)
    profiles = {role: handshake.profile_details(row['tcp'], role)
                for role, row in (('client', syn), ('server', synack))}
    if not all(profile['matches'] for profile in profiles.values()):
        raise ValueError('observed handshake is outside exact client WS7/server WS0 profiles')
    ca, sa = (syn['tcp']['seq'] + 1) & 0xffffffff, (synack['tcp']['seq'] + 1) & 0xffffffff
    if synack['tcp']['ack'] != ca or profiles['server']['observed']['timestamp_echo'] != profiles['client']['observed']['timestamp_value']:
        raise ValueError('genuine SYNACK sequence/timestamp echo mismatch')
    find(lambda p: p['sport'] == 54321 and p['flags'] == 16 and p['seq'] == ca and p['ack'] == sa and not p['payload_hex'])
    request, image = sample['request'], b''.join(sample['pieces'])
    covered, segments = set(), set()
    for row in packets:
        p, payload = row['tcp'], bytes.fromhex(row['tcp']['payload_hex'])
        if p['sport'] == 54321 and payload:
            if p['seq'] != ca or payload != request:
                raise ValueError('captured request differs from the fixed fixture')
        if p['sport'] != 20000 or not payload:
            continue
        offset = (p['seq'] - sa) & 0xffffffff
        if offset + len(payload) > len(image) or image[offset:offset + len(payload)] != payload:
            raise ValueError('captured response stream differs from the fixed fixture')
        covered.update(range(offset, offset + len(payload)))
        segments.add((offset, len(payload)))
    find(lambda p: p['sport'] == 54321 and p['payload_hex'] == request.hex())
    if covered != set(range(len(image))):
        raise ValueError('complete response bytes are missing from capture')
    cf = find(lambda p: p['sport'] == 54321 and p['flags'] & 1 and p['seq'] == (ca + len(request)) & 0xffffffff
              and p['ack'] == (sa + len(image)) & 0xffffffff)
    sf = find(lambda p: p['sport'] == 20000 and p['flags'] & 1 and p['seq'] == (sa + len(image)) & 0xffffffff
              and p['ack'] == (ca + len(request) + 1) & 0xffffffff)
    last = find(lambda p: p['sport'] == 54321 and p['flags'] == 16
                and p['seq'] == (ca + len(request) + 1) & 0xffffffff
                and p['ack'] == (sa + len(image) + 1) & 0xffffffff)
    if not syn['ns'] <= synack['ns'] <= cf['ns'] <= sf['ns'] <= last['ns']:
        raise ValueError('captured handshake/close ordering differs')
    first = min(row['ns'] for row in packets if row['tcp']['sport'] == 20000 and row['tcp']['payload_hex'])
    windows = []
    for row in packets:
        p = row['tcp']
        if p['sport'] != 54321 or not p['flags'] & 16 or p['flags'] & 7:
            continue
        advance = (p['ack'] - sa) & 0xffffffff
        if advance > len(image) + 1:
            raise ValueError('client ACK is outside the observed response interval')
        if row['ns'] >= first and advance <= len(image):
            windows.append(dict(ns=row['ns'], ack=p['ack'], acknowledged_octets=advance,
                                raw_window=p['window'], scaled_octets=p['window'] << 7,
                                child_end=advance in (len(sample['pieces'][0]), len(image))))
    zero = next((row for row in windows if row['raw_window'] == 0), None)
    reopen = next((row for row in windows if zero and row['ns'] > zero['ns'] and row['raw_window'] > 0), None)
    pause = client.get('pause')
    zero_during_pause = next((row for row in windows if pause and row['raw_window'] == 0
                             and pause['start_realtime_ns'] <= row['ns'] <= pause['end_realtime_ns']), None)
    clamp = (client.get('window_constraint') or {}).get('clamp')
    if type(clamp) is not int or not 0 < clamp <= 4096:
        raise ValueError('actual socket clamp readback is missing')
    constrained = next((row for row in windows if 0 < row['scaled_octets'] <= clamp), None)
    boundaries = sorted(segments) == [(0, len(sample['pieces'][0])), (len(sample['pieces'][0]), len(sample['pieces'][1]))]
    effect = bool(zero and reopen) if case == 'zero-window' else constrained is not None
    blockers = ([] if effect else ['requested genuine window effect was not observed'])
    selected = zero if case == 'zero-window' else constrained
    if selected and not selected['child_end']:
        blockers.append('selected genuine window ACK is outside the current gate child-end identities')
    if case == 'zero-window' and reopen and not reopen['child_end']:
        blockers.append('reopened genuine window ACK is outside the current gate child-end identities')
    if not boundaries:
        blockers.append('kernel segmentation does not preserve the candidate fixed TCP piece boundaries')
    return dict(client_window_scale=7, profiles=profiles, response_octets=len(image),
                response_start=sa, client_windows=windows, response_segments=sorted(segments),
                write_boundaries_preserved=boundaries, constrained_window=constrained,
                constrained_window_observed=constrained is not None, zero_window=zero,
                zero_window_observed=zero is not None, reopened_window=reopen, reopen_observed=reopen is not None,
                zero_during_read_pause_observed=zero_during_pause is not None,
                required_effect_observed=effect, prerequisite_blockers=blockers,
                client_pause=client.get('pause'),
                timestamp_scope='actual software kernel CLOCK_REALTIME capture; not model or hardware CLRT')


def observe(connection):
    import fcntl
    import struct
    import termios
    pending = fcntl.ioctl(connection.fileno(), termios.FIONREAD, struct.pack('=I', 0))
    return dict(monotonic_ns=time.monotonic_ns(), realtime_ns=time.time_ns(),
                queued_payload_octets=struct.unpack('=I', pending)[0],
                receive_buffer=connection.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                window_clamp=connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP),
                tcp_info=kernel.tcp_info(connection))


def exchange(connection, role, spec, sample, deadline, record):
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    record['connected_socket'] = observe(connection)
    if role == 'client':
        record['window_constraint'] = constrain_client_window(connection, spec)
        record['after_constraint'] = observe(connection)
        connection.settimeout(kernel.remaining(deadline)); connection.sendall(sample['request'])
        record['request_sent_realtime_ns'] = time.time_ns()
        record['pause_samples'] = []
        if spec['case'] == 'zero-window':
            record['pause'] = dict(requested_ms=500, start_realtime_ns=time.time_ns())
            until = time.monotonic_ns() + 500_000_000
            while time.monotonic_ns() < until:
                record['pause_samples'].append(observe(connection))
                time.sleep(max(0, min(.005, (until - time.monotonic_ns()) / 1e9, kernel.remaining(deadline))))
            record['pause_samples'].append(observe(connection))
            record['pause']['end_realtime_ns'] = time.time_ns()
        first = kernel.recv_exact(connection, len(sample['pieces'][0]), deadline)
        record['after_first_read'] = observe(connection)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        tail = kernel.recv_exact(connection, len(sample['pieces'][1]), deadline)
        record['after_tail_read'] = observe(connection)
        if [first, tail] != sample['pieces']:
            raise ValueError('received stream differs from fixed native/prepared bytes')
        record['received_hex'] = (first + tail).hex()
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        connection.shutdown(socket.SHUT_WR)
    else:
        if kernel.recv_exact(connection, len(sample['request']), deadline) != sample['request']:
            raise ValueError('server did not receive the fixed genuine READ')
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        initial = kernel.tcp_info(connection)
        record['before_first_tcp_info'] = initial
        for index, piece in enumerate(sample['pieces']):
            connection.settimeout(kernel.remaining(deadline)); connection.sendall(piece)
            record.setdefault('sends', []).append(dict(child=index, octets=len(piece), realtime_ns=time.time_ns()))
            acked = sum(map(len, sample['pieces'][:index + 1]))
            record.setdefault('ack_observations', []).append(kernel.wait_for_ack(connection, initial['bytes_acked'], acked, deadline))
    connection.settimeout(kernel.remaining(deadline))
    if connection.recv(1) != b'':
        raise ValueError('unexpected bytes instead of genuine EOF')
    if role == 'server':
        connection.shutdown(socket.SHUT_WR)
    while kernel.tcp_info(connection)['state'] not in (6, 7):
        time.sleep(min(.001, kernel.remaining(deadline)))
    kernel.remaining(deadline)
    record['final_socket'] = observe(connection)
    record['orderly_eof'] = True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--parent-netns'); parser.add_argument('--parent-userns')
    parser.add_argument('--image', choices=('native', 'prepared'), default='prepared')
    parser.add_argument('--case', choices=('constrained-window', 'zero-window'), default='zero-window')
    parser.add_argument('--small-initial-client-buffer', action='store_true',
                        help='opt in to private client tcp_rmem=1024 2048 6291456 before socket creation; no client SO_RCVBUF')
    parser.add_argument('--child', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--preflight-only', action='store_true')
    args = parser.parse_args(argv)
    verify_helpers()
    if args.preflight_only:
        sample, oracle = fixture(args.image)
        print(json.dumps(dict(executed=False, helpers=PINS, image=args.image,
                              small_initial_client_buffer=args.small_initial_client_buffer,
                              requested_initial_tcp_rmem=list(SMALL_INITIAL_TCP_RMEM) if args.small_initial_client_buffer else None,
                              piece_octets=list(map(len, sample['pieces'])), oracle=oracle), indent=2))
        return 0
    if args.child:
        spec = kernel.support.read_json(args.child); out = Path(spec['output']); role = 'client'
        if spec['probe_sha256'] != handshake.sha(__file__) or spec['helpers'] != PINS:
            raise ValueError('probe/helper identity mismatch')
    else:
        if None in (args.output, args.parent_netns, args.parent_userns):
            parser.error('require --output --parent-netns --parent-userns under unshare -Urn')
        spec = dict(original=dict(netns=args.parent_netns, userns=args.parent_userns), outer=handshake.snapshot(),
                    output=str(args.output.resolve()), probe_sha256=handshake.sha(__file__), helpers=PINS,
                    image=args.image, case=args.case, small_initial_client_buffer=args.small_initial_client_buffer)
        handshake.guard(spec['outer'], spec['original'])
        out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False); role = 'server'
        handshake.save(out / 'spec.json', spec)
    sample, oracle = fixture(spec['image'])
    report = dict(schema='private-linux-window-probe-v1', role=role, hardware=False, p4_executed=False,
                  sdk_executed=False, exchange_completed=False, image=spec['image'], case=spec['case'],
                  small_initial_client_buffer=spec.get('small_initial_client_buffer', False),
                  piece_octets=list(map(len, sample['pieces'])), fixture=oracle, commands=[],
                  transaction_budget_ms=3000, probe_sha256=handshake.sha(__file__), helpers=PINS, python=sys.version)
    cap, process, stderr = None, None, None
    try:
        report['initial_namespace'] = handshake.guard(handshake.snapshot(), spec['original'], spec['outer'] if role == 'client' else None)
        if role == 'server':
            stderr = (out / 'client.stderr').open('x')
            command = ['unshare', '--net', sys.executable, '-B', str(Path(__file__).resolve()), '--child', str(out / 'spec.json')]
            report['child_argv'] = command
            process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, universal_newlines=True)
            ready = kernel.read_control(process)
            if ready['pid'] != process.pid:
                raise ValueError('private client PID mismatch')
            report['client_initial_namespace'] = handshake.guard(ready['namespace'], spec['original'], spec['outer'])
            kernel.command(['ip', 'link', 'add', 'veth128', 'type', 'veth', 'peer', 'name', 'veth18'], report['commands'])
            kernel.command(['ip', 'link', 'set', 'veth18', 'netns', str(process.pid)], report['commands'])
            process.stdin.write('CONFIGURE\n'); process.stdin.flush()
        else:
            print(json.dumps(dict(pid=os.getpid(), namespace=report['initial_namespace'])), flush=True)
            if sys.stdin.readline().strip() != 'CONFIGURE':
                raise ValueError('missing private configuration token')
        report['configured_namespace'] = handshake.guard(handshake.snapshot(), spec['original'],
            spec['outer'] if role == 'client' else None, ('lo', 'veth18' if role == 'client' else 'veth128'))
        report['sysctls'] = handshake.setup(role, kernel, report['commands'])
        configure_initial_receive_buffer(role, spec, report)
        cap = kernel.Capture(9 if role == 'client' else 64); cap.start()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as base:
            base.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            base.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            report['initial_rcvbuf'] = base.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            if role == 'server':
                base.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
                base.bind(('192.168.10.7', 20000)); base.listen(1)
                report['listen_rcvbuf'] = base.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                if kernel.read_control(process).get('configured') is not True:
                    raise ValueError('client socket was not configured')
                deadline = time.monotonic_ns() + kernel.BUDGET_NS
                process.stdin.write('CONNECT\n'); process.stdin.flush(); base.settimeout(kernel.remaining(deadline))
                connection, _peer = base.accept()
            else:
                base.bind(('192.168.10.1', 54321)); print(json.dumps(dict(configured=True)), flush=True)
                if sys.stdin.readline().strip() != 'CONNECT':
                    raise ValueError('missing private connection token')
                deadline = time.monotonic_ns() + kernel.BUDGET_NS
                base.settimeout(kernel.remaining(deadline)); base.connect(('192.168.10.7', 20000)); connection = base
            try:
                exchange(connection, role, spec, sample, deadline, report)
            finally:
                if connection is not base:
                    connection.close()
        # Leave passive captures active while the final genuine ACK reaches both legs.
        time.sleep(min(.05, kernel.remaining(deadline)))
        cap.finish()
        if role == 'server':
            if kernel.read_control(process).get('exchange_completed') is not True:
                raise ValueError('private client exchange/capture failed')
            client = kernel.support.read_json(out / 'client.json')
            other = kernel.support.read_json(out / 'client_capture.json')
            for rows, peer in ((cap.rows, other), (other, cap.rows)):
                def frames(items, outgoing):
                    return Counter(row['frame_hex'] for row in items if (row['packet_type'] == 4) == outgoing
                                   and kernel.tcp_packet(bytes.fromhex(row['frame_hex'])) is not None)
                if frames(rows, True) != frames(peer, False):
                    raise ValueError('cross-veth TCP byte/timestamp capture is incomplete')
            report['cross_veth_bytes_verified'] = True
            report['window_evidence'] = characterize(cap.rows, sample, client, spec['case'])
            report['characterization_completed'] = True
        verify_helpers(); report['exchange_completed'] = True
    except Exception:
        report['exception'] = traceback.format_exc()
    finally:
        if cap:
            try:
                if cap.is_alive():
                    cap.finish()
            except Exception:
                report['exchange_completed'] = False; report['capture_exception'] = traceback.format_exc()
            if cap.error:
                report['exchange_completed'] = False; report['capture_error'] = cap.error
            handshake.save(out / (role + '_capture.json'), cap.rows); kernel.write_pcap(out / (role + '.pcap'), cap.rows)
        handshake.save(out / (role + '.json'), report)
        if role == 'client':
            print(json.dumps(dict(exchange_completed=report['exchange_completed'])), flush=True); sys.stdin.readline()
        elif process:
            try:
                process.stdin.write('RELEASE\n'); process.stdin.flush(); process.wait(timeout=3)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                process.kill(); process.wait(timeout=3)
        if stderr:
            stderr.close()
    if role == 'server':
        effect = report.get('window_evidence', {}).get('required_effect_observed', False)
        print(json.dumps(dict(characterization_completed=report.get('characterization_completed', False),
                              genuine_window_effect_observed=effect, report=str(out / 'server.json'))))
        return (0 if not report['window_evidence']['prerequisite_blockers'] else 2) if report['exchange_completed'] else 1
    return 0 if report['exchange_completed'] else 1


if __name__ == '__main__':
    sys.exit(main())
