#!/usr/bin/env python3
"""Real kernel TCP over public ports of an already isolated SDK model.

There is one TCP connection and no TCP-terminating proxy. Only launch_model.sh
may run the model mode. Endpoint mode additionally requires its own lo-only
network namespace before the launcher moves one declared veth peer into it.
All socket transaction deadlines are fixed at 3000 ms. Python 3.8, stdlib only.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

if __package__:
    from . import functional_model_support as support
    from . import model_functional_read as functional
else:
    import functional_model_support as support
    import model_functional_read as functional

ROOT = Path(__file__).resolve().parents[1]
BUDGET_NS = 3_000_000_000
CASES = ('nominal', 'ack-delay', 'ack-loss', 'data-loss', 'constrained-window', 'zero-window')
ENDPOINTS = {
    'client': dict(dev=9, interface='veth19', ip='192.168.10.1',
                   mac='3c:fd:fe:cc:5d:c0', remote='192.168.10.7', remote_mac='00:30:a7:02:4c:a2'),
    'server': dict(dev=64, interface='veth129', ip='192.168.10.7',
                   mac='00:30:a7:02:4c:a2', remote='192.168.10.1', remote_mac='3c:fd:fe:cc:5d:c0'),
}
FROZEN_IMPORTS = {
    'lin/model_functional_read.py': '7cea6b90c78f122d151a12b0e3ba5af047bb847d8899312d83ca44d958d45e66',
    'lin/functional_model_support.py': '8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72',
}

# Exact parser-body review from evidence/linux_synack_source_01/sections.json.
# These include the retained client/relay paths and the new Linux server path.
# Matching this source contract permits testing; it does not qualify execution.
LINUX40_STATE_NAMES = {
    'N': ('finish_handshake', 'ip', 'linux_synack_finish', 'linux_synack_mss',
          'linux_synack_values', 'linux_synack_word', 'linux_synack_ws',
          'read_ip_flags', 'read_tcp', 'ts_ack', 'ts_syn', 'ts_syn_echo',
          'ts_syn_mss', 'ts_syn_profile', 'ts_syn_value', 'ts_syn_ws',
          'ts_synack', 'ts_synack_ip_flags', 'ts_synack_mss', 'ts_synack_profile',
          'ts_synack_sack', 'ts_synack_tcp', 'ts_synack_ts', 'ts_synack_values'),
    'E': ('ip', 'ip_frag', 'linux_synack_fields', 'linux_synack_length',
          'linux_synack_mss', 'linux_synack_ts', 'linux_synack_word',
          'linux_synack_ws', 'syn40_dispatch', 'syn_echo', 'syn_profile',
          'syn_ts', 'syn_word', 'syn_ws', 'synack_profile', 'synack_ts',
          'synack_word0', 'synack_word1', 'synack_word2', 'tcp'),
}
LINUX40_STATE_SHA256 = {
    'N': '5c09ff0cc257973bc78ff14883e0d0924b1ece3e1e7561d8ced64cf220dc5c93',
    'E': '0aa5479f9c7a537546dae9e2494c51abd43d033c4f3e5013833f309a8ace38c9',
}


def remaining(deadline):
    value = (deadline - time.monotonic_ns()) / 1e9
    if value <= 0:
        raise TimeoutError('the fixed 3000 ms transaction budget expired')
    return value


def recv_exact(sock, length, deadline):
    pieces = []
    while length:
        sock.settimeout(remaining(deadline))
        data = sock.recv(length)
        if not data:
            raise EOFError('TCP EOF before the complete expected response/request')
        pieces.append(data)
        length -= len(data)
    return b''.join(pieces)


def tcp_info(sock):
    # Linux uapi struct tcp_info: unacked24, total_retrans100, bytes_acked120.
    # Require the extended ABI instead of treating an absent field as zero.
    raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    if len(raw) < 136:
        raise ValueError('Linux TCP_INFO with tcpi_bytes_acked is required')
    return dict(length=len(raw), state=raw[0], unacked=struct.unpack_from('=I', raw, 24)[0],
                bytes_acked=struct.unpack_from('=Q', raw, 120)[0],
                total_retrans=struct.unpack_from('=I', raw, 100)[0], raw_hex=raw.hex())


def wait_for_ack(sock, baseline, length, deadline):
    observations = []
    while True:
        info = tcp_info(sock)
        observations.append(dict(monotonic_ns=time.monotonic_ns(), **info))
        if info['bytes_acked'] >= baseline + length and info['unacked'] == 0:
            return observations
        time.sleep(min(.001, remaining(deadline)))


def checksum(data):
    if len(data) & 1:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def tcp_packet(frame):
    """Decode actual captured IPv4/TCP, checking complete IP and TCP checksums."""
    if len(frame) < 34 or frame[12:14] != b'\x08\x00' or frame[23] != 6:
        return None
    ihl = (frame[14] & 15) * 4
    total = int.from_bytes(frame[16:18], 'big')
    if (frame[14] >> 4 != 4 or ihl < 20 or total < ihl + 20
            or len(frame) < 14 + total or int.from_bytes(frame[20:22], 'big') & 0x3fff):
        raise ValueError('captured IPv4/TCP is incomplete or fragmented')
    ip = frame[14:14 + ihl]
    tcp = frame[14 + ihl:14 + total]
    header = (tcp[12] >> 4) * 4
    if header < 20 or header > len(tcp) or checksum(ip) or checksum(
            frame[26:34] + struct.pack('!BBH', 0, 6, len(tcp)) + tcp):
        raise ValueError('captured IP/TCP header/checksum failed; offload must be disabled')
    sport, dport, seq, ack = struct.unpack_from('!HHII', tcp)
    return dict(src=str(ipaddress.ip_address(frame[26:30])), dst=str(ipaddress.ip_address(frame[30:34])),
                sport=sport, dport=dport, seq=seq, ack=ack, flags=tcp[13],
                window=int.from_bytes(tcp[14:16], 'big'), ip_header_octets=ihl,
                tcp_header_octets=header, reserved=tcp[12] & 15,
                urgent_pointer=int.from_bytes(tcp[18:20], 'big'),
                options_hex=tcp[20:header].hex(), payload_hex=tcp[header:].hex())


def block(text, kind, name):
    matches = list(re.finditer(r'\b' + kind + r'\s+' + re.escape(name) + r'\b', text))
    if len(matches) != 1:
        raise ValueError('ambiguous/missing source ' + kind + ' ' + name)
    start = text.index('{', matches[0].end())
    depth, end = 1, start + 1
    while depth and end < len(text):
        depth += {'{': 1, '}': -1}.get(text[end], 0)
        end += 1
    if depth:
        raise ValueError('unclosed source block ' + name)
    return text[start:end]


def source_tcp_requirements(source):
    parser = block(support.stripped(source), 'parser', 'n_IgParser')
    names = ('read_tcp', 'ts_syn_mss', 'ts_syn_profile', 'ts_syn_ws',
             'ts_synack_tcp', 'ts_synack_mss', 'ts_synack_profile',
             'ts_synack_sack', 'ts_synack_ts', 'ts_ack')
    states = {name: block(parser, 'state', name) for name in names}
    offsets = sorted({int(value) * 4 for value in re.findall(
        r'4w(\d+)\s*,\s*8w18', states['ts_synack_tcp'])})
    e_parser = block(support.stripped(source), 'parser', 'r_EgParser')
    if re.search(r'\bstate\s+ts_synack_tcp\b', e_parser):
        e_states = {name: block(e_parser, 'state', name) for name in names}
        e_offsets = sorted({int(value) * 4 for value in re.findall(
            r'4w(\d+)\s*,\s*8w18', e_states['ts_synack_tcp'])})
    else:
        e_names = ('tcp', 'syn_ts', 'syn_profile', 'syn_word', 'syn_echo', 'syn_ws',
                   'synack_ts', 'synack_profile', 'synack_word0', 'synack_word1', 'synack_word2')
        e_states = {name: block(e_parser, 'state', name) for name in e_names}
        e_offsets = sorted({int(value) * 4 for value in re.findall(
            r'4w(\d+)\s*:\s*synack_ts\b', e_states['tcp'])})
    if offsets != [44] or e_offsets != [44]:
        raise ValueError('new N/E SYNACK profile requires explicit source review; header selector alone is insufficient')
    linux_states, linux_hashes = {}, {}
    if any(re.search(r'\bstate\s+linux_synack_\w+\b', text) for text in (parser, e_parser)):
        for role, text in (('N', parser), ('E', e_parser)):
            reviewed = {name: block(text, 'state', name) for name in LINUX40_STATE_NAMES[role]}
            normalized = {name: re.sub(r'\s+', '', body) for name, body in reviewed.items()}
            digest = hashlib.sha256(json.dumps(normalized, sort_keys=True,
                                                separators=(',', ':')).encode()).hexdigest()
            if digest != LINUX40_STATE_SHA256[role]:
                raise ValueError('Linux40 ' + role + ' parser path requires explicit source review')
            linux_states[role], linux_hashes[role] = reviewed, digest
        offsets = [40, 44]
    return dict(n_parser_states=states, e_parser_states=e_states, synack_tcp_header_octets=offsets,
                linux40_source_qualified=bool(linux_hashes),
                linux40_parser_states=linux_states, linux40_parser_state_sha256=linux_hashes,
                scope='reviewed parser source only; compiler, state admission and kernel progress require execution')


def handshake_profile(tcp, server=False):
    """Recognize exact retained option profiles, never manufacture a handshake."""
    options = bytes.fromhex(tcp['options_hex'])
    if (tcp['ip_header_octets'] != 20 or tcp['reserved'] or tcp['urgent_pointer']
            or tcp['flags'] != (18 if server else 2) or tcp['payload_hex']):
        raise ValueError('genuine handshake has unsupported fixed fields')
    if not server and (tcp['tcp_header_octets'] == 40
            and options[:8] == bytes.fromhex('020405b40402080a')
            and options[12:] == bytes.fromhex('0000000001030307')):
        return dict(profile='master40', timestamp=options[8:12].hex(), echo=options[12:16].hex(), scale=7)
    if server and (tcp['tcp_header_octets'] == 44
            and options[:16] == bytes.fromhex('020405b401030300010104020101080a')):
        return dict(profile='relay44', timestamp=options[16:20].hex(), echo=options[20:24].hex(), scale=0)
    if server and (tcp['tcp_header_octets'] == 40
            and options[:8] == bytes.fromhex('020405b40402080a')
            and options[16:] == bytes.fromhex('01030300')):
        return dict(profile='linux40', timestamp=options[8:12].hex(), echo=options[12:16].hex(), scale=0)
    raise ValueError('genuine handshake options differ from the retained exact profile')


def endpoint_guard(spec, role, configured=False, names=None, netns=None, userns=None):
    names = {name for _, name in socket.if_nameindex()} if names is None else set(names)
    netns = os.readlink('/proc/self/ns/net') if netns is None else netns
    userns = os.readlink('/proc/self/ns/user') if userns is None else userns
    expected = {'lo', ENDPOINTS[role]['interface']} if configured else {'lo'}
    if (sys.platform != 'linux' or names != expected or netns == spec.get('model_netns')
            or netns == spec.get('host_netns') or userns != spec.get('model_userns')
            or re.fullmatch(r'net:\[\d+\]', netns) is None):
        raise ValueError('endpoint requires its own subordinate private namespace and declared interface only')
    if spec.get('master_port') != 54321 or spec.get('driver_sha256') != support.sha(__file__):
        raise ValueError('endpoint fixture/driver identity mismatch')
    return dict(netns=netns, userns=userns, interfaces=sorted(names))


def command(argv, evidence, check=True):
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, timeout=10)
    evidence.append(dict(argv=argv, returncode=result.returncode, output=result.stdout))
    if check and result.returncode:
        raise RuntimeError('isolated setup command failed: ' + repr(argv))
    return result.stdout


def disable_offload(interface, evidence):
    command(['ethtool', '-K', interface, 'rx', 'off', 'tx', 'off', 'tso', 'off',
             'gso', 'off', 'gro', 'off', 'lro', 'off'], evidence, check=False)
    actual = command(['ethtool', '-k', interface], evidence)
    for feature in ('tx-checksumming', 'tcp-segmentation-offload',
                    'generic-segmentation-offload', 'generic-receive-offload'):
        values = re.findall(r'^\s*' + feature + r':\s*(on|off)\b', actual, re.M)
        if values != ['off']:
            raise ValueError(interface + ': required offload is not verified off: ' + feature)


def setup_endpoint(role, evidence):
    point = ENDPOINTS[role]
    interface = point['interface']
    command(['ip', 'link', 'set', 'lo', 'up'], evidence)
    command(['ip', 'link', 'set', interface, 'down'], evidence)
    command(['ip', 'link', 'set', interface, 'address', point['mac'], 'mtu', '1500'], evidence)
    disable_offload(interface, evidence)
    command(['ip', '-4', 'address', 'add', point['ip'] + '/24', 'dev', interface], evidence)
    command(['ip', 'link', 'set', interface, 'up'], evidence)
    command(['ip', 'neigh', 'replace', point['remote'], 'lladdr', point['remote_mac'],
             'nud', 'permanent', 'dev', interface], evidence)
    for name in ('tcp_timestamps', 'tcp_sack', 'tcp_window_scaling'):
        value = Path('/proc/sys/net/ipv4/' + name).read_text().strip()
        if value != '1':
            raise ValueError('isolated endpoint requires net.ipv4.' + name + '=1; observed ' + value)
    evidence.append(dict(addresses=json.loads(command(['ip', '-j', '-4', 'address', 'show'], evidence)),
                         routes=json.loads(command(['ip', '-j', '-4', 'route', 'show'], evidence))))


class PacketFault:
    """Private qdisc impairment of genuine packets; no packet/ACK construction."""
    def __init__(self, case, role, spec, evidence):
        if case not in CASES:
            raise ValueError('unknown bounded kernel case')
        self.case, self.role, self.spec, self.evidence = case, role, spec, evidence
        self.interface = ENDPOINTS[role]['interface']
        self.active = False
        self.record = dict(case=case, installed=False)

    def install(self):
        applies = (self.role == 'client' and self.case in ('ack-delay', 'ack-loss')
                   or self.role == 'server' and self.case == 'data-loss')
        if not applies:
            return
        endpoint_guard(self.spec, self.role, configured=True)
        existing = json.loads(command(['tc', '-j', 'qdisc', 'show', 'dev', self.interface], self.evidence))
        if any(row.get('kind') != 'noqueue' for row in existing):
            raise ValueError('refuse to replace an existing endpoint qdisc')
        command(['tc', 'qdisc', 'add', 'dev', self.interface, 'root', 'handle', '1:', 'prio', 'bands', '3'], self.evidence)
        self.active = True
        netem = ['delay', '100ms'] if self.case == 'ack-delay' else ['loss', '100%']
        command(['tc', 'qdisc', 'add', 'dev', self.interface, 'parent', '1:3', 'handle', '30:', 'netem'] + netem, self.evidence)
        source, dest = (54321, 20000) if self.role == 'client' else (20000, 54321)
        # Fixed IPv4 IHL5/TCP32 shape: only empty ACK52 or native first-piece344.
        match = ['match', 'ip', 'protocol', '6', '0xff', 'match', 'ip', 'sport', str(source), '0xffff',
                 'match', 'ip', 'dport', str(dest), '0xffff',
                 'match', 'u8', '0x45', '0xff', 'at', '0',
                 'match', 'u8', '0x80', '0xff', 'at', '32', 'match', 'u16',
                 '0x0034' if self.role == 'client' else '0x0158', '0xffff', 'at', '2']
        if self.role == 'client':
            match += ['match', 'u8', '0x10', '0xff', 'at', '33']
        command(['tc', 'filter', 'add', 'dev', self.interface, 'protocol', 'ip', 'parent', '1:', 'prio', '1', 'u32']
                + match + ['flowid', '1:3'], self.evidence)
        self.record.update(installed=True, armed_monotonic_ns=time.monotonic_ns(), netem=netem,
                           filter_readback=command(['tc', '-j', 'filter', 'show', 'dev', self.interface, 'parent', '1:'], self.evidence))

    def release(self, deadline=None, require_effect=True):
        if not self.active:
            return
        endpoint_guard(self.spec, self.role, configured=True)
        while True:
            if deadline:
                remaining(deadline)
            rows = json.loads(command(['tc', '-j', '-s', 'qdisc', 'show', 'dev', self.interface], self.evidence))
            netem = [row for row in rows if row.get('kind') == 'netem' and row.get('handle') == '30:']
            if len(netem) != 1 or not any(row.get('kind') == 'prio' and row.get('handle') == '1:' for row in rows):
                raise ValueError('owned netem qdisc identity changed')
            if self.case == 'ack-delay' and 'qlen' not in netem[0]:
                raise ValueError('actual delayed-ACK qdisc queue readback is missing')
            if self.case != 'ack-delay' or not deadline or netem[0]['qlen'] == 0:
                break
            time.sleep(min(.001, remaining(deadline)))
        self.record['final_stats'] = netem[0]
        command(['tc', 'qdisc', 'delete', 'dev', self.interface, 'root'], self.evidence)
        self.active = False
        self.record['released_monotonic_ns'] = time.monotonic_ns()
        key = 'packets' if self.case == 'ack-delay' else 'drops'
        if require_effect and netem[0].get(key, 0) < 1:
            raise AssertionError('selected genuine packet impairment did not occur: ' + key)
        if deadline:
            remaining(deadline)


def bounded_pause(milliseconds, deadline):
    if remaining(deadline) <= milliseconds / 1000:
        raise TimeoutError('insufficient fixed transaction budget for bounded fault hold')
    time.sleep(milliseconds / 1000)
    remaining(deadline)


def constrain_window(connection, case):
    if case not in ('constrained-window', 'zero-window'):
        return None
    # Apply only AFTER the genuine WS7 handshake. Never rewrite its window/options.
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 if case == 'zero-window' else 4096)
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP, 1152)
    return dict(requested_clamp=1152, clamp=connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP),
                receive_buffer=connection.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                requires_observed_wire_effect=True)


def endpoint_run(role, spec):
    case = spec.get('case', 'nominal')
    record = dict(schema='kernel-read-endpoint-v1', role=role, passed=False,
                  protocol_budget_ms=3000, hardware=False, case=case, commands=[], transactions=[])
    fault = PacketFault(case, role, spec, record['commands'])
    try:
        record['initial_namespace'] = endpoint_guard(spec, role)
        print(json.dumps(dict(ready=True, pid=os.getpid(), **record['initial_namespace'])), flush=True)
        if sys.stdin.readline().strip() != 'CONFIGURE':
            raise ValueError('missing private parent configuration token')
        record['configured_namespace'] = endpoint_guard(spec, role, configured=True)
        setup_endpoint(role, record['commands'])
        point = ENDPOINTS[role]
        samples, std, _oracle = functional.load_fixtures(spec['padding_octet'])
        sized = functional.ARMS[spec['arm']][0]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as base:
            base.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            base.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if role == 'server':
                # Small real relay receive buffer requests WS0, without editing packets.
                base.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
                base.bind((point['ip'], 20000))
                base.listen(1)
                base.settimeout(3.0)
                print(json.dumps(dict(configured=True, listening=True)), flush=True)
                if sys.stdin.readline().strip() != 'ACCEPT':
                    raise ValueError('missing isolated accept token')
                connection, peer = base.accept()
            else:
                base.bind((point['ip'], 54321))
                print(json.dumps(dict(configured=True)), flush=True)
                if sys.stdin.readline().strip() != 'CONNECT':
                    raise ValueError('missing isolated connection token')
                base.settimeout(3.0)
                base.connect((point['remote'], 20000))
                connection, peer = base, base.getpeername()
            record['peer'] = peer
            record['socket_name'] = connection.getsockname()
            try:
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if role == 'client':
                    record['window_constraint'] = constrain_window(connection, case)
                fault.install()
                for sample_id in (0, 7):
                    sample = samples[sample_id]
                    started = time.monotonic_ns()
                    deadline = started + BUDGET_NS
                    row = dict(sample_id=sample_id, started_monotonic_ns=started)
                    record['transactions'].append(row)
                    if role == 'client':
                        image = sample['prepared'] if sized else sample['native']
                        connection.settimeout(remaining(deadline))
                        connection.sendall(sample['request'])
                        row['request_sent_monotonic_ns'] = time.monotonic_ns()
                        if case == 'zero-window' and sample_id == 0:
                            row['read_pause_ms'] = 500
                            bounded_pause(500, deadline)
                        first = recv_exact(connection, len(image[0]), deadline)
                        row['first_complete_monotonic_ns'] = time.monotonic_ns()
                        if case == 'ack-loss' and sample_id == 0:
                            row['ack_loss_hold_ms'] = 500
                            bounded_pause(500, deadline)
                            fault.release(deadline)
                        # The kernel creates the ACK; this option requests prompt genuine ACK handling.
                        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
                        tail = recv_exact(connection, len(image[1]), deadline)
                        row['response_complete_monotonic_ns'] = time.monotonic_ns()
                        if [first, tail] != image:
                            raise AssertionError('kernel receiver bytes differ from independent fixed image')
                        if sized:
                            row['validation'] = functional.validate_pair(sample['native'], [first, tail],
                                                                         spec['padding_octet'], std)
                        else:
                            row['validation'] = dict(application_octets=len(functional.application([first, tail], std)[0]))
                        row['received_hex'] = (first + tail).hex()
                        row['first_response_ns'] = row['first_complete_monotonic_ns'] - row['request_sent_monotonic_ns']
                        row['completion_response_ns'] = row['response_complete_monotonic_ns'] - row['request_sent_monotonic_ns']
                        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
                    else:
                        request = recv_exact(connection, len(sample['request']), deadline)
                        if request != sample['request']:
                            raise AssertionError('native kernel server did not receive the fixed READ')
                        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
                        initial = tcp_info(connection)
                        row['before_first_tcp_info'] = initial
                        connection.settimeout(remaining(deadline))
                        connection.sendall(sample['native'][0])
                        row['first_sent_monotonic_ns'] = time.monotonic_ns()
                        if case == 'data-loss' and sample_id == 0:
                            row['data_loss_hold_ms'] = 50
                            bounded_pause(50, deadline)
                            fault.release(deadline)
                        row['first_ack_observations'] = wait_for_ack(connection, initial['bytes_acked'], 292, deadline)
                        row['first_ack_complete_monotonic_ns'] = time.monotonic_ns()
                        connection.settimeout(remaining(deadline))
                        connection.sendall(sample['native'][1])
                        row['tail_sent_monotonic_ns'] = time.monotonic_ns()
                        row['tail_ack_observations'] = wait_for_ack(connection, initial['bytes_acked'], 377, deadline)
                    remaining(deadline)
                    row['passed'] = True
                    if role == 'client' and sample_id == 0:
                        time.sleep(.025)
                close_deadline = time.monotonic_ns() + BUDGET_NS
                if role == 'client':
                    connection.shutdown(socket.SHUT_WR)
                connection.settimeout(remaining(close_deadline))
                if connection.recv(1) != b'':
                    raise AssertionError('unexpected bytes during orderly TCP close')
                if role == 'server':
                    connection.shutdown(socket.SHUT_WR)
                record['orderly_eof'] = True
                record['close_observations'] = []
                while True:
                    info = tcp_info(connection)
                    record['close_observations'].append(dict(monotonic_ns=time.monotonic_ns(), **info))
                    if info['state'] in (6, 7):  # Linux TCP_TIME_WAIT / TCP_CLOSE
                        break
                    time.sleep(min(.001, remaining(close_deadline)))
                remaining(close_deadline)
                record['final_tcp_info'] = info
                fault.release(close_deadline)
            finally:
                if connection is not base:
                    connection.close()
        record['passed'] = True
    except Exception:
        record['exception'] = traceback.format_exc()
    finally:
        try:
            fault.release(require_effect=False)
        except Exception:
            record['fault_cleanup_exception'] = traceback.format_exc()
            record['passed'] = False
        record['fault'] = fault.record
    with (Path(spec['output']) / ('kernel_' + role + '.json')).open('x') as stream:
        json.dump(record, stream, indent=2)
        stream.write('\n')
    # Keep the namespace/veth alive until the parent has observed both endpoints.
    # This token is outside the completed (or failed) socket transaction budget.
    print(json.dumps(dict(complete=True, passed=record['passed'])), flush=True)
    if sys.stdin.readline().strip() != 'RELEASE':
        return 1
    return 0 if record['passed'] else 1


class Capture(threading.Thread):
    """Passive observation at model-side veth, without forwarding or ACK creation."""
    def __init__(self, port):
        super().__init__(daemon=True)
        self.port, self.rows, self.error = port, [], None
        self.stopping = threading.Event()
        if struct.calcsize('@l') != 8:
            raise ValueError('this Linux SO_TIMESTAMPNS capture requires a 64-bit userspace ABI')
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        self.sock.setsockopt(socket.SOL_SOCKET, 35, 1)  # Linux SO_TIMESTAMPNS
        self.sock.bind(('veth%d' % (2 * port), 0))
        self.sock.settimeout(.1)

    def run(self):
        try:
            while not self.stopping.is_set():
                try:
                    frame, ancillary, flags, address = self.sock.recvmsg(65535, socket.CMSG_SPACE(16))
                except socket.timeout:
                    continue
                timestamps = [struct.unpack('@ll', data[:16]) for level, kind, data in ancillary
                              if level == socket.SOL_SOCKET and kind == 35 and len(data) >= 16]
                if len(timestamps) != 1 or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                    raise ValueError('complete frame and kernel timestamp are required')
                seconds, nanos = timestamps[0]
                self.rows.append(dict(dev_port=self.port, packet_type=address[2],
                                      kernel_realtime_ns=seconds * 1_000_000_000 + nanos, frame_hex=frame.hex()))
                if len(self.rows) > 10000:
                    raise ValueError('bounded endpoint capture capacity exceeded')
        except Exception:
            self.error = traceback.format_exc()

    def finish(self):
        self.stopping.set()
        self.join(2)
        self.sock.close()
        if self.is_alive() or self.error:
            raise ValueError('passive capture failed: ' + str(self.error))


def write_pcap(path, rows):
    # Classic microsecond PCAP for existing tools; exact kernel ns remain in JSON.
    with Path(path).open('xb') as stream:
        stream.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for row in rows:
            frame = bytes.fromhex(row['frame_hex'])
            seconds, nanos = divmod(row['kernel_realtime_ns'], 1_000_000_000)
            stream.write(struct.pack('<IIII', seconds, nanos // 1000, len(frame), len(frame)))
            stream.write(frame)


def capture_evidence(rows, samples, arm, requirements):
    packets = []
    for row in rows:
        tcp = tcp_packet(bytes.fromhex(row['frame_hex']))
        if tcp:
            if (set((tcp['src'], tcp['dst'])) != {'192.168.10.1', '192.168.10.7'}
                    or set((tcp['sport'], tcp['dport'])) != {54321, 20000}):
                raise AssertionError('unexpected TCP flow on isolated endpoint port')
            packets.append(dict(**row, tcp=tcp))
    packets.sort(key=lambda row: row['kernel_realtime_ns'])
    syns = [dict(dev_port=row['dev_port'], packet_type=row['packet_type'],
                 kernel_realtime_ns=row['kernel_realtime_ns'], **row['tcp'])
            for row in packets if row['tcp']['flags'] & 2]
    incompatible = [row for row in syns if row['dev_port'] == 64 and row['packet_type'] != 4
                    and row['flags'] == 18 and row['tcp_header_octets'] not in requirements['synack_tcp_header_octets']]
    details = dict(observed_handshake=syns, source_synack_header_mismatches=incompatible,
                   timestamp_scope='kernel CLOCK_REALTIME at model-side veth; not model clock or hardware CLRT',
                   tcp_packets=len(packets), transactions=[],
                   client_windows=[dict(ns=row['kernel_realtime_ns'], **row['tcp']) for row in packets
                                   if row['dev_port'] == 9 and row['packet_type'] != 4
                                   and row['tcp']['sport'] == 54321 and row['tcp']['flags'] & 0x12 == 16],
                   mapped_windows=[dict(ns=row['kernel_realtime_ns'], **row['tcp']) for row in packets
                                   if row['dev_port'] == 64 and row['packet_type'] == 4
                                   and row['tcp']['sport'] == 54321 and row['tcp']['flags'] & 0x12 == 16])
    if incompatible:
        raise ValueError('genuine kernel SYNACK is outside the literal candidate TCP-header shape: ' + json.dumps(details))
    if any(row['tcp']['flags'] & 4 for row in packets):
        raise AssertionError('TCP reset observed in nominal kernel gate')
    client_syn = next((row for row in packets if row['dev_port'] == 9 and row['packet_type'] != 4
                       and row['tcp']['flags'] == 2), None)
    server_synack = next((row for row in packets if row['dev_port'] == 64 and row['packet_type'] != 4
                          and row['tcp']['flags'] == 18), None)
    if client_syn is None or server_synack is None:
        raise AssertionError('genuine client SYN and server SYNACK must both be captured')
    profiles = dict(client=handshake_profile(client_syn['tcp']),
                    server=handshake_profile(server_synack['tcp'], server=True))
    if (server_synack['tcp']['ack'] != (client_syn['tcp']['seq'] + 1) & 0xffffffff
            or profiles['server']['echo'] != profiles['client']['timestamp']):
        raise AssertionError('genuine SYNACK does not acknowledge/echo the observed client SYN')
    details['handshake_profiles'] = profiles
    for original, output_port in ((client_syn, 64), (server_synack, 9)):
        if not any(row['dev_port'] == output_port and row['packet_type'] == 4
                   and row['tcp'] == original['tcp'] for row in packets):
            raise AssertionError('handshake was not forwarded unchanged across both public ports')
    ack_seq = (client_syn['tcp']['seq'] + 1) & 0xffffffff
    ack_number = (server_synack['tcp']['seq'] + 1) & 0xffffffff
    if not all(any(row['dev_port'] == port and (row['packet_type'] == 4) == outgoing
                   and row['tcp']['flags'] == 16 and row['tcp']['seq'] == ack_seq
                   and row['tcp']['ack'] == ack_number for row in packets)
               for port, outgoing in ((9, False), (64, True))):
        raise AssertionError('genuine third handshake ACK was not captured across both public ports')
    sized = functional.ARMS[arm][0]
    for sample_id in (0, 7):
        sample = samples[sample_id]
        image = sample['prepared'] if sized else sample['native']
        def data(port, outgoing, payload):
            found = [row for row in packets if row['dev_port'] == port
                     and (row['packet_type'] == 4) == outgoing and row['tcp']['sport'] == 20000
                     and row['tcp']['payload_hex'] == payload.hex()]
            if not found:
                raise AssertionError('missing actual kernel/model data: sample%d port%d length%d' % (sample_id, port, len(payload)))
            if len({row['tcp']['seq'] for row in found}) != 1:
                raise AssertionError('repeated image uses an inconsistent TCP interval')
            return found[0]
        first_native = data(64, False, sample['native'][0])
        first_wire = data(9, True, image[0])
        tail_native = data(64, False, sample['native'][1])
        tail_wire = data(9, True, image[1])
        requests = [row for row in packets if row['dev_port'] == 9 and row['packet_type'] != 4
                    and row['tcp']['sport'] == 54321 and row['tcp']['payload_hex'] == sample['request'].hex()]
        if not requests:
            raise AssertionError('missing genuine kernel READ request')
        request_time = requests[0]['kernel_realtime_ns']
        if (tail_native['tcp']['seq'] != (first_native['tcp']['seq'] + 292) & 0xffffffff
                or tail_wire['tcp']['seq'] != (first_wire['tcp']['seq'] + len(image[0])) & 0xffffffff):
            raise AssertionError('native/output child TCP intervals are not contiguous')
        def ack(port, outgoing, target, lower):
            found = [row for row in packets if row['dev_port'] == port
                     and (row['packet_type'] == 4) == outgoing and row['tcp']['sport'] == 54321
                     and row['tcp']['flags'] & 16 and row['tcp']['ack'] == target & 0xffffffff
                     and row['kernel_realtime_ns'] >= lower]
            if not found:
                raise AssertionError('missing genuine/mapped TCP ACK for interval end')
            return found[0]
        first_ack = ack(9, False, first_wire['tcp']['seq'] + len(image[0]), first_wire['kernel_realtime_ns'])
        mapped_first = ack(64, True, first_native['tcp']['seq'] + 292, first_ack['kernel_realtime_ns'])
        final_ack = ack(9, False, first_wire['tcp']['seq'] + sum(map(len, image)), tail_wire['kernel_realtime_ns'])
        mapped_final = ack(64, True, first_native['tcp']['seq'] + 377, final_ack['kernel_realtime_ns'])
        if not (first_wire['kernel_realtime_ns'] <= first_ack['kernel_realtime_ns']
                <= mapped_first['kernel_realtime_ns'] <= tail_native['kernel_realtime_ns']
                <= tail_wire['kernel_realtime_ns']):
            raise AssertionError('first delivery / genuine mapped ACK / tail ordering failed')
        details['transactions'].append(dict(sample_id=sample_id, native_start=first_native['tcp']['seq'],
            output_start=first_wire['tcp']['seq'], native_lengths=[292, 85], output_lengths=list(map(len, image)),
            native_first_transmissions=sum(row['dev_port'] == 64 and row['packet_type'] != 4
                and row['tcp']['sport'] == 20000 and row['tcp']['payload_hex'] == sample['native'][0].hex() for row in packets),
            output_first_transmissions=sum(row['dev_port'] == 9 and row['packet_type'] == 4
                and row['tcp']['sport'] == 20000 and row['tcp']['payload_hex'] == image[0].hex() for row in packets),
            first_delivery_ns=first_wire['kernel_realtime_ns'], first_genuine_ack_ns=first_ack['kernel_realtime_ns'],
            first_mapped_ack_ns=mapped_first['kernel_realtime_ns'], tail_native_ns=tail_native['kernel_realtime_ns'],
            completion_delivery_ns=tail_wire['kernel_realtime_ns'], final_genuine_ack_ns=final_ack['kernel_realtime_ns'],
            final_mapped_ack_ns=mapped_final['kernel_realtime_ns'], request_capture_ns=request_time,
            first_response_ns=first_wire['kernel_realtime_ns'] - request_time,
            completion_response_ns=tail_wire['kernel_realtime_ns'] - request_time,
            inter_piece_gap_ns=tail_wire['kernel_realtime_ns'] - first_wire['kernel_realtime_ns']))
    if not all(any(row['dev_port'] == port and row['packet_type'] != 4 and row['tcp']['flags'] & 1
                   for row in packets) for port in (9, 64)):
        raise AssertionError('both genuine endpoint FINs were not captured')
    native_fin = next(row for row in packets if row['dev_port'] == 64 and row['packet_type'] != 4
                      and row['tcp']['flags'] & 1)
    wire_fin = next((row for row in packets if row['dev_port'] == 9 and row['packet_type'] == 4
                     and row['tcp']['sport'] == 20000 and row['tcp']['flags'] & 1), None)
    if wire_fin is None:
        raise AssertionError('translated server FIN was not delivered to the kernel client')
    close_ack = ack(9, False, wire_fin['tcp']['seq'] + 1, wire_fin['kernel_realtime_ns'])
    close_mapped = ack(64, True, native_fin['tcp']['seq'] + 1, close_ack['kernel_realtime_ns'])
    details['close'] = dict(server_native_fin_ns=native_fin['kernel_realtime_ns'],
                           server_output_fin_ns=wire_fin['kernel_realtime_ns'],
                           genuine_final_ack_ns=close_ack['kernel_realtime_ns'],
                           mapped_final_ack_ns=close_mapped['kernel_realtime_ns'])
    return details


def validate_case(case, client, server, captured):
    if case not in CASES:
        raise ValueError('unknown bounded kernel case')
    result = dict(case=case, effect_verified=False)
    if case == 'nominal':
        return dict(result, effect_verified=True, scope='nominal path has no injected fault')
    first = captured['transactions'][0]
    if case in ('ack-delay', 'ack-loss', 'data-loss'):
        fault = (server if case == 'data-loss' else client)['fault']
        if fault.get('installed') is not True:
            raise AssertionError('selected private qdisc was not installed')
        key = 'packets' if case == 'ack-delay' else 'drops'
        if fault.get('final_stats', {}).get(key, 0) < 1:
            raise AssertionError('no actual selected packet impairment counter')
        result['qdisc_effect_counter'] = fault['final_stats'][key]
        if case == 'ack-delay':
            gaps = [row['first_genuine_ack_ns'] - row['first_delivery_ns'] for row in captured['transactions']]
            if min(gaps) < 90_000_000:
                raise AssertionError('genuine first ACK did not exhibit the bounded100ms delay')
            result['observed_ack_gaps_ns'] = gaps
        else:
            transaction = server['transactions'][0]
            count = transaction['first_ack_observations'][-1]['total_retrans'] - transaction['before_first_tcp_info']['total_retrans']
            if count < 1:
                raise AssertionError('no genuine kernel retransmission occurred')
            result['server_total_retrans_delta'] = count
            if case == 'ack-loss' and min(first['native_first_transmissions'], first['output_first_transmissions']) < 2:
                raise AssertionError('ACK-loss case lacks actual native retransmission and prepared replay')
    else:
        windows = [row for row in captured['client_windows'] if row['ns'] >= first['first_delivery_ns']]
        bound = (client.get('window_constraint') or {}).get('clamp', 0)
        if not 0 < bound <= 4096:
            raise AssertionError('actual bounded window-clamp readback is missing')
        selected = next((row for row in windows if (row['window'] == 0 if case == 'zero-window'
                        else 0 < row['window'] * 128 <= bound)), None)
        if selected is None:
            raise AssertionError('genuine constrained/zero advertised window did not occur; no effect PASS')
        def native_ack(value):
            for transaction in captured['transactions']:
                for output, native in ((transaction['output_lengths'][0], 292), (sum(transaction['output_lengths']), 377)):
                    if value == (transaction['output_start'] + output) & 0xffffffff:
                        return (transaction['native_start'] + native) & 0xffffffff
            raise AssertionError('window effect lacks a supported child-end ACK identity')
        target = native_ack(selected['ack'])
        mapped = next((row for row in captured['mapped_windows'] if row['ns'] >= selected['ns']
                       and row['ack'] == target
                       and (row['window'] == 0 if case == 'zero-window' else 0 < row['window'] * 128 <= bound)), None)
        if mapped is None:
            raise AssertionError('selected genuine window was not observed at the server')
        result.update(genuine_window=selected, mapped_window=mapped)
        if case == 'zero-window':
            reopened = next((row for row in windows if row['ns'] > selected['ns'] and row['window'] > 0), None)
            if reopened is None or not any(row['ns'] >= reopened['ns'] and row['window'] > 0
                                          and row['ack'] == native_ack(reopened['ack']) for row in captured['mapped_windows']):
                raise AssertionError('genuine zero window did not reopen through the candidate')
            result['reopened_window'] = reopened
    result['effect_verified'] = True
    return result


def read_control(process, timeout=10):
    if not select.select([process.stdout], [], [], timeout)[0]:
        raise TimeoutError('endpoint control pipe did not become ready')
    line = process.stdout.readline()
    if not line:
        raise ValueError('endpoint exited before private namespace/socket setup')
    return json.loads(line)


def configure_model(args, identity):
    # No SDK import or BFRT connection before verify_runtime in main.
    sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/hardware')]
    import model_packets as mp
    import model_drive_composite as h
    import t_config
    operations = []
    class KernelModel(h.Model):
        def set_default(self, table, action, data=None):
            if action != 't_Ingress.set_params':
                return super().set_default(table, action, data)
            if table != 'p1.t_Ingress.params':
                raise ValueError('unexpected T parameter table')
            values = {name: data[name] for name in ('gap', 'budget', 'enabled')}
            if t_config.check_params(values, t_config.RESPONSE_READY_NO_J_CONTRACT):
                raise ValueError('invalid D-only T parameters')
            written = t_config.t_units(values, **identity['t_time'])
            target = self.table(table)
            target.default_entry_set(self.target, target.make_data(
                [h.gc.DataTuple(key, value) for key, value in written.items()], action))
            operations.append(dict(table=table, action=action, supplied=data, written=written,
                                   discarded_unused_fields=sorted(set(data) - set(values))))
    model = KernelModel(ports=[], enable=False)
    initialization = support.initialize_registers(model, identity['resets'])
    report = h.Report(os.environ['PROG'], physical=False)
    rows = functional.SizeRows(h.cp, functional.ARMS[args.arm][0])
    gate = mp.PacketGate(report, model, h, rows)
    h.vectors.CLIENT_PORT = 54321
    h.vectors.FLOW_PORTS = (54321, 20000)
    h.MASTER = h.rp.Endpoint('192.168.10.1', 54321, 9)
    gate.master = h.MASTER
    gate.configure()
    model.set_default('p1.t_Ingress.params', 't_Ingress.set_params',
                      dict(gap=args.delay_ms * 1_000_000, budget=240000, enabled=int(functional.ARMS[args.arm][1])))
    mirror = model.table('$mirror.cfg', raw=True)
    mirror.entry_add(h.gc.Target(device_id=0, pipe_id=0xffff),
        [mirror.make_key([h.gc.KeyTuple('$sid', 7)])],
        [mirror.make_data([h.gc.DataTuple('$direction', str_val='INGRESS'),
                          h.gc.DataTuple('$ucast_egress_port', h.PKTGEN_RETURN),
                          h.gc.DataTuple('$ucast_egress_port_valid', bool_val=True),
                          h.gc.DataTuple('$session_enable', bool_val=True)], '$normal')])
    return h, gate, dict(constructor_initialization=initialization, t_parameter_operations=operations,
                         size_rows=rows.operations, model_port_enable_errors=model.port_errors)


def run(args, identity, runtime, samples, requirements):
    record = dict(schema='kernel-read-model-v1', hardware=False, passed=False, arm=args.arm,
                  D_ms=args.delay_ms, case=args.case, transaction_budget_ms=3000, build=identity, runtime=runtime,
                  source_tcp_requirements=requirements, commands=[], endpoint_controls={},
                  not_proven=['hardware behavior or capacity', 'hardware/model wall-time timing precision',
                              'complete legacy17 regression suite', 'unchanged production DNP3 master acceptance',
                              'unexecuted cases: ' + ', '.join(case for case in CASES if case != args.case),
                              'partial-response deadline quarantine and reconnect recovery',
                              'shared ACK+D threshold (separate raw-action public gate)'])
    children, captures, gate, h = {}, [], None, None
    try:
        for tool in ('unshare', 'ip', 'ethtool') + (('tc',) if args.case in ('ack-delay', 'ack-loss', 'data-loss') else ()):
            if not shutil.which(tool):
                raise ValueError('existing required system tool is unavailable: ' + tool)
        h, gate, record['model_configuration'] = configure_model(args, identity)
        spec = dict(output=str(args.output), model_netns=runtime['netns'],
                    host_netns=args.parent_netns, model_userns=os.readlink('/proc/self/ns/user'),
                    master_port=54321, arm=args.arm, case=args.case, padding_octet=args.padding_octet,
                    driver_sha256=support.sha(__file__))
        spec_path = args.output / 'kernel_endpoint_spec.json'
        spec_path.write_text(json.dumps(spec, indent=2) + '\n')
        for role in ('server', 'client'):
            command(['ip', 'link', 'set', 'veth%d' % (2 * ENDPOINTS[role]['dev']), 'down'], record['commands'])
            disable_offload('veth%d' % (2 * ENDPOINTS[role]['dev']), record['commands'])
            log = (args.output / ('kernel_' + role + '.stderr')).open('x')
            process = subprocess.Popen(['unshare', '-n', '--', sys.executable, '-B', str(Path(__file__).resolve()),
                                        '--endpoint', role, '--endpoint-spec', str(spec_path)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                                       universal_newlines=True, bufsize=1)
            children[role] = (process, log)
            ready = read_control(process)
            if (ready.get('pid') != process.pid or ready.get('interfaces') != ['lo']
                    or ready.get('netns') in (runtime['netns'], args.parent_netns)
                    or ready.get('userns') != spec['model_userns']):
                raise ValueError('subordinate endpoint namespace identity mismatch')
            if role == 'client' and ready['netns'] == record['endpoint_controls']['server']['initial']['netns']:
                raise ValueError('client and server must use two different network namespaces')
            record['endpoint_controls'][role] = dict(initial=ready)
            interface = ENDPOINTS[role]['interface']
            command(['ip', 'link', 'set', interface, 'netns', str(process.pid)], record['commands'])
            process.stdin.write('CONFIGURE\n')
            process.stdin.flush()
            configured = read_control(process)
            if configured.get('configured') is not True:
                raise ValueError('endpoint did not complete isolated network/socket setup')
            record['endpoint_controls'][role]['configured'] = configured
        expected_interfaces = set(runtime['interfaces']) - {'veth19', 'veth129'}
        if {name for _, name in socket.if_nameindex()} != expected_interfaces:
            raise ValueError('model namespace interface set changed beyond the two declared peers')
        captures = [Capture(port) for port in (9, 64)]
        for capture in captures:
            capture.start()
        for port in (9, 64):
            command(['ip', 'link', 'set', 'veth%d' % (2 * port), 'up'], record['commands'])
        children['server'][0].stdin.write('ACCEPT\n')
        children['server'][0].stdin.flush()
        client = children['client'][0]
        client.stdin.write('CONNECT\n')
        client.stdin.flush()
        for role in ('client', 'server'):
            process = children[role][0]
            complete = read_control(process, timeout=20)
            if complete.get('complete') is not True:
                raise ValueError('endpoint did not report completion/failure')
            record['endpoint_controls'][role]['complete'] = complete
        time.sleep(.15)  # retain final packet observations while both private namespaces still exist
        for capture in captures:
            capture.finish()
        for role in ('client', 'server'):
            process = children[role][0]
            process.stdin.write('RELEASE\n')
            process.stdin.flush()
            process.wait(timeout=3)
            record['endpoint_controls'][role]['exit_code'] = process.returncode
    except Exception:
        record['exception'] = traceback.format_exc()
    finally:
        for process, log in children.values():
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
            log.close()
        rows = []
        for capture in captures:
            try:
                capture.finish()
            except Exception:
                record.setdefault('capture_errors', []).append(traceback.format_exc())
            rows.extend(capture.rows)
            write_pcap(args.output / ('kernel_port%d.pcap' % capture.port), capture.rows)
        with (args.output / 'kernel_captures.json').open('x') as stream:
            json.dump(rows, stream, indent=1)
            stream.write('\n')
        for role in ('client', 'server'):
            path = args.output / ('kernel_' + role + '.json')
            record[role] = support.read_json(path) if path.is_file() else dict(passed=False, missing_report=True)
        try:
            record['capture_validation'] = capture_evidence(rows, samples, args.arm, requirements)
            record['case_validation'] = validate_case(args.case, record['client'], record['server'], record['capture_validation'])
        except Exception:
            record['capture_validation_exception'] = traceback.format_exc()
        if gate is not None:
            record['loop_type_violations'] = h.loop_type_violations(gate.reflectors)
            record['loop_reflectors'] = {str(reflector.port): reflector.summary() for reflector in gate.reflectors}
        record['unchanged_inputs'] = {name: support.sha(ROOT / name) == digest
                                     for name, digest in identity['original_helper_sha256'].items()}
        record['unchanged_frozen_imports'] = {name: support.sha(ROOT / name) == digest
                                            for name, digest in FROZEN_IMPORTS.items()}
        bound_files = {'source_sha256': 'response_only.p4', 'inputs_sha256': 'response_only.inputs.json',
                       'supported_profile_sha256': 'supported_profile.json',
                       'compile_manifest_sha256': 'compile_local/manifest.json',
                       'bfrt_sha256': 'compile_local/out/bfrt.json',
                       'preprocessed_sha256': 'compile_local/out/response_only.p4pp'}
        record['unchanged_build_inputs'] = {name: support.sha(args.build / path) == identity[name]
                                           for name, path in bound_files.items()}
        record['passed'] = (not any(key in record for key in ('exception', 'capture_errors', 'capture_validation_exception'))
                            and record['client'].get('passed') is True and record['server'].get('passed') is True
                            and not record.get('loop_type_violations')
                            and all(record['unchanged_inputs'].values()) and all(record['unchanged_frozen_imports'].values())
                            and all(record['unchanged_build_inputs'].values())
                            and all(value.get('exit_code') == 0 for value in record['endpoint_controls'].values())
                            and len(record['endpoint_controls']) == 2)
        record['evidence_sha256'] = {path.name: support.sha(path) for path in args.output.glob('kernel_*') if path.is_file()}
        with (args.output / 'kernel_read_results.json').open('x') as stream:
            json.dump(record, stream, indent=2)
            stream.write('\n')
    print(json.dumps(dict(passed=record['passed'], report=str(args.output / 'kernel_read_results.json'))))
    return 0 if record['passed'] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', choices=sorted(ENDPOINTS), help=argparse.SUPPRESS)
    parser.add_argument('--endpoint-spec', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--parent-netns', default=os.environ.get('LIN_PARENT_NETNS'))
    parser.add_argument('--arm', choices=sorted(functional.ARMS), default='size')
    parser.add_argument('--delay-ms', type=int, choices=(5, 10, 15, 20), default=5)
    parser.add_argument('--padding-octet', type=int, choices=(0, 1), default=0)
    parser.add_argument('--case', choices=CASES, default='nominal')
    parser.add_argument('--preflight-only', action='store_true')
    parser.add_argument('--inspect-source', type=Path)
    args = parser.parse_args(argv)
    if any(support.sha(ROOT / name) != digest for name, digest in FROZEN_IMPORTS.items()):
        raise ValueError('frozen functional guard/driver import identity changed')
    if args.endpoint:
        if not args.endpoint_spec:
            parser.error('private endpoint requires --endpoint-spec')
        return endpoint_run(args.endpoint, support.read_json(args.endpoint_spec))
    if args.inspect_source:
        print(json.dumps(dict(source_sha256=support.sha(args.inspect_source),
                              requirements=source_tcp_requirements(args.inspect_source.read_text())), indent=2))
        return 0
    if args.build is None or args.output is None:
        parser.error('--build and --output are required')
    args.build, args.output = args.build.resolve(), args.output.resolve()
    identity = support.verify_build(args.build)
    if identity['master_tcp_port'] != 54321:
        raise ValueError('this bounded genuine kernel fixture requires compiled master port54321')
    import port_map
    if port_map.load(args.build / 'response_only.inputs.json').relay_port != 64:
        raise ValueError('this bounded genuine kernel fixture requires compiled relay device port64')
    requirements = source_tcp_requirements((args.build / 'response_only.p4').read_text())
    samples, _std, oracle = functional.load_fixtures(args.padding_octet)
    preflight = dict(driver_sha256=support.sha(__file__), frozen_imports=FROZEN_IMPORTS,
                     build=identity, case=args.case, source_tcp_requirements=requirements, oracle=oracle, executed_model=False)
    args.output.mkdir(parents=True, exist_ok=True)
    if args.preflight_only:
        with (args.output / 'kernel_preflight.json').open('x') as stream:
            json.dump(preflight, stream, indent=2)
            stream.write('\n')
        return 0
    ports = [int(value) for value in os.environ.get('DEV_PORTS', '').split()]
    if len(set(ports)) != len(ports) or any(not 0 <= port < 256 for port in ports) or not set(identity['required_model_ports']) <= set(ports):
        raise ValueError('invalid declared model ports')
    if any(os.environ.get(name) for name in ('MODEL_EXTRA', 'MODEL_NO_PORTMAP', 'MODEL_INT_PORT_LOOP')):
        raise ValueError('unreviewed model diagnostic routing knobs are not permitted')
    runtime = support.verify_runtime(args.build, args.output, args.parent_netns, ports)
    preflight['runtime'] = runtime
    with (args.output / 'kernel_preflight.json').open('x') as stream:
        json.dump(preflight, stream, indent=2)
        stream.write('\n')
    return run(args, identity, runtime, samples, requirements)


if __name__ == '__main__':
    raise SystemExit(main())
