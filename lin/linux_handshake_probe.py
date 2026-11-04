#!/usr/bin/env python3
"""Genuine kernel handshake in two private namespaces; no P4, SDK or proxy."""
import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    'lin/model_kernel_read.py': '2991fe040bdd42ebe94f641d5e24071eb5a404d49ef0f0ccd08a394a67cb1963',
    'lin/model_functional_read.py': '17501d075678602ab80e5ea9bac3a8602a35317807f570ccbdd56d9341962e0d',
    'lin/functional_model_support.py': '3b5a0addac1302c154d7b390d3be727341d6bd8323205284e25ce8d9a2d3cc90',
}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    with Path(path).open('x') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def snapshot():
    return dict(platform=sys.platform, netns=os.readlink('/proc/self/ns/net'),
                userns=os.readlink('/proc/self/ns/user'), uid_map=Path('/proc/self/uid_map').read_text().strip(),
                euid=os.geteuid(), interfaces=sorted(n for _, n in socket.if_nameindex()))


def guard(current, original, outer=None, names=('lo',)):
    for key, prefix in (('netns', 'net'), ('userns', 'user')):
        if re.fullmatch(prefix + r':\[\d+\]', original[key]) is None:
            raise ValueError('original namespace IDs are required')
    if (current['platform'] != 'linux' or set(current['interfaces']) != set(names)
            or current['netns'] == original['netns'] or current['userns'] == original['userns']
            or current['euid'] != 0 or re.fullmatch(r'0\s+\d+\s+1', current['uid_map']) is None
            or (outer is not None and (current['netns'] == outer['netns'] or current['userns'] != outer['userns']))):
        raise ValueError('requires distinct private user/net namespaces and declared interfaces only')
    return current


def option_fields(encoded):
    raw, fields, i = bytes.fromhex(encoded), {}, 0
    while i < len(raw):
        kind = raw[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 2 > len(raw) or raw[i + 1] < 2 or i + raw[i + 1] > len(raw):
            raise ValueError('malformed captured TCP option')
        data = raw[i + 2:i + raw[i + 1]]
        if kind == 2 and len(data) == 2:
            fields['mss'] = int.from_bytes(data, 'big')
        if kind == 3 and len(data) == 1:
            fields['window_scale'] = data[0]
        if kind == 4 and not data:
            fields['sack_permitted'] = True
        if kind == 8 and len(data) == 8:
            fields['timestamp_value'], fields['timestamp_echo'] = int.from_bytes(data[:4], 'big'), int.from_bytes(data[4:], 'big')
        i += raw[i + 1]
    return fields


def profile_details(tcp, role):
    fields = option_fields(tcp['options_hex'])
    timestamp = ''.join('%08x' % fields[name] for name in ('timestamp_value', 'timestamp_echo') if name in fields)
    expected = ('020405b40402080a' + timestamp + ('01030307' if role == 'client' else '01030300'))
    checks = dict(flags=tcp['flags'] == (2 if role == 'client' else 18), ip_header=tcp['ip_header_octets'] == 20,
                  tcp_header=tcp['tcp_header_octets'] == 40, mss=fields.get('mss') == 1460,
                  window_scale=fields.get('window_scale') == (7 if role == 'client' else 0),
                  exact_options=len(timestamp) == 16 and tcp['options_hex'] == expected)
    if role == 'client':
        checks['zero_timestamp_echo'] = fields.get('timestamp_echo') == 0
    return dict(observed=dict(**tcp, **fields), expected_profile=('existing_client40' if role == 'client' else 'proposed_linux_server40'),
                checks=checks, matches=all(checks.values()))


def flow_proof(rows, kernel):
    packets = []
    for index, row in enumerate(rows):
        tcp = kernel.tcp_packet(bytes.fromhex(row['frame_hex']))
        if tcp is not None:
            assert (tcp['src'], tcp['sport'], tcp['dst'], tcp['dport']) in (
                ('192.168.10.1', 54321, '192.168.10.7', 20000), ('192.168.10.7', 20000, '192.168.10.1', 54321)), 'unexpected TCP flow'
            assert not tcp['flags'] & 4, 'unexpected TCP reset'
            packets.append(dict(index=index, tcp=tcp))
    def find(predicate):
        found = next((p for p in packets if predicate(p['tcp'])), None)
        assert found is not None, 'required genuine handshake/data/close packet missing'
        return found
    syn = find(lambda p: p['sport'] == 54321 and p['flags'] & 0x12 == 2)
    sa = find(lambda p: p['sport'] == 20000 and p['flags'] & 0x12 == 0x12 and p['ack'] == (syn['tcp']['seq'] + 1) & 0xffffffff)
    third = find(lambda p: p['sport'] == 54321 and p['flags'] & 0x12 == 16 and not p['payload_hex']
                 and p['seq'] == (syn['tcp']['seq'] + 1) & 0xffffffff and p['ack'] == (sa['tcp']['seq'] + 1) & 0xffffffff)
    request = find(lambda p: p['sport'] == 54321 and p['payload_hex'] == '50' and p['seq'] == (syn['tcp']['seq'] + 1) & 0xffffffff)
    response = find(lambda p: p['sport'] == 20000 and p['payload_hex'] == '51' and p['seq'] == (sa['tcp']['seq'] + 1) & 0xffffffff
                    and p['ack'] == (syn['tcp']['seq'] + 2) & 0xffffffff)
    cf = find(lambda p: p['sport'] == 54321 and p['flags'] & 1 and p['seq'] == (syn['tcp']['seq'] + 2) & 0xffffffff)
    sf = find(lambda p: p['sport'] == 20000 and p['flags'] & 1 and p['seq'] == (sa['tcp']['seq'] + 2) & 0xffffffff
              and p['ack'] == (cf['tcp']['seq'] + 1) & 0xffffffff)
    last = find(lambda p: p['sport'] == 54321 and p['flags'] & 16 and p['ack'] == (sf['tcp']['seq'] + 1) & 0xffffffff
                and p['seq'] == (cf['tcp']['seq'] + 1) & 0xffffffff)
    assert [p['index'] for p in (syn, sa, third, request, response, cf, sf, last)] == sorted(
        p['index'] for p in (syn, sa, third, request, response, cf, sf, last)), 'packet ordering failed'
    return dict(syn=syn, synack=sa, third_ack=third, request=request, response=response,
                client_fin=cf, server_fin=sf, final_ack=last, tcp_packet_count=len(packets))


def setup(role, kernel, commands):
    point = kernel.ENDPOINTS[role]
    interface = 'veth18' if role == 'client' else 'veth128'
    for argv in (['ip', 'link', 'set', 'lo', 'up'], ['ip', 'link', 'set', interface, 'address', point['mac'], 'mtu', '1500'],
                 ['ip', '-4', 'address', 'add', point['ip'] + '/24', 'dev', interface]):
        kernel.command(argv, commands)
    kernel.disable_offload(interface, commands)
    kernel.command(['ip', 'link', 'set', interface, 'up'], commands)
    kernel.command(['ip', 'neigh', 'replace', point['remote'], 'lladdr', point['remote_mac'], 'nud', 'permanent', 'dev', interface], commands)
    values = {}
    for name in ('net.ipv4.tcp_timestamps', 'net.ipv4.tcp_sack', 'net.ipv4.tcp_window_scaling',
                 'net.ipv4.tcp_rmem', 'net.core.rmem_default', 'net.ipv4.tcp_ecn'):
        try:
            values[name] = Path('/proc/sys/' + name.replace('.', '/')).read_text().strip()
        except OSError as error:
            values[name] = dict(unavailable=str(error))
    if any(values['net.ipv4.' + key] != '1' for key in ('tcp_timestamps', 'tcp_sack', 'tcp_window_scaling')):
        raise ValueError('timestamps/SACK/window scaling must already be enabled in private namespace')
    links = json.loads(kernel.command(['ip', '-j', 'link', 'show', interface], commands))
    if len(links) != 1 or links[0]['ifname'] != interface or links[0]['mtu'] != 1500:
        raise ValueError('declared private interface MTU1500 was not read back')
    commands.append(dict(link=links, sysctls=values,
                         neighbors=json.loads(kernel.command(['ip', '-j', 'neigh', 'show', 'dev', interface], commands))))
    return values


def exchange(connection, role, deadline, kernel):
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    record = dict(rcvbuf=connection.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), initial_tcp_info=kernel.tcp_info(connection))
    if role == 'client':
        connection.settimeout(kernel.remaining(deadline)); connection.sendall(b'P')
        assert kernel.recv_exact(connection, 1, deadline) == b'Q'
        connection.shutdown(socket.SHUT_WR)
    else:
        assert kernel.recv_exact(connection, 1, deadline) == b'P'
        connection.settimeout(kernel.remaining(deadline)); connection.sendall(b'Q')
    connection.settimeout(kernel.remaining(deadline)); assert connection.recv(1) == b'', 'expected genuine FIN/EOF'
    if role == 'server':
        connection.shutdown(socket.SHUT_WR)
    while kernel.tcp_info(connection)['state'] not in (6, 7):
        time.sleep(min(.001, kernel.remaining(deadline)))
    kernel.remaining(deadline)
    record['final_tcp_info'] = kernel.tcp_info(connection)
    return record


def finish_capture(cap, deadline, kernel):
    while True:
        try:
            proof = flow_proof(list(cap.rows), kernel)
            break
        except AssertionError:
            time.sleep(min(.001, kernel.remaining(deadline)))
    cap.finish()
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path); parser.add_argument('--source', type=Path)
    parser.add_argument('--parent-netns'); parser.add_argument('--parent-userns'); parser.add_argument('--child', type=Path)
    args = parser.parse_args()
    for relative, expected in PINS.items():
        if sha(ROOT / relative) != expected:
            raise ValueError('frozen helper identity mismatch: ' + relative)
    import model_kernel_read as kernel
    if args.child:
        spec = json.loads(args.child.read_text()); out = Path(spec['output']); role = 'client'
        if spec['probe_sha256'] != sha(__file__):
            raise ValueError('probe identity mismatch')
    else:
        if None in (args.output, args.source, args.parent_netns, args.parent_userns):
            parser.error('require --output --source --parent-netns --parent-userns')
        spec = dict(original=dict(netns=args.parent_netns, userns=args.parent_userns), outer=snapshot(),
                    probe_sha256=sha(__file__), output=str(args.output.resolve()), frozen_helpers=PINS)
        guard(spec['outer'], spec['original']); args.output.mkdir(parents=True, exist_ok=False)
        out, role = args.output, 'server'; save(out / 'spec.json', spec)
    report = dict(hardware=False, p4_executed=False, passed=False, role=role, commands=[], protocol_budget_ms=3000,
                  probe_sha256=sha(__file__), frozen_helpers=PINS, python=sys.version, argv=sys.argv)
    cap, process = None, None
    try:
        report['namespace_before'] = guard(snapshot(), spec['original'], spec['outer'] if role == 'client' else None)
        if role == 'server':
            report['source'] = dict(path=str(args.source.resolve()), sha256=sha(args.source), requirements=kernel.source_tcp_requirements(args.source.read_text()))
            with (out / 'client.stderr').open('x') as stderr:
                argv = ['unshare', '--net', sys.executable, '-B', str(Path(__file__).resolve()), '--child', str(out.resolve() / 'spec.json')]
                report['child_argv'] = argv; process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, universal_newlines=True)
            ready = kernel.read_control(process); assert ready['pid'] == process.pid
            report['client_initial_namespace'] = guard(ready['namespace'], spec['original'], spec['outer'])
            kernel.command(['ip', 'link', 'add', 'veth128', 'type', 'veth', 'peer', 'name', 'veth18'], report['commands'])
            kernel.command(['ip', 'link', 'set', 'veth18', 'netns', str(process.pid)], report['commands'])
            process.stdin.write('CONFIGURE\n'); process.stdin.flush()
        else:
            print(json.dumps(dict(pid=os.getpid(), namespace=report['namespace_before'])), flush=True)
            assert sys.stdin.readline().strip() == 'CONFIGURE'
        guard(snapshot(), spec['original'], spec['outer'] if role == 'client' else None, ('lo', 'veth18' if role == 'client' else 'veth128'))
        report['sysctls'] = setup(role, kernel, report['commands'])
        cap = kernel.Capture(9 if role == 'client' else 64); cap.start()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as base:
            base.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            base.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            report['initial_socket_rcvbuf'] = base.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            if role == 'server':
                base.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768); base.bind(('192.168.10.7', 20000)); base.listen(1)
                report['requested_rcvbuf'] = 32768
                report['listen_socket_rcvbuf'] = base.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                configured = kernel.read_control(process); assert configured.get('configured') is True
                deadline = time.monotonic_ns() + kernel.BUDGET_NS
                process.stdin.write('CONNECT\n'); process.stdin.flush(); base.settimeout(kernel.remaining(deadline))
                connection, _ = base.accept()
            else:
                base.bind(('192.168.10.1', 54321)); print(json.dumps(dict(configured=True)), flush=True)
                assert sys.stdin.readline().strip() == 'CONNECT'
                deadline = time.monotonic_ns() + kernel.BUDGET_NS
                base.settimeout(kernel.remaining(deadline)); base.connect(('192.168.10.7', 20000)); connection = base
            try:
                report['socket'] = exchange(connection, role, deadline, kernel)
            finally:
                if connection is not base:
                    connection.close()
        report['flow'] = finish_capture(cap, deadline, kernel); report['passed'] = True
        if role == 'server':
            assert kernel.read_control(process).get('passed') is True
            client = json.loads((out / 'client.json').read_text()); assert client['passed']
            other = json.loads((out / 'client_capture.json').read_text())
            for leg, peer in ((cap.rows, other), (other, cap.rows)):
                for packet in leg:
                    if packet['packet_type'] == 4 and kernel.tcp_packet(bytes.fromhex(packet['frame_hex'])):
                        assert any(p['packet_type'] != 4 and p['frame_hex'] == packet['frame_hex'] for p in peer), 'cross-veth byte mismatch'
            report['cross_veth_bytes_verified'] = True
            report['profiles'] = {name: profile_details(report['flow'][key]['tcp'], name) for name, key in (('client', 'syn'), ('server', 'synack'))}
            declared = report['source']['requirements']['synack_tcp_header_octets']
            report['candidate_declared_server_header_match'] = report['profiles']['server']['observed']['tcp_header_octets'] in declared
            report['source']['unchanged'] = sha(args.source) == report['source']['sha256']
            assert report['source']['unchanged'], 'source changed during characterization'
            report['scope'] = 'Private Linux handshake only; candidate compatibility is separate; no P4/model execution or timing qualification'
    except Exception:
        report['passed'] = False; report['exception'] = traceback.format_exc()
    finally:
        if cap:
            try:
                if cap.is_alive():
                    cap.finish()
            except Exception:
                report['passed'] = False; report['capture_exception'] = traceback.format_exc()
            if cap.error:
                report['passed'] = False; report['capture_error'] = cap.error
            save(out / (role + '_capture.json'), cap.rows); kernel.write_pcap(out / (role + '.pcap'), cap.rows)
        save(out / (role + '.json'), report)
        if role == 'client':
            print(json.dumps(dict(passed=report['passed'])), flush=True); sys.stdin.readline()
        elif process:
            try:
                process.stdin.write('RELEASE\n'); process.stdin.flush(); process.wait(timeout=3)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                process.kill(); process.wait(timeout=3)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
