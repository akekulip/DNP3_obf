#!/usr/bin/env python3
"""Bounded Linux40 parser proposal and independent retained-packet checks.

No source is patched, SDK imported, subprocess started or packet transmitted.
--output writes review artifacts to a new directory. Python 3.8, stdlib only.
"""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import struct


ROOT = Path(__file__).resolve().parents[1]
SOURCE_PINS = {
    'p4/response_only_split_n_functional.p4': 'a8f55f21422b27dbdabf6aeb7c58a296bd7578309cab40c11112e88502d1e00e',
    'p4/response_only_split_e_functional.p4': 'd2f8c76854e1d07177c1fc2e63fc336c66c596761df56597ee431ade6064db18',
}
SOURCE_INPUTS = {
    'p4/response_only_split_n_functional.p4': 'results/builds/lin_n_functional_13/source/response_only_split_n_functional.p4',
    'p4/response_only_split_e_functional.p4': 'results/builds/lin_e_functional_16/source/response_only_split_e_functional.p4',
}
CLIENT = 'evidence/linux_handshake_probe_01/client_capture.json'
SERVER = 'evidence/linux_handshake_probe_01/server_capture.json'
LEGACY = ('evidence/ack_compact_gate_02/results/models/ack_compact/'
          'model_repeat_ack_compact_01/repeat_results.json')
INPUT_PINS = {
    CLIENT: '142e8a3ebf5005eb87287074a15167eccdd7142aa7c6048de362936aec20c65f',
    SERVER: 'a0ffbeb8a2f1218f148504e7686542d453943e595374aba02bf08ac4c6798a7d',
    LEGACY: '97819c613967011dc91e4c291fbb92a103c8710c61d977f5752792f69e2dc2c3',
    'lin/model_kernel_read.py': 'd59acbbf541305e87699ada0067ba72fba09370221cd4c6ec09ef1c56477688c',
    'lin/functional_model_support.py': '8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72',
    'scripts/model/read_policy_expect.py': '882d0ee32bec5946b50834150356d42edf11676e5751b44fc322e7075ff05b27',
}

N_BEFORE = ' state read_tcp{pkt.extract(hdr.tcp);tc.subtract(hdr.tcp);transition select(hdr.tcp.offset,hdr.tcp.reserved,hdr.tcp.urgent,hdr.tcp.flags){(4w10,4w0,16w0,8w2):ts_syn;default:accept;}}'
N_AFTER = N_BEFORE.replace(';default:accept;', ';(4w10,4w0,16w0,8w18):linux_synack_mss;default:accept;') + '''
 state linux_synack_mss{pkt.extract(hdr.mss);tc.subtract(hdr.mss);transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.value){(8w2,8w4,16w1460):linux_synack_word;default:accept;}}
 state linux_synack_word{pkt.extract(hdr.hs0);tc.subtract(hdr.hs0);transition select(hdr.hs0.v){32w0x0402080a:linux_synack_values;default:accept;}}
 state linux_synack_values{pkt.extract(hdr.hs1);tc.subtract(hdr.hs1);pkt.extract(hdr.hs2);tc.subtract(hdr.hs2);transition linux_synack_ws;}
 state linux_synack_ws{pkt.extract(hdr.oa);tc.subtract(hdr.oa);transition select(hdr.oa.v){32w0x01030300:linux_synack_finish;default:accept;}}
 state linux_synack_finish{m.packet_kind=8w2;m.tcp_sum=tc.get();transition finish_handshake;}'''

E_BEFORE = '''        transition select(hdr.tcp.offset) {
            4w8: dl_len; 4w10: syn_ts; 4w11: synack_ts; default: tcp_odd; }
    }'''
E_AFTER = E_BEFORE.replace('4w10: syn_ts;', '4w10: syn40_dispatch;') + '''
    state syn40_dispatch { transition select(hdr.tcp.flags) { 8w18: linux_synack_length; default: syn_ts; } }
    state linux_synack_length { transition select(hdr.ip.len) { 16w60: linux_synack_fields; default: tcp_odd; } }
    state linux_synack_fields { transition select(hdr.tcp.reserved,hdr.tcp.urgent) { (4w0,16w0): linux_synack_ts; default: tcp_odd; } }
    state linux_synack_ts { pkt.extract(hdr.mss); pkt.extract(hdr.tso); pkt.extract(hdr.oa); m.has_mss=1w1; transition linux_synack_mss; }
    state linux_synack_mss { transition select(hdr.mss.kind,hdr.mss.len,hdr.mss.mss) { (8w2,8w4,16w1460): linux_synack_word; default: tcp_odd; } }
    state linux_synack_word { transition select(hdr.tso.a) { 32w0x0402080a: linux_synack_ws; default: tcp_odd; } }
    state linux_synack_ws { transition select(hdr.oa.v) { 32w0x01030300: accept; default: tcp_odd; } }'''


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def block(source, kind, name):
    code = re.sub(r'/\*.*?\*/|//[^\n]*', lambda match: ' ' * len(match[0]), source, flags=re.S)
    matches = list(re.finditer(r'\b' + kind + r'\s+' + name + r'\b', code))
    if len(matches) != 1:
        raise ValueError('missing/ambiguous source block ' + name)
    start = code.index('{', matches[0].end())
    depth, end = 1, start + 1
    while depth and end < len(code):
        depth += {'{': 1, '}': -1}.get(code[end], 0)
        end += 1
    if depth:
        raise ValueError('unclosed source block ' + name)
    return source[start:end]


def sections():
    result = []
    for role, parser, before, after, legacy in (
            ('n', 'n_IgParser', N_BEFORE, N_AFTER,
             ('ip', 'read_ip_flags', 'ts_syn', 'ts_syn_mss', 'ts_syn_profile', 'ts_syn_value',
              'ts_syn_echo', 'ts_syn_ws', 'ts_synack_ip_flags', 'ts_synack_tcp', 'ts_synack',
              'ts_synack_mss', 'ts_synack_profile', 'ts_synack_sack', 'ts_synack_ts',
              'ts_synack_values', 'finish_handshake')),
            ('e', 'r_EgParser', E_BEFORE, E_AFTER,
             ('ip', 'ip_frag', 'syn_ts', 'syn_profile', 'syn_word', 'syn_echo', 'syn_ws',
              'synack_ts', 'synack_profile', 'synack_word0', 'synack_word1', 'synack_word2'))):
        path = 'p4/response_only_split_%s_functional.p4' % role
        if sha(ROOT / SOURCE_INPUTS[path]) != SOURCE_PINS[path]:
            raise ValueError('source pin differs: ' + path)
        names = re.findall(r'\bstate\s+(\w+)', after)[1:] if role == 'n' else re.findall(r'\bstate\s+(\w+)', after)
        result.append(dict(role=role, source=path, input_source=SOURCE_INPUTS[path],
                           source_sha256=SOURCE_PINS[path], parser=parser,
                           before=before, after=after, legacy_states=list(legacy), new_states=names))
    return result


def proposed(source, section):
    parser = block(source, 'parser', section['parser'])
    if parser.count(section['before']) != 1 or source.count(section['before']) != 1:
        raise ValueError('source section differs or is ambiguous')
    return source.replace(section['before'], section['after'])


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet_profile(frame):
    """Independent packet-shape oracle; does not decide P4 state/port admission."""
    if (len(frame) < 54 or frame[12:15] != b'\x08\0\x45' or frame[23] != 6
            or frame[22] == 0 or int.from_bytes(frame[20:22], 'big') not in (0, 0x4000)):
        raise ValueError('unsupported IPv4 handshake fields')
    end = 14 + int.from_bytes(frame[16:18], 'big')
    if len(frame) < end or end < 54 or checksum(frame[14:34]):
        raise ValueError('incomplete IPv4/checksum')
    tcp = frame[34:end]
    size = (tcp[12] >> 4) * 4
    if (size != len(tcp) or tcp[12] & 15 or tcp[18:20] != b'\0\0'
            or checksum(frame[26:34] + struct.pack('!BBH', 0, 6, len(tcp)) + tcp)):
        raise ValueError('unsupported TCP length/fields/checksum')
    options, flags = tcp[20:], tcp[13]
    if (flags == 2 and size == 40 and options[:8] == bytes.fromhex('020405b40402080a')
            and options[12:] == bytes.fromhex('0000000001030307')):
        profile, scale, ts = 'master40', 7, options[8:16]
    elif (flags == 18 and size == 40 and options[:8] == bytes.fromhex('020405b40402080a')
          and options[16:] == bytes.fromhex('01030300')):
        profile, scale, ts = 'linux40', 0, options[8:16]
    elif (flags == 18 and size == 44
          and options[:16] == bytes.fromhex('020405b401030300010104020101080a')):
        profile, scale, ts = 'relay44', 0, options[16:24]
    else:
        raise ValueError('unsupported exact handshake profile')
    value, echo = struct.unpack('!II', ts)
    sport, dport, seq, ack = struct.unpack_from('!HHII', tcp)
    return dict(profile=profile, tcp_octets=size, scale=scale, options_hex=options.hex(),
                timestamp=value, echo=echo, sport=sport, dport=dport, seq=seq, ack=ack,
                ip_checksum_valid=True, tcp_checksum_valid=True)


def retained_vectors():
    for name, expected in INPUT_PINS.items():
        if sha(ROOT / name) != expected:
            raise ValueError('input pin differs: ' + name)
    captures = [json.loads((ROOT / name).read_text()) for name in (CLIENT, SERVER)]
    chosen = []
    for flags, name in ((2, 'master40'), (18, 'linux40')):
        matches = [[row for row in rows if bytes.fromhex(row['frame_hex'])[47] == flags] for rows in captures]
        if any(len(rows) != 1 for rows in matches) or matches[0][0]['frame_hex'] != matches[1][0]['frame_hex']:
            raise ValueError('actual handshake copies differ across the private veth')
        row = matches[0][0]
        chosen.append(dict(name=name, frame_hex=row['frame_hex'],
                           origin=dict(kind='actual private-veth capture', source=CLIENT,
                                       source_sha256=INPUT_PINS[CLIENT], kernel_realtime_ns=row['kernel_realtime_ns'])))
    report = json.loads((ROOT / LEGACY).read_text())
    case = next(row for row in report['cases'] if row['name'] == 'SYNACK')
    observed = case['received']['9']
    if not case['ok'] or len(observed) != 1 or observed[0] != case['want']:
        raise ValueError('retained SEL44 observation is not byte-exact')
    chosen.append(dict(name='relay44', frame_hex=observed[0],
                       origin=dict(kind='historical SDK observed SEL751-profile fixture', source=LEGACY,
                                   source_sha256=INPUT_PINS[LEGACY], case='SYNACK', dev_port=9)))
    for row in chosen:
        row['decoded'] = packet_profile(bytes.fromhex(row['frame_hex']))
    client, server = chosen[:2]
    if (server['decoded']['ack'] != (client['decoded']['seq'] + 1) & 0xffffffff
            or server['decoded']['echo'] != client['decoded']['timestamp']):
        raise ValueError('actual SYNACK does not acknowledge/echo genuine SYN')
    return chosen


def requirements():
    return dict(
        source_software_only=True, model_execution=False, compiler_execution=False,
        hardware=False, endpoint_execution=False,
        not_proven=['genuine state/epoch admission through P4', 'target compilation/PHV/resource fit',
                    'unchanged wire handshake through integrated N/x/T/E', 'kernel TCP progress through P4'],
        root_kernel_changes=[
            'Qualify exact added N/E parser blocks in source_tcp_requirements; retain old SEL44/client checks.',
            'Return [40,44] only after both explicit Linux40 paths are source-bound; header-size presence is insufficient.',
            'Update FROZEN_IMPORTS support pin3b5a to reviewed8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72.',
            'Preserve historical linux_handshake_probe_01 source/helper bindings; do not relabel its run.',
        ])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    rows, vectors = sections(), retained_vectors()
    patches, proposed_hashes = {}, {}
    for row in rows:
        original = (ROOT / row['input_source']).read_text()
        changed = proposed(original, row)
        patches[row['role'] + '_parser.patch'] = ''.join(difflib.unified_diff(
            original.splitlines(True), changed.splitlines(True),
            fromfile=row['source'], tofile=row['source'] + '.linux40-proposed'))
        proposed_hashes[row['source']] = hashlib.sha256(changed.encode()).hexdigest()
    report = dict(requirements(), source_sha256=SOURCE_PINS, input_sha256=INPUT_PINS,
                  proposal_sha256=proposed_hashes, vectors=vectors,
                  script_sha256=sha(__file__))
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
        for name, value in dict(patches, **{'sections.json': json.dumps(rows, indent=2) + '\n',
                                           'report.json': json.dumps(report, indent=2) + '\n'}).items():
            with (args.output / name).open('x', encoding='utf-8', newline='\n') as stream:
                stream.write(value)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
