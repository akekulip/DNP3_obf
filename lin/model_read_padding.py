"""Fixture-bound x-only SDK diagnostic; capture dev180 before any T ingress.

Offline preflight imports no BFRT and produces no model result. Only --sdk-run,
inside launch_model.sh's private namespace, obtains observed bytes from Model.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'p4/response_only_split_x_padding_focus.p4'
DIAGNOSTIC = ROOT / 'p4/probes/read_padding_diagnostic.p4'
SOURCE_SHA256 = '05aca90ca890b2a2b2f546c89010230cd86eec84c0fbd1933b8e7ed36175dd41'
FUNCTIONAL_SOURCE = ROOT / 'p4/response_only_split_x_functional.p4'
FUNCTIONAL_DIAGNOSTIC = ROOT / 'p4/probes/read_padding_functional.p4'
FUNCTIONAL_SOURCE_SHA256 = '234ad71599ebe44e428c960ce68986c832a0d544e8e76ab7ef207cd16dc7ceb7'
FIXTURE_SHA256 = {
    0: 'aa98ed4c8bdea04128b7ea53a03ca2ab3f8f6d0c9c2859bcff1faab161feed71',
    1: '05670be4433cfc833e3ceef2127f3fd44c83ead3123a6e45143d2f0f51072054',
}
RECEIVER_FIXTURE_SHA256 = '8239983d8573dd8ba8fcecab4a0d2b2b3369040b72e8f0f79d2515388a15a984'
RECEIVER_FIXTURES = {
    'lin/fixtures/receiver_02_native.json': RECEIVER_FIXTURE_SHA256,
    'lin/fixtures/receiver_source0_01_native.json': 'ae59acb093d96a10cf7d34d9e8e9eb5f6710885d7d16e1b5344e64a1c456c680',
}
X_MARKER = b'/* ==== pipe-1 egress: current two-READ prefix construction and checksums ==== */'
sys.path.insert(0, str(ROOT / 'scripts/model'))
import dnp3_std as std

PREAMBLE = b'''/* Isolated x diagnostic. Production x text is pinned by lin/model_read_padding.py.
 * This stub creates no N/T/E admission, ownership, timing or TCP translation. */
#include <core.p4>
#include <tna.p4>
header t_tev_t { bit<32> epoch; bit<32> wgen; bit<32> t0q; bit<8> kind; bit<8> stage; bit<16> reserved; }
header t_ethernet_t { bit<48> dst; bit<48> src; bit<16> type; }
struct diag_headers_t { t_tev_t tev; }
struct diag_meta_t { bit<1> unused; }
parser diag_IgParser(packet_in pkt, out diag_headers_t hdr, out diag_meta_t m,
                     out ingress_intrinsic_metadata_t ig) {
    state start { pkt.extract(ig); pkt.advance(PORT_METADATA_SIZE); m.unused=0; transition tev; }
    state tev { pkt.extract(hdr.tev); transition accept; }
}
control diag_Ingress(inout diag_headers_t hdr, inout diag_meta_t m,
                     in ingress_intrinsic_metadata_t ig,
                     in ingress_intrinsic_metadata_from_parser_t prs,
                     inout ingress_intrinsic_metadata_for_deparser_t md,
                     inout ingress_intrinsic_metadata_for_tm_t tm) {
    apply { if (ig.ingress_port == 9w9) { tm.ucast_egress_port=9w180; }
            else { md.drop_ctl=1; } }
}
control diag_IgDeparser(packet_out pkt, inout diag_headers_t hdr,
                        in diag_meta_t m, in ingress_intrinsic_metadata_for_deparser_t md) {
    apply { pkt.emit(hdr.tev); }
}
parser diag_EmptyEgParser(packet_in pkt, out diag_headers_t hdr, out diag_meta_t m,
                          out egress_intrinsic_metadata_t eg) {
    state start { pkt.extract(eg); m.unused=0; transition accept; }
}
control diag_EmptyEgress(inout diag_headers_t hdr, inout diag_meta_t m,
                        in egress_intrinsic_metadata_t eg,
                        in egress_intrinsic_metadata_from_parser_t prs,
                        inout egress_intrinsic_metadata_for_deparser_t md,
                        inout egress_intrinsic_metadata_for_output_port_t port) { apply {} }
control diag_EmptyEgDeparser(packet_out pkt, inout diag_headers_t hdr,
                            in diag_meta_t m, in egress_intrinsic_metadata_for_deparser_t md) { apply {} }
'''
POSTAMBLE = b'''Pipeline(diag_IgParser(), diag_Ingress(), diag_IgDeparser(), diag_EmptyEgParser(), diag_EmptyEgress(), diag_EmptyEgDeparser()) p0;
Pipeline(diag_IgParser(), diag_Ingress(), diag_IgDeparser(), x_EgParser(), x_Egress(), x_EgDeparser()) p1;
Switch(p0, p1) main;
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def x_section(source, source_sha256=SOURCE_SHA256):
    if sha(source) != source_sha256:
        raise ValueError('production x source differs from the reviewed checkpoint')
    return source[source.index(X_MARKER):source.index(b'Pipeline(n_IgParser()')]


def diagnostic_source(functional=False):
    source = FUNCTIONAL_SOURCE if functional else SOURCE
    source_sha256 = FUNCTIONAL_SOURCE_SHA256 if functional else SOURCE_SHA256
    return PREAMBLE + x_section(source.read_bytes(), source_sha256) + POSTAMBLE


def load_vectors(octet):
    if octet not in FIXTURE_SHA256:
        raise ValueError('point octet must be 0 or 1')
    path = ROOT / ('lin/fixtures/split409_vectors_%02x.json' % octet)
    raw = path.read_bytes()
    if sha(raw) != FIXTURE_SHA256[octet]:
        raise ValueError('split fixture hash differs')
    vectors = json.loads(raw)
    archive = ROOT / 'evidence/archive/read_complete_01__vectors__segmented_vectors.json'
    if sha(archive.read_bytes()) != vectors['source_archive']['sha256']:
        raise ValueError('native archive hash differs')
    for sample in vectors['samples']:
        for key in ('native', 'expected'):
            if sha(bytes.fromhex(sample[key])) != sample[key + '_sha256']:
                raise ValueError('sample digest differs')
            if ''.join(sample[key + '_pieces']) != sample[key]:
                raise ValueError('piece concatenation differs')
    return vectors


def checksum(data):
    data += b'\0' if len(data) & 1 else b''
    value = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def ethernet_packet(payload, sequence, child=0):
    """Declare a standard virtual/input or expected packet, never an observation."""
    source, destination = socket.inet_aton('192.168.10.7'), socket.inet_aton('192.168.10.1')
    timestamps = struct.pack('!III', 0x0101080a, 0x10203040 + child, 0xa0b0c0d0)
    tcp = struct.pack('!HHIIBBHHH', 20000, 54321, sequence & 0xffffffff,
                      0x11223344, 0x80, 0x18 if child else 0x10, 4096, 0, 0) + timestamps
    pseudo = source + destination + struct.pack('!BBH', 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH', 0x45, 0x12, 52 + len(payload), 0x1234 + child,
                     0x4000, 37, 6, 0) + source + destination
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return bytes.fromhex('0000000000010000000000020800') + ip + tcp + payload


def inspect_ethernet(packet):
    if len(packet) < 66 or packet[12:14] != b'\x08\x00' or packet[14] != 0x45:
        raise ValueError('not the declared Ethernet/IPv4 profile')
    ip = packet[14:34]
    length = struct.unpack('!H', ip[2:4])[0]
    if len(packet) != length + 14 or ip[9] != 6 or checksum(ip):
        raise ValueError('IPv4 length/protocol/checksum')
    tcp = packet[34:]
    if tcp[12] != 0x80 or tcp[20:24] != bytes.fromhex('0101080a'):
        raise ValueError('TCP profile/options')
    if struct.unpack('!HH', tcp[:4]) != (20000, 54321):
        raise ValueError('TCP port pair')
    pseudo = ip[12:20] + struct.pack('!BBH', 0, 6, len(tcp))
    if checksum(pseudo + tcp):
        raise ValueError('TCP checksum')
    return dict(ip_length=length, tcp_sequence=struct.unpack('!I', tcp[4:8])[0], payload=tcp[32:])


def frame_sections(payload):
    result, position = [], 0
    while position < len(payload):
        if position + 10 > len(payload):
            raise ValueError('truncated link header')
        user_length = payload[position + 2] - 5
        if user_length < 1:
            raise ValueError('no transport octet')
        length = 10 + user_length + 2 * ((user_length + 15) // 16)
        result.append(std.deframe(payload[position:position + length]))
        position += length
    return result


def complete_response(pieces):
    frames = [item for piece in pieces for item in frame_sections(piece)]
    users = [user for _, user in frames]
    first = users[0][0] & 63
    for i, user in enumerate(users):
        expected = (0x40 if i == 0 else 0) | (0x80 if i == len(users) - 1 else 0)
        if user[0] & 0xc0 != expected or user[0] & 63 != (first + i) & 63:
            raise ValueError('transport FIR/FIN/sequence')
    _, points = std.check_read_response(bytes([users[0][0]]) + b''.join(u[1:] for u in users))
    return points


def compact_tail(native):
    _, user = std.deframe(native)
    if len(user) != 65 or user[37:42] != bytes.fromhex('0a02000016'):
        raise ValueError('tail shape differs from the pinned profile')
    carrier = user[:64] + struct.pack('<H', std.crc(user[48:64])) + user[64:] + struct.pack('<H', std.crc(user[64:]))
    return carrier[:37] + carrier[42:]


def compact_carrier(native, child, sequence, epoch=0x11223344, generation=7, tag=0x7654321):
    payload = native if child == 0 else compact_tail(native)
    virtual = ethernet_packet(payload, sequence, child)
    ip, tcp = virtual[14:34], virtual[34:66]
    compact = virtual[:12] + ip[1:9] + ip[10:] + tcp[4:12] + tcp[13:18] + tcp[24:32]
    prefix = struct.pack('!IIIBBH', epoch, generation, tag, 11, 34 + child, 0x4c53)
    return prefix + compact + payload, virtual


def retime(pieces, first_sequence):
    result, number = [], 0
    for piece in pieces:
        output = b''
        for header, user in frame_sections(piece):
            user = bytes([(user[0] & 0xc0) | ((first_sequence + number) & 63)]) + user[1:]
            output += std.frame(header, user)
            number += 1
        result.append(output)
    return result


def load_receiver_fixture(path, octet):
    """Genuine software-endpoint input; generated output is an expectation only."""
    raw = Path(path).read_bytes()
    logical_path = next((name for name, digest in RECEIVER_FIXTURES.items() if sha(raw) == digest), None)
    if logical_path is None:
        raise ValueError('receiver fixture hash differs')
    fixture = json.loads(raw)
    if fixture['schema'] != 'lin-x-receiver-native-v1' or octet not in (0, 1):
        raise ValueError('unsupported receiver fixture or flag policy')
    sources = {}
    for name, source in fixture['source_files'].items():
        location = (ROOT / source['path']).resolve()
        location.relative_to(ROOT.resolve())
        data = location.read_bytes()
        if sha(data) != source['sha256']:
            raise ValueError('receiver source capture hash differs: ' + name)
        sources[name] = data.decode()
    verification, run = json.loads(sources['verification']), json.loads(sources['run'])
    endpoint = ROOT / 'evidence/archive/full_read_endpoint/endpoint/FullReadGate.cpp'
    source_sha256 = sha(endpoint.read_bytes()) if 'endpoint_configuration' not in fixture else None
    if 'endpoint_configuration' in fixture:
        if __package__:
            from . import prepare_source0_receiver as source0
        else:
            import prepare_source0_receiver as source0
        entry = fixture['endpoint_configuration']
        configuration = (ROOT / entry['path']).resolve()
        configuration.relative_to(ROOT.resolve())
        data = configuration.read_bytes()
        if sha(data) != entry['sha256']:
            raise ValueError('receiver configured build manifest hash differs')
        build = json.loads(data)
        expected_build = source0.prepare()
        if (any(build.get(key) != expected_build[key] for key in expected_build if key != 'compilation')
                or build.get('compilation') is not True or build.get('exit_code') != 0
                or set(build.get('build_logs_sha256', {})) != {'compile.log', 'link.log'}):
            raise ValueError('receiver configured build/source identity differs')
        artifacts = {'FullReadGate.cpp': build['configured_source_sha256'],
                     'DecoyGateCommandHandler.h': build['header_sha256'],
                     'configuration.patch': build['patch_sha256'],
                     'FullReadGate.cpp.o': build['object_sha256'], 'full_read_gate': build['binary_sha256']}
        artifacts.update(build['build_logs_sha256'])
        if any(sha((configuration.parent / name).read_bytes()) != digest for name, digest in artifacts.items()):
            raise ValueError('receiver configured build artifact hash differs')
        recorded = dict(build, configuration_sha256=sha(data))
        if (run.get('endpoint_configuration') != recorded or verification.get('endpoint_configuration') != recorded
                or run.get('binary_sha256') != build['binary_sha256']):
            raise ValueError('receiver configured build/run binding differs')
        source_sha256 = build['configured_source_sha256']
    if (verification.get('passed') is not True or verification.get('master_ignores_synthetic_points') is not False
            or run.get('hardware') is not False or run.get('exit_code') != 0
            or run['endpoint_source_sha256'] != source_sha256):
        raise ValueError('retained software receiver/source qualification differs')
    native = fixture['native_pieces']
    for role in ('native', 'prepared'):
        rows = [json.loads(line) for line in sources[role].splitlines()]
        fragment = [row for row in rows if row['event'] == 'fragment'][fixture['fragment_index']]
        if fragment['native_hex'] != native:
            raise ValueError('receiver native fragments differ between retained logs')
        pieces = [row for row in rows if row['event'] == 'piece' and row['direction'] == 'response'][:2]
        if ([row['child'] for row in pieces] != [0, 1]
                or [row['native_hex'] for row in pieces] != native
                or [row['sent_hex'] for row in pieces] != fragment['sent_hex']):
            raise ValueError('receiver fragment differs from actual logged piece bytes')
        if role == 'native' and fragment['sent_hex'] != native:
            raise ValueError('native receiver log is not byte-preserving')
        if role == 'prepared' and 'prepared_pieces' in fixture and fragment['sent_hex'] != fixture['prepared_pieces']:
            raise ValueError('receiver accepted prepared bytes differ from actual source capture')
    if __package__:
        from . import padding_planner as planner
    else:
        import padding_planner as planner
    pieces = [bytes.fromhex(piece) for piece in native]
    accepted = planner.construct_split(pieces, 0)
    if accepted['status'] != 'valid' or accepted['output_piece_hex'] != fragment['sent_hex']:
        raise ValueError('receiver point0 construction differs from accepted software capture')
    construction = accepted if octet == 0 else planner.construct_split(pieces, octet)
    if construction['status'] != 'valid':
        raise ValueError('receiver fixture is unsupported by the independent constructor')
    expected = construction['output_piece_hex']
    before = complete_response(pieces)
    after = complete_response([bytes.fromhex(piece) for piece in expected])
    if [point for point in after if point[2] < 1024] != before:
        raise ValueError('receiver expected construction changes original point bytes')
    sample = dict(native_pieces=native, expected_pieces=expected)
    provenance = dict(path=logical_path, sha256=sha(raw),
                      fragment_index=fixture['fragment_index'], source_files=fixture['source_files'],
                      endpoint_source_sha256=run['endpoint_source_sha256'],
                      endpoint_binary_sha256=run['binary_sha256'],
                      scope='genuine software-endpoint input; candidate output must be captured from SDK')
    if 'endpoint_configuration' in fixture:
        provenance['endpoint_configuration'] = fixture['endpoint_configuration']
    return sample, provenance


def case_matrix(octet, receiver_fixture=None):
    vectors, cases = load_vectors(octet), []

    def pair(label, sample, enabled, tp=None, tcp=0x10200000):
        native = [bytes.fromhex(x) for x in sample['native_pieces']]
        prepared = [bytes.fromhex(x) for x in sample['expected_pieces']]
        if tp is not None:
            native, prepared = retime(native, tp), retime(prepared, tp)
        expected = prepared if enabled else native
        complete_response(expected)
        for child in (0, 1):
            sequence = (tcp + (292 if child else 0)) & 0xffffffff
            carrier, _ = compact_carrier(native[child], child, sequence)
            prefix = carrier[:13] + bytes([128 + child]) + carrier[14:16]
            cases.append(dict(name=label + '-child%d' % child, pair=label, child=child,
                              padding_enabled=enabled, expectation='wire', input=carrier,
                              expected=prefix + ethernet_packet(expected[child], sequence, child)))

    for enabled in (0, 1):
        for sample in vectors['samples']:
            pair('archive%d-pad%d' % (sample['id'], enabled), sample, enabled)
        for sequence in (0, 62, 63):
            pair('wrap%d-pad%d' % (sequence, enabled), vectors['samples'][0], enabled,
                 tp=sequence, tcp=0xffffff80)

    bases = [c for c in cases if c['pair'] == 'archive0-pad1']
    for enabled in (0, 1):
        for base in bases:
            child = base['child']
            mutations = {'zero-epoch': (0, b'\0' * 4), 'zero-generation': (4, b'\0' * 4),
                         'wrong-ip-length': (29, struct.pack('!H', 345 if child == 0 else 117)),
                         'bad-tcp-flags': (54, b'\x02'), 'old-raw-marker': (13, bytes([32 + child]))}
            if child == 0:
                mutations['bad-first-crc'] = (93, bytes([base['input'][93] ^ 1]))
                native = bytearray(bytes.fromhex(vectors['samples'][0]['native_pieces'][0]))
                header, user = std.deframe(bytes(native))
                user = user[:5] + b'\x02' + user[6:]
                invalid, _ = compact_carrier(std.frame(header, user), 0, 0x10200000)
                mutations['bad-first-profile'] = (0, invalid)
            else:
                mutations['bad-tail-transport'] = (67, b'\x40')
                mutations['truncated-tail'] = (len(base['input']) - 3, b'')
            for name, (offset, replacement) in mutations.items():
                raw = (base['input'][:offset] + replacement if name == 'truncated-tail' else
                       base['input'][:offset] + replacement + base['input'][offset + len(replacement):])
                cases.append(dict(name=name + '-child%d-pad%d' % (child, enabled), pair='', child=child,
                                  padding_enabled=enabled, expectation='drop', input=raw, expected=None))
            raw = base['input'][:14] + b'\0\0' + base['input'][16:]
            cases.append(dict(name='unknown-magic-child%d-pad%d' % (child, enabled), pair='', child=child,
                              padding_enabled=enabled, expectation='opaque-unprepared', input=raw, expected=raw))
    if receiver_fixture is not None:
        sample, _ = load_receiver_fixture(receiver_fixture, octet)
        for enabled in (0, 1):
            pair('receiver0-pad%d' % enabled, sample, enabled)
    return cases


def compile_parameters(command):
    macros, i = {}, 0
    while i < len(command):
        item = command[i]
        if item == '-D':
            i += 1
            item = '-D' + command[i]
        if item.startswith('-D'):
            key, _, value = item[2:].partition('=')
            macros[key] = value or '1'
        i += 1
    def number(value):
        match = re.fullmatch(r'(?:\d+w)?(0x[0-9a-fA-F]+|\d+)', value)
        if not match:
            raise ValueError('unsupported compile constant ' + value)
        return int(match.group(1), 0)
    point = number(macros.get('LIN_SPLIT_PADDING_ONLINE', '0'))
    port = number(macros.get('LIN_SPLIT_MASTER_PORT', '54321'))
    if point not in (0, 1):
        raise ValueError('unsupported point policy')
    return point, port


def preflight(octet, functional=False, receiver_fixture=None):
    expected = diagnostic_source(functional)
    probe = FUNCTIONAL_DIAGNOSTIC if functional else DIAGNOSTIC
    if probe.read_bytes() != expected:
        raise ValueError('diagnostic is not the exact two-pipeline x extraction')
    cases = case_matrix(octet, receiver_fixture)
    report = dict(schema='lin-x-padding-diagnostic-v1', status='offline-preflight-only',
                model_execution=False, hardware=False, capture_port=180, input_port=9,
                source_sha256=FUNCTIONAL_SOURCE_SHA256 if functional else SOURCE_SHA256,
                diagnostic_source_sha256=sha(expected),
                fixture_sha256=FIXTURE_SHA256[octet], point_octet=octet, cases=len(cases),
                scope='x construction only; no N/T/E, genuine TCP progress or timing qualification')
    if receiver_fixture is not None:
        _, report['receiver_fixture'] = load_receiver_fixture(receiver_fixture, octet)
    return report


def require_private_network(program):
    expected_interfaces = {'lo', 'veth18', 'veth19', 'veth360', 'veth361'}
    if (os.environ.get('PORT_MAP') or os.environ.get('MODEL_INT_PORT_LOOP')
            or os.environ.get('MODEL_NO_PORTMAP') or os.environ.get('MODEL_EXTRA')
            or os.environ.get('MODEL_GRPC') != '127.0.0.1:50052' or os.environ.get('PROG') != program
            or set(os.environ['DEV_PORTS'].split()) != {'9', '180'}
            or {name for _, name in socket.if_nameindex()} != expected_interfaces):
        raise ValueError('requires isolated launcher ports 9/180, no loopback or reflector')


def ingress_matches(record, sent):
    if record['pipe'] != 0 or record['port'] != 9 or len(sent) < 16:
        return False
    dumped = bytes.fromhex(record['frame'])
    # Retained SDK logs include four zero trailer bytes and cap dumps at 256 B.
    # Match every dumped input byte; this never changes captured egress bytes.
    return dumped == sent or dumped == (sent + b'\0' * 4)[:256]


def run_sdk(octet, functional=False, receiver_fixture=None):
    report = preflight(octet, functional, receiver_fixture)
    out = Path(os.environ['OUT']).resolve()
    report_path, raw_path = out / 'read_padding_diagnostic.json', out / 'read_padding_raw_frames.jsonl'
    if report_path.exists() or raw_path.exists():
        raise ValueError('diagnostic evidence must not be overwritten')
    report.update(status='running', model_execution=True, cases=[], passed=False)
    binding_path = out / 'model_config_binding.json'
    binding = json.loads(binding_path.read_text())
    manifest_path = Path(binding['selected_out']).parent / 'manifest.json'
    manifest = json.loads(manifest_path.read_text())
    if (binding.get('schema') != 'private-model-config-v1'
            or binding.get('source_sha256') != report['diagnostic_source_sha256']
            or sha(manifest_path.read_bytes()) != binding['compile_manifest_sha256']
            or manifest['exit_code'] != 0 or manifest['source_sha256'] != report['diagnostic_source_sha256']
            or compile_parameters(manifest['command']) != (octet, 54321)):
        raise ValueError('compiler/model source or compile-constant binding differs')
    if sha((out / binding['derived_config']).read_bytes()) != binding['derived_config_sha256']:
        raise ValueError('derived model configuration differs')
    configuration = json.loads((out / binding['derived_config']).read_text())
    program = configuration['p4_devices'][0]['p4_programs'][0]['program-name']
    require_private_network(program)
    report.update(compiler_model_binding=binding, compiler_manifest_sha256=sha(manifest_path.read_bytes()),
                  driver_sha256=sha(Path(__file__).read_bytes()), network_namespace=os.readlink('/proc/self/ns/net'),
                  observation='raw dev180 AF_PACKET capture; no model output is synthesized')
    from model_driver import Model
    import model_log_view as view
    raw = raw_path.open('x')
    try:
        model = Model(ports=[9, 180], settle=.2)
        if model.port_errors:
            raise ValueError('model port enable failed: ' + repr(model.port_errors))
        log = view.log_path(out)
        if log is None:
            raise ValueError('one actual SDK model log is required')
        current_mode, pending = None, {}
        for case in case_matrix(octet, receiver_fixture):
            if case['padding_enabled'] != current_mode:
                model.clear('p1.x_Egress.p1_conn')
                current_mode = case['padding_enabled']
                if current_mode:
                    model.add('p1.x_Egress.p1_conn', {
                        'hdr.ip.src': 0xc0a80a07, 'hdr.ip.dst': 0xc0a80a01,
                        'hdr.tcp.sport': 20000, 'hdr.tcp.dport': 54321}, 'x_Egress.p1_pad_ok')
            offset = view.size(log)
            captured = model.exchange(9, case['input'], [180], timeout=.5, quiet=.02)[180]
            row = {k: v for k, v in case.items() if k not in ('input', 'expected')}
            row.update(input_hex=case['input'].hex(), expected_hex=None if case['expected'] is None else case['expected'].hex(),
                       actual_frames_hex=[frame.hex() for frame in captured], log_start=offset, passed=False)
            report['cases'].append(row)
            raw.write(json.dumps(dict(row, phase='initial-capture'), sort_keys=True) + '\n')
            raw.flush()  # Preserve actual bytes even if subsequent log decoding fails.
            deadline, seen = time.monotonic() + 5, False
            while time.monotonic() < deadline and not seen:
                seen = any(ingress_matches(r, case['input'])
                           for r in view.records_since(log, offset))
                if not seen:
                    time.sleep(.01)
            end, idle = view.wait_idle(log, quiet=.05, timeout=5)
            captured.extend(model.capture([180], timeout=.15, quiet=.02)[180])
            row.update(actual_frames_hex=[frame.hex() for frame in captured], log_end=end,
                       ingress_observed=seen, model_log_idle=idle, passed=False)
            raw.write(json.dumps(dict(row, phase='complete-capture'), sort_keys=True) + '\n')
            raw.flush()  # Preserve actual observations before any assertions.
            if not seen or not idle:
                raise AssertionError(case['name'] + ': model input/completion not observed')
            if case['expectation'] == 'drop':
                if captured:
                    raise AssertionError(case['name'] + ': expected no egress output')
            else:
                if captured != [case['expected']]:
                    raise AssertionError(case['name'] + ': actual egress bytes/count differ')
                if case['expectation'] == 'wire':
                    packet = inspect_ethernet(captured[0][16:])
                    frame_sections(packet['payload'])
                    pending.setdefault(case['pair'], []).append(packet['payload'])
                    if case['child'] == 1:
                        complete_response(pending.pop(case['pair']))
            row['passed'] = True
            report_path.write_text(json.dumps(report, indent=2) + '\n')
        if pending:
            raise AssertionError('incomplete captured response pairs')
        report.update(status='passed', passed=True)
    except Exception as error:
        report.update(status='failed', error=type(error).__name__ + ': ' + str(error))
        raise
    finally:
        raw.close()
        report['raw_capture_sha256'] = sha(raw_path.read_bytes())
        report_path.write_text(json.dumps(report, indent=2) + '\n')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--point-octet', type=int, choices=(0, 1), required=True)
    parser.add_argument('--functional', action='store_true', help='use the separately pinned parser-repair checkpoint')
    parser.add_argument('--receiver-fixture', type=Path,
                        help='append four cases from the pinned genuine software-endpoint fixture')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--preflight', action='store_true')
    mode.add_argument('--sdk-run', action='store_true')
    args = parser.parse_args(argv)
    result = (run_sdk(args.point_octet, args.functional, args.receiver_fixture) if args.sdk_run
              else preflight(args.point_octet, args.functional, args.receiver_fixture))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
