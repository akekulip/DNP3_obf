#!/usr/bin/env python3
"""Receiver gate for the fixed [292,85] READ fixture, using private loopback TCP.

The unchanged OpenDNP3 endpoint binary supplies both endpoints. The proxy has
two kernel TCP connections; it proves receiver acceptance, not P4 TCP mapping
or the switch's ACK+D scheduling. No physical interface is permitted.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / 'evidence/archive'
sys.path[:0] = [str(ARCHIVE / 'full_read_01'), str(ARCHIVE / 'read_reencode_01')]
import fullread  # registers the existing independent checker's static catalogue
import dnp3_std as std


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_endpoint_configuration(configuration, binary):
    if __package__:
        from . import prepare_source0_receiver as source0
    else:
        import prepare_source0_receiver as source0
    return source0.verify_build(configuration, binary)


def encode(header, user):
    return std.frame(header[:2] + bytes([5 + len(user)]) + header[3:], user)


class FrameStream:
    """TCP receive boundaries are not assumed to be DNP3 frame boundaries."""
    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        self.buffer.extend(data)
        frames = []
        while len(self.buffer) >= 3:
            if self.buffer[:2] != b'\x05\x64' or self.buffer[2] < 5:
                raise ValueError('malformed link stream')
            length = std.frame_length(self.buffer[2] - 5)
            if len(self.buffer) < length:
                break
            frame = bytes(self.buffer[:length])
            std.deframe(frame)
            del self.buffer[:length]
            frames.append(frame)
        return frames

    def finish(self):
        if self.buffer:
            raise ValueError('connection ended inside a link frame')


class SplitTransform:
    """Emit child 0 before seeing child 1; reject a bad continuation after it."""
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.pending = None

    def apply(self, frame):
        header, user = std.deframe(frame)
        if self.pending is None:
            if len(frame) != 292:
                if user and user[0] & 0xc0 != 0xc0:
                    raise ValueError('unrecognized segmented response')
                return frame, None, None
            if len(user) != 250 or user[0] & 0xc0 != std.FIR or user[2] != 0x81:
                raise ValueError('first frame outside the fixed READ profile')
            if user[1] & 0xf0 != 0xc0:
                raise ValueError('application fragment/confirmation series outside scope')
            # The synthetic G1V2 object's four values continue in frame 2.
            obj = bytes([1, 2, 1, 0, 4, 3, 4])
            prefix = encode(header, bytes([std.FIR | (user[0] & 63)]) + user[1:5] + obj)
            continuation = encode(header, bytes([((user[0] + 1) & 63)]) + bytes(4) + user[5:])
            sent = prefix + continuation if self.enabled else frame
            self.pending = (frame, sent)
            return sent, 0, None
        native0, sent0 = self.pending
        header0, user0 = std.deframe(native0)
        if (len(frame) != 85 or not user or user[0] & 0xc0 != std.FIN
                or (user[0] & 63) != ((user0[0] + 1) & 63)
                or header[:2] + header[3:] != header0[:2] + header0[3:]):
            raise ValueError('second frame outside the fixed READ profile')
        tail = bytes([1, 2, 1, 4, 4, 4, 4, 0])
        sent1 = encode(header, bytes([std.FIN | ((user[0] + 1) & 63)]) + user[1:] + tail)
        if not self.enabled:
            sent1 = frame
        native_app = checked_application([native0, frame])
        objects = std.parse_objects(native_app[4:], response=True)
        shape = [(g, v, q, len(points)) for g, v, q, points in objects]
        if shape != [(1, 2, 0, 16), (30, 1, 0, 42), (20, 1, 0, 8), (10, 2, 0, 23)]:
            raise ValueError('object layout outside the fixed READ profile')
        sent_frames = FrameStream().feed(sent0 + sent1)
        sent_app = checked_application(sent_frames)
        expected = (native_app[:4] + bytes([1, 2, 1, 0, 4, 3, 4]) + bytes(4)
                    + native_app[4:] + tail) if self.enabled else native_app
        if sent_app != expected:
            raise ValueError('original application bytes or padding changed')
        self.pending = None
        return sent1, 1, {'native_hex': [native0.hex(), frame.hex()],
                          'sent_hex': [sent0.hex(), sent1.hex()],
                          'native_lengths': [len(native0), len(frame)],
                          'sent_lengths': [len(sent0), len(sent1)],
                          'frame_lengths': [len(f) for f in sent_frames],
                          'original_application_bytes_preserved': True}

    def finish(self):
        if self.pending is not None:
            raise ValueError('connection ended before child 1')


def checked_application(frames):
    fragments, events = std.reassemble(frames)
    if len(fragments) != 1 or events:
        raise ValueError('not one complete application fragment: %r' % events)
    app = fragments[0][0]
    response = std.response(std.fragment_user(app))
    std.parse_objects(response['objects'], response=True)
    return app


def check_capture_payloads(native, prepared, point_octet):
    """Independently validate complete captured chunks, including original bytes."""
    if (point_octet not in (0, 1) or list(map(len, native)) != [292, 85]
            or list(map(len, prepared)) != [316, 93]):
        raise ValueError('captured chunks must have the fixed 377-to-409 geometry')
    decoded = []
    for chunks, lengths in ((native, [292, 85]), (prepared, [24, 292, 93])):
        stream = FrameStream()
        frames = [frame for chunk in chunks for frame in stream.feed(chunk)]
        stream.finish()
        if list(map(len, frames)) != lengths:
            raise ValueError('captured DNP3 frame lengths differ')
        decoded.append((frames, checked_application(frames)))
    native_app, prepared_app = decoded[0][1], decoded[1][1]
    if (len(native_app) != 313 or len(prepared_app) != 332
            or prepared_app[:4] != native_app[:4] or prepared_app[15:-8] != native_app[4:]):
        raise ValueError('captured original application bytes changed')
    if (prepared_app[4:15] != bytes.fromhex('01020100040304') + bytes([point_octet]) * 4
            or prepared_app[-8:] != bytes.fromhex('01020104040404') + bytes([point_octet])):
        raise ValueError('captured padding object construction differs')
    records = []
    for app in (native_app, prepared_app):
        points = {}
        for group, variation, qualifier, values in std.parse_objects(app[4:], response=True):
            for index, value in values:
                key = (group, variation, index)
                if key in points:
                    raise ValueError('captured point index is duplicated')
                points[key] = value
        records.append(points)
    if any(records[1].get(key) != value for key, value in records[0].items()):
        raise ValueError('captured original point bytes changed')
    if set(records[1]) - set(records[0]) != {(1, 2, n) for n in range(1024, 1029)}:
        raise ValueError('captured additional point indices differ')
    return dict(original_application_bytes_preserved=True, original_point_bytes_preserved=True,
                original_point_count=len(records[0]), synthetic_indices=list(range(1024, 1029)),
                native_lengths=[292, 85], prepared_lengths=[316, 93], frame_lengths=[24, 292, 93])


def load_capture(report_path, build_path, pair='archive0-pad1'):
    """Load actual SDK output; expected_hex is deliberately not an input source."""
    if __package__:
        from . import model_read_padding as diagnostic
    else:
        import model_read_padding as diagnostic
    report_path, build_path = Path(report_path).resolve(), Path(build_path).resolve()
    report = json.loads(report_path.read_text())
    if (report.get('schema') != 'lin-x-padding-diagnostic-v1' or report.get('passed') is not True
            or report.get('status') != 'passed' or report.get('model_execution') is not True
            or report.get('hardware') is not False or report.get('capture_port') != 180
            or report.get('input_port') != 9):
        raise ValueError('a passed SDK x diagnostic report is required')
    adapter_fields = ('carrier_format', 'adapter_sha256', 'reference_driver_sha256')
    native_first = any(name in report for name in adapter_fields)
    if native_first:
        adapter_path = Path(__file__).with_name('model_read_padding_native_first.py')
        adapter_sha256 = '720ac490049542333cabd2953c6135e0c45ac706386d5341a58fbf2594fe4b41'
        if (report.get('adapter_sha256') != adapter_sha256 or sha(adapter_path) != adapter_sha256):
            raise ValueError('capture native-first adapter binding differs')
        if __package__:
            from . import model_read_padding_native_first as adapter
        else:
            import model_read_padding_native_first as adapter
        if (report.get('carrier_format') != 'native-first48-compact-tail35-v1'
                or report.get('reference_driver_sha256') != adapter.REFERENCE_DRIVER_SHA256):
            raise ValueError('capture native-first carrier/reference binding differs')
        diagnostic = adapter.driver
    if not pair.endswith('-pad1'):
        raise ValueError('capture pair must select a pad1 response')
    point = report.get('point_octet')
    receiver_fixture = None
    if 'receiver_fixture' in report:
        provenance = report['receiver_fixture']
        if provenance.get('path') not in diagnostic.RECEIVER_FIXTURES:
            raise ValueError('capture receiver fixture path binding differs')
        receiver_fixture = ROOT / provenance['path']
        _, expected = diagnostic.load_receiver_fixture(receiver_fixture, point)
        if provenance != expected:
            raise ValueError('capture receiver fixture provenance binding differs')
    pinned = diagnostic.preflight(point, functional=True, receiver_fixture=receiver_fixture)
    if (any(report.get(key) != pinned[key] for key in
            ('source_sha256', 'diagnostic_source_sha256', 'fixture_sha256'))
            or report.get('driver_sha256') != sha(diagnostic.__file__)):
        raise ValueError('capture source/driver/fixture binding differs')
    binding = report['compiler_model_binding']
    manifest_path = build_path / 'manifest.json'
    manifest = json.loads(manifest_path.read_text())
    if (binding.get('schema') != 'private-model-config-v1'
            or binding.get('source_sha256') != report['diagnostic_source_sha256']
            or binding.get('compile_manifest_sha256') != sha(manifest_path)
            or report.get('compiler_manifest_sha256') != sha(manifest_path)
            or manifest.get('exit_code') != 0
            or manifest.get('source_sha256') != report['diagnostic_source_sha256']
            or diagnostic.compile_parameters(manifest['command']) != (point, 54321)):
        raise ValueError('capture compiler/source binding differs')
    for name, digest in manifest['source_files'].items():
        if sha(build_path / 'source' / name) != digest or digest != report['diagnostic_source_sha256']:
            raise ValueError('capture compiler source snapshot binding differs')
    for name, digest in manifest['artifact_sha256'].items():
        path = (build_path / 'out' / name).resolve()
        path.relative_to((build_path / 'out').resolve())
        if sha(path) != digest:
            raise ValueError('capture compiler artifact binding differs: ' + name)
    if (json.loads((report_path.parent / 'model_config_binding.json').read_text()) != binding
            or sha(report_path.parent / binding['derived_config']) != binding['derived_config_sha256']):
        raise ValueError('capture model configuration binding differs')
    raw_path = report_path.parent / 'read_padding_raw_frames.jsonl'
    if sha(raw_path) != report.get('raw_capture_sha256'):
        raise ValueError('raw capture hash differs')
    complete = {}
    for line in raw_path.read_text().splitlines():
        row = json.loads(line)
        if row['phase'] == 'complete-capture':
            if row['name'] in complete:
                raise ValueError('raw capture repeats a completed case')
            complete[row['name']] = row
    declared = {row['name']: row for row in diagnostic.case_matrix(point, receiver_fixture)}
    rows = {row['name']: row for row in report['cases']}
    if (len(rows) != len(report['cases']) or set(rows) != set(declared)
            or not all(row.get('passed') is True for row in rows.values())):
        raise ValueError('passed SDK case coverage differs')
    chunks, names, frame_hashes = {}, [], []
    for label, key in ((pair[:-1] + '0', 'native'), (pair, 'prepared')):
        chunks[key] = []
        for child in (0, 1):
            name = label + '-child%d' % child
            row, fixture = rows[name], declared[name]
            if (row.get('pair') != label or row.get('child') != child
                    or row.get('expectation') != 'wire' or not row.get('ingress_observed')
                    or not row.get('model_log_idle') or len(row['actual_frames_hex']) != 1):
                raise ValueError('captured response pair is incomplete')
            if bytes.fromhex(row['input_hex']) != fixture['input']:
                raise ValueError('capture fixture input differs')
            if any(complete[name].get(field) != row.get(field) for field in
                   ('input_hex', 'actual_frames_hex', 'log_start', 'log_end')):
                raise ValueError('report differs from actual raw capture')
            actual = bytes.fromhex(row['actual_frames_hex'][0])
            sent = bytes.fromhex(row['input_hex'])
            if actual[:16] != sent[:13] + bytes([128 + child]) + sent[14:16]:
                raise ValueError('captured prepared-response provenance differs')
            payload = diagnostic.inspect_ethernet(actual[16:])['payload']
            if key == 'native' and payload != fixture['expected'][82:]:
                raise ValueError('captured native bytes differ from fixture input')
            chunks[key].append(payload)
            names.append(name)
            frame_hashes.append(hashlib.sha256(actual).hexdigest())
    checks = check_capture_payloads(chunks['native'], chunks['prepared'], point)
    provenance = dict(
        report_path=str(report_path), report_sha256=sha(report_path),
        raw_capture_sha256=sha(raw_path), compiler_manifest_sha256=sha(manifest_path),
        source_sha256=report['source_sha256'], diagnostic_source_sha256=report['diagnostic_source_sha256'],
        driver_sha256=report['driver_sha256'], fixture_sha256=report['fixture_sha256'],
        case_names=names, observed_frame_sha256=frame_hashes,
        receiver_script_sha256=sha(__file__), checker_sha256=sha(std.__file__),
        proof_scope='captured x component bytes only; receiver execution not yet established', **checks)
    if receiver_fixture is not None:
        provenance['receiver_fixture'] = report['receiver_fixture']
    if native_first:
        provenance.update({name: report[name] for name in adapter_fields})
    return dict(chunks, point_octet=point, provenance=provenance)


class CapturedTransform:
    """Forward captured chunks only after exact live-native matching, without edits."""
    def __init__(self, capture, enabled=True):
        self.capture, self.enabled, self.child = capture, enabled, 0

    def apply(self, frame):
        if self.child != 1 and len(frame) != 292:
            _, user = std.deframe(frame)
            if user and user[0] & 0xc0 != 0xc0:
                raise ValueError('unrecognized segmented response before captured READ')
            return frame, None, None
        if self.child == 2 or frame != self.capture['native'][self.child]:
            raise ValueError('live native bytes differ from captured fixture; refusing substitution')
        child = self.child
        self.child += 1
        sent = self.capture['prepared' if self.enabled else 'native']
        record = None
        if child == 1:
            record = dict(native_hex=[chunk.hex() for chunk in self.capture['native']],
                          sent_hex=[chunk.hex() for chunk in sent], native_lengths=[292, 85],
                          sent_lengths=list(map(len, sent)),
                          original_application_bytes_preserved=True,
                          capture_input=self.capture['provenance'])
            record['frame_lengths'] = list(map(len, FrameStream().feed(b''.join(sent))))
        return sent[child], child, record

    def finish(self):
        if self.child == 1:
            raise ValueError('connection ended before captured child 1')


def require_private_namespace(parent_netns):
    """Reject host networking before starting any endpoint or capture."""
    if not sys.platform.startswith('linux'):
        raise RuntimeError('Linux private network namespace required')
    if not parent_netns:
        raise RuntimeError('parent network namespace identity is required')
    current_netns = os.stat('/proc/self/ns/net').st_ino
    if current_netns == parent_netns:
        raise RuntimeError('unshare did not change the parent network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link'], text=True))
    if {item['ifname'] for item in links} != {'lo'}:
        raise RuntimeError('private namespace must contain only loopback')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    return {'parent_netns': parent_netns, 'private_netns': current_netns,
            'interfaces': ['lo']}


def shutdown_streams(sockets):
    for sock in sockets:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def recv_or_cancel(sock, stop):
    """Do not rely on cross-thread close to interrupt a blocking Windows recv."""
    sock.settimeout(.2)
    while not stop.is_set():
        try:
            return sock.recv(65536)
        except socket.timeout:
            pass
    return None


def join_transfers(threads, sockets, stop):
    """Signal both directions; their bounded I/O waits guarantee cancellation."""
    while any(thread.is_alive() for thread in threads):
        if stop.is_set():
            shutdown_streams(sockets)
        for thread in threads:
            thread.join(timeout=.1)


def serve(ready, stop, log_path, enabled, capture=None):
    errors = []
    lock = threading.Lock()
    with open(log_path, 'w') as log, socket.socket() as listener:
        def record(**row):
            with lock:
                log.write(json.dumps(row, sort_keys=True) + '\n')
                log.flush()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', 20001))
        listener.listen(1)
        listener.settimeout(.2)
        ready.set()
        master = None
        while not stop.is_set():
            try:
                master, _ = listener.accept()
                break
            except socket.timeout:
                pass
        if master is None:
            return errors
        with master, socket.create_connection(('127.0.0.1', 20000), timeout=5) as outstation:
            outstation.settimeout(.2)
            master.settimeout(.2)
            master.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            outstation.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            def transfer(src, dst, responses):
                frames = FrameStream()
                transform = CapturedTransform(capture, enabled) if capture else SplitTransform(enabled)
                try:
                    while True:
                        data = recv_or_cancel(src, stop)
                        received = time.monotonic_ns()
                        if data is None:
                            record(event='cancelled', direction='response' if responses else 'request')
                            return
                        if not data:
                            break
                        for frame in frames.feed(data):
                            sent, child, fragment = (transform.apply(frame) if responses
                                                     else (frame, None, None))
                            dst.sendall(sent)
                            record(event='piece' if child is not None else 'passthrough',
                                   direction='response' if responses else 'request', child=child,
                                   received_ns=received, sent_ns=time.monotonic_ns(),
                                   native_hex=frame.hex(), sent_hex=sent.hex())
                            if fragment:
                                record(event='fragment', **fragment)
                    frames.finish()
                    transform.finish()
                    dst.shutdown(socket.SHUT_WR)
                except (OSError, ValueError) as error:
                    errors.append(str(error))
                    record(event='error', reason=str(error))
                    stop.set()
                    shutdown_streams((src, dst))
            threads = [threading.Thread(target=transfer, args=(master, outstation, False), daemon=True),
                       threading.Thread(target=transfer, args=(outstation, master, True), daemon=True)]
            for thread in threads:
                thread.start()
            join_transfers(threads, (master, outstation), stop)
    return errors


def wait_ready(path, process):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if path.exists() and 'READY' in path.read_text(errors='replace'):
            return
        if process.poll() is not None:
            raise RuntimeError('endpoint exited before READY')
        time.sleep(.02)
    raise RuntimeError('endpoint did not become READY')


def run_case(binary, output, reads, enabled, capture=None):
    output.mkdir()
    stop_file = output / 'stop'
    env = dict(os.environ, FULL_READ_GATE='1')
    commands = {
        'outstation': [str(binary), 'outstation', '127.0.0.1', '20000', str(stop_file), '60', 'large'],
        'master': [str(binary), 'master', '127.0.0.1', '20001', str(stop_file), str(reads), 'integrity', '25']}
    result = {'commands': commands, 'enabled': enabled, 'reads_requested': reads}
    ready, stop_proxy = threading.Event(), threading.Event()
    with (output / 'outstation.log').open('w') as ol, (output / 'master.log').open('w') as ml:
        server = subprocess.Popen(commands['outstation'], stdout=ol, stderr=subprocess.STDOUT, env=env)
        proxy = None
        try:
            wait_ready(output / 'outstation.log', server)
            proxy = threading.Thread(target=serve, args=(ready, stop_proxy, output / 'proxy.jsonl', enabled, capture),
                                     daemon=True)
            proxy.start()
            if not ready.wait(5):
                raise RuntimeError('proxy did not start')
            master_run = subprocess.run(commands['master'], stdout=ml, stderr=subprocess.STDOUT,
                                        env=env, timeout=10 + reads * 4)
            result['master_exit_code'] = master_run.returncode
            proxy.join(timeout=5)
            if proxy.is_alive():
                raise RuntimeError('proxy did not terminate')
        finally:
            stop_proxy.set()
            stop_file.touch()
            if proxy is not None:
                proxy.join(timeout=6)
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
            result['outstation_exit_code'] = server.returncode
            if proxy is not None and proxy.is_alive():
                raise RuntimeError('proxy cleanup did not terminate')
    return result


def master_record(output):
    rows = [line for line in (output / 'master.log').read_text().splitlines() if line.startswith('{')]
    if not rows:
        raise ValueError('master produced no record')
    return json.loads(rows[-1])


def verify(output, reads, capture=None):
    failures = []
    native = master_record(output / 'native')
    prepared = master_record(output / 'prepared')
    for name, record in [('native', native), ('prepared', prepared)]:
        if len(record['scans']) != reads or not all(scan['completed'] for scan in record['scans']):
            failures.append(name + ': scans incomplete')
        if set(record['tasks']) != {'SUCCESS'}:
            failures.append(name + ': task errors ' + repr(record['tasks']))
    if set(prepared['iin']) - set(native['iin']):
        failures.append('prepared response adds IIN values')
    observed_synthetic = set()
    for i, (original, changed) in enumerate(zip(native['scans'], prepared['scans'])):
        expected = original['points']
        got = changed['points']
        if any(got.get(key) != value for key, value in expected.items()):
            failures.append('original point value/flags changed in scan %d' % i)
        extras = set(got) - set(expected)
        if extras != {'bi:%d' % n for n in range(1024, 1029)}:
            failures.append('synthetic point set differs in scan %d' % i)
        if any(got[key] != [0, capture['point_octet'] if capture else 0] for key in extras):
            failures.append('synthetic point value/flags changed in scan %d' % i)
        observed_synthetic.update(extras)
    for name in ['native', 'prepared']:
        rows = [json.loads(line) for line in (output / name / 'proxy.jsonl').read_text().splitlines()]
        errors = [row for row in rows if row['event'] == 'error']
        fragments = [row for row in rows if row['event'] == 'fragment']
        if errors:
            failures.append(name + ': proxy errors ' + repr(errors))
        if len(fragments) != reads:
            failures.append(name + ': fixed-profile response count differs')
        expected_lengths = [316, 93] if name == 'prepared' else [292, 85]
        for fragment in fragments:
            if fragment['sent_lengths'] != expected_lengths:
                failures.append(name + ': wrong prepared lengths')
            checked_application(FrameStream().feed(b''.join(bytes.fromhex(h) for h in fragment['sent_hex'])))
    return {'passed': not failures, 'failures': failures,
            'synthetic_indices_observed_by_master': sorted(observed_synthetic),
            'master_ignores_synthetic_points': False,
            'length_scope': 'complete-frame transform/send chunks; kernel TCP segmentation is not measured',
            'proof_scope': 'unchanged OpenDNP3 stack receiver and two kernel TCP legs only',
            'not_proven': ['P4 native/output TCP sequence mapping', 'P4 ACK+D scheduling',
                           'lost/delayed ACK and zero-window progress through P4', 'hardware behavior']}


def run(binary, output, reads, inside=False, parent_netns=None,
        capture_report=None, capture_build=None, capture_pair='archive0-pad1', endpoint_configuration=None):
    binary, output = Path(binary).resolve(), Path(output).resolve()
    if not 1 <= reads <= 20:
        raise ValueError('bounded fixture run requires 1..20 reads')
    if bool(capture_report) != bool(capture_build):
        raise ValueError('capture report and build must be supplied together')
    if capture_report and reads != 1:
        raise ValueError('captured transaction bytes require exactly one read')
    configuration = load_endpoint_configuration(endpoint_configuration, binary) if endpoint_configuration else None
    capture = load_capture(capture_report, capture_build, capture_pair) if capture_report else None
    if not inside:
        output.mkdir(parents=True, exist_ok=False)
        parent_netns = os.stat('/proc/self/ns/net').st_ino
        command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()),
                   'run', '--binary', str(binary), '--output', str(output), '--reads', str(reads), '--inside',
                   '--parent-netns', str(parent_netns)]
        if capture:
            command += ['--capture-report', str(Path(capture_report).resolve()),
                        '--capture-build', str(Path(capture_build).resolve()), '--capture-pair', capture_pair]
        if configuration:
            command += ['--endpoint-configuration', str(Path(endpoint_configuration).resolve())]
        rc = subprocess.run(command).returncode
        manifest = {'hardware': False, 'command': command, 'exit_code': rc,
                    'parent_netns': parent_netns,
                    'script_sha256': sha(__file__), 'binary_sha256': sha(binary),
                    'checker_sha256': sha(ARCHIVE / 'read_reencode_01/dnp3_std.py'),
                    'endpoint_source_sha256': (configuration['configured_source_sha256'] if configuration else
                                              sha(ARCHIVE / 'full_read_endpoint/endpoint/FullReadGate.cpp'))}
        if configuration:
            manifest['endpoint_configuration'] = configuration
        if capture:
            manifest['capture_input'] = capture['provenance']
        (output / 'run.json').write_text(json.dumps(manifest, indent=2) + '\n')
        return rc
    namespace = require_private_namespace(parent_netns)
    (output / 'namespace.json').write_text(json.dumps(namespace, indent=2) + '\n')
    runs = []
    for name, enabled in [('native', False), ('prepared', True)]:
        result = run_case(binary, output / name, reads, enabled, capture)
        (output / name / 'run.json').write_text(json.dumps(result, indent=2) + '\n')
        runs.append(result)
    verdict = verify(output, reads, capture)
    if configuration:
        verdict['endpoint_configuration'] = configuration
    if capture:
        verdict['capture_input'] = capture['provenance']
    if any(result['master_exit_code'] or result['outstation_exit_code'] for result in runs):
        verdict['failures'].append('endpoint process returned nonzero')
        verdict['passed'] = False
    (output / 'verification.json').write_text(json.dumps(verdict, indent=2) + '\n')
    print(json.dumps(verdict, indent=2))
    return 0 if verdict['passed'] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['run', 'capture-preflight'])
    parser.add_argument('--binary')
    parser.add_argument('--output')
    parser.add_argument('--reads', type=int, default=4)
    parser.add_argument('--capture-report', type=Path)
    parser.add_argument('--capture-build', type=Path)
    parser.add_argument('--capture-pair', default='archive0-pad1')
    parser.add_argument('--endpoint-configuration', type=Path,
                        help='successful source-0 configuration/build manifest bound to --binary')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--parent-netns', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.command == 'capture-preflight':
        if args.endpoint_configuration:
            parser.error('--endpoint-configuration applies to run')
        if not args.capture_report or not args.capture_build:
            parser.error('capture-preflight requires --capture-report and --capture-build')
        capture = load_capture(args.capture_report, args.capture_build, args.capture_pair)
        print(json.dumps(dict(status='captured-bytes-validated', receiver_execution=False,
                              hardware=False, point_octet=capture['point_octet'],
                              capture_input=capture['provenance']), indent=2))
        return 0
    if not args.binary or not args.output:
        parser.error('run requires --binary and --output')
    return run(args.binary, args.output, args.reads, args.inside, args.parent_netns,
               args.capture_report, args.capture_build, args.capture_pair, args.endpoint_configuration)


if __name__ == '__main__':
    raise SystemExit(main())
