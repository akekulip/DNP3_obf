#!/usr/bin/env python3
"""Receiver acceptance of the common integrity frame split (Philip, 4 Nov 2026: equal size and frame split).

  python3 lin/split_receiver_gate.py run --output results/devices/split_receiver_<date>

Each relay's real integrity READ objects (devices/<device>.json native bytes) reach the unchanged OpenDNP3 master
(the pinned build of catalog_receiver_gate's retained manifest) in a private loopback namespace, through the same
two-connection proxy. The proxy keeps the gate outstation's 4-octet application header (sequence, IIN), link
addresses and transport sequence, which belong to the master's session; every object octet is the relay's or a
declared padding point. Per relay, a native case (the rebased relay response, unpadded) and a split case
(lin/padding_planner.py placement='split', frames 147 + 147 = 294).

Checks per case: the master completes one integrity READ with SUCCESS and no IIN2 error; the master-facing capture
carries link frames of exactly the planned sizes; the master's delivered points and values equal the relay's points
plus the declared padding points. Not P4, TCP mapping, timing or hardware.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

import catalog_receiver_gate as catalog
from catalog_receiver_gate import isolation, planner, receiver

ROOT = Path(__file__).resolve().parents[1]
DEVICES = {'SEL-751': 'devices/schweitzer_0030a7024ca2.json', 'SEL-787': 'devices/schweitzer_0030a7232fea.json'}
SPLIT = (147, 147)
std = planner.std


def rebase(relay_native, gate_native):
    """The relay's objects in the master's session: application header from the gate outstation's response, link
    header and transport sequence from its first frame; one frame, like the relay's native."""
    relay, gate = planner._decode(relay_native), planner._decode(gate_native)
    app = gate['app'][:4] + relay['app'][4:]
    head, _ = std.deframe(gate['frames'][0])
    return planner._serialize(app, head, gate['sequence'], [len(app)])


def image(native, frames):
    """(wire, insertions): the rebased native itself, or its split construction."""
    if frames is None:
        return native, []
    plan = planner.plan_padding(native, sum(frames), placement='split', frames=tuple(frames))
    if plan['status'] != 'valid':
        raise ValueError('split construction failed: %s' % plan.get('reason'))
    return bytes.fromhex(plan['output_hex']), plan['insertions']


class RelayImageTransform:
    """Proxy hook: hold the gate outstation's response fragment, emit the relay's image in its place."""
    def __init__(self, config):
        self.config, self.pending = config, []

    def apply(self, frame):
        _, user = std.deframe(frame)
        if not user:
            return frame, None, None
        self.pending.append(frame)
        if not user[0] & std.FIN:
            return b'', None, None
        gate = b''.join(self.pending)
        self.pending = []
        native = rebase(bytes.fromhex(self.config['relay_native_hex']), gate)
        output, insertions = image(native, self.config['frames'])
        return output, None, dict(native_hex=[gate.hex()], rebased_hex=native.hex(), sent_hex=[output.hex()],
                                  insertions=insertions)

    def finish(self):
        if self.pending:
            raise ValueError('connection ended before a complete application fragment')


@contextmanager
def transform_hook():
    previous = receiver.SplitTransform
    receiver.SplitTransform = RelayImageTransform
    try:
        yield
    finally:
        receiver.SplitTransform = previous


def verify_case(output, frames):
    endpoint = output / 'endpoint'
    rows = [json.loads(line) for line in (endpoint / 'proxy.jsonl').read_text().splitlines()]
    fragments = [row for row in rows if row['event'] == 'fragment']
    if any(row['event'] == 'error' for row in rows) or len(fragments) != 1:
        raise ValueError('proxy error or not exactly one response fragment')
    fragment = fragments[0]
    sent = catalog.captured_application(output / 'capture_ns.pcap', 20001)
    sent_app = bytes.fromhex(sent['response_hex'])
    wire = bytes.fromhex(fragment['sent_hex'][0])
    if receiver.checked_application(receiver.FrameStream().feed(wire)) != sent_app:
        raise ValueError('proxy output log differs from the master-facing capture')
    sizes = [len(f) for f in planner.split_frames(wire)]
    if frames is not None and sizes != list(frames):
        raise ValueError('master-facing link frames %s, planned %s' % (sizes, list(frames)))
    rebased_app = receiver.checked_application(receiver.FrameStream().feed(bytes.fromhex(fragment['rebased_hex'])))
    relay_points, delivered = catalog.point_records(rebased_app), catalog.point_records(sent_app)
    padding = {key: row for key, row in delivered.items() if key not in relay_points}
    declared = {'ai:%d' % i if p['group'] == 30 else '%s:%d' % ({1: 'bi', 10: 'bos', 20: 'ctr'}[p['group']], i)
                for p in fragment['insertions'] for i in range(p['first_index'], p['last_index'] + 1)}
    if any(delivered.get(key) != row for key, row in relay_points.items()):
        raise ValueError('a relay point changed on the way to the master')
    if set(padding) != declared or any(row['value'] != 0 for row in padding.values()):
        raise ValueError('padding points differ from the declared construction')
    master = receiver.master_record(endpoint)
    if (master.get('mode') != 'integrity' or master.get('reads_requested') != 1 or len(master['scans']) != 1
            or not master['scans'][0]['completed'] or master['tasks'] != {'SUCCESS': 1}):
        raise ValueError('unchanged master did not complete one successful integrity READ')
    received = master['scans'][0]['points']
    if set(received) != set(delivered):
        raise ValueError('master point set differs from the relay points plus the declared padding')
    for key, row in delivered.items():
        if received[key][0] != row['value']:
            raise ValueError('master value differs from the wire: ' + key)
    if sent_app[3] or any(int(key, 16) & 255 for key in master['iin']):
        raise ValueError('response reports IIN2 errors')
    return dict(status='PASS', link_frames=sizes, application_octets=len(sent_app), relay_points=len(relay_points),
                padding_points=len(padding), unchanged_master_task=master['tasks'], iin=master['iin'],
                insertions=fragment['insertions'],
                input_sha256={p.name: catalog.analyzer.sha(p) for p in (output / 'capture_ns.pcap',
                                                                        endpoint / 'master.log',
                                                                        endpoint / 'proxy.jsonl')})


def run_inside(output, host_netns, manifest):
    if not host_netns:
        raise ValueError('parent network namespace identity is required')
    _, binary, _, _, identity = isolation.retained_identity(manifest)
    if os.environ.get('LD_LIBRARY_PATH') or os.environ.get('LD_PRELOAD'):
        raise ValueError('refusing inherited dynamic-loader overrides')
    namespace = isolation.namespace_guard(host_netns)
    isolation.save(output / 'namespace.json', namespace)
    results = []
    with transform_hook():
        for device, rel in DEVICES.items():
            relay = json.loads((ROOT / rel).read_text())
            for kind, frames in (('native', None), ('split', SPLIT)):
                case, capture = output / ('%s_%s' % (device, kind)), None
                try:
                    case.mkdir()
                    config = dict(relay_native_hex=relay['identity']['natives']['integrity']['native_hex'],
                                  frames=list(frames) if frames else None)
                    with (case / 'capture_ns.pcap').open('wb') as pcap, (case / 'dumpcap.log').open('w') as log:
                        command = ['dumpcap', '-q', '-i', 'lo', '-F', 'pcap', '-f',
                                   'tcp port 20000 or tcp port 20001', '-w', '-']
                        capture = subprocess.Popen(command, stdout=pcap, stderr=log)
                        isolation.time.sleep(.5)
                        if capture.poll() is not None:
                            raise ValueError('dumpcap exited before endpoint start')
                        outcome = receiver.run_case(binary, case / 'endpoint', 1, config)
                        isolation.time.sleep(.2)
                        capture_rc = isolation.finish_process(capture, signal.SIGINT)
                        capture = None
                    if capture_rc != 0 or outcome['master_exit_code'] or outcome['outstation_exit_code']:
                        raise ValueError('capture or endpoint process returned nonzero')
                    result = dict(verify_case(case, frames), device=device, device_file=rel,
                                  device_sha256=catalog.analyzer.sha(ROOT / rel), case=kind,
                                  commands=outcome['commands'], capture_command=command)
                    results.append(result)
                    isolation.save(case / 'verification.json', result)
                except Exception as error:
                    isolation.save(case / 'failure.json', dict(status='FAIL', error='%s: %s' % (type(error).__name__, error)))
                    raise
                finally:
                    isolation.finish_process(capture, signal.SIGINT)
    _, _, _, _, identity_after = isolation.retained_identity(manifest)
    verdict = dict(status='PASS', hardware=False, namespace=namespace, original_identity_before=identity,
                   original_identity_after=identity_after, cases=results,
                   interpretation='Both relays\' integrity objects, split 147 + 147 with declared padding points, '
                                  'accepted by one unchanged OpenDNP3 master; the padding points are visible to it. '
                                  'Application header, link addresses and transport sequence are the gate session\'s. '
                                  'No P4, TCP-mapping, timing or hardware qualification.')
    isolation.save(output / 'verification.json', verdict)
    print(json.dumps(dict(status=verdict['status'], cases=[(r['device'], r['case'], r['link_frames'],
                                                           r['relay_points'], r['padding_points']) for r in results])))
    return 0


def run(output, manifest):
    if sys.platform != 'linux':
        raise ValueError('Linux namespace execution required; no host-network fallback')
    isolation.retained_identity(manifest)
    sources = [Path(__file__), Path(catalog.__file__), ROOT / 'lin/padding_planner.py',
               ROOT / 'lin/software_receiver_gate.py', Path(planner.std.__file__), Path(manifest)] + \
        [ROOT / rel for rel in DEVICES.values()]
    before = {str(p): catalog.analyzer.sha(p) for p in sources}
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()),
               '_inside', '--output', str(output), '--manifest', str(Path(manifest).resolve()),
               '--host-netns', os.readlink('/proc/self/ns/net')]
    process = subprocess.Popen(command, start_new_session=True)
    try:
        rc = process.wait(timeout=90)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)
        rc = 124
    after = {str(p): catalog.analyzer.sha(p) for p in sources}
    if before != after:
        rc = rc or 1
    isolation.save(output / 'run.json', dict(hardware=False, command=command, exit_code=rc,
                                            source_sha256_before=before, source_sha256_after=after,
                                            source_hashes_unchanged=before == after))
    return rc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('run', '_inside'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, default=catalog.MANIFEST)
    parser.add_argument('--host-netns', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    return run_inside(args.output, args.host_netns, args.manifest) if args.command == '_inside' else run(args.output, args.manifest)


if __name__ == '__main__':
    sys.exit(main())
