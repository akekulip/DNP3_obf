#!/usr/bin/env python3
"""Build/run a separate fragmenting outstation; the retained master stays unchanged.

Linux run uses a private user/network namespace with only loopback, or fails closed.
No proxy, packet injection, relay connection, switch operation or P4 support is added.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import time

from fragment_series_fixture.analyzer import analyze, sha

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / 'evidence/archive/full_read_endpoint'
PIN = '4648fcb898456d1cb70b5baecc38cc256c859c2e'
ROLE = '    const std::string role = argv[1], host = argv[2];'
CONFIG = '        config.outstation.params.allowUnsolicited = false;'


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def variant_source(text):
    if text.count(ROLE) != 1 or text.count(CONFIG) != 1 or 'maxTxFragSize =' in text:
        raise ValueError('retained source anchors changed')
    return text.replace(ROLE, ROLE + '\n    if (role != "outstation") return 64;').replace(
        CONFIG, CONFIG + '\n        config.outstation.params.maxTxFragSize = 128;')


def retained_identity(manifest_path):
    manifest = json.loads(Path(manifest_path).read_text())
    binary = Path(manifest['binary']).resolve()
    library = binary.parent / 'cpp/lib/libopendnp3.so'
    include = binary.parent.parent / 'source/cpp/lib/include'
    endpoint = ARCHIVE / 'endpoint'
    checks = dict(pinned_commit=manifest['opendnp3_commit'] == PIN,
                  unchanged_master=sha(binary) == manifest['binary_sha256'],
                  unchanged_library=sha(library) == manifest['library_sha256'])
    for name in ('FullReadGate.cpp', 'DecoyGateCommandHandler.h'):
        checks[name] = sha(endpoint / name) == manifest['sources'][name]
    if not all(checks.values()):
        raise ValueError('retained build identity failed: %r' % checks)
    return manifest, binary, library, include, checks


def build(work, git_source, manifest_path):
    manifest, master, library, include, checks = retained_identity(manifest_path)
    # Compare every retained project header to the pinned archive. Do not fetch or install.
    archive = subprocess.check_output(['git', '-C', str(git_source), 'archive', PIN, 'cpp/lib/include'])
    headers = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            if member.isfile():
                data = tar.extractfile(member).read()
                local = include / Path(member.name).relative_to('cpp/lib/include')
                if local.read_bytes() != data:
                    raise ValueError('retained header differs from pinned source: ' + member.name)
                headers[member.name] = sha(local)
    if not headers:
        raise ValueError('pinned include archive is empty')
    work = Path(work).resolve()
    work.mkdir(parents=True, exist_ok=False)
    original = ARCHIVE / 'endpoint/FullReadGate.cpp'
    variant = work / 'FullReadFragmentOutstation.cpp'
    variant.write_text(variant_source(original.read_text()))
    (work / 'DecoyGateCommandHandler.h').write_bytes((ARCHIVE / 'endpoint/DecoyGateCommandHandler.h').read_bytes())
    compiler = Path('/usr/bin/c++')
    binary, obj = work / 'fragment_series_outstation', work / 'outstation.o'
    commands = [[str(compiler), '-O3', '-DNDEBUG', '-I' + str(include), '-c', str(variant), '-o', str(obj)],
                [str(compiler), '-O3', '-DNDEBUG', str(obj), '-o', str(binary),
                 '-Wl,-rpath,' + str(library.parent), str(library)]]
    version = subprocess.check_output([str(compiler), '--version'], universal_newlines=True)
    with (work / 'build.log').open('w') as log:
        for cmd in commands:
            log.write(json.dumps(cmd) + '\n'); log.flush()
            subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, check=True)
    current, _, _, _, _ = retained_identity(manifest_path)
    if current != manifest:
        raise ValueError('retained build manifest changed during isolated compilation')
    result = dict(schema='lin-fragment-series-build-v1', hardware=False, status='PASS',
                  opendnp3_commit=PIN, max_tx_fragment_size=128, binary=str(binary), binary_sha256=sha(binary),
                  original_master=str(master), original_master_sha256=sha(master),
                  original_library=str(library), original_library_sha256=sha(library),
                  original_manifest=str(Path(manifest_path).resolve()), original_manifest_sha256=sha(manifest_path),
                  original_source_sha256=sha(original), variant_source_sha256=sha(variant),
                  variant_source=str(variant), original_identity_checks=checks,
                  header_archive_sha256=hashlib.sha256(archive).hexdigest(), pinned_header_sha256=headers,
                  commands=commands, compiler_version=version,
                  source_changes=['Reject roles other than outstation before manager construction.',
                                  'Set outstation maxTxFragSize to128 octets; database/request/receiver logic unchanged.'],
                  runner_sha256=sha(__file__))
    save(work / 'build.json', result)
    return result


def verify_build(path):
    data = json.loads(Path(path).read_text())
    original, master, library, _, _ = retained_identity(data['original_manifest'])
    checks = dict(master=sha(master) == data['original_master_sha256'],
                  library=sha(library) == data['original_library_sha256'],
                  variant=sha(data['binary']) == data['binary_sha256'],
                  variant_source=sha(data['variant_source']) == data['variant_source_sha256'],
                  original_manifest=sha(data['original_manifest']) == data['original_manifest_sha256'])
    if not all(checks.values()):
        raise ValueError('isolated build identity changed: %r' % checks)
    return data, checks


def json_command(args):
    return json.loads(subprocess.check_output(args, universal_newlines=True))


def namespace_guard(host_netns):
    current = os.readlink('/proc/self/ns/net')
    if current == host_netns:
        raise ValueError('refusing to run in the original network namespace')
    before = json_command(['ip', '-j', 'link', 'show'])
    if [link['ifname'] for link in before] != ['lo']:
        raise ValueError('private network namespace contains an interface other than lo')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    addresses = json_command(['ip', '-j', 'addr', 'show'])
    if any(entry['ifname'] != 'lo' or any(addr.get('scope') != 'host' for addr in entry['addr_info']) for entry in addresses):
        raise ValueError('private namespace has a non-loopback address')
    routes = json_command(['ip', '-j', 'route', 'show', 'table', 'all'])
    if any(route.get('dev') != 'lo' for route in routes):
        raise ValueError('private namespace has a non-loopback route')
    return dict(host_network_namespace=host_netns, private_network_namespace=current,
                links=before, addresses=addresses, routes=routes, checked_before_endpoint_start=True)


def finish_process(process, graceful_signal=None):
    if process is None:
        return None
    if process.poll() is None and graceful_signal is not None:
        process.send_signal(graceful_signal)
    try:
        return process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            return process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.wait(timeout=2)


def namespace_run(build_path, output, host_netns):
    output = Path(output).resolve()
    build_record, identity_before = verify_build(build_path)
    guard = namespace_guard(host_netns)
    save(output / 'namespace.json', guard)
    stop = output / 'stop'
    commands = dict(capture=['dumpcap', '-q', '-i', 'lo', '-F', 'pcap', '-f', 'tcp port 20000', '-w', '-'],
                    outstation=[build_record['binary'], 'outstation', '127.0.0.1', '20000', str(stop), '15', 'large'],
                    master=[build_record['original_master'], 'master', '127.0.0.1', '20000', str(stop), '1', 'integrity', '1000'])
    capture = outstation = master = None
    result = dict(schema='lin-fragment-series-run-v1', hardware=False, commands=commands,
                  namespace=guard, build_manifest=str(Path(build_path).resolve()), build_manifest_sha256=sha(build_path),
                  identity_before=identity_before, runner_sha256=sha(__file__))
    try:
        env = dict(os.environ, FULL_READ_GATE='1')
        # Keep the original binary's embedded RUNPATH. Do not redirect it to a rebuilt library.
        if env.get('LD_LIBRARY_PATH') or env.get('LD_PRELOAD'):
            raise ValueError('refusing inherited loader overrides')
        with (output / 'capture_ns.pcap').open('wb') as pcap, (output / 'dumpcap.log').open('w') as cap_log, \
             (output / 'outstation.log').open('w') as station_log, (output / 'master.log').open('w') as master_log:
            capture = subprocess.Popen(commands['capture'], stdout=pcap, stderr=cap_log)
            time.sleep(0.5)
            if capture.poll() is not None:
                raise ValueError('dumpcap failed before endpoint startup')
            outstation = subprocess.Popen(commands['outstation'], stdout=station_log, stderr=subprocess.STDOUT, env=env)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and outstation.poll() is None:
                if 'READY' in (output / 'outstation.log').read_text():
                    break
                time.sleep(0.02)
            else:
                raise ValueError('separate outstation did not become READY')
            master = subprocess.Popen(commands['master'], stdout=master_log, stderr=subprocess.STDOUT, env=env)
            result['master_rc'] = master.wait(timeout=10)
            stop.touch()
            result['outstation_rc'] = outstation.wait(timeout=3)
            time.sleep(0.2)
    except Exception as error:
        result['error'] = '%s: %s' % (type(error).__name__, error)
    finally:
        stop.touch()
        result['master_rc'] = finish_process(master)
        result['outstation_rc'] = finish_process(outstation)
        result['dumpcap_rc'] = finish_process(capture, signal.SIGINT)
        _, result['identity_after'] = verify_build(build_path)
        result['status'] = 'PASS' if not result.get('error') and all(result.get(k) == 0 for k in ('master_rc', 'outstation_rc', 'dumpcap_rc')) else 'FAIL'
        save(output / 'run.json', result)
    return 0 if result['status'] == 'PASS' else 1


def run(build_path, output):
    if sys.platform != 'linux':
        raise ValueError('private namespace execution requires Linux; no host-network fallback')
    build_record, _ = verify_build(build_path)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    host_netns = os.readlink('/proc/self/ns/net')
    cmd = ['unshare', '-rn', sys.executable, str(Path(__file__).resolve()), '_namespace',
           '--build-manifest', str(Path(build_path).resolve()), '--output', str(output), '--host-netns', host_netns]
    process = subprocess.Popen(cmd, start_new_session=True)
    try:
        returncode = process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)
        returncode = 124
    save(output / 'outer_run.json', dict(command=cmd, returncode=returncode,
                                        host_network_namespace=host_netns, hardware=False))
    if returncode:
        return returncode
    report = analyze(output / 'capture_ns.pcap', output / 'master.log', ARCHIVE / 'endpoint/FullReadGate.cpp')
    fragments = report['response_series']['fragments']
    report['checks']['all_application_fragments_at_most128'] = all(m['application_octets'] <= 128 for m in fragments)
    report['checks']['run_and_identity_passed'] = json.loads((output / 'run.json').read_text())['status'] == 'PASS'
    report['status'] = 'PASS' if all(report['checks'].values()) else 'FAIL'
    report['build_identity'] = dict(original_master_sha256=build_record['original_master_sha256'],
                                    original_library_sha256=build_record['original_library_sha256'],
                                    variant_binary_sha256=build_record['binary_sha256'],
                                    original_master_arguments=['master', '127.0.0.1', '20000', str(output / 'stop'), '1', 'integrity', '1000'])
    save(output / 'analysis.json', report)
    print(json.dumps(dict(status=report['status'], checks=report['checks'],
                          fragment_octets=[m['application_octets'] for m in fragments],
                          first_clrt_ns=report['response_series']['first_response_clrt_ns'],
                          completion_clrt_ns=report['response_series']['complete_response_clrt_ns'],
                          inter_fragment_gaps=report['response_series']['inter_fragment_gaps']), indent=2))
    return 0 if report['status'] == 'PASS' else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    build_parser = sub.add_parser('build')
    build_parser.add_argument('--work', type=Path, required=True)
    build_parser.add_argument('--git-source', type=Path, default=Path('/home/philip/Projects/opendnp3-community'))
    build_parser.add_argument('--original-manifest', type=Path, default=ARCHIVE / 'retained_build_manifest.json')
    for name in ('run', '_namespace'):
        runner = sub.add_parser(name)
        runner.add_argument('--build-manifest', type=Path, required=True)
        runner.add_argument('--output', type=Path, required=True)
        if name == '_namespace':
            runner.add_argument('--host-netns', required=True)
    analyze_parser = sub.add_parser('analyze')
    analyze_parser.add_argument('--capture', type=Path, required=True)
    analyze_parser.add_argument('--master-log', type=Path, required=True)
    analyze_parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == 'build':
        print(json.dumps(build(args.work, args.git_source, args.original_manifest), indent=2))
        return 0
    if args.command == 'run':
        return run(args.build_manifest, args.output)
    if args.command == '_namespace':
        return namespace_run(args.build_manifest, args.output, args.host_netns)
    report = analyze(args.capture, args.master_log, ARCHIVE / 'endpoint/FullReadGate.cpp')
    save(args.output, report)
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
