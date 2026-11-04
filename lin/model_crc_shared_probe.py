"""Strict shared-lookahead SDK diagnostic, with an explicit offline preflight.

This does not qualify N, TCP, timing, stream state or hardware. The first two
output bytes are observed diagnostics, not an independently qualified residual.
"""
import argparse
from collections import Counter
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'p4/probes/split_crc_shared_lookahead.p4'
SOURCE_SHA256 = 'c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043'
PORTS = (9, 48, 64)
REPRESENTATIVE = 'policy0-sample0'
REPRESENTATIVE_SHA256 = 'f33c3c6f9a4b41232f23bf9bd7cf212d15fdf8c0d1e98ef07af41d80c19d1c61'
HELPERS = {
    'lin/model_read_padding.py': '73868cec8c582f50a23336a0d15f5cf2d39f159551fe338e9f1c47d804e1086f',
    'scripts/model/model_driver.py': '57b80b149895ca3ab4ce7c8f75389223db2d538594ef4eaf24b75130965eee60',
    'scripts/model/model_log_view.py': 'f027e43ab4b6e394dd969742eeebaf5288e8d8c6ae6630178cd84c8256e8a730',
    'scripts/model/reset_application_check.py': '716426bf91239b18f3d4e1e01c103d8bed1249c859397079489d707cf718075f',
    'scripts/model/dnp3_std.py': '31d3e1cc9ae68de346fa814d78bad896eefdc73cedb89a0ef6ecf56916f5c67a',
    'scripts/build.py': '8462fb9cc3e8866342d2412a61e8b6aeb70b51c53198a599c9890be2739f8a47',
    'scripts/model/model_config.py': '0d1c7e6bee69057735a5a418a3db613f2f0ae11c2e4ff64814587403a29625b9',
    'scripts/model/launch_model.sh': '4c0ec2674eba8d2ebcb75493b37e8ff6038213835af3190218befad75f4da0fe',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_helpers():
    for relative, expected in HELPERS.items():
        if sha((ROOT / relative).read_bytes()) != expected:
            raise ValueError('reviewed helper differs: ' + relative)
    if sha(SOURCE.read_bytes()) != SOURCE_SHA256:
        raise ValueError('frozen probe source differs')
    return dict(HELPERS)


verify_helpers()  # Check identities before importing the fixture encoder/checker.
sys.path.insert(0, str(ROOT / 'scripts/model'))
sys.path.insert(0, str(ROOT / 'lin'))
import model_read_padding as fixtures


def case_matrix():
    result = []

    def append_group(identity, kind, native, drop_phase=None, **extra):
        for port, phase in ((64, 0), (48, 0), (48, 1), (48, 2), (48, 3)):
            drop = drop_phase is True or (type(drop_phase) is int and phase == drop_phase)
            result.append(dict(name=identity + '-' + kind + extra.get('suffix', '') + '-p%d-%d' % (port, phase),
                               fixture=identity, kind=kind, port=port, phase=phase, native=native,
                               input=(bytes([phase]) if port == 48 else b'') + native,
                               drop=drop, **extra))

    representative = None
    for policy in (0, 1):
        vectors = fixtures.load_vectors(policy)
        for sample in vectors['samples']:
            native = bytes.fromhex(sample['native_pieces'][0])
            if len(native) != 292:
                raise ValueError('native first fixture is not 292 bytes')
            fixtures.std.deframe(native)
            identity = 'policy%d-sample%d' % (policy, sample['id'])
            append_group(identity, 'native', native)
            if identity == REPRESENTATIVE:
                representative = native
    if representative is None or sha(representative) != REPRESENTATIVE_SHA256:
        raise ValueError('negative representative differs')
    for block in range(14):
        for kind, offset in (('block-data', 0), ('block-crc', 16)):
            changed = bytearray(representative)
            changed[28 + block * 18 + offset] ^= 1
            append_group(REPRESENTATIVE, kind, bytes(changed), block // 4,
                         block=block, suffix='-%d' % block)
    for kind, offset in (('tail-data', 280), ('tail-crc', 290)):
        changed = bytearray(representative); changed[offset] ^= 1
        append_group(REPRESENTATIVE, kind, bytes(changed), 3)
    for offset in (38, 40, 281):
        changed = bytearray(representative); changed[offset] ^= 1
        start, end = (28, 44) if offset < 280 else (280, 290)
        changed[end:end + 2] = struct.pack('<H', fixtures.std.crc(changed[start:end]))
        append_group(REPRESENTATIVE, 'raw-anchor', bytes(changed), True, suffix='-%d' % offset)
    for length in (14, 27, 28, 45, 46, 99, 100, 171, 172, 279, 280, 291):
        append_group(REPRESENTATIVE, 'truncated', representative[:length], True, suffix='-%d' % length)
    for phase in (4, 255):
        result.append(dict(name=REPRESENTATIVE + '-invalid-phase-%d' % phase,
                           fixture=REPRESENTATIVE, kind='invalid-phase', port=48, phase=phase,
                           native=representative, input=bytes([phase]) + representative, drop=True))
    return result


def preflight():
    helpers = verify_helpers()
    cases = case_matrix()
    return dict(schema='shared-crc-model-diagnostic-v1', status='offline-preflight-only',
                model_execution=False, hardware=False, source_sha256=SOURCE_SHA256,
                driver_sha256=sha(Path(__file__).read_bytes()), helper_sha256=helpers,
                fixture_sha256=fixtures.FIXTURE_SHA256, cases=len(cases),
                planned_case_count=len(cases),
                case_kinds=dict(Counter(case['kind'] for case in cases)),
                expected_drops=sum(case['drop'] for case in cases),
                expected_admissions=sum(not case['drop'] for case in cases),
                positive_fixture_count=32, positive_visits_per_fixture=5,
                negative_representative=REPRESENTATIVE, negative_representative_sha256=REPRESENTATIVE_SHA256,
                negative_scope='one pinned representative only; not all-fixture negative SDK coverage',
                ports=list(PORTS), absolute_checksum_qualified=False,
                scope='shared lookahead bytes/phase CRC guards only; no full N, TCP, state, timing or hardware qualification')


def check_output(case, captured, sums):
    if set(captured) != set(PORTS) or captured[48] or captured[64]:
        raise AssertionError('unexpected capture port or duplicate/private/public output')
    if case['drop']:
        if captured[9]:
            raise AssertionError('expected drop has actual output')
        return dict(expected_drop_observed=True, absolute_checksum_qualified=False)
    if len(captured[9]) != 1:
        raise AssertionError('admitted case requires exactly one raw output')
    frame = captured[9][0]
    if len(frame) != len(case['input']) + 2 or frame[2:] != case['input']:
        raise AssertionError('raw output differs: phase/native bytes, length, or emitted lookahead views')
    key, checksum = sha(case['native']), frame[:2].hex()
    existing = sums.setdefault(key, dict(raw_checksum_hex=checksum, visits=[]))
    if existing['raw_checksum_hex'] != checksum:
        raise AssertionError('diagnostic checksum differs across phases for identical native bytes')
    existing['visits'].append(dict(case=case['name'], port=case['port'], phase=case['phase']))
    return dict(native_and_phase_bytes_preserved=True, raw_checksum_hex=checksum,
                absolute_checksum_qualified=False)


def match_ingress(records, case):
    if len(records) != 1 or records[0]['pipe'] != 0 or records[0]['port'] != case['port']:
        raise AssertionError('expected exactly one matching ingress record, without extra traversals')
    dumped = bytes.fromhex(records[0]['frame'])
    if dumped == case['input']:
        form = 'exact-input'
    elif dumped == case['input'] + b'\0' * 4:
        form = 'four-zero-fcs-log-suffix'
    elif len(case['input']) < 64 and dumped == case['input'].ljust(64, b'\0'):
        form = 'sdk-minimum-frame-zero-padding'
    else:
        raise AssertionError('full ingress bytes differ or model dump is truncated')
    return dict(ingress_full_input_matched=True, ingress_log_form=form,
                ingress_sent_bytes=len(case['input']), ingress_logged_bytes=len(dumped),
                ingress_zero_suffix_bytes=len(dumped) - len(case['input']))


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def load_compiler():
    spec = importlib.util.spec_from_file_location('_shared_crc_build', ROOT / 'scripts/build.py')
    compiler = importlib.util.module_from_spec(spec); spec.loader.exec_module(compiler)
    return compiler


def verify_build(build):
    build = Path(build).resolve()
    compiled = build / 'compile_local'
    compiler = load_compiler()
    evidence = compiler.verify_evidence(compiled, source_root=build)
    manifest = read_json(compiled / 'manifest.json')
    if (not evidence.get('compiled_artifacts_verified') or manifest.get('source_sha256') != SOURCE_SHA256
            or manifest.get('source_files') != {Path(manifest['source']).name: SOURCE_SHA256}
            or not re.fullmatch(r'p4c 9\.13\.2(?:\s.*)?', manifest.get('compiler', ''))
            or manifest.get('exit_code') != 0 or manifest.get('milestone') != 'primitive_compiled'):
        raise ValueError('requires the exact successful SDE 9.13.2 frozen probe build')
    inventory = compiler.pipeline_contexts(compiled / 'out')
    if set(inventory) != {'p0'}:
        raise ValueError('probe requires only p0')
    return compiler, manifest, evidence


def derive_config(original, out, inventory):
    expected = copy.deepcopy(original)
    seen = set()
    programs = []
    for device in expected['p4_devices']:
        device.pop('agent0', None)
        for program in device['p4_programs']:
            programs.append(program)
            program['bfrt-config'] = str(out / 'bfrt.json')
            if 'model_json_path' in program:
                program['model_json_path'] = str(out / 'share' / program['program-name'] / 'aug_model.json')
            for pipe in program['p4_pipelines']:
                name = pipe['p4_pipeline_name']
                if name not in inventory or name in seen:
                    raise ValueError('config pipeline mismatch')
                seen.add(name); context = inventory[name]
                pipe.update(context=str(out / context), config=str(out / context.parent / 'tofino.bin'), path=str(out))
    if len(programs) != 1 or seen != set(inventory):
        raise ValueError('config program/pipeline inventory mismatch')
    return expected, programs[0]['program-name']


def private_namespace(parent, env, netns, interfaces, platform):
    expected = {'lo'} | {'veth%d' % (2 * port + offset) for port in PORTS for offset in (0, 1)}
    if (platform != 'linux' or re.fullmatch(r'net:\[\d+\]', parent or '') is None
            or netns == parent or re.fullmatch(r'net:\[\d+\]', netns or '') is None
            or set(interfaces) != expected
            or env.get('MODEL_GRPC') != '127.0.0.1:50052'
            or env.get('DEV_PORTS', '').split() != ['9', '48', '64']
            or env.get('MODEL_EXTRA') != '--pkt-log-len 4096'
            or any(env.get(name) for name in ('PORT_MAP', 'MODEL_INT_PORT_LOOP', 'MODEL_NO_PORTMAP',
                                              'DEFENSE4_HW_AUTHORIZED'))):
        raise ValueError('requires exact private 9/48/64 namespace, parent identity and passive log override only')
    return dict(netns=netns, parent_netns=parent, interfaces=sorted(interfaces))


def running_processes():
    result = []
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            argv = [os.fsdecode(value) for value in (path / 'cmdline').read_bytes().split(b'\0') if value]
            if argv and Path(argv[0]).name in ('tofino-model', 'bf_switchd'):
                result.append(dict(pid=int(path.name), argv=argv,
                                   executable=str(Path(os.readlink(str(path / 'exe'))).resolve()),
                                   netns=os.readlink(str(path / 'ns/net'))))
        except (OSError, PermissionError):
            continue
    return result


def verify_processes(processes, commands, install, netns):
    if Counter(Path(row['argv'][0]).name for row in processes) != Counter(commands.keys()):
        raise ValueError('requires exactly the two private SDK processes')
    for row in processes:
        name = Path(row['argv'][0]).name
        executable = (install / 'bin' / name).resolve()
        if row['argv'][1:] != commands[name] or row['netns'] != netns or row['executable'] != str(executable):
            raise ValueError('actual private SDK command/config/namespace differs')
        row['executable_sha256'] = sha(executable.read_bytes())
    return processes


def verify_runtime(build, output, parent, driver_hash):
    env = os.environ
    if sha(Path(__file__).read_bytes()) != driver_hash:
        raise ValueError('driver differs from the externally frozen driver hash')
    namespace = private_namespace(parent, env, os.readlink('/proc/self/ns/net'),
                                  {name for _, name in socket.if_nameindex()}, sys.platform)
    compiler, manifest, evidence = verify_build(build)
    compiled = build / 'compile_local'; out = compiled / 'out'
    binding_path = output / 'model_config_binding.json'; binding = read_json(binding_path)
    relative = binding.get('original_config', '')
    if not relative or Path(relative).is_absolute() or '..' in Path(relative).parts:
        raise ValueError('invalid original config path')
    if (binding.get('schema') != 'private-model-config-v1' or binding.get('source_sha256') != SOURCE_SHA256
            or binding.get('compile_manifest_sha256') != sha((compiled / 'manifest.json').read_bytes())
            or Path(binding.get('selected_out', '')).resolve() != out
            or binding.get('derived_config') != 'noagent.conf'
            or binding.get('original_config_sha256') != manifest['artifact_sha256'].get(relative)
            or sha((out / relative).read_bytes()) != binding.get('original_config_sha256')
            or sha((output / 'noagent.conf').read_bytes()) != binding.get('derived_config_sha256')):
        raise ValueError('compiler/model binding mismatch')
    expected, program = derive_config(read_json(out / relative), out, compiler.pipeline_contexts(out))
    if read_json(output / 'noagent.conf') != expected or env.get('PROG') != program:
        raise ValueError('private config is not the exact verified compiler derivation')
    ports = {'PortToVeth': [dict(device_port=p, veth1=2 * p, veth2=2 * p + 1) for p in PORTS]}
    if read_json(output / 'ports.json') != ports or Path(env.get('OUT', '')).resolve() != output:
        raise ValueError('private port map/output mismatch')
    install = Path(manifest['compiler_path']).resolve().parent.parent
    if (Path(env.get('SDE_INSTALL', '')).resolve() != install
            or Path(env.get('SDE', '')).resolve() != install.parent):
        raise ValueError('running SDE differs from verified compiler installation')
    commands = {
        'tofino-model': ['--no-cli', '-d', '1', '-k', '1', '-f', str(output / 'ports.json'),
                         '--p4-target-config', str(output / 'noagent.conf'), '--install-dir', str(install),
                         '--chip-type', '2', '--log-dir', '.', '--pkt-log-len', '256', '--pkt-log-len', '4096'],
        'bf_switchd': ['--install-dir', str(install), '--conf-file', str(output / 'noagent.conf'),
                       '--init-mode=cold', '--status-port', '7777', '--background'],
    }
    processes = verify_processes(running_processes(), commands, install, namespace['netns'])
    header = install / 'share/p4c/p4include/tofino1_base.p4'
    contract = dict(available=header.is_file(), absolute_checksum_qualified=False,
                    reason='initial accumulator and negative-zero representation are not independently qualified by this driver')
    if header.is_file():
        text = header.read_text(); start = text.index('extern Checksum')
        contract.update(header_sha256=sha(header.read_bytes()), excerpt=text[start:text.index('}', start) + 1])
    return dict(namespace=namespace, compiler_evidence=evidence, compile_manifest_sha256=sha((compiled / 'manifest.json').read_bytes()),
                compiler_sha256=manifest['compiler_sha256'], binding=binding,
                config_binding_sha256=sha(binding_path.read_bytes()), processes=processes,
                checksum_contract=contract, passive_log_override=env['MODEL_EXTRA'], driver_sha256=driver_hash)


def run_sdk(build, parent, driver_hash):
    output = Path(os.environ['OUT']).resolve()
    report_path = output / 'crc_shared_model.json'; raw_path = output / 'crc_shared_raw_frames.jsonl'
    if report_path.exists() or raw_path.exists():
        raise ValueError('exclusive diagnostic output files already exist')
    report = dict(schema='shared-crc-model-diagnostic-v1', status='starting', hardware=False,
                  model_execution=False, passed=False, cases=[], absolute_checksum_qualified=False)
    with report_path.open('x') as destination, raw_path.open('x') as raw:
        try:
            report.update(preflight()); report.update(status='verifying-runtime', cases=[])
            report['runtime'] = verify_runtime(Path(build).resolve(), output, parent, driver_hash)
            from model_driver import Model
            import model_log_view as view
            log = view.log_path(output)
            if log is None or log.is_symlink() or log.resolve().parent != output or view.records_since(log, 0):
                raise ValueError('one private model log without pre-driver ingress is required')
            report.update(model_execution=True, status='running', model_log=log.name)
            model = Model(ports=list(PORTS), settle=.2)
            if model.port_errors:
                raise ValueError('private port enable errors: ' + repr(model.port_errors))
            sums = {}
            model.drain(PORTS)
            for case in case_matrix():
                offset, idle = view.wait_idle(log, quiet=.01, timeout=2)
                if not idle or offset is None:
                    raise AssertionError('model log did not become idle before input')
                model.send(case['port'], case['input'])
                captured = model.capture(PORTS, timeout=.06, quiet=.005)
                row = {key: value for key, value in case.items() if key not in ('input', 'native')}
                row.update(input_hex=case['input'].hex(), input_sha256=sha(case['input']),
                           actual_frames_hex={str(p): [f.hex() for f in captured[p]] for p in PORTS},
                           log_start=offset, passed=False)
                report['cases'].append(row)
                raw.write(json.dumps(dict(row, observation='initial-capture'), sort_keys=True) + '\n'); raw.flush()
                deadline = time.monotonic() + 2
                while not view.records_since(log, offset) and time.monotonic() < deadline:
                    time.sleep(.005)
                end, idle = view.wait_idle(log, quiet=.01, timeout=2)
                extra = model.capture(PORTS, timeout=.03, quiet=.005)
                for port in PORTS:
                    captured[port].extend(extra[port])
                records = view.records_since(log, offset)
                row.update(log_end=end, model_log_idle=idle, ingress_records=records,
                           actual_frames_hex={str(p): [f.hex() for f in captured[p]] for p in PORTS})
                raw.write(json.dumps(dict(row, observation='complete-capture'), sort_keys=True) + '\n'); raw.flush()
                if not idle:
                    raise AssertionError(case['name'] + ': model log did not become idle')
                row.update(match_ingress(records, case))
                row.update(check_output(case, captured, sums), passed=True)
            for digest, group in sums.items():
                if not group['visits']:
                    raise AssertionError('missing checksum observation: ' + digest)
            verify_helpers()
            report.update(status='passed-diagnostic-only', passed=True, checksum_groups=sums)
        except Exception as error:
            report.update(status='failed', error=type(error).__name__ + ': ' + str(error), traceback=traceback.format_exc())
        finally:
            raw.flush()
            report['raw_capture_sha256'] = sha(raw_path.read_bytes())
            log_path = output / report['model_log'] if report.get('model_log') else None
            if log_path is not None and log_path.is_file():
                report.update(model_log_sha256=sha(log_path.read_bytes()), model_log_size=log_path.stat().st_size)
            destination.write(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--preflight', action='store_true')
    mode.add_argument('--sdk-run', action='store_true')
    parser.add_argument('--build', type=Path)
    parser.add_argument('--parent-netns')
    parser.add_argument('--driver-sha256')
    args = parser.parse_args(argv)
    if args.sdk_run and not all((args.build, args.parent_netns, args.driver_sha256)):
        parser.error('--sdk-run requires --build, --parent-netns and externally frozen --driver-sha256')
    result = run_sdk(args.build, args.parent_netns, args.driver_sha256) if args.sdk_run else preflight()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if args.preflight or result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
