"""Observe actual egress intrinsic length; no admission or protocol qualification."""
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
import traceback

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'p4/probes/egress_packet_length.p4'
SOURCE_SHA256 = '098aced272ca2fdfdd1851c480975c349ca7f10015e78b53b6cf764d1775811d'
SHARED_SHA256 = 'f965578f82197cc92a8c9211d9920bfac0fe7ea96d076f26c3a61725712847b7'
PREFIX = bytes.fromhex('4c50')
PORTS = (9, 48, 64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


if sha((ROOT / 'lin/model_crc_shared_probe.py').read_bytes()) != SHARED_SHA256:
    raise ValueError('reviewed private SDK helper differs')
sys.path.insert(0, str(ROOT / 'lin'))
import model_crc_shared_probe as shared


def verify_inputs():
    if sha(SOURCE.read_bytes()) != SOURCE_SHA256:
        raise ValueError('egress length measurement source differs')
    if sha((ROOT / 'lin/model_crc_shared_probe.py').read_bytes()) != SHARED_SHA256:
        raise ValueError('reviewed private SDK helper differs')
    return dict(shared.verify_helpers(), **{'lin/model_crc_shared_probe.py': SHARED_SHA256})


def case_matrix():
    sample = shared.fixtures.load_vectors(0)['samples'][0]
    native = bytes.fromhex(sample['native_pieces'][0])
    if len(native) != 292 or sha(native) != shared.REPRESENTATIVE_SHA256:
        raise ValueError('measurement representative differs')
    shared.fixtures.std.deframe(native)
    return [dict(name=name, port=port, native_bytes=len(body),
                 input=(b'\0' if port == 48 else b'') + body)
            for name, port, body in (('public-native292', 64, native),
                                     ('public-truncated291', 64, native[:-1]),
                                     ('private-phase0-native292', 48, native),
                                     ('private-phase0-truncated291', 48, native[:-1]))]


def preflight():
    helpers = verify_inputs()
    cases = case_matrix()
    return dict(schema='egress-length-measurement-v1', status='offline-preflight-only',
                model_execution=False, hardware=False, measurement_complete=False,
                admission_qualified=False, protocol_qualified=False,
                source_sha256=SOURCE_SHA256, driver_sha256=sha(Path(__file__).read_bytes()),
                helper_sha256=helpers, fixture_sha256=shared.fixtures.FIXTURE_SHA256[0],
                representative_native_sha256=shared.REPRESENTATIVE_SHA256,
                planned_case_count=len(cases), known_ingress_prefix_hex=PREFIX.hex(), ports=list(PORTS),
                cases=[dict(name=case['name'], port=case['port'], native_bytes=case['native_bytes'],
                            sent_bytes=len(case['input']), input_sha256=sha(case['input'])) for case in cases],
                scope='measurement only; observed length is not an admission, TCP, timing, N or hardware result')


def measure_output(case, captured):
    if set(captured) != set(PORTS) or captured[48] or captured[64] or len(captured[9]) != 1:
        raise AssertionError('measurement requires exactly one output on port 9 only')
    output = captured[9][0]
    if len(output) != len(case['input']) + 4 or output[2:4] != PREFIX or output[4:] != case['input']:
        raise AssertionError('observed output changed native bytes, known ingress prefix, or length')
    observed = struct.unpack('>H', output[:2])[0]
    return dict(observed_pkt_length=observed, observed_pkt_length_hex=output[:2].hex(),
                observed_minus_sent_bytes=observed - len(case['input']),
                sent_bytes=len(case['input']), actual_output_bytes=len(output),
                ingress_prefix_bytes=2, egress_observation_bytes=2,
                native_and_phase_bytes_preserved=True, admission_qualified=False,
                observation_recorded=True)


def verify_build(build):
    compiler = shared.load_compiler()
    compiled = build / 'compile_local'
    evidence = compiler.verify_evidence(compiled, source_root=build)
    manifest = shared.read_json(compiled / 'manifest.json')
    if (not evidence.get('compiled_artifacts_verified') or manifest.get('source_sha256') != SOURCE_SHA256
            or manifest.get('source_files') != {Path(manifest['source']).name: SOURCE_SHA256}
            or not re.fullmatch(r'p4c 9\.13\.2(?:\s.*)?', manifest.get('compiler', ''))
            or manifest.get('exit_code') != 0 or manifest.get('milestone') != 'primitive_compiled'
            or set(compiler.pipeline_contexts(compiled / 'out')) != {'p0'}):
        raise ValueError('requires the original successful SDE 9.13.2 egress length probe build')
    return compiler, manifest, evidence


def verify_runtime(build, output, parent, driver_hash):
    if sha(Path(__file__).read_bytes()) != driver_hash:
        raise ValueError('driver differs from externally frozen hash')
    namespace = shared.private_namespace(parent, os.environ, os.readlink('/proc/self/ns/net'),
                                         {name for _, name in socket.if_nameindex()}, sys.platform)
    compiler, manifest, evidence = verify_build(build)
    compiled = build / 'compile_local'; out = compiled / 'out'
    binding_path = output / 'model_config_binding.json'; binding = shared.read_json(binding_path)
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
    expected, program = shared.derive_config(shared.read_json(out / relative), out, compiler.pipeline_contexts(out))
    if shared.read_json(output / 'noagent.conf') != expected or os.environ.get('PROG') != program:
        raise ValueError('private config is not the exact verified compiler derivation')
    ports = {'PortToVeth': [dict(device_port=p, veth1=2 * p, veth2=2 * p + 1) for p in PORTS]}
    if shared.read_json(output / 'ports.json') != ports or Path(os.environ.get('OUT', '')).resolve() != output:
        raise ValueError('private port map/output mismatch')
    install = Path(manifest['compiler_path']).resolve().parent.parent
    if (Path(os.environ.get('SDE_INSTALL', '')).resolve() != install
            or Path(os.environ.get('SDE', '')).resolve() != install.parent):
        raise ValueError('running SDE differs from verified compiler installation')
    commands = {
        'tofino-model': ['--no-cli', '-d', '1', '-k', '1', '-f', str(output / 'ports.json'),
                         '--p4-target-config', str(output / 'noagent.conf'), '--install-dir', str(install),
                         '--chip-type', '2', '--log-dir', '.', '--pkt-log-len', '256', '--pkt-log-len', '4096'],
        'bf_switchd': ['--install-dir', str(install), '--conf-file', str(output / 'noagent.conf'),
                       '--init-mode=cold', '--status-port', '7777', '--background'],
    }
    processes = shared.verify_processes(shared.running_processes(), commands, install, namespace['netns'])
    return dict(namespace=namespace, compiler_evidence=evidence, compiler_sha256=manifest['compiler_sha256'],
                compile_manifest_sha256=sha((compiled / 'manifest.json').read_bytes()), binding=binding,
                config_binding_sha256=sha(binding_path.read_bytes()), processes=processes,
                passive_log_override=os.environ['MODEL_EXTRA'], driver_sha256=driver_hash)


def run_sdk(build, parent, driver_hash):
    output = Path(os.environ['OUT']).resolve()
    report_path = output / 'egress_packet_length.json'; raw_path = output / 'egress_packet_length_raw.jsonl'
    if report_path.exists() or raw_path.exists():
        raise ValueError('exclusive measurement output files already exist')
    report = dict(schema='egress-length-measurement-v1', status='starting', hardware=False,
                  model_execution=False, measurement_complete=False, admission_qualified=False,
                  protocol_qualified=False, cases=[])
    with report_path.open('x') as destination, raw_path.open('x') as raw:
        try:
            report.update(preflight()); report.update(status='verifying-runtime', cases=[])
            report['runtime'] = verify_runtime(build.resolve(), output, parent, driver_hash)
            from model_driver import Model
            import model_log_view as view
            log = view.log_path(output)
            if log is None or log.is_symlink() or log.resolve().parent != output or view.records_since(log, 0):
                raise ValueError('one private model log without pre-driver ingress is required')
            report.update(model_execution=True, status='measuring', model_log=log.name)
            model = Model(ports=list(PORTS), settle=.2)
            if model.port_errors:
                raise ValueError('private port enable errors: ' + repr(model.port_errors))
            model.drain(PORTS)
            for case in case_matrix():
                offset, idle = view.wait_idle(log, quiet=.01, timeout=2)
                if not idle or offset is None:
                    raise AssertionError('model log did not become idle before input')
                model.send(case['port'], case['input'])
                captured = model.capture(PORTS, timeout=.06, quiet=.005)
                row = {key: value for key, value in case.items() if key != 'input'}
                row.update(input_hex=case['input'].hex(), input_sha256=sha(case['input']),
                           actual_frames_hex={str(p): [f.hex() for f in captured[p]] for p in PORTS},
                           log_start=offset, observation_recorded=False)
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
                    raise AssertionError('model log did not become idle after input')
                row.update(shared.match_ingress(records, case))
                row.update(measure_output(case, captured))
            verify_inputs()
            report.update(status='measurements-recorded', measurement_complete=True,
                          observed_minus_sent_bytes=sorted({row['observed_minus_sent_bytes'] for row in report['cases']}))
        except Exception as error:
            report.update(status='measurement-failed', error=type(error).__name__ + ': ' + str(error),
                          traceback=traceback.format_exc())
        finally:
            raw.flush(); report['raw_capture_sha256'] = sha(raw_path.read_bytes())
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
    return 0 if args.preflight or result['measurement_complete'] else 1


if __name__ == '__main__':
    sys.exit(main())
