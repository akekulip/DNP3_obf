#!/usr/bin/env python3
"""Compare initialization plans of c72 and a pinned candidate without contacting a switch.

Generalized copy of lin/verify_ack_initialization.py (kept unchanged as the ACK-bank record). The candidate
hash comes from LIN_PARITY_CANDIDATE_SHA256; LIN_PARITY_REMOVED optionally names one register the candidate
removes (empty: register inventory and reset values must be identical)."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys


REFERENCE_SHA256 = '97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e'
CANDIDATE_SHA256 = os.environ['LIN_PARITY_CANDIDATE_SHA256']
REMOVED = os.environ.get('LIN_PARITY_REMOVED') or None
# tables the candidate fills from the control plane instead of const entries (profile_rows.py): their writes are
# the only plan operations it may add, and the reference plan must have none
ADDED_TABLES = set(filter(None, (os.environ.get('LIN_PARITY_ADDED_TABLES') or '').split(',')))
# ports the candidate's build no longer declares (dead constants the bring-up used to read), and ports it selects at
# runtime instead of compiling in (the bring-up records them as 'runtime'); every other port must match exactly
REMOVED_PORTS = set(filter(None, (os.environ.get('LIN_PARITY_REMOVED_PORTS') or '').split(',')))
RUNTIME_PORTS = set(filter(None, (os.environ.get('LIN_PARITY_RUNTIME_PORTS') or '').split(',')))
ARMS = (('off', 0, 0), ('timing_only', 0, 1), ('size_only', 1, 0), ('combined', 1, 1))
DELAYS_MS = (5, 10, 15, 20)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def exact(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def freeze(value):
    """Retain all byte values and list ordering; never shorten a packet buffer."""
    if isinstance(value, bytes):
        return {'bytes_hex': value.hex()}
    if isinstance(value, (list, tuple)):
        return [freeze(item) for item in value]
    if isinstance(value, dict):
        return {key: freeze(item) for key, item in value.items()}
    if value is None or type(value) in (bool, int, str):
        return value
    raise TypeError('unsupported plan value: ' + type(value).__name__)


def clean_env():
    env = dict(os.environ)
    for key in ('DEFENSE4_HW_AUTHORIZED', 'PYTHONPATH', 'PYTHONHOME', 'LD_PRELOAD', 'LD_LIBRARY_PATH'):
        env.pop(key, None)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


def namespace_guard(host, raise_loopback=False):
    if not sys.platform.startswith('linux') or not host:
        raise ValueError('Linux and the original network namespace identity are required')
    current = os.readlink('/proc/self/ns/net')
    if current == host:
        raise ValueError('refusing the original network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show']))
    if [item['ifname'] for item in links] != ['lo']:
        raise ValueError('private network namespace must contain only lo')
    if raise_loopback:
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    addresses = json.loads(subprocess.check_output(['ip', '-j', 'addr', 'show']))
    routes = json.loads(subprocess.check_output(['ip', '-j', 'route', 'show', 'table', 'all']))
    if any(item['ifname'] != 'lo' or any(a['scope'] != 'host' for a in item['addr_info'])
           for item in addresses) or any(item.get('dev') != 'lo' for item in routes):
        raise ValueError('non-loopback address or route in private namespace')
    return dict(host=host, private=current, links=links, addresses=addresses, routes=routes)


def inventory(root, build, schemas):
    files = [p for p in (root / 'scripts').rglob('*')
             if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc']
    files += [build / name for name in ('response_only.p4', 'response_only.inputs.json',
                                      'supported_profile.json', 'compile_local/manifest.json')]
    pins = json.loads((build / 'supported_profile.json').read_text())['candidate']['artifact_sha256']['compile_local']
    files += [build / 'compile_local/out' / name for name in pins]
    files += [schemas / ('bf_rt_' + name + '_tf1.json') for name in ('mirror', 'pktgen', 'tm', 'port')]
    return {str(p.resolve()): sha(p) for p in sorted(set(files))}


def dry_arguments(out, schemas, pad, timing, delay_ms, expected):
    args = ['--build-out', str(out), '--fixed-schema-dir', str(schemas), '--master-port', '54321',
            '--pad-enable', str(pad), '--t-enabled', str(timing), '--t-gap', str(delay_ms * 1000000)]
    for name, digest in expected.items():
        args += ['--expect', name + '=' + digest]
    if any(arg == '--apply' or arg.startswith('--apply=') for arg in args):
        raise ValueError('hardware apply is forbidden')
    return args


def case_snapshot(args):
    guard = namespace_guard(args.host_netns)
    if os.environ.get('DEFENSE4_HW_AUTHORIZED') is not None:
        raise ValueError('hardware authorization must be absent')
    root, build, schemas = args.root.resolve(), args.build.resolve(), args.fixed_schema_dir.resolve()
    expected_source = REFERENCE_SHA256 if args.role == 'reference' else CANDIDATE_SHA256
    if sha(build / 'response_only.p4') != expected_source:
        raise ValueError('build source does not match the pinned ' + args.role)
    entrypoint = root / 'scripts/hardware/bringup_composite.py'
    spec = importlib.util.spec_from_file_location('ack_initialization_bringup', str(entrypoint))
    entry = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(entry)
    out = build / 'compile_local/out'
    entry.configure(out)  # Real source/artifact/profile binding and real readback selection.
    installer = entry.installer
    expected = {name: sha(out / name) for name in installer.REQUIRED_EXPECT}
    argv = dry_arguments(out, schemas, args.pad, args.timing, args.delay_ms, expected)
    parsed = installer.parse(argv)
    if parsed.apply or parsed.enable_pktgen or parsed.diag_mirror != 'absent':
        raise ValueError('only the default dry-run path is allowed')
    ports, errors = installer.build_ports_for(parsed)
    if errors:
        raise ValueError('port check failed: ' + repr(errors))
    ops = installer.plan(parsed, ports)
    errors = installer.tc.check_params(installer.params(parsed), timing_contract=parsed.timing_contract)
    errors += installer.offline(ops, parsed, ports)
    if errors:
        raise ValueError('offline schema/parameter check failed: ' + repr(errors))
    tables = json.loads((out / 'bfrt.json').read_text())['tables']
    registers = {table['name']: table for table in tables if table.get('table_type') == 'Register'}
    reset = {'p1.t_Ingress.' + name: value for name, value in installer.readback.T_REGISTER_INIT.items()}
    if set(reset) != {name for name in registers if name.startswith('p1.t_Ingress.')}:
        raise ValueError('actual compiled T register inventory differs from actual readback map')
    imported = {str(Path(mod.__file__).resolve()): sha(mod.__file__) for mod in list(sys.modules.values())
                if getattr(mod, '__file__', None) and str(Path(mod.__file__).resolve()).startswith(str(root) + os.sep)
                and Path(mod.__file__).suffix == '.py'}
    if any(name == 'switch' or name.startswith(('bfrt_grpc', 'grpc')) for name in sys.modules):
        raise ValueError('physical switch/BFRT client import is forbidden')
    snapshot = dict(status='PASS', hardware=False, namespace=guard, source_sha256=expected_source,
                    cli_arguments=argv, ports=freeze(ports), plan=freeze(ops),
                    optional_enable_plan=freeze(installer.tc.enable_ops(ports, timing_contract=parsed.timing_contract)),
                    plan_display=[installer.show(op) for op in ops], register_init_readback=reset,
                    compiled_registers=registers, imported_source_sha256=imported,
                    timing_contract=parsed.timing_contract)
    save(args.result, snapshot)


EXPECTED_PROFILE = []      # [(table, key, action)] from the candidate root's profile_rows.py, set by inside()


def _norm(value):
    return json.loads(json.dumps(value))


def check_added(reference, added):
    """The added writes must be the right ones, not merely on listed tables."""
    vs = [op for op in added if op['table'].endswith('.provenance_ports')]
    if 'e_ports' in RUNTIME_PORTS:
        ref = reference['ports']
        want = set(ref['e_ports']) | ({ref['e_relay_departure']} if isinstance(ref.get('e_relay_departure'), int) else set())
        got = [op['key'][0][1] for op in vs]
        if sorted(got) != sorted(want):   # independent of the builder: c72's compiled dispatch ports
            raise ValueError('value-set ports written %s, reference dispatch ports %s' % (sorted(got), sorted(want)))
    profile = [op for op in added if op not in vs]
    if profile or EXPECTED_PROFILE:
        got = sorted(_norm([op['table'], op['key'], op['action']]) for op in profile)
        n_rows = sorted(r for r in EXPECTED_PROFILE if r[0].startswith('p0.'))
        x_rows = sorted(r for r in EXPECTED_PROFILE if r[0].startswith('p1.'))
        if got not in (n_rows, sorted(n_rows + x_rows)):
            raise ValueError('profile writes differ from profile_rows.rows(): %d written, %d N + %d x expected'
                             % (len(got), len(n_rows), len(x_rows)))


def compare(reference, candidate):
    added = [op for op in candidate['plan'] if op.get('table') in ADDED_TABLES]
    check_added(reference, added)
    if any(op.get('table') in ADDED_TABLES for op in reference['plan']):
        raise ValueError('the reference plan already writes an added table')
    candidate = dict(candidate, plan=[op for op in candidate['plan'] if op.get('table') not in ADDED_TABLES])
    ref_ports, cand_ports = dict(reference['ports']), dict(candidate['ports'])
    for name in REMOVED_PORTS:
        if name not in ref_ports or name in cand_ports:
            raise ValueError('port %s: listed as removed but reference has it=%s, candidate has it=%s'
                             % (name, name in ref_ports, name in cand_ports))
        del ref_ports[name]
    for name in RUNTIME_PORTS:
        if cand_ports.get(name) != 'runtime' or ref_ports.get(name) in (None, 'runtime'):
            raise ValueError('port %s: listed as runtime but reference=%r candidate=%r'
                             % (name, ref_ports.get(name), cand_ports.get(name)))
        del ref_ports[name], cand_ports[name]
    if exact(ref_ports) != exact(cand_ports):
        raise ValueError('reference/candidate differ in ports')
    for key in ('plan', 'optional_enable_plan', 'timing_contract'):
        if exact(reference[key]) != exact(candidate[key]):
            raise ValueError('reference/candidate differ in ' + key)
    old, new = reference['register_init_readback'], candidate['register_init_readback']
    removed = {REMOVED} if REMOVED else set()
    if set(old) - set(new) != removed or set(new) - set(old):
        raise ValueError('unexpected initialization/readback inventory change')
    if exact({name: value for name, value in old.items() if name not in removed}) != exact(new):
        raise ValueError('surviving register reset/readback value changed')
    old_regs, new_regs = set(reference['compiled_registers']), set(candidate['compiled_registers'])
    if old_regs - new_regs != removed or new_regs - old_regs:
        raise ValueError('unexpected compiled register inventory change')
    return dict(status='PASS', plan_operations=len(reference['plan']), added_operations=added,
                removed_ports=sorted(REMOVED_PORTS), runtime_ports=sorted(RUNTIME_PORTS),
                full_ordered_plan_sha256=hashlib.sha256(exact(reference['plan'])).hexdigest(),
                full_ordered_plan_equal=True, optional_enable_plan_equal=True,
                removed_registers=sorted(removed), surviving_init_values_equal=True,
                register_aliases_created=False)


def run_logged(command, cwd, output):
    with output.open('x') as log:
        result = subprocess.run(command, cwd=str(cwd), env=clean_env(), stdout=log,
                                stderr=subprocess.STDOUT, timeout=45)
    record = dict(command=list(map(str, command)), cwd=str(cwd), exit_code=result.returncode,
                  output=output.name, output_sha256=sha(output))
    if result.returncode:
        raise ValueError('subprocess failed: ' + json.dumps(record))
    return record


def inside(args):
    output = args.output.resolve()
    save(output / 'namespace.json', namespace_guard(args.host_netns, raise_loopback=True))
    if os.environ.get('DEFENSE4_HW_AUTHORIZED') is not None:
        raise ValueError('hardware authorization must be absent')
    roots = [('reference', args.reference_root.resolve(), args.reference_build.resolve()),
             ('candidate', args.candidate_root.resolve(), args.candidate_build.resolve())]
    before = {role: inventory(root, build, args.fixed_schema_dir) for role, root, build in roots}
    save(output / 'input_sha256_before.json', before)
    report = dict(schema='lin-initialization-parity-v1', candidate_sha256=CANDIDATE_SHA256, removed=REMOVED, hardware=False, status='RUNNING', cases=[])
    written = set()
    if ADDED_TABLES - {t for t in ADDED_TABLES if t.endswith('.provenance_ports')}:
        spec = importlib.util.spec_from_file_location('candidate_profile_rows',
                                                      args.candidate_root.resolve() / 'scripts/model/profile_rows.py')
        rows_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rows_module)
        # rows.py and bringup_composite install these with the same qualified table and action names as rows()
        for table, key, action, _data, _priority in rows_module.rows():
            EXPECTED_PROFILE.append(_norm([table, [[f, v[0], v[1]] if isinstance(v, tuple) else [f, v, None]
                                                   for f, v in key], action]))
    try:
        for arm, pad, timing in ARMS:
            for delay in DELAYS_MS:
                pair = {}
                for role, root, build in roots:
                    label = '%s_D%d_%s' % (arm, delay, role)
                    record = output / (label + '.json')
                    command = [sys.executable, '-B', str(Path(__file__).resolve()), '_case', '--role', role,
                               '--root', str(root), '--build', str(build), '--fixed-schema-dir', str(args.fixed_schema_dir),
                               '--pad', str(pad), '--timing', str(timing), '--delay-ms', str(delay),
                               '--host-netns', args.host_netns, '--result', str(record)]
                    imported = run_logged(command, root, output / (label + '.import.log'))
                    data = json.loads(record.read_text())
                    cli = [sys.executable, '-B', str(root / 'scripts/hardware/bringup_composite.py')] + data['cli_arguments']
                    dry_run = run_logged(cli, root, output / (label + '.cli.log'))
                    console = (output / dry_run['output']).read_text()
                    if 'DRY-RUN: nothing written' not in console or 'PASS: every table, key, action, data field and register validated' not in console:
                        raise ValueError('CLI did not pass its real dry-run/name checks: ' + label)
                    shown = console.split('PLAN:', 1)[1].split('\n', 1)[1].split('NAME CHECK', 1)[0]
                    if [line.strip() for line in shown.splitlines() if line.strip()] != data['plan_display']:
                        raise ValueError('CLI operation display differs from captured full plan: ' + label)
                    pair[role] = data
                    report['cases'].append(dict(arm=arm, delay_ms=delay, role=role, snapshot=record.name,
                                                snapshot_sha256=sha(record), import_command=imported, cli_command=dry_run))
                    save(output / 'verification.json', report)
                result = compare(pair['reference'], pair['candidate'])
                written.update(op['table'] for op in result['added_operations'])
                save(output / ('%s_D%d_comparison.json' % (arm, delay)), result)
                print(arm, delay, result['status'], flush=True)
        if written != ADDED_TABLES:      # each listed table must be written in some arm (x's only where padding is on)
            raise ValueError('listed added tables never written: %s; written but unlisted: %s'
                             % (sorted(ADDED_TABLES - written), sorted(written - ADDED_TABLES)))
        after = {role: inventory(root, build, args.fixed_schema_dir) for role, root, build in roots}
        save(output / 'input_sha256_after.json', after)
        if before != after:
            raise ValueError('source, schema or compiled input changed during verification')
        report.update(status='PASS', paired_comparisons=16, dry_run_cases=32, inputs_unchanged=True)
    except Exception as error:
        report.update(status='FAIL', error='%s: %s' % (type(error).__name__, error))
    finally:
        save(output / 'verification.json', report)
    return 0 if report['status'] == 'PASS' else 1


def run(args):
    if not sys.platform.startswith('linux'):
        raise ValueError('Linux private namespace execution is required; no host fallback')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    script = Path(__file__).resolve()
    (output / 'runner.py').write_bytes(script.read_bytes())
    command = ['unshare', '-rn', sys.executable, '-B', str(script), '_inside',
               '--host-netns', os.readlink('/proc/self/ns/net')]
    for name in ('reference_root', 'reference_build', 'candidate_root', 'candidate_build', 'fixed_schema_dir', 'output'):
        command += ['--' + name.replace('_', '-'), str(getattr(args, name).resolve())]
    record = dict(command=command, hardware=False, runner_sha256=sha(script), authorization_cleared=True)
    with (output / 'console.log').open('x') as log:
        process = subprocess.Popen(command, env=clean_env(), stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            record['exit_code'] = process.wait(timeout=600)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            record.update(exit_code=124, error='outer deadline exceeded; process group killed')
    record['console_sha256'] = sha(output / 'console.log')
    save(output / 'run.json', record)
    return record['exit_code']


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    subs = parser.add_subparsers(dest='mode', required=True)
    for mode in ('run', '_inside'):
        sub = subs.add_parser(mode, allow_abbrev=False)
        for name in ('reference-root', 'reference-build', 'candidate-root', 'candidate-build', 'fixed-schema-dir', 'output'):
            sub.add_argument('--' + name, type=Path, required=True)
        if mode == '_inside':
            sub.add_argument('--host-netns', required=True)
    sub = subs.add_parser('_case', allow_abbrev=False)
    sub.add_argument('--role', choices=('reference', 'candidate'), required=True)
    for name in ('root', 'build', 'fixed-schema-dir', 'result'):
        sub.add_argument('--' + name, type=Path, required=True)
    for name in ('pad', 'timing'):
        sub.add_argument('--' + name, type=int, choices=(0, 1), required=True)
    sub.add_argument('--delay-ms', type=int, choices=DELAYS_MS, required=True)
    sub.add_argument('--host-netns', required=True)
    args = parser.parse_args()
    if args.mode == '_case':
        case_snapshot(args)
        return 0
    return run(args) if args.mode == 'run' else inside(args)


if __name__ == '__main__':
    raise SystemExit(main())
