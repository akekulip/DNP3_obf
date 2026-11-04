"""Qualify the explicit current build from its 17 latest model attempts.

Checks actual source, driver closure, scenario coverage, reset evidence and model-clock proofs.
Usage: python3 scripts/model/model_summary.py BUILD [--write] [--enforce]"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))         # run_model and record_closure, imported by name below
REQUIRED = ('smoke', 'packets', 'rearm', 'dup', 'repeat', 'select_lifecycle', 'control_timing', 'contention', 'abort')
RELAY_REQUIRED = REQUIRED + ('policy', 'policy_boundary', 'two_read_robust', 'smoke_sizeoff',
                             'abandon', 'relay_sbo', 'fin_busy')


def required_drivers(build):
    from model_profile import resolve
    inputs = json.loads((Path(build) / 'response_only.inputs.json').read_text())
    resolve(inputs, Path(build) / 'response_only.p4')
    return RELAY_REQUIRED + ('response_ready',)


def model_root(build):
    return ROOT / 'results/models' / Path(build).name


def _driver_names():
    import run_model
    return sorted(run_model.DRIVERS, key=len, reverse=True)


def attempts(build):
    # the driver is one of run_model's names, so model_abort_probe_x_m9_01_01 (build probe_x_m9_01) is not read as
    # an attempt of build m9_01 (found 2026-10-17: '.+' let efficiency-probe runs block m9_01's re-evaluation)
    pattern = re.compile(r'^model_(?P<driver>%s)_%s_(?P<n>\d\d)$'
                         % ('|'.join(map(re.escape, _driver_names())), re.escape(build.name)))
    for path in sorted(model_root(build).glob('model_*_%s_*' % build.name)):
        match = pattern.match(path.name)
        if not match or not path.is_dir():
            continue
        launch = path / 'launch_command.json'
        record = json.loads(launch.read_text()) if launch.is_file() else {}
        results = sorted(path.glob('*_results.json'))
        summary = json.loads(results[0].read_text()).get('summary', {}) if len(results) == 1 else {}
        failures = [f.name for f in sorted(path.glob('FAILURE_*.md'))
                    if not any(line.startswith('RESOLVED:') for line in f.read_text().splitlines())]
        yield dict(run=path.name, driver=match['driver'], attempt=int(match['n']),
                   source_sha256=record.get('source_sha256'), driver_sha256=record.get('driver_sha256'),
                   milestone=record.get('MILESTONE'), pb_injected=record.get('pb_injected'),
                   supported_profile_sha256=record.get('supported_profile_sha256'),
                   exit_code=record.get('exit_code'), passed=summary.get('passed'), total=summary.get('total'),
                   failed=summary.get('failed', []), unresolved_failure_notes=failures,
                   results_files=[r.name for r in results])


def summarize(build):
    build = Path(build).resolve()
    source = hashlib.sha256((build / 'response_only.p4').read_bytes()).hexdigest()
    runs = list(attempts(build))
    latest, reasons = {}, []
    try:
        required = required_drivers(build)
    except (OSError, ValueError, TypeError) as error:
        required = REQUIRED
        reasons.append('invalid qualification profile: %s' % error)
    for r in runs:
        if r['driver'] not in latest or r['attempt'] > latest[r['driver']]['attempt']:
            latest[r['driver']] = r
    for driver in required:
        if driver not in latest:
            reasons.append('%s: no attempt' % driver)
    for driver, r in sorted(latest.items()):
        ok = (r['exit_code'] == 0 and r['total'] and r['passed'] == r['total'] and not r['failed']
              and r['source_sha256'] == source)
        if not ok:
            reasons.append('%s: latest attempt %s did not pass on this source (%s/%s, exit %s)'
                           % (driver, r['run'], r['passed'], r['total'], r['exit_code']))
    for r in runs:
        for note in r['unresolved_failure_notes']:
            reasons.append('%s: unresolved %s' % (r['run'], note))
    return dict(build=build.name, source_sha256=source, generated_by='scripts/model/model_summary.py',
                required_drivers=list(required),
                qualification='blocked' if reasons else 'model_gate_passed', blocked_reasons=reasons,
                latest_by_driver={d: r['run'] for d, r in sorted(latest.items())}, runs=runs,
                note='every attempt listed; a driver is judged by its latest attempt; an earlier pass never '
                     'stands in for a later failure')


# ---- summary version 2 (review of 7637390c1, finding 3; summarize() above unchanged for its recorded files) ----
SUMMARY_V2 = 'model-summary-v2-20261017'
# a wrapper driver runs another driver's code; its results meta records the executed driver's sha256
WRAPPERS = {'abort': 'contention', 'egress_diag': 'contention'}
# section coverage each driver must have run (results meta 'sections'; None = the driver has no section selector)
REQUIRED_SECTIONS = {'abort': ['abort'], 'egress_diag': ['egress_diag'], 'contention': 'all'}
REPO = ROOT


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _resolution(note, run_dir):
    """A FAILURE note is resolved only by a line 'RESOLVED: <reference>' whose reference names an existing path
    (relative to the run directory, the evidence directory or the repository) or a commit known to git."""
    import subprocess
    for line in note.read_text().splitlines():
        if not line.startswith('RESOLVED:'):
            continue
        for token in re.findall(r'[\w./-]+', line[len('RESOLVED:'):]):
            if ('/' in token and any((base / token).exists() for base in (run_dir, run_dir.parent, REPO))) \
                    or (token.startswith('model_') and (run_dir.parent / token).is_dir()):
                return token
            if re.fullmatch(r'[0-9a-f]{7,40}', token) and subprocess.run(
                    ['git', '-C', str(REPO), 'cat-file', '-e', token + '^{commit}'],
                    capture_output=True).returncode == 0:
                return token
    return None


def _disclosed_exception(note, run, base, run_dir):
    """Philip, 2026-10-17 (attempt 04): an unresolved FAILURE note may stand as a disclosed exception, never as a
    resolution. Accepted only if the note has a line 'DISCLOSED UNRESOLVED: <reference>' naming an existing evidence
    path, and the latest attempt of the same driver is a later attempt that passed completely on this build's source
    (exit 0, every case passed). Returns that later attempt's name, else None."""
    lines = [line for line in note.read_text().splitlines() if line.startswith('DISCLOSED UNRESOLVED:')]
    if not lines or not any('/' in token and any((b / token).exists() for b in (run_dir, run_dir.parent, REPO))
                            for line in lines for token in re.findall(r'[\w./-]+', line[len('DISCLOSED UNRESOLVED:'):])):
        return None
    latest = next((x for x in base['runs'] if x['run'] == base['latest_by_driver'].get(run['driver'])), None)
    if latest is None or latest['attempt'] <= run['attempt']:
        return None
    if not (latest['exit_code'] == 0 and latest['total'] and latest['passed'] == latest['total']
            and not latest['failed'] and latest['source_sha256'] == base['source_sha256']):
        return None
    return latest['run']


def _abort_negatives(results, relay=False):
    """Abort negatives at native response length±1: no master reset, no E-16, and the held response survives,
    released exactly once (review finding: the driver asserted only the first two)."""
    offsets = {'READ': (90, 92) if relay else (48, 50), 'SELECT': (48, 50)}
    expected = {'abort_held_%s_plus%d' % (kind, offset): offset
                for kind, values in offsets.items() for offset in values}
    points = (results.get('meta') or {}).get('points', [])
    tags = [row.get('tag') for row in points if row.get('tag') in expected]
    bad = ['missing or duplicate: ' + tag for tag in sorted(expected) if tags.count(tag) != 1]
    for row in points:
        # selected by tag as well as offset (review finding 5: a required tag without a usable offset was skipped)
        if row.get('tag') not in expected:
            continue
        released = sum((row.get('t_deltas') or {}).get(k, 0) for k in ('RESP_RELEASE', 'RESP_FALLBACK'))
        if row.get('offset') != expected[row['tag']] or row.get('resets_seq') != [] \
                or row.get('e_reset_front_delta') != 0 or row.get('responses') != 1 \
                or released != 1:
            bad.append(row.get('tag'))
    return bad


def summarize_v2(build):
    """summarize() plus verified provenance and coverage. A driver's latest attempt passes only if:
    - its launch record's driver_sha256 equals the sha256 of its retained driver_source.py;
    - for a wrapper (WRAPPERS), the executed driver's sha256 (results meta driver_sha256) is recorded and equals a
      retained driver_source.py of that driver for the same build;
    - its results meta 'sections' equals REQUIRED_SECTIONS where listed;
    - source, totals and exit code pass as in v1;
    - for abort, the negatives also show the surviving response (_abort_negatives).
    A FAILURE note anywhere blocks unless its RESOLVED line names a reference that exists (_resolution)."""
    base = summarize(build)
    build = Path(build).resolve()
    reasons = list(base['blocked_reasons'])
    reasons = [r for r in reasons if ': unresolved FAILURE_' not in r]       # re-judged below with references
    retained, exceptions = {}, []
    for r in base['runs']:
        src = model_root(build) / r['run'] / 'driver_source.py'
        if src.is_file():
            retained.setdefault(r['driver'], set()).add(_sha(src))
    for r in base['runs']:
        run_dir = model_root(build) / r['run']
        src = run_dir / 'driver_source.py'
        results_files = sorted(run_dir.glob('*_results.json'))
        results = json.loads(results_files[0].read_text()) if len(results_files) == 1 else {}
        meta = results.get('meta') or {}
        r['driver_source_sha256'] = _sha(src) if src.is_file() else None
        r['executed_driver_sha256'] = meta.get('driver_sha256')
        r['sections'] = meta.get('sections')
        problems = []
        if not r['driver_sha256'] or r['driver_source_sha256'] != r['driver_sha256']:
            problems.append('launch driver_sha256 missing or not the retained driver_source.py')
        if r['driver'] in WRAPPERS:
            inner = WRAPPERS[r['driver']]
            if not r['executed_driver_sha256'] or r['executed_driver_sha256'] not in retained.get(inner, set()):
                problems.append('executed %s driver %s not among the retained %s copies'
                                % (inner, r['executed_driver_sha256'], inner))
        if r['driver'] in REQUIRED_SECTIONS and r['sections'] != REQUIRED_SECTIONS[r['driver']]:
            problems.append('sections %r, required %r' % (r['sections'], REQUIRED_SECTIONS[r['driver']]))
        if r['driver'] == 'abort':
            neg = _abort_negatives(results, relay='relay_sbo' in base['required_drivers'])
            r['abort_negative_failures'] = neg
            if neg or not any(str(x.get('tag', '')).endswith(('plus48', 'plus50'))
                              for x in meta.get('points', [])):
                problems.append('abort negatives without the surviving response: %s' % (neg or 'none run'))
        r['provenance_problems'] = problems
        notes = []
        for note in sorted(run_dir.glob('FAILURE_*.md')):
            ref = _resolution(note, run_dir)
            disclosed = None if ref else _disclosed_exception(note, r, base, run_dir)
            notes.append(dict(note=note.name, resolution=ref, disclosed_exception_after=disclosed))
            if ref is None and disclosed is None:
                reasons.append('%s: unresolved %s (no RESOLVED reference that exists)' % (r['run'], note.name))
            elif disclosed:
                exceptions.append(dict(run=r['run'], note=note.name, passed_later_attempt=disclosed))
        r['failure_notes'] = notes
    for driver, run in sorted(base['latest_by_driver'].items()):
        r = next(x for x in base['runs'] if x['run'] == run)
        for p in r['provenance_problems']:
            reasons.append('%s: latest attempt %s: %s' % (driver, run, p))
    return dict(base, summary_version=SUMMARY_V2, generated_by='scripts/model/model_summary.py (v2)',
                qualification='blocked' if reasons else 'model_gate_passed', blocked_reasons=reasons,
                disclosed_unresolved=exceptions)


# ---- summary version 3 (review of af7bd434; Philip 2026-10-17: dependency evidence is mandatory for new runs) ----
SUMMARY_V3 = 'model-summary-v3-20261017'


def _closure_problems(build, r):
    """Why one attempt's dependency evidence does not qualify it ([] when it does).

    run_model.py launches every driver through record_closure.py, which writes dependency_closure.json: each
    repository file the driver executed, hashed when it ran. Required:
    - the closure exists, is the version record_closure writes, and its sha256 is the one launch_command.json records;
    - it contains the driver itself with the driver_sha256 of the launch record, and a wrapper's inner driver;
    - every listed file still exists with that sha256, so the run used the files the candidate now carries (the
      candidate freeze then pins the same list)."""
    import run_model
    import record_closure
    run_dir = model_root(build) / r['run']
    path = run_dir / 'dependency_closure.json'
    if not path.is_file():
        return ['no dependency_closure.json (dependency evidence missing)']
    launch = json.loads((run_dir / 'launch_command.json').read_text()) if (run_dir / 'launch_command.json').is_file() else {}
    closure = json.loads(path.read_text())
    problems = []
    if launch.get('dependency_closure_sha256') != _sha(path):
        problems.append('launch record does not bind dependency_closure.json')
    if launch.get('compile_manifest_sha256') != _sha(Path(build) / 'compile_local/manifest.json'):
        problems.append('launch does not bind the original compiled program manifest')
    if closure.get('closure_version') != record_closure.CLOSURE_VERSION:
        problems.append('closure version %r' % closure.get('closure_version'))
    files = closure.get('files') or {}
    needed = {str(run_model.DRIVERS[r['driver']].resolve().relative_to(REPO)): r['driver_sha256']}
    if r['driver'] in WRAPPERS:
        inner = run_model.DRIVERS[WRAPPERS[r['driver']]]
        needed[str(inner.resolve().relative_to(REPO))] = r.get('executed_driver_sha256')
    for rel, sha in needed.items():
        if files.get(rel) is None or files.get(rel) != sha:
            problems.append('closure lacks %s at the recorded sha256' % rel)
    for rel, sha in sorted(files.items()):
        target = REPO / rel
        if Path(rel).is_absolute() or '..' in Path(rel).parts:
            problems.append('invalid dependency closure path: %s' % rel)
        elif not target.is_file():
            problems.append('closure file absent now: %s' % rel)
        elif _sha(target) != sha:
            problems.append('closure file changed since the run: %s' % rel)
    for path in (HERE / 'action_observations.json', HERE / 'model_driver.py',
                 HERE.parent / 'hardware/t_config.py'):
        rel = str(path.relative_to(REPO))
        if launch.get('library_sha256', {}).get(rel) != _sha(path):
            problems.append('launch does not bind current model library: ' + rel)
    for path in list(HERE.glob('*.json')) + list((ROOT / 'tests/fixtures/vectors').glob('*.json')):
        rel = str(path.relative_to(REPO))
        if files.get(rel) != _sha(path):
            problems.append('closure lacks current model data: ' + rel)
    retention = run_dir / 'model_log_retention.json'
    if not retention.is_file() or launch.get('model_log_retention_sha256') != _sha(retention):
        problems.append('launch does not bind retained model log identity')
    if launch.get('retention_error'):
        problems.append('model log retention failed: ' + str(launch['retention_error']))
    return problems


def _canonical_json(value):
    # JSON comparison keeps bool distinct from int, including nested BFRT cells.
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _constructor_runtime(build, run_dir, launch, identity, runtime, load_json):
    """Re-derive private config and recorded namespace identity without entering that namespace."""
    import importlib.util
    import run_model
    out = build / 'compile_local/out'
    inputs = load_json(build / 'response_only.inputs.json')
    driver = run_model.DRIVERS[launch['driver']]
    recorder = HERE / 'record_closure.py'
    ports_text = run_model.model_ports(inputs, launch['driver'])
    ports = [int(value) for value in ports_text.split()]
    expected_command = ['bash', str(HERE / 'launch_model.sh'), '-p', str(out),
                        '-o', str(run_dir), '-P', ports_text, '-d', str(recorder)]
    if (launch.get('command') != expected_command or launch.get('PORT_MAP') != str(build / 'response_only.inputs.json')
            or launch.get('closure_target') != str(driver) or launch.get('driver_sha256') != _sha(driver)
            or launch.get('hardware') is not False
            or launch.get('source_sha256') != identity['source_sha256']
            or launch.get('supported_profile_sha256') != identity['inputs_sha256']
            or launch.get('compile_manifest_sha256') != identity['compile_manifest_sha256']):
        raise ValueError('constructor launch source/compiler/profile/driver/command binding differs')
    own, parent = runtime.get('netns'), launch.get('functional_parent_netns')
    if (not isinstance(own, str) or not isinstance(parent, str) or own == parent
            or re.fullmatch(r'net:\[\d+\]', own) is None or re.fullmatch(r'net:\[\d+\]', parent) is None
            or not set(identity['required_model_ports']) <= set(ports)):
        raise ValueError('constructor namespace is not distinct from the launcher-pinned parent')
    manifest = load_json(build / 'compile_local/manifest.json')
    configs = [name for name in manifest['artifact_sha256'] if name.endswith('.conf')]
    if len(configs) != 1 or Path(configs[0]).is_absolute() or '..' in Path(configs[0]).parts:
        raise ValueError('constructor needs one verified original compiler config')
    original = out / configs[0]
    if _sha(original) != manifest['artifact_sha256'][configs[0]]:
        raise ValueError('constructor original compiler config changed')
    expected_config = load_json(original)
    spec = importlib.util.spec_from_file_location('_constructor_compiler_inventory', ROOT / 'scripts/build.py')
    compiler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiler)
    inventory, observed = compiler.pipeline_contexts(out), set()
    programs = []
    for device in expected_config['p4_devices']:
        device.pop('agent0', None)
        for program in device['p4_programs']:
            programs.append(program['program-name'])
            program['bfrt-config'] = str(out / 'bfrt.json')
            if 'model_json_path' in program:
                program['model_json_path'] = str(out / 'share' / program['program-name'] / 'aug_model.json')
            for pipe in program['p4_pipelines']:
                name = pipe['p4_pipeline_name']
                if name not in inventory or name in observed:
                    raise ValueError('constructor config pipeline inventory differs')
                observed.add(name)
                context = inventory[name]
                pipe.update(context=str(out / context), config=str(out / context.parent / 'tofino.bin'), path=str(out))
    if (len(programs) != 1 or observed != set(inventory)
            or _canonical_json(load_json(run_dir / 'noagent.conf')) != _canonical_json(expected_config)):
        raise ValueError('constructor private config differs from the verified compiler derivation')
    config_binding = dict(schema='private-model-config-v1', source_sha256=identity['source_sha256'],
        compile_manifest_sha256=identity['compile_manifest_sha256'], selected_out=str(out),
        original_config=configs[0], original_config_sha256=_sha(original),
        derived_config='noagent.conf', derived_config_sha256=_sha(run_dir / 'noagent.conf'))
    if _canonical_json(load_json(run_dir / 'model_config_binding.json')) != _canonical_json(config_binding):
        raise ValueError('constructor private config binding differs')
    return dict(netns=own, parent_netns=parent,
                interfaces=sorted({'lo'} | {'veth%d' % (2 * p + delta) for p in ports for delta in (0, 1)}),
                interface_inventory_source='socket.if_nameindex in the current network namespace',
                model_grpc='127.0.0.1:50052', program=programs[0], binding=config_binding,
                binding_sha256=_sha(run_dir / 'model_config_binding.json'),
                model_config_helper_sha256=_sha(HERE / 'model_config.py'))


def _constructor_log_prefix(run_dir, recorded):
    """Check actual retained bytes, allowing scenario traffic only after the captured prefix."""
    import model_log_view
    logs = sorted(run_dir.glob('model_*.log'))
    if len(logs) != 1 or logs[0].is_symlink() or logs[0].resolve().parent != run_dir:
        raise ValueError('constructor ordering needs one actual retained model log in OUT')
    path = logs[0]
    size = recorded.get('size_bytes')
    if (re.fullmatch(r'model_[A-Za-z0-9_.-]+\.log', path.name) is None
            or type(size) is not int or not 0 < size <= 16 * 1024 * 1024):
        raise ValueError('constructor model-log prefix name/size is invalid')
    with path.open('rb') as stream:
        prefix = stream.read(size)
    if len(prefix) != size or not prefix.endswith(b'\n'):
        raise ValueError('constructor model-log prefix is missing or partial')
    lines = prefix.decode('utf-8').splitlines(True)
    timestamp = r'^:\d\d-\d\d \d\d:\d\d:\d\d\.\d+:\s+'
    if (re.fullmatch(timestamp + r'Setting logging fn\s*', lines[0]) is None
            or any(re.match(timestamp, line) is None for line in lines)):
        raise ValueError('constructor retained model-log startup format is unrecognized')
    packet_start = (timestamp + r':(?:0x[0-9a-f]+|-):(?:0x[0-9a-f]+|-):'
                    r'<\d+,(?:\d+|-),[-\d]+>:Begin packet processing\s*')
    if model_log_view.rac.ingress_records(lines) or any(re.fullmatch(packet_start, line) for line in lines):
        raise ValueError('model ingress/packet processing preceded constructor completion')
    expected = dict(name=path.name, size_bytes=size, sha256=hashlib.sha256(prefix).hexdigest(),
                    ingress_records=0, parser='model_log_view.rac.ingress_records',
                    startup_format='sde-timestamped-logging-start-v1')
    if _canonical_json(recorded) != _canonical_json(expected):
        raise ValueError('constructor log-prefix record does not bind the retained bytes')


def _functional_constructor_problems(build, r):
    """Independently verify first-Model constructor evidence, never post-scenario register state."""
    import model_profile
    import record_closure
    import run_model
    from reset_application_check import load_json
    try:
        build = Path(build).resolve()
        run_dir = (model_root(build) / r['run']).resolve()
        if run_dir.parent != model_root(build).resolve() or r['driver'] not in run_model.DRIVERS:
            raise ValueError('invalid functional attempt directory/driver')
        path = run_dir / 'functional_constructor_initialization.json'
        launch = load_json(run_dir / 'launch_command.json')
        if path.is_symlink() or not path.is_file():
            raise ValueError('no actual functional_constructor_initialization.json')
        if launch.get('functional_constructor_initialization_sha256') != _sha(path):
            raise ValueError('launch does not bind the actual constructor record after driver exit')
        record = load_json(path)
        fields = {'schema', 'complete', 'hardware', 'process_id', 'output', 'position', 'binding',
                  'binding_sha256', 'operations', 'initialization', 'constructor_log_prefix'}
        if record.get('complete') is not True:
            raise ValueError('functional constructor record is incomplete: %s' % record.get('exception', 'no completion'))
        if (set(record) != fields or record['schema'] != 'functional-constructor-initialization-v1'
                or record['hardware'] is not False or type(record['process_id']) is not int or record['process_id'] <= 0
                or record['output'] != str(run_dir) or record['position'] != 'first-Model-before-port-enable-or-packets'):
            raise ValueError('functional constructor record schema/process/output/position differs')
        identity = model_profile.functional_build_evidence(build)
        support = model_profile._functional_module('_summary_constructor_support', 'functional_model_support.py')
        resets = support.register_resets((build / 'response_only.p4').read_text(),
                                         load_json(build / 'compile_local/out/bfrt.json'))
        if _canonical_json(identity['resets']) != _canonical_json(resets):
            raise ValueError('strict build identity differs from independent source/BFRT constructor rows')
        binding = record['binding']
        if record['binding_sha256'] != hashlib.sha256(_canonical_json(binding)).hexdigest():
            raise ValueError('constructor binding hash differs')
        # Do not trust the record's copied identity or a producer's acceptance result.
        launch_for_runtime = dict(launch, driver=r['driver'])
        runtime = _constructor_runtime(build, run_dir, launch_for_runtime, identity, binding['runtime'], load_json)
        target, recorder = run_model.DRIVERS[r['driver']], HERE / 'record_closure.py'
        argv = binding['closure']['process_argv']
        if (not isinstance(argv, list) or len(argv) != 2 or not isinstance(argv[0], str) or not argv[0]
                or argv[1] != str(recorder)):
            raise ValueError('constructor recorder process argv differs from the qualifying launch')
        expected_binding = dict(identity=identity, runtime=runtime,
            closure=dict(target=str(target), target_sha256=_sha(target), recorder_sha256=_sha(recorder),
                         process_argv=argv, repo=str(ROOT), output=str(run_dir / 'dependency_closure.json')),
            program=runtime['program'], grpc='127.0.0.1:50052', model_driver_sha256=_sha(HERE / 'model_driver.py'))
        if _canonical_json(binding) != _canonical_json(expected_binding):
            raise ValueError('constructor source/package/compiler/runtime/closure binding is stale or inconsistent')
        initialization, operations = [], []
        for row in resets:
            for index in range(row['size']):
                key = dict(table=row['table'], index=index, pipe=row['pipe'])
                readback = {field: [value] for field, value in row['fields'].items()}
                initialization.append(dict(key, written=row['fields'], readback=readback))
                operations.extend((dict(key, operation='write', written=row['fields'], returned=True),
                                   dict(key, operation='read', readback=readback)))
        if _canonical_json(record['operations']) != _canonical_json(operations):
            raise ValueError('constructor ordered writes/raw readbacks do not cover every exact source/BFRT row')
        if _canonical_json(record['initialization']) != _canonical_json(initialization):
            raise ValueError('constructor initialization rows differ from exact source/BFRT values')
        closure_path = run_dir / 'dependency_closure.json'
        closure = load_json(closure_path)
        if (launch.get('dependency_closure_sha256') != _sha(closure_path)
                or closure.get('closure_version') != record_closure.CLOSURE_VERSION
                or closure.get('target') != str(target.relative_to(ROOT))
                or closure.get('target_sha256') != _sha(target) or closure.get('repo') != str(ROOT)):
            raise ValueError('constructor final dependency closure target/repo/hash differs')
        for rel, digest in closure['files'].items():
            helper = ROOT / rel
            if (Path(rel).is_absolute() or '..' in Path(rel).parts or not helper.is_file()
                    or _sha(helper) != digest):
                raise ValueError('constructor dependency closure file is invalid or changed: ' + rel)
        needed = [target, recorder, HERE / 'model_driver.py', HERE / 'model_profile.py', HERE / 'run_model.py',
                  ROOT / 'lin/package_functional.py', ROOT / 'lin/functional_model_support.py',
                  ROOT / 'scripts/profile.py', ROOT / 'scripts/build.py']
        for helper in needed:
            if closure.get('files', {}).get(str(helper.relative_to(ROOT))) != _sha(helper):
                raise ValueError('constructor dependency closure lacks current helper: ' + str(helper.relative_to(ROOT)))
        _constructor_log_prefix(run_dir, record['constructor_log_prefix'])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError) as error:
        return ['functional constructor initialization: ' + str(error)]
    return []


def _reset_application_problems(run_dir):
    """The report must cover the complete executed reset experiment, with consistent measured attribution."""
    import reset_application_check
    run_dir = Path(run_dir)
    try:
        result = reset_application_check.load_json(run_dir / 'reset_application.json')
        files = list(run_dir.glob('*_results.json'))
        if len(files) != 1:
            return ['expected one reset results file, found %d' % len(files)]
        results = reset_application_check.load_json(files[0])
    except (OSError, ValueError, TypeError) as error:
        return ['no readable reset application/results evidence (%s)' % error]
    return reset_application_check.coverage_problems(results, result)


def _postcheck_problems(run_dir, inputs_path):
    """Bind the reset checker's executed dependency closure, input evidence, output and exit status."""
    import record_closure
    run_dir = Path(run_dir)
    try:
        closure = json.loads((run_dir / 'dependency_closure.json').read_text())
        check = closure['postchecks']['reset_application']
        expected = {'reset_application.json': check['report_sha256'],
                    'reset_application.dependencies.json': check['dependency_closure_sha256']}
        for name, sha in expected.items():
            if _sha(run_dir / name) != sha:
                return ['reset postcheck output/dependency closure changed: %s' % name]
        recorded = check['input_sha256']
        inputs = list(run_dir.glob('*_results.json')) + list(run_dir.glob('model_*.log'))
        if len(inputs) != 2 or len(list(run_dir.glob('*_results.json'))) != 1:
            return ['reset postcheck needs exactly one results file and one model log']
        expected_inputs = {p.name: _sha(p) for p in inputs}
        expected_inputs['response_only.inputs.json'] = _sha(inputs_path)
        if recorded != expected_inputs:
            return ['reset postcheck does not bind its results, model log and build profile']
        if check['exit_code'] != 0:
            return ['reset postcheck did not pass (exit %r)' % check['exit_code']]
        checked = json.loads((run_dir / 'reset_application.dependencies.json').read_text())
        checker = HERE / 'reset_application_check.py'
        checker_rel = str(checker.resolve().relative_to(REPO))
        # The recorded path is absolute in the checkout that ran it; another checkout of the same repository
        # binds the same checker when the repo-relative suffix matches (its sha256 is bound just below).
        recorded = Path(check['checker'])
        if recorded.resolve() != checker.resolve() and not str(recorded).endswith('/' + checker_rel):
            return ['reset postcheck ran a different checker']
        if (checked.get('closure_version') != record_closure.CLOSURE_VERSION or
                checked.get('target') != checker_rel or checked.get('target_sha256') != _sha(checker) or
                checked.get('files', {}).get(checker_rel) != _sha(checker)):
            return ['reset postcheck lacks the current executed checker']
        if any(closure.get('files', {}).get(k) != v for k, v in checked.get('files', {}).items()):
            return ['reset postcheck dependency files are absent from the bound closure']
    except (OSError, ValueError, KeyError, TypeError) as error:
        return ['missing/malformed bound reset postcheck evidence (%s)' % error]
    return []


def _unmeasured_points(run_dir):
    """Points that did not measure what their check names (code review of the m10_03 failure analysis), so the
    attempt is incomplete and blocks; never a pass:
    - committed_path_not_measured: a sweep point whose readiness fallback was the contract outcome;
    - abort_released_before_send: a held-branch abort point whose response T had released before the RST, so no
      held response was flushed by the reset;
    - abort_released_before_reset: the same, decided from T's passes in the model log (release before T applied
      the reset) when the pre-send register read was inconclusive;
    - abort_held_not_established: a held-branch abort point where T's admission of the response was never observed
      in the model log, so the held construction was not established.
    Applied to the contention driver and to the abort driver, which runs the same abort cases.
    An unreadable or ambiguous results file is itself a problem."""
    files = sorted(run_dir.glob('*_results.json'))
    if len(files) != 1:
        return ['expected one *_results.json, found %d' % len(files)]
    try:
        meta = json.loads(files[0].read_text()).get('meta') or {}
    except (OSError, ValueError) as e:
        return ['unreadable %s (%s)' % (files[0].name, e)]
    problems = []
    for key, what in (('committed_path_not_measured', 'committed path not measured'),
                      ('abort_released_before_send', 'held abort path not measured'),
                      ('abort_released_before_reset', 'held abort path not measured'),
                      ('abort_held_not_established', 'held abort path not measured')):
        if meta.get(key):
            problems.append('%s (incomplete, rerun required): %s' % (what, ', '.join(meta[key])))
    return problems




def _single_child_problems(results, register_inventory=None):
    """Retain the full invalid-child state-immutability matrix and policy-off positive controls."""
    import copy
    from model_response_ready import child_ingress_problems, functional_readback_problems
    no_j = (results.get('meta') or {}).get('timing_contract') == 'response_ready_ack_d_no_j_v3'
    required = {'N': {'owner', 'epoch', 'client', 'server'},
                'E': {'epoch', 'mode', 'front', 'acct', 'img_end', 'img_start', 'img_wend'},
                'T': {'cur_epoch_reg', 'gen_alloc_reg', 'op_gen_alloc_reg', 'op_t0_reg',
                      'ack_done_reg', 'resp_done_reg', 'op_done_reg', 'child_seen0_reg',
                      'ack_commit_at_reg', 'ack_commit_gen_reg', 'outcomes'}}
    if no_j:
        required['T'] -= {'op_gen_alloc_reg','op_t0_reg','op_done_reg'}
    if register_inventory is not None:
        if set(register_inventory) != set(required) or any(
                not (names - ({'outcomes'} if domain == 'T' else set())).issubset(register_inventory[domain])
                for domain, names in required.items()):
            return ['functional inventory omits required common registers']
        required = {domain: set(names) | ({'outcomes'} if domain == 'T' else set())
                    for domain, names in register_inventory.items()}
    rows = (results.get('meta') or {}).get('single_child_probes') or []
    expected_cases = [('response', None, child) for child in (1, 2, 255)] + [
        ('held', role, child) for role in ((14, 15) if no_j else (14, 15, 16)) for child in (1, 2, 255)] + [
        ('blocker', role, child) for role in ((11, 12) if no_j else (11, 12, 13)) for child in (0, 1, 2, 255)]
    problems = []
    for kind, role, child in expected_cases:
        tag = '%s role%s child%d' % (kind, role, child)
        matches = [row for row in rows if (row.get('kind'), row.get('role'), row.get('child')) == (kind, role, child)]
        if len(matches) != 1:
            problems.append('missing or duplicate invalid-child proof: ' + tag)
            continue
        row = matches[0]
        before, after = row.get('before') or {}, row.get('after') or {}
        if set(before) != set(required) or any(set(before.get(domain, {})) != names for domain, names in required.items()):
            problems.append(tag + ': full N/E/T register state not measured')
            continue
        if register_inventory is not None:
            for label, state in (('before', before), ('after', after)):
                problems.extend(tag + ': ' + label + ': ' + issue
                                for issue in functional_readback_problems(state, register_inventory))
        if not isinstance(before['T']['outcomes'], list) or len(before['T']['outcomes']) != 25:
            problems.append(tag + ': all 25 T outcomes not measured')
            continue
        expected = copy.deepcopy(before)
        if row.get('policy_off') is not (kind == 'blocker'):
            problems.append(tag + ': missing policy-off blocker construction')
        if row.get('expected_after') != expected or after != expected or row.get('output_frames') != 0:
            problems.append(tag + ': register/counter mutation or public output')
        problems.extend(tag + ': ' + issue for issue in child_ingress_problems(row))
        identity = (('epoch', 0x80000000), ('read_generation', 0xffff)) + (() if no_j else (('operate_generation', 0xffff),))
        if no_j and row.get('timing_contract') != 'response_ready_ack_d_no_j_v3':
            problems.append(tag + ': missing explicit no-J probe contract')
        if any(type(row.get(key)) is not int or not 0 < row[key] < limit
               for key, limit in identity):
            problems.append(tag + ': no live epoch and both generations')
    if len(rows) != len(expected_cases):
        problems.append('unexpected or missing invalid-child probe rows')
    return problems


def _generation_isolation_problems(results):
    from model_response_ready import generation_isolation_problems, token_source_problems, committed_problems
    points=(results.get('meta') or {}).get('points') or []
    problems=[]
    for kind in ('late_ACK','stale_response','stale_token'):
        for phase in ('waiting','committed'):
            tag='generation_A_%s_%s_B'%(kind,phase)
            matches=[point for point in points if point.get('tag')==tag]
            if len(matches)!=1:
                problems.append('missing or duplicate generation A-to-B proof: '+tag);continue
            point=matches[0]
            problems.extend(tag+': '+issue for issue in generation_isolation_problems(point))
            probe=point.get('stale_probe') or {}
            prior=[item for item in points if item.get('tag')==probe.get('source_tag')]
            if len(prior)!=1:
                problems.append(tag+': no unique executed prior A');continue
            prior=prior[0]
            key={'late_ACK':'ack','stale_response':'response','stale_token':'token'}[kind]
            frame=(prior.get('artifacts') or {}).get(key)
            if not frame or frame!=probe.get('frame_hex') or prior.get('generation_after')!=probe.get('source_generation') or prior.get('epoch')!=probe.get('source_epoch'):
                problems.append(tag+': artifact is not bound to actual prior A')
            gap=(prior.get('written_units') or {}).get('gap')
            if type(gap) is not int:problems.append(tag+': prior A timing not measured')
            else:problems.extend(tag+': prior A '+issue for issue in committed_problems(prior,gap))
            if kind=='stale_token':problems.extend(tag+': '+issue for issue in token_source_problems(prior))
    return problems


def _response_ready_problems(results, register_inventory=None, read_images=None):
    """Require the complete v2 matrix and ownership-qualified retry/cleanup proofs. read_images: the build's
    {native READ length: image length} (inputs.json read_images)."""
    from model_response_ready import committed_problems, lane_integrity_problems, retry_problems, post_release_replay_problems, cleanup_problems, delta, no_j_operate_problems, removed_operate_token_problems
    meta=results.get('meta') or {};points=meta.get('points') or [];problems=[]
    contract = meta.get('timing_contract')
    no_j = contract == 'response_ready_ack_d_no_j_v3'
    if contract not in ('response_ready_ack_d_v2', 'response_ready_ack_d_no_j_v3'):problems.append('missing executed response-ready contract')
    def one(tag):
        matches=[point for point in points if point.get('tag')==tag]
        if len(matches)!=1:
            problems.append('missing or duplicate v2 point: '+tag);return None
        return matches[0]
    def committed(point,tag):
        gap=(point.get('written_units') or {}).get('gap')
        if type(gap) is not int:problems.append(tag+': actual gap units not measured');return
        problems.extend(tag+': '+issue for issue in committed_problems(point,gap)+lane_integrity_problems(point))
    durations=(5000000,10000000,15000000,20000000)
    for gap in durations:
        for order in ('ack_first','response_first'):
            for cls in ('mixed','integrity'):
                read_native = 91 if cls=='mixed' else 134
                for suffix,native,image in (('',read_native,read_images[read_native]),('_SELECT',49,60),('_OPERATE',49,60)):
                    tag='D%d_%s_%s%s'%(gap//1000000,order,cls,suffix);point=one(tag)
                    if point is None:continue
                    units=point.get('written_units') or {}
                    keys = {'gap','budget','enabled'} if no_j else {'gap','op_j','budget','enabled'}
                    if set(units)!=keys or units.get('gap')!=-(-(gap+512)//256) or (not no_j and units.get('op_j')!=9377) or units.get('enabled')!=1:
                        problems.append(tag+': not the exact four-field nominal D/J write')
                    if point.get('model_only_hold_override') or point.get('order')!=order or (point.get('native_octets'),point.get('image_octets'))!=(native,image):
                        problems.append(tag+': nominal matrix order/shape replaced by a construction')
                    committed(point,tag)
                    if no_j:
                        if point.get('timing_contract') != contract or any(key in point for key in ('op_generation_before','op_generation_after','operate_anchor_units','operate_release_units','operate_release_count')):
                            problems.append(tag+': no-J nominal point has absent contract or fabricated J state')
                    elif suffix=='_OPERATE':
                        hold=delta(point.get('operate_release_units'),point.get('operate_anchor_units'))
                        if hold is None or hold<9377 or point.get('operate_release_count')!=1 or point.get('op_generation_after')!=point.get('op_generation_before',-2)+1:
                            problems.append(tag+': nominal independent J not measured')
                    elif point.get('operate_release_count')!=0 or point.get('op_generation_after')!=point.get('op_generation_before'):
                        problems.append(tag+': non-OPERATE changed J ownership')
    retry_cases=([] if no_j else [('OPERATE','op_J')])+[(kind,phase) for phase in ('response_D','waiting','after_release','disabled')
                                    for kind in ('READ','READ_integrity','SELECT','OPERATE')]
    for kind,phase in retry_cases:
        tag='retry_%s_%s'%(kind,phase);point=one(tag)
        if point is None:continue
        proof=point.get('request_retry') or {}
        if proof.get('phase')!=phase:problems.append(tag+': wrong retained/forwarding window')
        problems.extend(tag+': '+issue for issue in retry_problems(point))
        if phase!='disabled':committed(point,tag)
        units=point.get('written_units') or {}
        if phase in ('op_J','response_D'):
            field='op_j' if phase=='op_J' else 'gap'
            if not point.get('model_only_hold_override') or units.get(field)!=3906252:
                problems.append(tag+': model-only retained-window construction not established')
        elif point.get('model_only_hold_override'):problems.append(tag+': forward case borrowed enlarged hold')
    for tag in ('late_response','late_ACK','wrong_response','incomplete_response','response_replay'):
        point=one(tag)
        if point is None:continue
        committed(point,tag)
        if tag!='response_replay':
            observed=point.get('held_ack_units') if tag=='late_ACK' else point.get('response_arrival_units')
            age=delta(observed,point.get('request_arrival_units'))
            if age is None or age*256<1000000000 or point.get('pre_completion_master_frames')!=[]:
                problems.append(tag+': age-independent wait without successful bypass not measured')
        else:
            replay=point.get('post_release_replay')
            if not isinstance(replay,dict):problems.append(tag+': no pre-master-ACK response replay proof')
            else:problems.extend(tag+': '+issue for issue in post_release_replay_problems(replay))
    for tag,commits in (('reset_ACK',0),('reset_response',1)):
        point=one(tag);recovery=one(tag+'_recovery')
        if point is not None:
            problems.extend(tag+': '+issue for issue in cleanup_problems(point,'ack_held' if tag=='reset_ACK' else 'response_held'))
        if recovery is not None:
            committed(recovery,tag+'_recovery')
            if point is not None and point.get('epoch')==recovery.get('epoch'):
                problems.append(tag+': cleanup did not recover through a fresh handshake')
    problems+=_single_child_problems(results, register_inventory)+_generation_isolation_problems(results)
    if no_j:
        immediate = one('no_j_immediate_OPERATE')
        if immediate is not None:
            problems.extend('no_j_immediate_OPERATE: '+issue for issue in no_j_operate_problems(immediate))
            committed(immediate, 'no_j_immediate_OPERATE')
        probes = meta.get('removed_operate_token_probes') or []
        expected_tokens = {'role13_port181','role13_port182','role16_port181','role16_port182','app1','E101'}
        if len(probes) != 6 or {row.get('name') for row in probes} != expected_tokens:
            problems.append('missing complete removed OPERATE token rejection matrix')
        for row in probes:
            problems.extend('removed OPERATE token: '+issue for issue in removed_operate_token_problems(row, register_inventory))
    expected=(['no_j_immediate_OPERATE','removed_operate_tokens'] if no_j else [])+['invalid_child_ids','request_retry_policy','stale_token_isolation']+['D%d_%s'%(gap//1000000,order) for gap in durations for order in ('ack_first','response_first')]+[
        'waiting_and_cleanup','generation_A_to_B_isolation','disabled_and_exhaustion']
    if meta.get('planned_cases')!=expected or meta.get('completed_cases')!=expected:
        problems.append('v2 did not complete every planned connection/case')
    return problems



def _contention_v2_clock_problems(results):
    problems=[]
    for case in results.get('cases',[]):
        if not str(case.get('name','')).endswith('_delivered_once_committed'):
            continue
        proof=case.get('response_ready_clock_proof') or {}
        values=[proof.get(key) for key in ('held_ack_units','response_arrival_units','ack_release_units','response_release_units','gap_units')]
        if any(type(value) is not int for value in values) or proof.get('passed') is not True:
            problems.append(case['name']+': missing actual v2 committed-path clock proof');continue
        held,arrival,ack,response,gap=values
        if ((ack-held)&0xffffffff)>=1<<31 or ((ack-arrival)&0xffffffff)>=1<<31 or \
                not gap<=((response-ack)&0xffffffff)<1<<31:
            problems.append(case['name']+': genuine ACK/whole response/full D causal proof failed')
    return problems

# Coverage a driver's gate pass does not establish unless its stimulus says so (audit 2026-10-28, section 4.6).
COVERAGE_REQUIREMENTS = (('abandon', 'ABANDON_T', '1', 'abandoned SELECT with timing enabled (ABANDON_T=1)'),)


def stimulus_coverage(build, base):
    """Each latest driver's recorded stimulus environment, and the scenarios its pass does not cover."""
    stimulus = {}
    for driver, run in sorted(base['latest_by_driver'].items()):
        launch = model_root(build) / run / 'launch_command.json'
        stimulus[driver] = (json.loads(launch.read_text()).get('stimulus_environment', {})
                            if launch.is_file() else None)
    missing = []
    for driver, key, value, scenario in COVERAGE_REQUIREMENTS:
        if driver in stimulus and (stimulus[driver] or {}).get(key) != value:
            missing.append(dict(driver=driver, scenario=scenario,
                                recorded=None if stimulus[driver] is None else stimulus[driver].get(key)))
    return dict(stimulus_by_driver=stimulus, coverage_not_established=missing)


def summarize_v3(build):
    """summarize_v2() plus mandatory dependency evidence: a driver's latest attempt must carry a verified
    dependency closure (_closure_problems). For a build whose runs predate the closure recorder this blocks, and
    the summary says so under provenance_limitations; such a build keeps the status of its own retained v2
    summary, and its v3 result is a statement of the limitation, not a new verdict on its behaviour."""
    build = Path(build).resolve()
    from retained_logs import restore_selected
    retention_problems = restore_selected(build)
    base = summarize_v2(build)
    reasons = list(base['blocked_reasons']) + retention_problems
    limitations = []
    inputs_path = build / 'response_only.inputs.json'
    import model_profile
    profile = None
    functional_inventory = None
    has_inputs = inputs_path.is_file()
    if has_inputs:
        try:
            profile = model_profile.resolve(json.loads(inputs_path.read_text()), build / 'response_only.p4')
        except (OSError, ValueError, TypeError) as error:
            reasons.append('unsupported or inconsistent build profile: %s' % error)
    if model_profile.is_functional_profile(profile):
        try:
            functional_inventory = model_profile.functional_register_inventory(build)
        except (OSError, ValueError, TypeError, KeyError) as error:
            reasons.append('functional register inventory failed: %s' % error)
    if profile and profile.get('timing_contract') in ('response_ready_ack_d_v2', 'response_ready_ack_d_no_j_v3'):
        state_audit = model_profile.compiled_t_state_of_build(build, profile.get('timing_contract'))
        base['compiled_t_state_audit'] = state_audit
        reasons.extend('compiled T state precondition: ' + problem for problem in state_audit['problems'])
    if model_profile.is_functional_profile(profile):
        for r in base['runs']:
            # Keep earlier failed/incomplete records visible; only the latest attempt qualifies its driver.
            r['constructor_initialization_problems'] = _functional_constructor_problems(build, r)
    for driver, run in sorted(base['latest_by_driver'].items()):
        r = next(x for x in base['runs'] if x['run'] == run)
        problems = _closure_problems(build, r) + r.get('constructor_initialization_problems', [])
        run_profile = profile
        if not has_inputs:
            try:
                # Missing inputs can only select a retained historical source by its verified hash.
                run_profile = model_profile.resolve({'source_sha256': base['source_sha256']},
                    build / 'response_only.p4', r.get('milestone'))
            except (OSError, ValueError, TypeError) as error:
                problems.append('unsupported source/profile without build inputs: %s' % error)
        reset_required = bool(run_profile and run_profile['reset_restart_required'])
        if run_profile and not run_profile.get('historical_build') and \
                r.get('supported_profile_sha256') != _sha(inputs_path):
            problems.append('launch supported_profile_sha256 does not bind the current build inputs')
        if driver == 'contention' and reset_required:
            problems += _reset_application_problems(model_root(build) / run)
            if not run_profile.get('historical_build'):
                problems += _postcheck_problems(model_root(build) / run, inputs_path)
            problems += _unmeasured_points(model_root(build) / run)
        elif driver == 'abort' and reset_required:
            problems += _unmeasured_points(model_root(build) / run)
        if driver in ('contention', 'abort') and run_profile and run_profile.get('timing_contract') in ('response_ready_ack_d_v2', 'response_ready_ack_d_no_j_v3'):
            result_files = list((model_root(build) / run).glob('*_results.json'))
            if len(result_files) == 1:
                problems += _contention_v2_clock_problems(json.loads(result_files[0].read_text()))
            else:
                problems.append('v2 contention clock coverage needs exactly one results file')
        if driver == 'control_timing' and run_profile and run_profile.get('timing_contract') in ('response_ready_ack_d_v2', 'response_ready_ack_d_no_j_v3'):
            result_files = list((model_root(build) / run).glob('*_results.json'))
            if len(result_files) == 1:
                problems += _single_child_problems(json.loads(result_files[0].read_text()), functional_inventory)
            else:
                problems.append('response-ready control_timing needs exactly one results file')
        if driver == 'response_ready':
            result_files = list((model_root(build) / run).glob('*_results.json'))
            if len(result_files) == 1:
                inputs_path = build / 'response_only.inputs.json'
                images = json.loads(inputs_path.read_text()).get('read_images') if inputs_path.is_file() else None
                if not images:
                    problems.append('response-ready needs the build\'s declared read_images (response_only.inputs.json)')
                else:
                    problems += _response_ready_problems(json.loads(result_files[0].read_text()), functional_inventory,
                                                         {int(k): v for k, v in images.items()})
            else:
                problems.append('response-ready needs exactly one results file')
        r['dependency_problems'] = problems
        for p in problems:
            reasons.append('%s: latest attempt %s: %s' % (driver, run, p))
            if p.startswith('no dependency_closure.json'):
                limitations.append('%s: %s predates mandatory dependency evidence' % (driver, run))
    return dict(base, summary_version=SUMMARY_V3, generated_by='scripts/model/model_summary.py (v3)',
                qualification='blocked' if reasons else 'model_gate_passed', blocked_reasons=reasons,
                provenance_limitations=limitations, **stimulus_coverage(build, base))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('build')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--enforce', action='store_true', help='exit 1 unless the model gate passed')
    a = ap.parse_args(argv)
    build = Path(a.build).resolve()
    result = summarize_v3(build)
    if a.write:
        (build / 'model_summary_v3.json').write_text(json.dumps(result, indent=1) + '\n')
    print(result['qualification'], *result['blocked_reasons'], sep='\n  ')
    return 1 if a.enforce and result['qualification'] != 'model_gate_passed' else 0


if __name__ == '__main__':
    sys.exit(main())
