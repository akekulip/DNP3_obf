"""Strict, offline build/runtime guards for the focused two-piece READ model gate.

No target connections occur here. Existing package/compiler verification and T
unit conversion remain authoritative; no shared module is patched or aliased.
Compatible with the SDE's Python 3.8.
"""
import hashlib
import importlib.util
import json
import os
import re
import socket
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
T_REGISTERS = {
    'cur_epoch_reg', 'gen_alloc_reg', 'ack_done_reg', 'resp_done_reg',
    'ack_commit_at_reg', 'ack_commit_gen_reg', 'request_tag_reg',
    'child_seen0_reg', 'child_seen1_reg',
}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_json(path):
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def stripped(text):
    return re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)


def register_resets(text, schema):
    """Resolve literal source constructors onto the actual BFRT register ABI.

    Reject unrecognised constructors, ambiguous nested instances, widths and
    layouts. This bounded recognizer handles this project's literal scalar and
    flat-bit-struct constructors, not arbitrary P4 expressions.
    """
    text = stripped(text)
    structs = {}
    for name, body in re.findall(r'\bstruct\s+(\w+)\s*\{([^{}]*)\}', text):
        fields = re.findall(r'bit\s*<\s*(\d+)\s*>\s*(\w+)\s*;', body)
        if fields and not re.sub(r'bit\s*<\s*\d+\s*>\s*\w+\s*;', '', body).strip():
            structs[name] = [(field, int(width)) for width, field in fields]
    controls = []
    for match in re.finditer(r'\bcontrol\s+(\w+)\s*\(', text):
        start = text.index('{', match.end())
        depth, end = 1, start + 1
        while depth and end < len(text):
            depth += {'{': 1, '}': -1}.get(text[end], 0)
            end += 1
        if depth:
            raise ValueError('unclosed source control')
        controls.append((start, end, match.group(1)))
    declarations = []
    pattern = (r'\bRegister\s*<\s*(bit\s*<\s*\d+\s*>|\w+)\s*,\s*'
               r'(?:bit\s*<\s*\d+\s*>|\w+)\s*>\s*\(\s*(\d+)\s*,\s*'
               r'(\{[^{}]*\}|0x[\da-fA-F]+|\d+)\s*\)\s*(\w+)\s*;')
    matches = list(re.finditer(pattern, text))
    if len(matches) != len(re.findall(r'\bRegister\s*<', text)):
        raise ValueError('unsupported or nonliteral source register constructor')
    for match in matches:
        dtype, count, initial, name = match.groups()
        scalar = re.fullmatch(r'bit\s*<\s*(\d+)\s*>', dtype)
        fields = [('f1', int(scalar.group(1)))] if scalar else structs.get(dtype)
        if fields is None:
            raise ValueError('unsupported source register type: ' + dtype)
        literals = initial.strip('{}').split(',')
        if len(literals) != len(fields) or any(
                re.fullmatch(r'\s*(0x[\da-fA-F]+|\d+)\s*', item) is None for item in literals):
            raise ValueError('unsupported source reset literal: ' + name)
        values = [int(item.strip(), 0) if item.strip().startswith('0x') else int(item)
                  for item in literals]
        if any(not 0 <= value < (1 << width) for (_, width), value in zip(fields, values)):
            raise ValueError('source reset exceeds register width: ' + name)
        enclosing = [control for start, end, control in controls if start < match.start() < end]
        if len(enclosing) != 1:
            raise ValueError('register must belong to one source control: ' + name)
        declarations.append(dict(name=name, control=enclosing[0], size=int(count),
                                 fields=dict(zip((f for f, _ in fields), values)),
                                 widths=dict(fields)))
    result, compiled_names = [], set()
    for table in schema['tables']:
        if table.get('table_type') != 'Register':
            continue
        full = table['name']
        if full in compiled_names:
            raise ValueError('duplicate compiled register: ' + full)
        compiled_names.add(full)
        if not full.startswith(('p0.n_Ingress.', 'p0.r_Egress.', 'p1.t_Ingress.')):
            raise ValueError('unexpected compiled register namespace: ' + full)
        role, name = full.split('.')[1], full.split('.')[-1]
        options = [decl for decl in declarations if decl['name'] == name
                   and decl['control'] == role]
        if not options and full == 'p0.n_Ingress.work.work':
            options = [decl for decl in declarations if decl['name'] == 'work']
        if len(options) != 1:
            raise ValueError('ambiguous/missing source register: ' + full)
        decl = options[0]
        fields = [item.get('singleton') or {} for item in table.get('data', [])]
        wanted = {field['name'].split('.')[-1]: field.get('type', {}).get('width')
                  for field in fields}
        if len(wanted) != len(fields) or wanted != decl['widths'] or table['size'] != decl['size']:
            raise ValueError('source/BFRT register ABI mismatch: ' + full)
        result.append(dict(table=full, pipe=int(full[1]), size=decl['size'],
                           constructor_control=decl['control'],
                           fields={field['name']: decl['fields'][field['name'].split('.')[-1]]
                                   for field in fields}))
    t_names = {row['table'].split('.')[-1] for row in result if row['pipe'] == 1}
    if t_names != T_REGISTERS:
        raise ValueError('two-child T register inventory mismatch: ' + repr(sorted(t_names)))
    for row in result:
        if row['pipe'] == 1:
            name = row['table'].split('.')[-1]
            expected = 0xffffffff if name.startswith('child_seen') or name == 'ack_commit_gen_reg' else 0
            if row['size'] != 1 or list(row['fields'].values()) != [expected]:
                raise ValueError('two-child T reset mismatch: ' + name)
    return sorted(result, key=lambda row: row['table'])


def physical_layout(contexts):
    """All occupied target stages and state banks; no historical role-stage cap."""
    sys.path.insert(0, str(ROOT / 'scripts/model'))
    import model_profile
    audit = model_profile.compiled_t_state_audit(contexts['p1'], model_profile.RESPONSE_READY_NO_J)
    if audit['problems']:
        raise ValueError('T state audit: ' + repr(audit['problems']))
    layout, banks = {}, {}
    for pipe, context in contexts.items():
        for direction in ('ingress', 'egress'):
            tables = [table for table in context['tables']
                      if (table.get('direction') or table.get('gress')) == direction]
            stages = sorted({stage for table in tables
                             for stage in model_profile._compiled_stage_numbers(table)})
            if not stages or any(type(stage) is not int or not 0 <= stage < 12 for stage in stages):
                raise ValueError('missing/overflowed physical placement: ' + pipe + '/' + direction)
            layout[pipe + '/' + direction] = stages
        for table in context['tables']:
            if table.get('table_type') != 'stateful':
                continue
            name = pipe + '.' + table['name']
            stages = table.get('stage_tables')
            if (name in banks or not isinstance(stages, list) or len(stages) != 1
                    or type(stages[0].get('stage_number')) is not int
                    or not 0 <= stages[0]['stage_number'] < 12):
                raise ValueError('duplicated/invalid physical state bank: ' + name)
            banks[name] = stages[0]['stage_number']
    return dict(occupied_stages=layout, single_bank_stage=banks, t_audit=audit)


def compiled_port(pp):
    matches = re.findall(r'\bx_SPLIT_TCP_DEST\s*=\s*(?:16w)?(0x[\da-fA-F]+|\d+)\s*;', pp)
    if len(matches) != 1:
        raise ValueError('missing/ambiguous compiled split TCP port')
    port = int(matches[0], 0) if matches[0].startswith('0x') else int(matches[0])
    # The N source's full split-shape tuple, after preprocessing. This checks
    # admitted destination-port parity instead of trusting a helper's default.
    compact = re.sub(r'\s+', '', stripped(pp))
    admitted = re.findall(r'16w20000,\(bit<16>\)(\d+),4w8,4w0,16w0,16w0x0101,16w0x080a', compact)
    if not 1 <= port <= 65535 or admitted != [str(port)]:
        raise ValueError('compiled N/x endpoint port mismatch')
    return port


def verify_build(build):
    build = Path(build).resolve()
    sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'scripts/hardware')]
    package = load('_functional_profile_package', ROOT / 'scripts/profile.py')
    package_result = package.verify_package(build)
    if not all(package_result.values()):
        raise ValueError('source package verification failed: ' + repr(package_result))
    compiler = package.compiler_module()
    compiled = build / 'compile_local'
    if not compiler.verify_evidence(compiled, source_root=build)['compiled_artifacts_verified']:
        raise ValueError('original compiler artifact verification failed')
    inputs = read_json(build / 'response_only.inputs.json')
    profile = inputs['supported_profile']
    encoding = profile.get('encoding') or {}
    if (type(profile.get('t_child_count')) is not int or profile['t_child_count'] != 2
            or profile.get('reset_restart_required') is not True
            or profile.get('endpoint_profile') != 'sel751' or profile.get('tcp_profile') != 'sel751_ts'
            or 377 not in encoding.get('native_input_octets', {}).get('READ', [])
            or encoding.get('read_images', {}).get('377') != 409
            or 409 not in encoding.get('read_output_octets', [])):
        raise ValueError('package does not explicitly declare this two-piece READ profile')
    import t_config
    source = build / 'response_only.p4'
    source_text = source.read_text()
    t_config.timing_contract_of_source(source_text, profile.get('timing_contract'))
    declared = inputs.get('t_time') or {}
    if {key: declared.get(key) for key in ('unit_ns', 'grid_ns')} != t_config.t_time_of_source(source_text):
        raise ValueError('package/source T clock mismatch')
    manifest = read_json(compiled / 'manifest.json')
    if (manifest.get('exit_code') != 0
            or re.match(r'^p4c\s+9\.13\.2(?:\s|$)', manifest.get('compiler', '')) is None):
        raise ValueError('successful SDE 9.13.2 compilation required')
    out = compiled / 'out'
    expected = profile['candidate']['artifact_sha256'].get('compile_local') or {}
    if (not expected or any(Path(name).is_absolute() or '..' in Path(name).parts for name in expected)
            or any(not (out / name).is_file() or sha(out / name) != digest
                            for name, digest in expected.items())
            or any(expected.get(name) != digest for name, digest in manifest['artifact_sha256'].items())):
        raise ValueError('profile/compiler artifact identity mismatch')
    schema = read_json(out / 'bfrt.json')
    params = [table for table in schema['tables'] if table['name'] == 'p1.t_Ingress.params']
    actions = [action for table in params for action in table.get('action_specs', [])
               if action['name'] == 't_Ingress.set_params']
    if len(actions) != 1 or [field['name'] for field in actions[0].get('data', [])] != ['gap', 'budget', 'enabled']:
        raise ValueError('compiled D-only T parameter ABI mismatch')
    contexts = {pipe: read_json(out / pipe / 'context.json') for pipe in ('p0', 'p1')}
    reset_rows = register_resets(source_text, schema)
    physical = physical_layout(contexts)
    if set(physical['single_bank_stage']) != {row['table'] for row in reset_rows}:
        raise ValueError('compiled register/schema physical bank inventories differ')
    import port_map
    pm = port_map.load(build / 'response_only.inputs.json')
    required_ports = sorted({9, pm.relay_port, pm.n_ack_return, pm.t_in,
                             pm.held_return, port_map.RETURN_PORT, port_map.PKTGEN_RETURN})
    helpers = {str(path.relative_to(ROOT)): sha(path)
               for directory in ('scripts/model', 'scripts/hardware', 'scripts/checks')
               for path in (ROOT / directory).glob('*.py')}
    return dict(schema='lin-functional-build-v1', build=str(build), source_sha256=sha(source),
                compile_manifest_sha256=sha(compiled / 'manifest.json'),
                inputs_sha256=sha(build / 'response_only.inputs.json'),
                supported_profile_sha256=sha(build / 'supported_profile.json'),
                bfrt_sha256=sha(out / 'bfrt.json'), preprocessed_sha256=sha(out / 'response_only.p4pp'),
                master_tcp_port=compiled_port((out / 'response_only.p4pp').read_text()),
                required_model_ports=required_ports,
                original_helper_sha256=helpers,
                t_time={key: declared[key] for key in ('unit_ns', 'grid_ns')},
                package_verification=package_result, physical=physical, resets=reset_rows)


def verify_runtime(build, output, parent_netns, ports, environ=None, netns=None, interfaces=None):
    """Require the actual launcher's private config/netns before BFRT/raw sockets."""
    env = os.environ if environ is None else environ
    build, output = Path(build).resolve(), Path(output).resolve()
    own = os.readlink('/proc/self/ns/net') if netns is None else netns
    # sysfs may remain mounted from the host even after unshare -n. The socket
    # query reports interfaces in this process's actual network namespace.
    names = {name for _index, name in socket.if_nameindex()} if interfaces is None else set(interfaces)
    expected = {'lo'} | {'veth%d' % (2 * p + delta) for p in ports for delta in (0, 1)}
    if (sys.platform != 'linux' or not parent_netns or own == parent_netns
            or re.fullmatch(r'net:\[\d+\]', parent_netns) is None or names != expected):
        raise ValueError('a distinct private model namespace with only declared veths and lo is required')
    if (env.get('MODEL_GRPC') != '127.0.0.1:50052' or env.get('DEFENSE4_HW_AUTHORIZED')
            or Path(env.get('OUT', '')).resolve() != output
            or Path(env.get('PORT_MAP', '')).resolve() != build / 'response_only.inputs.json'
            or sorted(int(x) for x in env.get('DEV_PORTS', '').split()) != sorted(ports)):
        raise ValueError('unsafe or mismatched model runtime environment')
    binding_path = output / 'model_config_binding.json'
    binding = read_json(binding_path)
    manifest = build / 'compile_local/manifest.json'
    if (binding.get('schema') != 'private-model-config-v1'
            or binding.get('source_sha256') != sha(build / 'response_only.p4')
            or binding.get('compile_manifest_sha256') != sha(manifest)
            or Path(binding.get('selected_out', '')).resolve() != build / 'compile_local/out'
            or binding.get('derived_config') != 'noagent.conf'
            or sha(output / 'noagent.conf') != binding.get('derived_config_sha256')):
        raise ValueError('compiler/model configuration binding mismatch')
    config = read_json(output / 'noagent.conf')
    programs = [program for device in config['p4_devices'] for program in device['p4_programs']]
    if len(programs) != 1 or env.get('PROG') != programs[0]['program-name']:
        raise ValueError('model program identity mismatch')
    original = binding.get('original_config', '')
    if (not original or Path(original).is_absolute() or '..' in Path(original).parts
            or sha(build / 'compile_local/out' / original) != binding.get('original_config_sha256')):
        raise ValueError('original compiler configuration mismatch')
    # Existing prepare verifies every compiler path before producing this binding.
    # Re-derive the expected private bytes in a side-effect-free JSON transform.
    compiler = load('_functional_build_inventory', ROOT / 'scripts/build.py')
    expected_config = read_json(build / 'compile_local/out' / original)
    out = build / 'compile_local/out'
    inventory = compiler.pipeline_contexts(out)
    observed = set()
    for device in expected_config['p4_devices']:
        device.pop('agent0', None)
        for program in device['p4_programs']:
            program['bfrt-config'] = str(out / 'bfrt.json')
            if 'model_json_path' in program:
                program['model_json_path'] = str(out / 'share' / program['program-name'] / 'aug_model.json')
            for pipe in program['p4_pipelines']:
                name = pipe['p4_pipeline_name']
                if name not in inventory or name in observed:
                    raise ValueError('model pipeline inventory mismatch')
                observed.add(name)
                context = inventory[name]
                pipe.update(context=str(out / context), config=str(out / context.parent / 'tofino.bin'), path=str(out))
    if observed != set(inventory) or config != expected_config:
        raise ValueError('private configuration differs from the verified compiler derivation')
    return dict(netns=own, parent_netns=parent_netns, interfaces=sorted(names),
                interface_inventory_source='socket.if_nameindex in the current network namespace',
                model_grpc=env['MODEL_GRPC'], program=env['PROG'], binding=binding,
                binding_sha256=sha(binding_path),
                model_config_helper_sha256=sha(ROOT / 'scripts/model/model_config.py'))


def initialize_registers(model, rows):
    """Coordinated constructor reset only, before any genuine handshake."""
    evidence = []
    for row in rows:
        for index in range(row['size']):
            model.register_write(row['table'], index, row['fields'], pipe=row['pipe'])
            values = model.register_read(row['table'], index, pipe=row['pipe'])
            if set(values) != set(row['fields']) or any(
                    type(values[name]) is not list or len(values[name]) != 1
                    or type(values[name][0]) is not int or values[name][0] != expected
                    for name, expected in row['fields'].items()):
                raise ValueError('register constructor readback mismatch: %s[%d]: %r' %
                                 (row['table'], index, values))
            evidence.append(dict(table=row['table'], index=index, pipe=row['pipe'],
                                 written=row['fields'], readback=values))
    return evidence
