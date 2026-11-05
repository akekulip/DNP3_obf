"""Build-capability gate (docs/DEFENDED_TWO_RELAY_STEP2_PLAN.md, T2a): can this build serve this device?

Decided before any contact from what the build declares, never from its name:
- READ natives: the build's response_only.inputs.json read_shapes (mixed, full) native_total must equal the device's
  mixed and integrity natives; SELECT/OPERATE: native_lengths.SELECT_OPERATE must equal the device's;
- control-plane rows: profile_rows.rows(device profile) for the tables the build fills at runtime
  (profile_rows.runtime_tables on the build's own source), each table within its size in the build's bfrt.json.
Returns {ok, refusals, rows, occupancy}; ok only with no refusal.
"""
import ipaddress
import json
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'model'))
import profile_rows  # noqa: E402
sys.path.insert(0, str(HERE))
import probe_agent  # noqa: E402      # object_header: the request objects as the master sends them

CLASS_SHAPE = {'mixed': 'mixed', 'integrity': 'full'}       # device READ class -> build read_shapes key
REQUEST = {'mixed': 'request_ranges', 'integrity': 'request_full'}   # device profile read key per class


def table_actions(build, table):
    """The action names a table admits in the build's compiled bfrt.json."""
    tables = json.loads((Path(build) / 'compile_local/out/bfrt.json').read_text())['tables']
    return {a['name'] for t in tables if t['name'] == table for a in t.get('action_specs', [])}


def table_sizes(build):
    """{qualified table name: declared size} from the build's compiled bfrt.json."""
    path = Path(build) / 'compile_local/out/bfrt.json'
    if not path.exists():
        raise ValueError('build %s has no compiled bfrt.json to check table sizes' % build)
    return {t['name']: t.get('size') for t in json.loads(path.read_text())['tables']}


def declared_shape(shapes, cls, native):
    """The build's read_shapes entry for a device READ class with this native size: 'mixed' for mixed; 'full' or a
    further 'full_<name>' (with its own x_action) for integrity. None if the build declares none; two are refused."""
    base = CLASS_SHAPE[cls]
    keys = [base] + (sorted(k for k in shapes if k.startswith(base + '_')) if cls == 'integrity' else [])
    matches = [k for k in keys if k in shapes and shapes[k].get('native_total') == native]
    if len(matches) > 1:
        raise ValueError('ambiguous: the build declares %s for READ %s native %d' % (matches, cls, native))
    return shapes[matches[0]] if matches else None


def check(device, build):
    build = Path(build)
    inputs_path = build / 'response_only.inputs.json'
    if not inputs_path.exists():
        raise ValueError('build %s has no response_only.inputs.json declaring what it serves' % build)
    inputs = json.loads(inputs_path.read_text())
    natives = device['identity']['natives']
    refusals = []
    shapes = inputs.get('read_shapes') or {}
    actions = {}
    for cls, shape in CLASS_SHAPE.items():
        declared = declared_shape(shapes, cls, natives[cls]['wire_octets']) or shapes.get(shape, {})
        if cls == 'integrity':
            actions[cls] = declared.get('x_action')
        served = declared.get('native_total')
        if natives[cls]['wire_octets'] != served:
            refusals.append('READ %s: build %s serves native %s octets; device %s has %d' % (
                cls, build.name, served, device['identity']['ip'], natives[cls]['wire_octets']))
        # beyond the total, what the build declares it parses: the native link LEN and the request objects
        lens = [user + 5 for user in natives[cls]['frames']]
        if 'native_link_len' in declared and lens != [declared['native_link_len']]:
            refusals.append('READ %s: build %s parses native link LEN %s; device has %s' % (
                cls, build.name, declared['native_link_len'], lens))
        sent = b''.join(probe_agent.object_header(o) for o in device['profile']['read'][REQUEST[cls]]).hex()
        if 'request_objects' in declared and sent != declared['request_objects']:
            refusals.append('READ %s: request objects %s differ from the build\'s %s' % (
                cls, sent, declared['request_objects']))
    sbo = (inputs.get('native_lengths') or {}).get('SELECT_OPERATE')
    if natives['select_operate']['wire_octets'] != sbo:
        refusals.append('SELECT/OPERATE: build %s serves native %s octets; device has %d' % (
            build.name, sbo, natives['select_operate']['wire_octets']))
    live = profile_rows.runtime_tables(build / 'response_only.p4')
    rows = [r for r in profile_rows.rows(device['profile']) if r[0] in live]
    if actions.get('integrity'):        # the declared shape's own x action replaces the default integrity action
        if actions['integrity'] not in table_actions(build, 'p1.x_Egress.read_profile'):
            refusals.append('READ integrity: declared x action %s is not in build %s\'s p1.x_Egress.read_profile'
                            % (actions['integrity'], build.name))
        rows = [(t, k, actions['integrity'] if a == profile_rows.READ_IMAGE_ACTIONS['integrity'] else a, d, p)
                for t, k, a, d, p in rows]
    sizes = table_sizes(build)
    occupancy = {}
    for table in sorted({r[0] for r in rows}):
        used, size = sum(1 for r in rows if r[0] == table), sizes.get(table)
        occupancy[table] = dict(rows=used, size=size)
        if size is None or used > size:
            refusals.append('table %s: %d rows needed, size %s in bfrt.json' % (table, used, size))
    return dict(ok=not refusals, refusals=refusals, rows=rows, occupancy=occupancy, build=build.name,
                device=device['identity']['ip'])


def row_form(op):
    """A read-back manifest write in profile_rows' row form: (table, key, action, data, priority); a ternary or
    masked key field becomes (value, mask), an exact one the bare value."""
    key = tuple((f, v if m is None else (v, m)) for f, v, m in op['key'])
    return (op['table'], key, op.get('action'), tuple(tuple(d) for d in op.get('data') or ()), op.get('priority'))


def installed_problems(plan, manifest, padded):
    """Differences between the device-profile rows a unit installed (its bring-up manifest, every write read back)
    and the rows check() planned for the device and build. Every planned table is compared as a multiset. Pipe-1
    profile rows are installed only on a padded arm (cp.p1_pad_rows), so an unpadded arm must have none."""
    if not plan['ok']:
        return ['build cannot serve the device: ' + r for r in plan['refusals']]
    tables = {r[0] for r in plan['rows']}
    planned = Counter(r for r in plan['rows'] if padded or not r[0].startswith('p1.'))
    installed = Counter(row_form(op) for op in manifest['installed'] if op.get('table') in tables)
    problems = ['%s: planned row not installed: %r' % (r[0], r[1:]) for r in sorted(planned - installed, key=repr)]
    problems += ['%s: installed row not planned: %r' % (r[0], r[1:]) for r in sorted(installed - planned, key=repr)]
    return problems


def connection_problems(manifest, device_ip):
    """Every installed row keyed on an IP pair must name the device: a row for another outstation means the unit
    was installed for the wrong relay (failure #3)."""
    want = int(ipaddress.IPv4Address(device_ip))
    problems, named = [], 0
    for op in manifest['installed']:
        key = {f: v for f, v, _m in op.get('key') or ()}
        if 'hdr.ip.src' not in key or 'hdr.ip.dst' not in key or key['hdr.ip.src'] == 0:
            continue
        named += want in (key['hdr.ip.src'], key['hdr.ip.dst'])
        if want not in (key['hdr.ip.src'], key['hdr.ip.dst']):
            names = ' -> '.join(str(ipaddress.IPv4Address(key[f])) for f in ('hdr.ip.src', 'hdr.ip.dst'))
            problems.append('%s row names %s, not the device %s' % (op['table'], names, device_ip))
    if not named:
        problems.append('no installed IP-keyed row names the device %s' % device_ip)
    return problems


def integrity_action(result):
    """The x action of the integrity READ row check() planned (the installer's --integrity-action)."""
    actions = {r[2] for r in result['rows'] if r[0] == 'p1.x_Egress.read_profile'} - {profile_rows.READ_IMAGE_ACTIONS['mixed']}
    if len(actions) != 1:
        raise ValueError('expected one integrity x action, planned %s' % sorted(actions))
    return actions.pop()
