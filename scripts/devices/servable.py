"""Build-capability gate (docs/DEFENDED_TWO_RELAY_STEP2_PLAN.md, T2a): can this build serve this device?

Decided before any contact from what the build declares, never from its name:
- READ natives: the build's response_only.inputs.json read_shapes (mixed, full) native_total must equal the device's
  mixed and integrity natives; SELECT/OPERATE: native_lengths.SELECT_OPERATE must equal the device's;
- control-plane rows: profile_rows.rows(device profile) for the tables the build fills at runtime
  (profile_rows.runtime_tables on the build's own source), each table within its size in the build's bfrt.json.
Returns {ok, refusals, rows, occupancy}; ok only with no refusal.
"""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'model'))
import profile_rows  # noqa: E402

CLASS_SHAPE = {'mixed': 'mixed', 'integrity': 'full'}       # device READ class -> build read_shapes key


def table_sizes(build):
    """{qualified table name: declared size} from the build's compiled bfrt.json."""
    path = Path(build) / 'compile_local/out/bfrt.json'
    if not path.exists():
        raise ValueError('build %s has no compiled bfrt.json to check table sizes' % build)
    return {t['name']: t.get('size') for t in json.loads(path.read_text())['tables']}


def check(device, build):
    build = Path(build)
    inputs_path = build / 'response_only.inputs.json'
    if not inputs_path.exists():
        raise ValueError('build %s has no response_only.inputs.json declaring what it serves' % build)
    inputs = json.loads(inputs_path.read_text())
    natives = device['identity']['natives']
    refusals = []
    for cls, shape in CLASS_SHAPE.items():
        served = (inputs.get('read_shapes') or {}).get(shape, {}).get('native_total')
        if natives[cls]['wire_octets'] != served:
            refusals.append('READ %s: build %s serves native %s octets; device %s has %d' % (
                cls, build.name, served, device['identity']['ip'], natives[cls]['wire_octets']))
    sbo = (inputs.get('native_lengths') or {}).get('SELECT_OPERATE')
    if natives['select_operate']['wire_octets'] != sbo:
        refusals.append('SELECT/OPERATE: build %s serves native %s octets; device has %d' % (
            build.name, sbo, natives['select_operate']['wire_octets']))
    live = profile_rows.runtime_tables(build / 'response_only.p4')
    rows = [r for r in profile_rows.rows(device['profile']) if r[0] in live]
    sizes = table_sizes(build)
    occupancy = {}
    for table in sorted({r[0] for r in rows}):
        used, size = sum(1 for r in rows if r[0] == table), sizes.get(table)
        occupancy[table] = dict(rows=used, size=size)
        if size is None or used > size:
            refusals.append('table %s: %d rows needed, size %s in bfrt.json' % (table, used, size))
    return dict(ok=not refusals, refusals=refusals, rows=rows, occupancy=occupancy, build=build.name,
                device=device['identity']['ip'])
