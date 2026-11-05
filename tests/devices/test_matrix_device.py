"""matrix.py for a block or probe that names a device (b13, both profiled relays): the native probe targets the device
(Vision gets its file and --device), and prepare writes each device block's config from the device and the build's
declared shape for it. Without a device both stay as they were."""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices')]
import matrix  # noqa: E402

SEL787 = 'devices/schweitzer_0030a7232fea.json'


def probe(tmp_path, **kw):
    with contextlib.redirect_stdout(io.StringIO()) as commands:
        result = matrix.native_probe(tmp_path / 'not_compiled', tmp_path / 'native', 'native_fixture', 59410, **kw)
    assert result == dict(status='dry-run', hardware_contact=False) and not (tmp_path / 'native').exists()
    return commands.getvalue()


def test_the_native_probe_targets_the_named_device(tmp_path):
    plain = probe(tmp_path)
    assert '--device' not in plain and 'schweitzer_' not in plain
    named = probe(tmp_path, device=SEL787)
    vision = [line for line in named.splitlines() if 'vision_run.py run' in line]
    assert len(vision) == 1 and '--device ' in vision[0] and vision[0].count('schweitzer_0030a7232fea.json') == 1
    assert '--run-sbo 0' in vision[0]
    assert named.count('schweitzer_0030a7232fea.json') >= 3        # copied to Vision, sha-checked, passed to the run
    def rest(plan):         # otherwise the same plan: device mode adds the registry and the device file on Vision
        added = r'\S*(registry\.py|schweitzer_0030a7232fea\.json)'
        return [re.sub(r' (--device )?' + added, '', line) for line in plan.splitlines()
                if not re.search(r'deploy relay helper (registry\.py|schweitzer_)|scp -q ' + added, line)]
    assert rest(named) == rest(plain)
    assert 'deploy relay helper registry.py' in named and 'registry.py' not in plain


def test_device_config_names_the_device_and_its_endpoint():
    common = json.loads((ROOT / 'scripts/hardware/lab.json').read_text())['common']
    cfg = matrix.device_config(common, SEL787)
    identity = json.loads((ROOT / SEL787).read_text())['identity']
    assert cfg['device']['file'] == SEL787 and len(cfg['device']['sha256']) == 64
    assert (cfg['endpoints']['outstation_ip'], cfg['endpoints']['read_dst']) == (identity['ip'], identity['link_address'])
    assert 'device' not in common and common['endpoints']['outstation_ip'] == '192.168.10.7'   # input untouched


SEL751 = 'devices/schweitzer_0030a7024ca2.json'
B13 = ROOT / 'results/builds/b13'
NATIVE = ROOT / 'results/hardware/native/b12_native_20261104_01'      # a legacy (no device) SEL-751 observation


def sha(path):
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def observation_of(tmp_path, device_file):
    """A copy of NATIVE whose result.json names device_file, as vision_run --device writes it (vision_run.py:113),
    with relay_wire.json's artifact hash updated."""
    import shutil
    out = tmp_path / ('native_' + Path(device_file).stem)
    shutil.copytree(NATIVE, out)
    result = json.loads((out / 'result.json').read_text())
    result['device'] = dict(file=Path(device_file).name, sha256=sha(ROOT / device_file),
                            relay_ip=json.loads((ROOT / device_file).read_text())['identity']['ip'])
    (out / 'result.json').write_text(json.dumps(result))
    wire = json.loads((out / 'relay_wire.json').read_text())
    wire['artifacts']['result.json'] = sha(out / 'result.json')
    (out / 'relay_wire.json').write_text(json.dumps(wire))
    return out / 'relay_wire.json'


def two_relay(tmp_path, monkeypatch):
    lab = json.loads((ROOT / 'scripts/hardware/lab.json').read_text())
    reference = lab['blocks'][1]                                        # 02_d5_reference, 772 exchanges
    assert reference['id'] == '02_d5_reference'
    blocks = [dict(reference, id='e001_d5_r01', device=SEL751), dict(reference, id='e002_d5_r01', device=SEL787)]
    path = tmp_path / 'two_relay.json'
    path.write_text(json.dumps(dict(common=lab['common'], blocks=blocks)))
    monkeypatch.setitem(matrix.DEFINITIONS, 'two_relay_test', dict(file=str(path), blocks=2, exchanges=2 * 772))


def test_prepare_writes_each_device_blocks_own_config(tmp_path, monkeypatch):
    two_relay(tmp_path, monkeypatch)
    natives = {SEL751: observation_of(tmp_path, SEL751), SEL787: observation_of(tmp_path, SEL787)}
    matrix.prepare(B13, natives, tmp_path / 'out', 'two_relay_probe', 'two_relay_test')
    want = {'e001_d5_r01': (SEL751, '192.168.10.7', 62, 1085), 'e002_d5_r01': (SEL787, '192.168.10.8', 60, 1083)}
    for block, (device, ip, points, last) in want.items():
        cfg = json.loads((tmp_path / 'out/configs' / (block + '.json')).read_text())
        build = cfg['builds']['current']
        assert cfg['device'] == dict(file=device, sha256=sha(ROOT / device)) and cfg['endpoints']['outstation_ip'] == ip
        assert build['read_images'] == dict(mixed=293, integrity=294)
        assert build['read_padding'] == dict(mixed=162, integrity=points)
        assert build['read_padding_objects'] == dict(mixed=dict(group=1, variation=2, first=1024, last=1185),
                                                     integrity=dict(group=30, variation=4, first=1024, last=last))
        assert cfg['wire_profile']['native_observation'] == str(natives[device])


def test_prepare_refuses_a_device_block_without_that_devices_observation(tmp_path, monkeypatch):
    two_relay(tmp_path, monkeypatch)
    sel751 = observation_of(tmp_path, SEL751)
    for natives in ({SEL751: sel751}, {SEL751: sel751, SEL787: sel751}, {SEL751: sel751, SEL787: NATIVE / 'relay_wire.json'}):
        with pytest.raises(ValueError, match='native observation'):
            matrix.prepare(B13, natives, tmp_path / ('out%d' % len(list(tmp_path.iterdir()))), 'two_relay_probe',
                           'two_relay_test')


def test_the_prepare_cli_takes_one_observation_per_device(tmp_path, monkeypatch):
    two_relay(tmp_path, monkeypatch)
    args = ['prepare', str(B13), '--output', str(tmp_path / 'cli'), '--campaign-id', 'two_relay_cli',
            '--definition', 'two_relay_test']
    for device in (SEL751, SEL787):
        args += ['--native-observation', '%s=%s' % (device, observation_of(tmp_path, device))]
    with contextlib.redirect_stdout(io.StringIO()):
        assert matrix.main(args) == 0
    assert json.loads((tmp_path / 'cli/configs/e002_d5_r01.json').read_text())['device']['file'] == SEL787


def test_the_b13_read_only_two_relay_draft_alternates_relays_without_sbo(tmp_path):
    """DRAFT for Philip (not run): lab.json's blocks 01-05 once per relay, A-B-B-A, READ only (no SBO)."""
    definition, spec = matrix.load_definition('b13_two_relay_read')
    lab = {b['id']: b for b in json.loads((ROOT / 'scripts/hardware/lab.json').read_text())['blocks']}
    blocks = definition['blocks']
    assert [b['device'] for b in blocks] == [SEL751, SEL787, SEL787, SEL751, SEL751, SEL787, SEL787, SEL751,
                                             SEL751, SEL787]
    templates = ['01_d5_smoke', '02_d5_reference', '03_d10_reference_rest', '04_d15_reference_rest',
                 '05_d20_reference_rest']
    assert [b['id'].rsplit('_', 1)[0] for b in blocks] == [t for t in templates for _ in (0, 1)]
    for block in blocks:
        template = lab[block['id'].rsplit('_', 1)[0]]
        assert block['traffic']['run_sbo'] is False and 'sbo_cycles' not in block['traffic']
        assert block['arms'] == template['arms'] and block['config'] == template['config']
        assert block['tool'] == 'campaign' and block['arguments'] == []
    assert spec['blocks'] == 10


def test_the_b13_two_relay_evaluation_is_the_designs_order_with_c72s_blocks():
    """Approved 5 Nov (Philip: 16 repetitions): results/analysis/two_device_design block_order (A-B-B-A pairs, ids
    eNNN_dD_rRR, device in the config) over c72's evaluation blocks (same D, repetition and arm rotation), READ only."""
    definition, spec = matrix.load_definition('b13_two_relay_eval')
    blocks = definition['blocks']
    design = json.loads((ROOT / 'results/analysis/two_device_design/power_two_device.json').read_text())
    [order] = [o for o in design['block_order'] if o['repetitions'] == 16]
    devices = {'SEL-751': SEL751, 'SEL-787': SEL787}
    assert [(b['id'], b['device']) for b in blocks] == [(s['id'], devices[s['device']]) for s in order['steps']]
    c72 = {(b['config']['timing_params_ns']['gap'], b['id'].rsplit('_r', 1)[1]): b
           for b in matrix.load_definition('evaluation')[0]['blocks']}
    for block in blocks:
        twin = c72[(block['config']['timing_params_ns']['gap'], block['id'].rsplit('_r', 1)[1])]
        assert block['arms'] == twin['arms'] and block['config'] == twin['config'] and block['tool'] == twin['tool']
        assert block['traffic'] == dict({k: v for k, v in twin['traffic'].items() if k != 'sbo_cycles'}, run_sbo=False)
    assert (spec['blocks'], len(blocks)) == (128, 128)


def test_the_b13_continuation_is_the_evaluations_blocks_79_to_128_unchanged():
    """b13_two_relay_eval_20261105_01 stopped after block 77 (unsafe_restoration: switch port 15/2, not on the
    experiment path) and a stopped campaign is terminal. Philip (5 Nov) approved a continuation: the remaining 25
    pairs exactly as the evaluation defines them (ids, D, repetition, arm rotation, relay, ports). Pair D15 r10
    (e077/e078) is not repeated: e077 failed and is never rerun."""
    full, _ = matrix.load_definition('b13_two_relay_eval')
    cont, spec = matrix.load_definition('b13_two_relay_eval_cont')
    assert cont['common'] == full['common'] and cont['blocks'] == full['blocks'][78:]
    ids = [b['id'] for b in cont['blocks']]
    assert ids[0] == 'e079_d20_r10' and ids[-1] == 'e128_d20_r16' and len(ids) == 50
    for a, b in zip(cont['blocks'][::2], cont['blocks'][1::2]):         # 25 whole pairs, one block per relay
        assert a['id'].split('_', 1)[1] == b['id'].split('_', 1)[1] and {a['device'], b['device']} == {SEL751, SEL787}
    assert (spec['blocks'], spec['exchanges']) == (50, 50 * 4 * 65)
