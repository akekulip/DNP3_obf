"""The installer takes the block's device (b13 plan step 1): bringup_composite --device FILE --integrity-action ACTION
makes cp's device-profile rows the device's own, with its integrity READ served by ACTION; the campaign ships the
device file to the switch sha-checked and passes both arguments. Without them nothing changes."""
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices')]
SEL787 = 'devices/schweitzer_0030a7232fea.json'
B13 = ROOT / 'results/builds/b13'
pytestmark = pytest.mark.skipif(not (B13 / 'compile_local/out/bfrt.json').exists(),
                                reason='b13 compile outputs (git-ignored compile_local/out) not restored')


@pytest.fixture
def composite(monkeypatch):
    """bringup_composite loaded fresh; its module-level injection into the shared `rows` module is undone after
    (the pattern of tests/hardware/test_diag_runtime.py)."""
    import rows
    monkeypatch.setattr(rows, 'cp', rows.cp)
    monkeypatch.setattr(rows, 'build', rows.build)
    sys.modules.pop('bringup_composite', None)
    import bringup_composite
    yield bringup_composite
    sys.modules.pop('bringup_composite', None)


def test_bringup_composite_installs_the_devices_rows(monkeypatch, composite):
    bc = composite
    monkeypatch.setenv('LIN_PROFILE_SOURCE', str(B13 / 'response_only.p4'))
    rows = bc.candidate_cp.profile_rows
    default, default_n = rows.x_rows(), rows.n_rows()
    rest = bc.device_rows(['--build-out', 'x', '--device', str(ROOT / SEL787), '--integrity-action',
                           'x_Egress.pad_full787', '--relay-ip', '192.168.10.8', '--apply'])
    try:
        assert rest == ['--build-out', 'x', '--relay-ip', '192.168.10.8', '--apply']
        x, n = rows.x_rows(), rows.n_rows()
        assert len(x) == len(default) and len(n) == len(default_n)        # the device's rows replace, never add
        ip_lens = {dict(r[1])['hdr.ip.len']: r[2] for r in x if r[0] == 'p1.x_Egress.read_profile'}
        assert ip_lens.get(192) == 'x_Egress.pad_full787' and 186 not in ip_lens   # no SEL-751 integrity row
        lens = {dict(r[1])['hdr.dl.len'] for r in n if r[0] == 'Ingress.read_response_profile'}
        assert 119 in lens and 0x73 not in lens                            # SEL-787 integrity LEN 5 + 114, not 0x73
    finally:
        bc.restore_rows()
    assert rows.x_rows() == default
    assert bc.device_rows(['--build-out', 'x']) == ['--build-out', 'x']   # no device: unchanged
    with pytest.raises(SystemExit, match='together'):
        bc.device_rows(['--device', str(ROOT / SEL787)])
    with pytest.raises(SystemExit, match='relay-ip is 192.168.10.7'):       # the installer's default relay is .7
        bc.device_rows(['--device', str(ROOT / SEL787), '--integrity-action', 'x_Egress.pad_full787'])
    assert '--dev' in bc.device_rows(['--dev', str(ROOT / SEL787), '--integ', 'x'])   # no abbreviations
    assert rows.x_rows() == default


def test_the_integrity_action_comes_from_b13s_declared_shape_for_each_relay():
    import campaign_base
    import registry
    build = dict(out_dir='results/builds/b13/compile_local/out')
    for name, action in (('schweitzer_0030a7024ca2.json', 'x_Egress.pad_full'), ('schweitzer_0030a7232fea.json',
                                                                                'x_Egress.pad_full787')):
        assert campaign_base.device_integrity_action(registry.load(ROOT / 'devices' / name), build) == action


def test_the_campaign_ships_the_device_file_and_passes_its_rows(monkeypatch):
    import campaign_base
    cfg = json.loads((ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/configs/02_d5_reference.json')
                     .read_text())
    identity = json.loads((ROOT / SEL787).read_text())['identity']
    cfg['device'] = dict(file=SEL787, sha256=hashlib.sha256((ROOT / SEL787).read_bytes()).hexdigest())
    cfg['endpoints']['outstation_ip'], cfg['endpoints']['read_dst'] = identity['ip'], identity['link_address']
    c = campaign_base.Campaign(cfg, campaign_base.DryRunner(), 'offline_fixture')
    monkeypatch.setattr(campaign_base, 'device_integrity_action', lambda device, build: 'x_Egress.pad_full787')
    c.bound = {name: {} for name in cfg['builds']}
    build = next(iter(cfg['builds']))
    cmd = c.installer_cmd(build, 1, '/r/out', 40000)
    assert ' --device %s/src/%s --integrity-action x_Egress.pad_full787' % (c.R, SEL787) in cmd
    c.deploy_switch()
    shipped = ' '.join(cmd for _w, cmd in c.rn.calls)
    assert SEL787 in shipped and shipped.count(SEL787) >= 2                # copied, then sha-checked on the switch
    legacy = campaign_base.Campaign(json.loads((ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/'
                                                'configs/02_d5_reference.json').read_text()),
                                    campaign_base.DryRunner(), 'offline_fixture')
    legacy.bound = {name: {} for name in cfg['builds']}
    assert '--device' not in legacy.installer_cmd(build, 1, '/r/out', 40000)


def test_the_preflight_refuses_a_device_whose_integrity_action_cannot_be_resolved(monkeypatch):
    import campaign_base
    import registry
    cfg = dict(builds=dict(current=dict(out_dir='results/builds/b13/compile_local/out')))
    arms = [dict(build='current')]
    device = registry.load(ROOT / SEL787)
    assert campaign_base.device_refusals(cfg, arms, device) == []
    servable = campaign_base.device_servable()

    def unresolved(result):
        raise ValueError('expected one integrity x action, planned []')
    monkeypatch.setattr(servable, 'integrity_action', unresolved)
    [refusal] = campaign_base.device_refusals(cfg, arms, device)
    assert 'integrity' in refusal and '192.168.10.8' in refusal       # refused before the switch is touched


def test_the_installer_accepts_the_named_devices_relay_and_only_it(composite):
    """Hardware 5 Nov (b13_two_relay_read_20261105_01, block 01_d5_smoke_sel787): rows.endpoints refused relay .8 on
    the switch. A device named by --device (checked against --relay-ip) is accepted; nothing else changes."""
    bc = composite
    endpoints = bc.installer.rows.endpoints
    with pytest.raises(ValueError, match='SEL-751'):
        endpoints('192.168.10.1', 40000, 9, '192.168.10.8', 20000, 64)
    bc.device_rows(['--device', str(ROOT / SEL787), '--integrity-action', 'x_Egress.pad_full787',
                    '--relay-ip', '192.168.10.8'])
    try:
        master, relay = endpoints('192.168.10.1', 40000, 9, '192.168.10.8', 20000, 64)
        assert (relay.ip, relay.port, relay.dev_port) == ('192.168.10.8', 20000, 64)
        with pytest.raises(ValueError):
            endpoints('192.168.10.1', 40000, 9, '192.168.10.9', 20000, 64)        # still only the named device
    finally:
        bc.restore_rows()
    with pytest.raises(ValueError, match='SEL-751'):
        endpoints('192.168.10.1', 40000, 9, '192.168.10.8', 20000, 64)
    assert endpoints('192.168.10.1', 40000, 9, '192.168.10.7', 20000, 64)[1].ip == '192.168.10.7'
