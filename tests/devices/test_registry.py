"""Device registry (step-2 plan, T1): a block names its device file; the device sets the outstation identity. Configs
that name no device keep today's SEL-751 validation exactly."""
import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices'), str(ROOT / 'scripts/checks')]
import registry  # noqa: E402
import endpoint_profiles  # noqa: E402

SEL751 = 'devices/schweitzer_0030a7024ca2.json'
SEL787 = 'devices/schweitzer_0030a7232fea.json'
C72_CONFIG = ROOT / 'results/hardware/campaigns/rc01_hw_c72_20261027_02/configs/02_d5_reference.json'


def sha(path):
    return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()


def config_for(device_file):
    cfg = json.loads(C72_CONFIG.read_text())
    device = registry.load(ROOT / device_file)
    cfg['device'] = dict(file=device_file, sha256=sha(device_file))
    cfg['endpoints']['outstation_ip'] = device['identity']['ip']
    cfg['endpoints']['read_dst'] = device['identity']['link_address']
    return cfg


def test_both_profiled_relays_load_with_their_identity():
    assert registry.load(ROOT / SEL751)['identity']['ip'] == '192.168.10.7'
    assert registry.load(ROOT / SEL787)['identity']['ip'] == '192.168.10.8'
    assert registry.load(ROOT / SEL787)['identity']['link_address'] == 0


def test_a_profile_that_is_not_defendable_or_malformed_is_refused(tmp_path):
    device = json.loads((ROOT / SEL787).read_text())
    for mutate, message in ((lambda d: d.update(defendable=False), 'not defendable'),
                            (lambda d: d.update(schema='other'), 'device-profile-v1'),
                            (lambda d: d['identity'].pop('link_address'), 'identity'),
                            (lambda d: d['identity'].update(ack_case='B'), 'ACK case')):
        bad = copy.deepcopy(device)
        mutate(bad)
        path = tmp_path / 'bad.json'
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError, match=message):
            registry.load(path)


def test_the_config_binding_checks_the_file_hash_and_the_endpoints():
    cfg = config_for(SEL787)
    assert registry.for_config(cfg, ROOT)['identity']['mac'] == '00:30:a7:23:2f:ea'
    tampered = copy.deepcopy(cfg)
    tampered['device']['sha256'] = '0' * 64
    with pytest.raises(ValueError, match='sha256'):
        registry.for_config(tampered, ROOT)
    elsewhere = copy.deepcopy(cfg)
    elsewhere['endpoints']['outstation_ip'] = '192.168.10.7'
    with pytest.raises(ValueError, match='outstation'):
        registry.for_config(elsewhere, ROOT)
    outside = copy.deepcopy(cfg)
    outside['device']['file'] = '../outside.json'
    with pytest.raises(ValueError, match='devices/'):
        registry.for_config(outside, ROOT)
    assert registry.for_config(json.loads(C72_CONFIG.read_text()), ROOT) is None      # no device named


def test_a_config_without_a_device_validates_exactly_as_before():
    cfg = json.loads(C72_CONFIG.read_text())
    endpoint_profiles.validate(cfg)                                           # today's SEL-751 config
    moved = copy.deepcopy(cfg)
    moved['endpoints']['outstation_ip'] = '192.168.10.8'                      # no device: .8 is still refused
    with pytest.raises(ValueError, match='relay .7'):
        endpoint_profiles.validate(moved)


def test_a_named_device_sets_the_outstation_and_nothing_else_relaxes():
    endpoint_profiles.validate(config_for(SEL787))
    endpoint_profiles.validate(config_for(SEL751))
    for key, value in (('master_ip', '192.168.10.9'), ('outstation_port', 20001), ('read_src', 2)):
        cfg = config_for(SEL787)
        cfg['endpoints'][key] = value
        with pytest.raises(ValueError):
            endpoint_profiles.validate(cfg)
    cfg = config_for(SEL787)
    cfg['endpoint']['points'] = [1, 2]                                        # guarded points stay {1, 3}
    with pytest.raises(ValueError, match='guarded'):
        endpoint_profiles.validate(cfg)
    cfg = config_for(SEL787)
    cfg['ports_map']['relay_dev'] = 65
    with pytest.raises(ValueError, match='dev64'):
        endpoint_profiles.validate(cfg)
    cfg = config_for(SEL787)
    cfg['endpoint_profile'] = 'sel787'                                        # the class tag stays 'sel751' (R4)
    with pytest.raises(ValueError, match='sel751'):
        endpoint_profiles.validate(cfg)


def test_a_symlink_inside_devices_that_points_outside_is_refused(tmp_path):
    (tmp_path / 'devices').mkdir()
    outside = tmp_path / 'outside.json'
    outside.write_bytes((ROOT / SEL787).read_bytes())
    (tmp_path / 'devices' / 'link.json').symlink_to(outside)
    cfg = config_for(SEL787)
    cfg['device'] = dict(file='devices/link.json', sha256=sha(SEL787))
    with pytest.raises(ValueError, match='outside devices/'):
        registry.for_config(cfg, tmp_path)


def test_the_freeze_binds_the_block_device_file(tmp_path):
    sys.path[:0] = [str(ROOT / 'scripts/hardware')]
    import freeze_gate
    cfg = config_for(SEL787)
    path = tmp_path / 'block.json'
    path.write_text(json.dumps(cfg))
    closure = freeze_gate.config_closure([path])
    assert {SEL787, 'scripts/devices/registry.py', 'scripts/devices/servable.py'} <= set(closure)
    source = json.loads((ROOT / SEL787).read_text())['source']['observations']      # its observation (review M3)
    assert source in closure and (ROOT / source).is_file()
    plain = tmp_path / 'plain.json'
    plain.write_text(C72_CONFIG.read_text())
    assert not any(f.startswith('devices/') for f in freeze_gate.config_closure([plain]))


def test_a_device_block_binds_the_registry_and_servable_in_the_run_identity():
    sys.path[:0] = [str(ROOT / 'scripts/hardware')]
    import campaign_base
    legacy = campaign_base.Campaign(json.loads(C72_CONFIG.read_text()), campaign_base.DryRunner(), 'offline_fixture')
    assert not any(k.startswith('scripts/devices/') for k in legacy.runner_identity)
    c = campaign_base.Campaign(config_for(SEL787), campaign_base.DryRunner(), 'offline_fixture')
    extra = {k for k in c.runner_identity if k.startswith('scripts/devices/')}
    assert extra == {'scripts/devices/registry.py', 'scripts/devices/servable.py'}
    assert set(c.runner_identity) - extra == set(legacy.runner_identity)
