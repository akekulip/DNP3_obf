"""The campaign hands the block's device to Vision (step-2 cold review H1): registry.py and the device file are
deployed and sha-checked beside vision_run.py, the master is started with --device, the run record names the
device's IP, and Vision's result must carry the config's device sha. A block without a device is unchanged."""
import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices')]
import campaign_base  # noqa: E402

CONFIG = ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/configs/02_d5_reference.json'
SEL787 = 'devices/schweitzer_0030a7232fea.json'


def campaign(device=None):
    cfg = json.loads(CONFIG.read_text())
    if device:
        identity = json.loads((ROOT / device).read_text())['identity']
        cfg['device'] = dict(file=device, sha256=hashlib.sha256((ROOT / device).read_bytes()).hexdigest())
        cfg['endpoints']['outstation_ip'], cfg['endpoints']['read_dst'] = identity['ip'], identity['link_address']
    return campaign_base.Campaign(cfg, campaign_base.DryRunner(), 'offline_fixture')


def deployed(c):
    c.relay_vision_identity()
    return [cmd for where, cmd in c.rn.calls if where == 'local' and cmd.startswith('scp ')]


def test_a_device_block_deploys_the_registry_and_device_file_and_names_the_device():
    legacy = campaign()
    legacy_copies = deployed(legacy)
    assert not any('registry.py' in cmd or 'schweitzer' in cmd for cmd in legacy_copies)
    assert legacy.record['endpoint_observed']['relay_ip'] == '192.168.10.7'
    assert 'device' not in legacy.record['endpoint_observed'] and legacy.device_arg() == ''
    c = campaign(SEL787)
    copies = deployed(c)
    assert any(cmd.endswith('/registry.py') for cmd in copies) and any(cmd.endswith('/schweitzer_0030a7232fea.json') for cmd in copies)
    assert set(copies) >= set(legacy_copies)
    observed = c.record['endpoint_observed']
    assert observed['relay_ip'] == '192.168.10.8' and observed['device'] == c.cfg['device']
    assert c.device_arg() == ' --device %s/schweitzer_0030a7232fea.json' % c.V


def test_vision_must_report_the_config_device(tmp_path):
    c = campaign(SEL787)
    ok = dict(device=dict(file='schweitzer_0030a7232fea.json', sha256=c.cfg['device']['sha256'], relay_ip='192.168.10.8'))
    (tmp_path / 'result.json').write_text(json.dumps(ok))
    assert c.device_result_failures(str(tmp_path)) == []
    for bad in (dict(ok, device=dict(ok['device'], sha256='0' * 64)), dict(ok, device=dict(ok['device'], relay_ip='192.168.10.7')), {}):
        (tmp_path / 'result.json').write_text(json.dumps(bad))
        assert c.device_result_failures(str(tmp_path)), bad
    assert campaign().device_result_failures(str(tmp_path)) == []          # no device named: not checked
