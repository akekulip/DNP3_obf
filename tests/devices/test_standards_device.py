"""The standards gate takes the block's device (step-2 cold review H2): relay_check's master and wire checks and the
class images come from the device file, as in relay_verdict. On a real b12 SEL-751 unit, a config naming the SEL-751
passes exactly like the legacy config, and one naming the SEL-787 fails instead of being judged as the SEL-751."""
import copy
import glob
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices')]
import campaign_base  # noqa: E402
import standards  # noqa: E402

CONFIG = ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/configs/02_d5_reference.json'
UNITS = sorted(glob.glob(str(ROOT / 'results/hardware/blocks/lin_b12_qual_20261104_02_02_d5_reference/'
                                    'physical_relay/*/*_t0')))
pytestmark = pytest.mark.skipif(not UNITS, reason='b12 qualification evidence not present')


def with_device(cfg, rel):
    cfg = copy.deepcopy(cfg)
    device = json.loads((ROOT / rel).read_text())
    cfg['device'] = dict(file=rel, sha256=hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
    cfg['endpoints']['outstation_ip'] = device['identity']['ip']
    cfg['endpoints']['read_dst'] = device['identity']['link_address']
    return cfg


def verdict(cfg, unit, tmp_path):
    """standards.validate_standards on one unit, with the context validate_standards_file builds."""
    unit = Path(unit)
    c = campaign_base.Campaign(cfg, campaign_base.DryRunner(), 'offline_fixture')
    arm = next(a for a in cfg['arms'] if a['name'] == unit.parent.name)
    trial = json.loads((unit / 'trial.json').read_text())
    context = c.standards_context(trial, arm)
    context['master_port'] = json.loads((unit / 'result.json').read_text())['master_port']
    captures = c.standards_captures(str(unit), {k: {'path': str(unit / f)} for k, f in (
        ('out', 'out.pcap'), ('in', 'in.pcap'), ('master', 'master.json'), ('relay_wire', 'relay_wire.json'))})
    path = tmp_path / ('standards_%s.json' % unit.parent.name)
    path.write_text(json.dumps(standards.build_standards_artifact(context, captures)))
    return standards.validate_standards(path, context, captures)['failures']


def test_the_standards_gate_judges_the_capture_against_the_named_device(tmp_path):
    plain = json.loads(CONFIG.read_text())
    sel751 = with_device(plain, 'devices/schweitzer_0030a7024ca2.json')
    sel787 = with_device(plain, 'devices/schweitzer_0030a7232fea.json')
    for unit in UNITS:                                         # off, timing_only, size_only, combined
        assert verdict(plain, unit, tmp_path) == [], unit
        assert verdict(sel751, unit, tmp_path) == [], unit
        wrong = verdict(sel787, unit, tmp_path)
        assert wrong and any('192.168.10.8' in f or 'Ethernet source' in f or 'SYN' in f for f in wrong), (unit, wrong)
