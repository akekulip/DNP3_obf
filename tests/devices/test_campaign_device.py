"""campaign.py's build check for a block that names a device (b13): the READ images and padding it must bind are the
device's own declared shapes (servable.declared_shape); without a device they stay the SEL-751's."""
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices')]
import campaign  # noqa: E402

SEL787 = 'devices/schweitzer_0030a7232fea.json'
B13 = ROOT / 'results/builds/b13'
CONFIG = ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/configs/02_d5_reference.json'   # a b12 block


def b13_config(device=None, integrity_last=None):
    cfg = json.loads(CONFIG.read_text())
    build = cfg['builds']['current']
    build['out_dir'] = 'results/builds/b13/compile_local/out'
    build['source_sha256'] = hashlib.sha256((B13 / 'response_only.p4').read_bytes()).hexdigest()
    if device:
        identity = json.loads((ROOT / device).read_text())['identity']
        cfg['device'] = dict(file=device, sha256=hashlib.sha256((ROOT / device).read_bytes()).hexdigest())
        cfg['endpoints']['outstation_ip'], cfg['endpoints']['read_dst'] = identity['ip'], identity['link_address']
    if integrity_last:
        objects = build['read_padding_objects']['integrity']
        objects['last'] = integrity_last
        build['read_padding']['integrity'] = integrity_last - objects['first'] + 1
    return cfg


def check(cfg):
    return campaign.CandidateCampaign._profile_control_timed(SimpleNamespace(cfg=cfg), cfg['builds']['current'])


def test_a_block_without_a_device_binds_the_sel751_shapes_on_b13():
    assert check(b13_config()) is True
    with pytest.raises(campaign.HEADROOM.HeadroomError, match='padding'):
        check(b13_config(integrity_last=1083))                 # the SEL-787's padding without the SEL-787


def test_a_sel787_block_binds_its_own_integrity_padding():
    assert check(b13_config(SEL787, integrity_last=1083)) is True     # g30v4 1024-1083, 60 points (full_sel787)
    with pytest.raises(campaign.HEADROOM.HeadroomError, match='padding'):
        check(b13_config(SEL787))                                     # the SEL-751's 62 points
