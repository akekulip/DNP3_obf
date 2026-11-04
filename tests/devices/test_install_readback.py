"""Installed rows against the device (step-2 plan, T3: R3, R8; failures #3 and #5).

Before contact the campaign refuses a build that cannot serve the block's device. After each unit, the read-back
bring-up manifest must hold exactly the device-profile rows servable() plans for that device and build, and every
connection row must name the device's IP. One block names one device: no arm, scenario or paired block may carry
its own."""
import copy
import glob
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices'), str(ROOT / 'scripts/model'), str(ROOT / 'scripts/hardware'),
                str(ROOT / 'scripts/checks')]
import registry  # noqa: E402
import servable  # noqa: E402

B12 = ROOT / 'results/builds/b12'
pytestmark = pytest.mark.skipif(not (B12 / 'compile_local/out/bfrt.json').exists(),
                                reason='b12 compile outputs (git-ignored compile_local/out) not restored')
SEL751 = registry.load(ROOT / 'devices/schweitzer_0030a7024ca2.json')
SEL787 = registry.load(ROOT / 'devices/schweitzer_0030a7232fea.json')
MANIFESTS = sorted(glob.glob(str(ROOT / 'results/hardware/blocks/lin_b12_qual_20261104_02_*/physical_relay/*/*_t*/'
                                        'bringup_manifest_*.json')))


def manifest():
    """A padded (combined) unit's manifest: it carries every planned table."""
    return json.loads(Path(next(m for m in MANIFESTS if '/combined/' in m)).read_text())


def test_every_b12_unit_installed_exactly_the_rows_servable_plans_for_the_sel751():
    plan = servable.check(SEL751, B12)
    assert len(MANIFESTS) >= 4
    arms = set()
    for path in MANIFESTS:
        arm = Path(path).parts[-3]
        arms.add(arm)
        padded = arm in ('size_only', 'combined')
        assert servable.installed_problems(plan, json.loads(Path(path).read_text()), padded) == [], path
        # the same manifest read as the other arm kind fails: the pipe-1 rows are present exactly when padded
        assert servable.installed_problems(plan, json.loads(Path(path).read_text()), not padded) != [], path
    assert arms == {'off', 'timing_only', 'size_only', 'combined'}


def test_a_changed_missing_or_extra_profile_row_is_named():
    plan = servable.check(SEL751, B12)
    changed = manifest()
    row = next(op for op in changed['installed'] if op.get('table') == 'p1.x_Egress.read_profile')
    row['key'] = [[f, v + 6 if f == 'hdr.dl.len' else v, m] for f, v, m in row['key']]
    assert any('p1.x_Egress.read_profile' in p and 'not planned' in p
               for p in servable.installed_problems(plan, changed, True))
    missing = manifest()
    missing['installed'] = [op for op in missing['installed'] if op.get('table') != 'p0.n_Ingress.response_profile']
    assert any('p0.n_Ingress.response_profile' in p and 'not installed' in p
               for p in servable.installed_problems(plan, missing, True))
    extra = manifest()
    extra['installed'].append(copy.deepcopy(next(op for op in extra['installed']
                                                 if op.get('table') == 'p0.n_Ingress.profile')))
    assert any('p0.n_Ingress.profile' in p for p in servable.installed_problems(plan, extra, True))


def test_connection_rows_must_name_the_device_ip():
    assert servable.connection_problems(manifest(), SEL751['identity']['ip']) == []
    wrong = servable.connection_problems(manifest(), SEL787['identity']['ip'])
    assert wrong and all('192.168.10.7' in p and '192.168.10.8' in p for p in wrong)
    assert any('p0.n_Ingress.connection' in p for p in wrong)


def test_preflight_refuses_a_build_that_cannot_serve_the_block_device():
    import campaign_base
    cfg = json.loads(Path(glob.glob(str(ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/configs/'
                                             '02_d5_reference.json'))[0]).read_text())
    assert campaign_base.device_refusals(cfg, cfg['arms'], SEL751) == []
    refusals = campaign_base.device_refusals(cfg, cfg['arms'], SEL787)
    assert refusals and all('integrity' in r or 'READ' in r for r in refusals)
    assert campaign_base.device_refusals(cfg, cfg['arms'], None) == []          # no device: nothing new


def test_one_device_per_block():
    import campaign_base
    cfg = json.loads((ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/configs/02_d5_reference.json')
                     .read_text())
    campaign_base.one_device_per_block(cfg)                                    # today's config: fine
    for where in ('arm', 'scenario', 'paired'):
        bad = copy.deepcopy(cfg)
        if where == 'arm':
            bad['arms'][1]['device'] = dict(file='devices/schweitzer_0030a7232fea.json', sha256='0' * 64)
        elif where == 'scenario':
            bad.setdefault('scenarios', {})['reconnect'] = dict(arm='off', fixture='x', endpoints={})
        else:
            bad['paired_blocks'] = dict(p=dict(arm='off', fixture='x', outstation_ip='192.168.10.8'))
        with pytest.raises(ValueError, match='one device per block'):
            campaign_base.one_device_per_block(bad)


def test_every_committed_block_config_has_one_device():
    import campaign_base
    configs = glob.glob(str(ROOT / 'results/hardware/campaigns/*/configs/*.json'))
    assert len(configs) > 100
    for path in configs:
        campaign_base.one_device_per_block(json.loads(Path(path).read_text()))


def test_the_unit_verdict_hook_reads_the_fetched_manifest():
    """Campaign.device_install_failures on real b12 unit directories: the SEL-751 passes on a padded and an unpadded
    arm; a missing manifest is unverifiable, never a pass; no device means no check."""
    import hashlib
    import campaign_base
    path = ROOT / 'results/hardware/campaigns/lin_b12_qual_20261104_02/configs/02_d5_reference.json'
    plain = json.loads(path.read_text())
    cfg = copy.deepcopy(plain)
    rel = 'devices/schweitzer_0030a7024ca2.json'
    cfg['device'] = dict(file=rel, sha256=hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
    c = campaign_base.Campaign(cfg, campaign_base.DryRunner(), 'offline_fixture')
    arms = {a['name']: a for a in cfg['arms']}
    for name in ('combined', 'off'):
        dest = Path(next(m for m in MANIFESTS if '/%s/' % name in m)).parent
        assert c.device_install_failures(dest.name, str(dest), arms[name]) == []
    missing = c.device_install_failures('nolabel', str(ROOT / 'tests'), arms['off'])
    assert len(missing) == 1 and 'unverifiable' in missing[0]
    legacy = campaign_base.Campaign(plain, campaign_base.DryRunner(), 'offline_fixture')
    assert legacy.device is None and legacy.device_install_failures('nolabel', str(ROOT / 'tests'), arms['off']) == []
