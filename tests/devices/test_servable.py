"""Build-capability gate (step-2 plan, T2a; failure #5): before any contact, decide from the build's declared inputs and
table sizes whether it can serve a device, and refuse with the reason. b12 + SEL-787 is the standing negative test."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices'), str(ROOT / 'scripts/model')]
import registry  # noqa: E402
import servable  # noqa: E402
import profile_rows  # noqa: E402

B12 = ROOT / 'results/builds/b12'
pytestmark = pytest.mark.skipif(not (B12 / 'compile_local/out/bfrt.json').exists(),
                                reason='b12 compile outputs (git-ignored compile_local/out) not restored')
SEL751 = registry.load(ROOT / 'devices/schweitzer_0030a7024ca2.json')
SEL787 = registry.load(ROOT / 'devices/schweitzer_0030a7232fea.json')


def test_b12_serves_the_sel751_with_exactly_todays_rows():
    result = servable.check(SEL751, B12)
    assert result['ok'] and result['refusals'] == []
    live = profile_rows.runtime_tables(B12 / 'response_only.p4')
    today = [r for r in profile_rows.rows() if r[0] in live]                    # from device_profile.json
    assert result['rows'] == today and today


def test_b12_refuses_the_sel787_and_names_the_integrity_native():
    result = servable.check(SEL787, B12)
    assert not result['ok']
    assert any('integrity' in r and '140' in r and '134' in r for r in result['refusals']), result['refusals']
    assert not any('mixed' in r for r in result['refusals'])               # mixed 91 is served


def test_a_table_overflow_is_refused(monkeypatch):
    monkeypatch.setattr(servable, 'table_sizes', lambda build: {'p1.x_Egress.read_profile': 1})
    result = servable.check(SEL751, B12)
    assert not result['ok'] and any('p1.x_Egress.read_profile' in r and 'size 1' in r for r in result['refusals'])


def test_a_build_without_bfrt_or_inputs_is_refused_not_assumed(tmp_path):
    with pytest.raises(ValueError, match='inputs'):
        servable.check(SEL751, tmp_path)


def test_profile_rows_pairs_responses_by_name_and_refuses_an_unknown_one():
    profile = json.loads(json.dumps(SEL751['profile']))
    profile['read']['responses'] = list(reversed(profile['read']['responses']))     # order no longer decides
    by_action = {r[2]: r[1] for r in profile_rows.rows(profile) if r[0] == 'p1.x_Egress.read_profile'}
    assert dict(by_action['x_Egress.pad_mx'])['hdr.dl.len'] == 5 + 71
    assert dict(by_action['x_Egress.pad_full'])['hdr.dl.len'] == 5 + 110
    profile['read']['responses'].append(dict(name='events', user_octets=50))
    with pytest.raises(ValueError, match='events'):
        profile_rows.rows(profile)
