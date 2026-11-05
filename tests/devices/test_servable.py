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


@pytest.mark.skipif(not (ROOT / 'results/builds/b13/compile_local/out/bfrt.json').exists(),
                    reason='b13 compile outputs (git-ignored compile_local/out) not restored')
def test_b13_declares_the_sel787_integrity_shape_and_serves_each_relay_with_its_own_x_action():
    sys.path.insert(0, str(ROOT / 'scripts/devices'))
    import derive_b13
    template = json.loads((ROOT / 'p4/profile_template.json').read_text())
    assert template['read_shapes']['full_sel787'] == derive_b13.read_shape(SEL787, 'integrity')
    b13 = ROOT / 'results/builds/b13'
    for device, action in ((SEL751, 'x_Egress.pad_full'), (SEL787, 'x_Egress.pad_full787')):
        result = servable.check(device, b13)
        assert result['ok'], result['refusals']
        [row] = [r for r in result['rows'] if r[0] == 'p1.x_Egress.read_profile' and dict(r[1])['hdr.dl.len'] > 100]
        assert row[2] == action and servable.integrity_action(result) == action
    assert not servable.check(SEL787, B12)['ok']                              # b12 declares no such shape


def test_read_shape_formula_reproduces_the_declared_sel751_shape():
    sys.path.insert(0, str(ROOT / 'scripts/devices'))
    import derive_b13
    template = json.loads((ROOT / 'p4/profile_template.json').read_text())
    shape = derive_b13.read_shape(SEL751, 'integrity')
    assert {k: v for k, v in shape.items() if k != 'x_action'} == template['read_shapes']['full']
    assert derive_b13.read_shape(SEL787, 'integrity')['x_action'] == 'x_Egress.pad_full787'


def test_declared_shape_is_the_build_shape_for_a_device_class_and_native():
    shapes = json.loads((ROOT / 'p4/profile_template.json').read_text())['read_shapes']
    assert servable.declared_shape(shapes, 'mixed', 91) is shapes['mixed']
    assert servable.declared_shape(shapes, 'integrity', 134) is shapes['full']
    assert servable.declared_shape(shapes, 'integrity', 140) is shapes['full_sel787']
    assert servable.declared_shape(shapes, 'integrity', 141) is None and servable.declared_shape(shapes, 'mixed', 140) is None


def test_two_declared_shapes_for_one_native_are_refused_not_chosen():
    shapes = dict(full=dict(native_total=134), full_other=dict(native_total=134))
    with pytest.raises(ValueError, match='ambiguous'):
        servable.declared_shape(shapes, 'integrity', 134)


@pytest.mark.skipif(not (ROOT / 'results/builds/b13/compile_local/out/bfrt.json').exists(),
                    reason='b13 compile outputs (git-ignored compile_local/out) not restored')
def test_a_declared_x_action_the_build_does_not_have_is_refused(monkeypatch):
    real = servable.declared_shape

    def renamed(shapes, cls, native):
        shape = real(shapes, cls, native)
        return dict(shape, x_action='x_Egress.pad_missing') if shape and cls == 'integrity' else shape
    monkeypatch.setattr(servable, 'declared_shape', renamed)
    result = servable.check(SEL787, ROOT / 'results/builds/b13')
    assert not result['ok'] and any('x_Egress.pad_missing' in r for r in result['refusals'])
