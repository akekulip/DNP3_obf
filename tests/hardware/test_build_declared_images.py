"""The hardware path takes READ image lengths from the configured build, never from c72's constants (b12: 293/294)."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/hardware')]
import standards  # noqa: E402
import relay_loss  # noqa: E402
import campaign_base  # noqa: E402

B12 = dict(read_images=dict(mixed=293, integrity=294), image_len=60)


def test_padded_images_come_from_the_build():
    assert standards.sel751_images(B12, True) == dict(mixed=293, integrity=294, SELECT=60, OPERATE=60)
    assert standards.sel751_images(B12, False) == standards.SEL751_IMAGES[False]
    assert standards.sel751_images({}, True) == standards.SEL751_IMAGES[True]       # undeclared: c72's record


def test_loss_rule_matches_the_build_image():
    assert relay_loss.parse_drop('read_resp_padded:3', 'mixed', 1, 293)['ip_len'] == 52 + 293
    assert relay_loss.parse_drop('read_resp_padded:3', 'full', 1, 294)['ip_len'] == 52 + 294
    with pytest.raises(ValueError, match='read-image'):
        relay_loss.parse_drop('read_resp_padded:3', 'mixed', 1)
    with pytest.raises(ValueError, match='read-image'):
        relay_loss.parse_drop('read_resp_padded:3', 'mixed', 1, 91)                 # not above the native
    assert relay_loss.parse_drop('select_req:1', 'mixed', 0)['ip_len'] == 52 + 45


@pytest.mark.parametrize('schedule, padding, expected', [
    ('mixed', 1, ' --relay-padding 1 --read-image 293'), ('full', 1, ' --relay-padding 1 --read-image 294'),
    ('mixed_full', 1, ' --relay-padding 1'), ('mixed', 0, ' --relay-padding 0')])
def test_vision_gets_the_image_of_a_single_class_schedule(schedule, padding, expected):
    stub = SimpleNamespace(cfg=dict(traffic=dict(read_schedule=schedule), builds=dict(current=B12)))
    assert campaign_base.Campaign.pad_expect_arg(stub, dict(build='current', padding=padding)) == expected


def test_expected_and_observed_sides_use_the_arm_build():
    arm = dict(name='combined', build='current', padding=True, timing=True)
    context = dict(config=dict(arms=[arm], builds=dict(current=B12)), arm=arm)
    assert standards._context_images(context, True) == dict(mixed=293, integrity=294, SELECT=60, OPERATE=60)
    assert standards._context_images(context, False) == standards.SEL751_IMAGES[False]


# ---- READ padding object pinned by the host-side checker (dnp3_codec.validate_response expect_padding) ----
sys.path.insert(0, str(ROOT / 'scripts/hardware/active_harness'))
sys.path.insert(0, str(ROOT / 'scripts/model'))
sys.path.insert(0, str(ROOT / 'lin'))
import json  # noqa: E402
import dnp3_codec as codec  # noqa: E402
import dnp3_std as std  # noqa: E402
import padding_planner as planner  # noqa: E402
import read_policy_expect as rp  # noqa: E402

NATIVES = json.loads((ROOT / 'tests/fixtures/vectors/two_read_templates_relay.json').read_text())['variants']['v0']['classes']
SHAPES = {s['native_total']: s for s in json.loads(
    (ROOT / 'tests/fixtures/vectors/constants_two_read_relay_boundary.json').read_text())['shapes'].values()}
PADDING = dict(mixed=dict(group=1, variation=2, first=1024, last=1185),
               integrity=dict(group=30, variation=4, first=1024, last=1085))


def app_of(image):
    fragments, _ = std.reassemble(rp.split_frames(image))
    return fragments[0][0]


def problems(app, workload, padding=None):
    return codec.validate_response(codec.parse_application_response(app), expect_seq=app[0] & 15, expect_function=1,
                                   expect_read_workload=workload, expect_padding=padding)


@pytest.mark.parametrize('cls', ['mixed', 'integrity'])
def test_the_build_padding_passes_pinned_and_unpinned(cls):
    native = bytes.fromhex(NATIVES[cls]['native'])
    app = app_of(rp.construct(native, SHAPES[len(native)]))
    assert problems(app, cls) == [] and problems(app, cls, PADDING[cls]) == []
    assert problems(app_of(native), cls, PADDING[cls]) == []                      # native: no padding to pin


def test_a_same_length_wrong_object_fails_only_when_pinned():
    native = bytes.fromhex(NATIVES['integrity']['native'])
    wrong = planner.plan_padding(native, 294, placement='prefix', permitted_types=[(1, 2)])     # G1V2 x 124
    app = app_of(bytes.fromhex(wrong['output_hex']))
    assert problems(app, 'integrity') == []                                        # structurally valid padding
    assert any('differs from the build' in p for p in problems(app, 'integrity', PADDING['integrity']))


def test_padding_after_the_relay_objects_or_split_fails():
    native = bytes.fromhex(NATIVES['mixed']['native'])
    app = app_of(rp.construct(native, SHAPES[91]))
    header, body = app[:4], app[4:]
    pad_len = 7 + 162                                                              # G1V2 q01 header + 162 points
    moved = header + body[pad_len:] + body[:pad_len]                               # padding last, not first
    assert any('leading' in p for p in problems(moved, 'mixed'))
    first = bytes([1, 2, 1]) + (1024).to_bytes(2, 'little') + (1100).to_bytes(2, 'little') + bytes(77)
    second = bytes([1, 2, 1]) + (1101).to_bytes(2, 'little') + (1185).to_bytes(2, 'little') + bytes(85)
    split = header + first + second + body[pad_len:]                               # same points, two objects
    assert any('leading' in p for p in problems(split, 'mixed'))
