"""Step 4 (common framing, Philip 4 Nov): the experiment master's own codec accepts each relay's 147 + 147 = 294
integrity image. Parsed link frame by link frame (CRCs verified), reassembled from two transport segments, and
validated against the device's READ contract with the declared leading padding object. Today's prefix image is the
control. Offline: this is the master-side receiver, not P4, TCP mapping or timing."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices'), str(ROOT / 'scripts/hardware/active_harness'), str(ROOT / 'lin'),
                str(ROOT / 'scripts/model')]
import registry  # noqa: E402
import dnp3_codec as codec  # noqa: E402
import padding_planner as planner  # noqa: E402

DEVICES = [registry.load(ROOT / ('devices/schweitzer_%s.json' % mac)) for mac in ('0030a7024ca2', '0030a7232fea')]


def accept(wire, device, padding):
    """(problems, link frames, fragment) as the master reads the response bytes."""
    frames, rest = [], wire
    while rest:
        frame, rest = codec.parse_frame(rest)
        assert frame is not None, 'master could not parse a link frame'
        frames.append(frame)
    fragments = codec.reassemble_application(frames)
    assert len(fragments) == 1, 'master did not reassemble exactly one application fragment'
    resp = codec.parse_application_response(fragments[0])
    problems = codec.validate_response(resp, expect_seq=resp.app_seq, expect_function=codec.FUNC_READ,
                                       expect_read_workload='integrity', expect_padding=padding,
                                       read_schemas=registry.read_schemas(device))
    return problems, frames, resp


@pytest.mark.parametrize('device', DEVICES, ids=lambda d: d['identity']['ip'])
@pytest.mark.parametrize('placement', ['split', 'prefix'])
def test_the_master_accepts_the_relay_integrity_image(device, placement):
    native = bytes.fromhex(device['identity']['natives']['integrity']['native_hex'])
    kwargs = dict(frames=(147, 147)) if placement == 'split' else {}
    plan = planner.plan_padding(native, 294, placement=placement, **kwargs)
    assert plan['status'] == 'valid', plan.get('reason')
    (pad,) = plan['insertions']
    padding = dict(group=pad['group'], variation=pad['variation'], first=pad['first_index'], last=pad['last_index'])
    problems, frames, resp = accept(bytes.fromhex(plan['output_hex']), device, padding)
    assert problems == [], problems
    sizes = [10 + len(f.user_data) + 2 * -(-len(f.user_data) // 16) for f in frames]
    assert sizes == ([147, 147] if placement == 'split' else [294 - len(native), len(native)])
    # the relay's own points arrive unchanged: the native response decodes to the same non-padding objects
    native_resp = codec.parse_application_response(
        codec.reassemble_application([codec.parse_frame(native)[0]])[0])
    assert [o for o in resp.objects if o not in native_resp.objects] != []          # the padding object
    assert all(o in resp.objects for o in native_resp.objects)


def test_a_split_image_with_its_padding_moved_to_the_end_is_refused_by_the_master():
    """The codec's leading-padding rule is why the split keeps the switch's object order: the same 147 + 147 bytes
    with the padding object after the native objects are refused."""
    device = DEVICES[1]
    native = bytes.fromhex(device['identity']['natives']['integrity']['native_hex'])
    plan = planner.plan_padding(native, 294, placement='split', frames=(147, 147))
    (pad,) = plan['insertions']
    decoded = planner._decode(native)
    synthetic = bytes.fromhex(pad['header_hex']) + bytes.fromhex(pad['synthetic_point_hex']) * pad['point_count']
    head, _ = planner.std.deframe(decoded['frames'][0])
    trailing = planner._serialize(decoded['app'] + synthetic, head, decoded['sequence'], [120, 120])
    padding = dict(group=pad['group'], variation=pad['variation'], first=pad['first_index'], last=pad['last_index'])
    problems, frames, _ = accept(trailing, device, padding)
    assert len(trailing) == 294 and len(frames) == 2
    assert any('leading' in p for p in problems), problems
