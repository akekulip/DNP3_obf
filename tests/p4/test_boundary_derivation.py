"""b12 = lean_b11r + lin/derive_boundary.py: the boundary READ images (91 -> 293, 134 -> 294) by Dr. Lin's procedure.

Static checks on the sources and expectations; the model gate checks behaviour. lean_b11r is b11 with N's m.tcp_sum
constant moved back from parser state finish_shallow into crc_t (Tofino parsers have no clear-on-write).
"""
import difflib
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'lin')]
import derive_boundary as derive  # noqa: E402
import padding_planner as planner  # noqa: E402
import read_policy_expect as rp  # noqa: E402

LEAN = ROOT / 'lin/lean'
B11, B11R, B12 = LEAN / 'lean_b11.p4', LEAN / 'lean_b11r.p4', LEAN / 'lean_b12.p4'
VECTORS = ROOT / 'tests/fixtures/vectors'
CONSTANTS = VECTORS / 'constants_two_read_relay_boundary.json'
PROFILE = ROOT / 'p4/profile_boundary.json'
NAMES = {'mixed': 'mixed_g1v2_g30v1_91', 'integrity': 'integrity_134'}
NATIVES = json.loads((VECTORS / 'two_read_templates_relay.json').read_text())['variants']


def changed_old_lines(a, b):
    sm = difflib.SequenceMatcher(None, a.read_text().split('\n'), b.read_text().split('\n'), autojunk=False)
    return [(i1 + 1, i2) for tag, i1, i2, _, _ in sm.get_opcodes() if tag != 'equal']


BLOCKS = (('parser n_IgParser', 'N'), ('parser r_EgParser', 'E'), ('parser t_IngressParser', 'T'),
          ('header x_ip_h', 'x'))


def section(text, line):
    """N, E, T or x: the pipeline block (parser through deparser; x from its first header) a 1-based line is in."""
    name = None
    for i, l in enumerate(text.split('\n')[:line]):
        for prefix, label in BLOCKS:
            if l.startswith(prefix):
                name = label
    return name


def test_derivation_reproduces_b12(tmp_path):
    out = tmp_path / 'b12.p4'
    subprocess.run([sys.executable, str(ROOT / 'lin/derive_boundary.py'), str(B11R), str(out)], check=True, cwd=ROOT)
    assert out.read_bytes() == B12.read_bytes()


def test_b11r_moves_only_the_tcp_sum_constant():
    text = B11.read_text()
    edits = changed_old_lines(B11, B11R)
    assert {section(text, start) for start, _ in edits} == {'N'}
    assert 'm.tcp_sum=16w0xffeb' not in B11R.read_text().split('state finish_shallow', 1)[1].split('}', 1)[0]
    assert '8w11:crc_head_first_shallow();' in B11R.read_text()


def test_b12_changes_only_e_and_x():
    text = B11R.read_text()
    places = {section(text, start) for start, _ in changed_old_lines(B11R, B12)}
    assert places == {'E', 'x'}


def test_classify_rev_cover_reproduces_c72_and_fits():
    old, new = B11R.read_text(), B12.read_text()
    for native, before, after in ((91, 141, 293), (134, 158, 294)):
        def rows(text):
            return [l.strip() for l in text.split('\n') if l.strip().endswith(', 8w%d) : rev_withhold_open();' % native)]
        cover = lambda n: ['(32w0x%08x &&& 32w0x%08x, 8w%d) : rev_withhold_open();' % (v, m, native)
                           for v, m in derive.negative_range_cover(n)]
        assert rows(old) == cover(before)                  # the cover function is c72's own rule
        assert rows(new) == cover(after)
    body = new[new.index('    table classify_rev {'):]
    body = body[:body.index('\n        }\n')]
    assert body.count(': rev_') <= 19


def test_stale_image_actions_are_selected_by_no_entry():
    text = B12.read_text()
    for name in ('out_zero_img_141', 'out_zero_img_158'):
        assert text.count(name + '()') == 1                # the declaration only
    for name in ('out_zero_img_293', 'out_zero_img_294'):
        assert text.count(name + '()') == 2                # declaration + one classify_fwd entry


@pytest.mark.parametrize('cls', NAMES)
def test_e_and_x_constants_match_the_manifest(cls):
    manifest = json.loads((ROOT / ('evidence/boundary_01/manifest_%s.json' % cls)).read_text())
    sw, text = manifest['switch'], B12.read_text()
    assert 'hdr.ip.len = 16w%d; m.len_delta = 16w%d;' % (sw['image_ip_len'], sw['len_delta']) in text
    assert 'hdr.pll.len = 8w%d;' % sw['prefix_link_len'] in text
    assert 'hdr.dl.crc ^ 16w%d;' % sw['link_crc_delta'] in text
    assert text.count('8w0x%02x:read_pp;' % sw['prefix_link_len']) == 2
    assert 'set_ina(%d);' % sw['image_total'] in text
    # E's leff offset maps the image's ip.len back to the native length (+1 with FIN)
    for fin in (0, 1):
        off = (-(52 + sw['len_delta']) + fin) & 0xffffffff
        assert 'leff_off(32w0x%08x);' % off in text
        assert (sw['image_ip_len'] + off) & 0xffffffff == sw['image_total'] - sw['prefix_octets'] + fin


def test_profile_names_the_constants_it_was_made_from():
    profile = json.loads(PROFILE.read_text())
    assert profile['policy']['constants_sha256'] == hashlib.sha256(CONSTANTS.read_bytes()).hexdigest()
    assert profile['read_images'] == {'91': 293, '134': 294}
    assert profile['supported_profile']['encoding']['image_ipv4_octets']['mixed'] == 345


@pytest.mark.parametrize('variant', sorted(NATIVES))
@pytest.mark.parametrize('cls', NAMES)
def test_oracle_equals_planner_and_decodes(cls, variant, monkeypatch):
    native = bytes.fromhex(NATIVES[variant]['classes'][cls]['native'])
    shapes = {s['native_total']: s for s in json.loads(CONSTANTS.read_text())['shapes'].values()}
    c = shapes[len(native)]
    image = rp.construct(native, c)
    assert image.hex() == planner.plan_padding(native, c['target'], placement='prefix')['output_hex']
    monkeypatch.setattr(rp, 'SHAPES', shapes)
    monkeypatch.setattr(rp, 'TWO_READ', True)
    info = rp.check_read_image(native, image)
    assert info['frames'] == c['frames_out'] and info['padding_points'] == c['padding_points']


def test_check_rejects_the_wrong_padding_object(monkeypatch):
    """The decode is type-generic: an integrity image padded with G1V2 (c72's object) must not pass as G30V4."""
    native = bytes.fromhex(NATIVES['v0']['classes']['integrity']['native'])
    shapes = {s['native_total']: s for s in json.loads(CONSTANTS.read_text())['shapes'].values()}
    wrong = planner.plan_padding(native, 294, placement='prefix', permitted_types=[(1, 2)])
    assert wrong['status'] == 'valid'                      # G1V2 x 124 also builds 294 octets
    monkeypatch.setattr(rp, 'SHAPES', shapes)
    monkeypatch.setattr(rp, 'TWO_READ', True)
    with pytest.raises(AssertionError, match='not preserved|padding is not exactly'):
        rp.check_read_image(native, bytes.fromhex(wrong['output_hex']))
