"""derive_b13: b13 = b12 serving both profiled relays' READs with their own prefix images (Philip, 4 Nov: READ only,
no SBO, prefix first). The constants come from each device file by one formula each; applied to the SEL-751 they must
reproduce b12's own literals, so the SEL-787 twins are derived, not typed."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices')]
import derive_b13 as d  # noqa: E402

SEL751 = json.loads((ROOT / 'devices/schweitzer_0030a7024ca2.json').read_text())
SEL787 = json.loads((ROOT / 'devices/schweitzer_0030a7232fea.json').read_text())
B12 = (ROOT / 'p4/response_only_b12.p4').read_text()


def test_the_formulas_reproduce_b12s_sel751_literals():
    c = d.constants(SEL751)
    assert (c['native'], c['native_ip'], c['native_len'], c['prefix_len']) == (134, 186, 0x73, 137)
    assert (c['crc_delta'], c['padobj'], c['growth']) == (54922, 0x1e040100043d04, 160)
    assert (c['leff_odd'], c['leff_even'], c['neg_native']) == (0xffffff2d, 0xffffff2c, 0xffffff7a)
    for literal in ('16w186', '8w0x73', 'next_read_len(134)', '8w0x89', '16w54922', '56w0x1e040100043d04',
                    'm.len_delta = 16w160', '32w0xffffff2d', '32w0xffffff2c', '32w0xffffff7a'):
        assert literal in B12, literal


def test_b13_adds_the_sel787_twins_and_keeps_every_b12_line():
    b13 = d.derive(B12, d.constants(SEL787))
    c = d.constants(SEL787)
    assert (c['native'], c['native_ip'], c['native_len'], c['prefix_len'], c['growth']) == (140, 192, 0x77, 0x85, 154)
    for literal in ('16w192', '8w0x77', 'next_read_len(140)', '8w0x85', '16w2576', '56w0x1e040100043b04',
                    'm.len_delta = 16w154', '32w0xffffff33', '32w0xffffff32', '32w0xffffff74', '8w140', '32w140'):
        assert literal in b13, literal
    kept = b13.splitlines()
    changed = [line for line in B12.splitlines() if line not in kept]
    assert len(changed) == 6 and all('size' in line or 'm.full == 1w0' in line or 'state ip_len' in line
                                     for line in changed), changed   # 4 table sizes, x's ip_len select, x's dispatch
    assert B12.count('32w0xffffff7a') == b13.count('32w0xffffff74')   # every -134 entry has its -140 twin


def test_the_canonical_files_are_what_derive_b13_writes():
    """p4/response_only.p4 (canonical since 4 Nov), p4/response_only_b13.p4 and the template's SEL-787 shape all come
    from derive_b13; none may drift from it."""
    b13 = d.derive(B12, d.constants(SEL787))
    assert (ROOT / 'p4/response_only_b13.p4').read_text() == b13 == (ROOT / 'p4/response_only.p4').read_text()
    template = (ROOT / 'p4/profile_template.json').read_text()
    assert d.declare_shapes(template, SEL787) == template                    # already declared, nothing else changes
    without = json.loads(template)
    del without['read_shapes']['full_sel787']
    assert d.declare_shapes(json.dumps(without), SEL787) == template         # and this is how it was declared
