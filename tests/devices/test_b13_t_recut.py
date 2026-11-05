"""The integration probe's patch of b12 adds the re-cut and changes exactly one b12 line: the response child's
parser transition (opaque_ethernet -> rc_net). Every other b12 line is kept, in order."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices')]
import b13_recut_probe as recut  # noqa: E402
import b13_t_recut_probe as probe  # noqa: E402


def test_the_patch_only_adds_except_one_parser_transition():
    layouts = {n: recut.layout(bytes.fromhex(json.loads((ROOT / f).read_text())['identity']['natives']['integrity']
                                             ['native_hex'])) for n, f in recut.DEVICES.items()}
    original = probe.B12.read_text().splitlines()
    patched = probe.patch(probe.B12.read_text(), layouts).splitlines()
    changed = [line for line in original if line not in patched]
    assert changed == ['    state single_response_child { transition select(hdr.tev.stage) { 0: opaque_ethernet; '
                       'default: reject; } }']
    kept = iter(patched)
    assert all(any(line == p for p in kept) for line in original if line not in changed)   # order preserved
