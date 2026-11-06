"""derive_b15_df_probe.py: b15 = b13 plus the DF rule, and nothing else (the four anchored edits); the committed
p4/response_only_b15.p4 is its output."""
import difflib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/devices'))
import derive_b15_df_probe as d  # noqa: E402


def test_the_derivation_reproduces_the_committed_b15_source(tmp_path):
    out = tmp_path / 'b15.p4'
    assert d.main(['derive', str(out)]) == 0
    assert out.read_bytes() == (ROOT / 'p4/response_only_b15.p4').read_bytes()
    assert out.read_bytes() == (ROOT / 'results/builds/b15/response_only.p4').read_bytes()


def test_only_the_df_lines_differ_from_b13():
    before = (ROOT / 'results/builds/b13/response_only.p4').read_text().splitlines()
    after = (ROOT / 'p4/response_only_b15.p4').read_text().splitlines()
    added = [l for l in difflib.unified_diff(before, after, lineterm='', n=0) if l.startswith('+') and not l.startswith('+++')]
    assert len(added) == 4 and sum('df_set' in l for l in added) == 4
    assert any('m.dir == 1' in l and 'hdr.ip.flags | 3w2' in l for l in added)
