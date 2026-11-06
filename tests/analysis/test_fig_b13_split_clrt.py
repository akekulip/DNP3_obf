"""fig_b13_split_clrt.py: the timeline shows the S2 response whose inter-piece gap is the median, chosen by rule."""
import json
import statistics
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import fig_b13_split_clrt as fig  # noqa: E402

S2 = ROOT / 'results/analysis/split_answers/S2_%s_20261105_01.json'


@pytest.mark.parametrize('relay', ['sel751', 'sel787'])
def test_the_timeline_response_is_the_median_gap_one(relay):
    report = json.loads(Path(str(S2) % relay).read_text())
    gaps = sorted(e['gaps_ms'][0] for e in report['exchanges'] if len(e['pieces']) == 2)
    assert fig.median_split(report)['gaps_ms'][0] == statistics.median_low(gaps)
