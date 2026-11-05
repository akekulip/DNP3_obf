"""eval_rows plans each block's exchanges from its own config (traffic and trials), not c72's fixed READ 65 /
SELECT 64 / OPERATE 64: a READ-only block (b13 two-relay evaluation, 5 Nov 2026) plans READ only."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import eval_rows  # noqa: E402

C72 = ROOT / 'results/hardware/campaigns/rc01_hw_c72_eval_20261027_01/configs/e01_d5_r01.json'
B13 = ROOT / 'results/hardware/campaigns/b13_two_relay_eval_20261105_01/configs/e001_d5_r01.json'
B13_TRIAL = ROOT / ('results/hardware/blocks/b13_two_relay_read_20261105_02_02_d5_reference_sel787/physical_relay/'
                    'off/b13_two_relay_read_20261105_02_02_d5_reference_sel787_physical_relay_off_t0')


def test_c72_plans_exactly_the_former_constant_and_a_read_only_block_plans_reads_only():
    assert eval_rows.planned(json.loads(C72.read_text())) == eval_rows.EXPECTED
    assert eval_rows.planned(json.loads(B13.read_text())) == {'READ': 65}


def test_a_read_only_trial_has_no_planned_count_problem():
    config = json.loads(B13.read_text())
    context = dict(campaign='x', block_id='e001_d5_r01', block_index=0, d_ms=5, repetition=1, split='train',
                   arm='off', arm_position=0, device=config['device']['file'])
    _, problems, _ = eval_rows.trial_rows(B13_TRIAL, context, eval_rows.planned(config))
    assert not [p for p in problems if 'planned' in p], problems
    _, problems, _ = eval_rows.trial_rows(B13_TRIAL, context, eval_rows.EXPECTED)
    assert [p for p in problems if 'planned' in p]                       # the old constant flags it
