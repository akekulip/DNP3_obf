"""b13_eval_verdicts.py (F1-F3 of the b13 two-relay evaluation) and pool_rows.py, on the evaluation's hardware rows:
F1 passes the real rows and flags one altered padded size; pooling refuses a block that comes from two inputs."""
import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import b13_eval_verdicts as v  # noqa: E402
import pool_rows  # noqa: E402

POOLED = ROOT / 'results/analysis/b13_eval/rows_pooled/rows.csv'
TRIAL = next(ROOT.glob('results/hardware/blocks/b13_two_relay_eval_20261105_01_e001_d5_r01/physical_relay/combined/*_t0'))
pytestmark = pytest.mark.skipif(not POOLED.is_file(), reason='b13 pooled rows absent')


def verdicts(rows_path, tmp_path):
    out = tmp_path / 'v.json'
    assert v.main([str(rows_path), str(TRIAL), '--output', str(out)]) == 0
    return json.loads(out.read_text())


def test_f1_passes_the_real_rows_and_flags_one_altered_padded_size(tmp_path):
    real = verdicts(POOLED, tmp_path)
    assert real['F1'] == dict(falsified=False, violations={}, cells=8) and len(real['F3']['cells']) == 32
    rows = list(csv.DictReader(POOLED.open()))
    victim = next(r for r in rows if r['arm'] == 'combined' and r['read_class'] == 'integrity')
    victim['resp_len'] = '293'
    altered = tmp_path / 'rows.csv'
    with altered.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    bad = verdicts(altered, tmp_path)
    assert bad['F1']['falsified'] and bad['F1']['violations'] == {'%s/combined/integrity' % victim['device']: [293, 294]}


def test_f2_reads_df_and_tsval_from_the_relays_own_segments(tmp_path):
    f2 = verdicts(POOLED, tmp_path)['F2']
    assert list(f2) == ['192.168.10.7/combined'] and f2['192.168.10.7/combined']['df'] == [False]
    assert 900 < f2['192.168.10.7/combined']['tsval_per_s_median'] < 1100


def test_pooling_refuses_a_block_from_two_inputs(tmp_path):
    with pytest.raises(ValueError, match='in inputs 0 and 1'):
        pool_rows.pool([POOLED, POOLED], tmp_path / 'twice')
