"""F5/F6 of results/analysis/two_device_design/DESIGN.json (scripts/analysis/fingerprint_permutation.py): the within-pair
label permutation must find two separable devices identifiable and two identical devices not, and its observed score
must be device_fingerprint's retrained score for the same cell."""
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import device_fingerprint as fp  # noqa: E402
import fingerprint_permutation as fpp  # noqa: E402


def rows(shift_ms, seed=1, d_values=(5, 10), reps=16, n=64):
    """Two devices' synthetic READ rows in eval_rows' shape; device B's CLRT is shifted by shift_ms."""
    rng = np.random.default_rng(seed)
    out = {'A': [], 'B': []}
    for d in d_values:
        for r in range(1, reps + 1):
            for index, device in enumerate(('A', 'B')):
                for arm in ('timing_only', 'combined'):
                    for seq in range(n):
                        clrt = d + rng.normal(0, 1.0) + (shift_ms if device == 'B' else 0.0)
                        out[device].append(dict(block_id='e%03d_d%d_r%02d' % (index + 1, d, r), arm=arm,
                                                operation='READ', seq=seq, d_ms=d, repetition=r,
                                                split='train' if r <= 8 else 'test', piggyback=0,
                                                clrt_ms=max(clrt, 0.0), ack_ms=1.0, rt_ms=1.0))
    return out


def test_separable_devices_are_identifiable_and_identical_ones_are_not():
    separable = fpp.run(rows(3.0), k=8, permutations=200)
    assert separable['cells'] and all(c['ba'] > 0.95 for c in separable['cells'])
    assert all(c['p_familywise'] <= 2 / 201 for c in separable['cells'])
    same = fpp.run(rows(0.0, seed=2), k=8, permutations=200)
    assert all(0.2 < c['ba'] < 0.8 for c in same['cells'])
    assert min(c['p_familywise'] for c in same['cells']) > 0.05
    assert all(p['lower'] <= 0.5 <= p['upper'] or abs(p['estimate'] - 0.5) < 0.15 for p in same['pooled'])


def test_the_observed_score_is_device_fingerprints_retrained_score():
    data = rows(0.7, seed=3)
    mine = {(c['arm'], c['d_ms'], c['operation']): c['ba'] for c in fpp.run(data, k=8, permutations=10)['cells']}
    theirs = {(r['arm'], r['d_ms'], r['operation']): r['ba']['estimate'] for r in fp.run(data, ks=(8,))['results']
              if r['observer'] == 'retrained'}
    assert mine.keys() == theirs.keys() and all(abs(mine[k] - theirs[k]) < 1e-12 for k in mine)


POOLED = ROOT / 'results/analysis/b13_eval/rows_pooled/rows.csv'      # b13 two-relay evaluation, hardware rows


@pytest.mark.skipif(not POOLED.is_file(), reason='b13 pooled rows absent')
def test_by_read_class_splits_each_cell_by_read_class_and_without_it_nothing_changes():
    import eval_common
    rows = eval_common.load_rows(POOLED, combined=True)
    split = eval_common.by_read_class(rows)
    assert {r['operation'] for r in split} == {'READ:mixed', 'READ:integrity'} and len(split) == len(rows)
    assert all(a['operation'] == 'READ' for a in rows)                       # the input is not modified
    plain = fpp.run(eval_common.rows_by_device(rows), permutations=5)
    strata = fpp.run(eval_common.rows_by_device(split), permutations=5)
    assert {c['operation'] for c in plain['cells']} == {'READ'} and len(plain['cells']) == 8
    assert {c['operation'] for c in strata['cells']} == {'READ:mixed', 'READ:integrity'} and len(strata['cells']) == 16
