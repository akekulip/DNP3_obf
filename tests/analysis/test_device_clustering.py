"""device_clustering: Formby et al.'s unsupervised GMM on per-window CLRT (mean, variance), scored afterwards."""
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import device_clustering as dc  # noqa: E402


def rows_for(center_ms, spread_ms, reps=8, per_block=64, seed=0, piggyback_every=0):
    rng = np.random.default_rng(seed)
    rows = []
    for rep in range(1, reps + 1):
        for seq in range(per_block):
            rows.append(dict(block_id='r%02d' % rep, d_ms=0, repetition=rep, arm='off',
                             split='train' if rep <= reps // 2 else 'test', operation='READ', seq=seq,
                             piggyback=int(bool(piggyback_every) and seq % piggyback_every == 0),
                             clrt_ms=float(max(0.01, rng.normal(center_ms, spread_ms)))))
    return rows


def result(out, method, k):
    return next(r for r in out['results'] if (r['method'], r['k']) == (method, k))


def test_separated_devices_form_their_own_clusters():
    out = dc.run({'A': rows_for(2.5, 0.3), 'B': rows_for(7.0, 0.5, seed=1)}, ks=(8,))
    for method in dc.METHODS:
        r = result(out, method, 8)
        assert r['ari'] == pytest.approx(1.0) and r['purity'] == pytest.approx(1.0)
        assert r['windows'] == {'A': 64, 'B': 64}
        assert all(r['summary'][m]['minimum'] == pytest.approx(1.0) for m in ('accuracy', 'precision', 'recall'))
        assert r['gmm_means']['A'][0] == pytest.approx(2.5, abs=0.2) and r['gmm_means']['B'][0] == pytest.approx(7.0, abs=0.2)


def test_identical_devices_are_not_separated():
    out = dc.run({'A': rows_for(4.0, 1.0), 'B': rows_for(4.0, 1.0, seed=1)}, ks=(8,))
    for method in dc.METHODS:
        r = result(out, method, 8)
        assert abs(r['ari']) < 0.1 and r['purity'] < 0.65


def test_labels_are_used_only_for_scoring_and_bad_inputs_are_refused():
    with pytest.raises(ValueError, match='two devices'):
        dc.run({'A': rows_for(2.5, 0.3)})
    with pytest.raises(ValueError, match='at least 1'):
        dc.run({'A': rows_for(2.5, 0.3), 'B': rows_for(7.0, 0.5)}, ks=(0,))
    out = dc.run({'A': rows_for(2.5, 0.3), 'B': rows_for(7.0, 0.5, seed=1)}, ks=(8,))
    assert out['label'] == 'device' and out['labels_used_for'] == 'scoring only'
    assert out['schema'] == 'device-clustering-v1'


def test_piggybacked_exchanges_are_excluded_and_counted():
    out = dc.run({'A': rows_for(2.5, 0.3, piggyback_every=4), 'B': rows_for(7.0, 0.5, seed=1)}, ks=(8,))
    assert out['excluded_piggyback'] == {'A': 8 * 16, 'B': 0}
    assert result(out, 'formby_gmm', 8)['windows']['A'] == 8 * (48 // 8)


def test_runs_are_deterministic_for_a_seed():
    devices = {'A': rows_for(3.0, 1.5), 'B': rows_for(4.0, 1.5, seed=1)}
    assert dc.run(devices, ks=(8,), seed=7) == dc.run(devices, ks=(8,), seed=7)


def test_purity_uses_the_best_one_to_one_mapping():
    assert dc.purity(['A', 'A', 'B', 'B'], [1, 1, 0, 0]) == 1.0
    assert dc.purity(['A', 'A', 'B', 'B'], [0, 1, 0, 1]) == 0.5


def test_formby_metrics_match_eqs_2_to_4():
    per, summary = dc.formby_metrics(['A', 'A', 'A', 'B'], ['A', 'A', 'B', 'B'], ['A', 'B'])
    assert per['A'] == dict(accuracy=0.75, precision=1.0, recall=pytest.approx(2 / 3))
    assert per['B'] == dict(accuracy=0.75, precision=0.5, recall=1.0)
    assert summary['precision'] == dict(average=0.75, minimum=0.5)


POOLED = ROOT / 'results/analysis/b13_eval/rows_pooled/rows.csv'      # b13 two-relay evaluation, hardware rows


@pytest.mark.skipif(not POOLED.is_file(), reason='b13 pooled rows absent')
def test_arm_keeps_only_that_arms_windows_and_no_arm_is_unchanged(tmp_path):
    import json
    import eval_common
    devices = eval_common.rows_by_device(eval_common.load_rows(POOLED, combined=True))
    assert dc.main(['--rows', str(POOLED), '--arm', 'off', '--k', '8', '--output', str(tmp_path / 'off')]) == 0
    off = json.loads((tmp_path / 'off/device_clustering.json').read_text())
    expected = dc.run({d: [r for r in rows if r['arm'] == 'off'] for d, rows in devices.items()}, ks=(8,))
    assert off['arm'] == 'off' and off['results'] == expected['results']
    assert dc.main(['--rows', str(POOLED), '--k', '8', '--output', str(tmp_path / 'all')]) == 0
    every = json.loads((tmp_path / 'all/device_clustering.json').read_text())
    assert 'arm' not in every and every['results'] == dc.run(devices, ks=(8,))['results']
