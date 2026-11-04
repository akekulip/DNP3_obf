"""device_fingerprint: Formby et al.'s CLRT fingerprinting with the DEVICE as the label (CLAUDE.md). Synthetic rows
in the eval_rows schema; two devices that differ only in native CLRT."""
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import device_fingerprint as df  # noqa: E402

OPERATIONS = ('READ', 'SELECT', 'OPERATE')


def rows_for(native_ms, d_ms=10, reps=16, per_op=64, jitter=0.01, seed=0):
    """One device: arm 'off' answers at its native CLRT; 'timing_only' at D plus the same small jitter."""
    rng = np.random.default_rng(seed)
    rows = []
    for rep in range(1, reps + 1):
        for arm in ('off', 'timing_only'):
            seq = 0
            for op in OPERATIONS:
                for _ in range(per_op):
                    base = native_ms[op] if arm == 'off' else float(d_ms)
                    rows.append(dict(block_id='d%d_r%02d' % (d_ms, rep), d_ms=d_ms, repetition=rep, arm=arm,
                                     split='train' if rep <= reps // 2 else 'test', operation=op, seq=seq,
                                     piggyback=0, clrt_ms=base + rng.normal(0, jitter)))
                    seq += 1
    return rows


SEL = {'READ': 2.8, 'SELECT': 2.2, 'OPERATE': 2.5}
SOFT = {'READ': 1.1, 'SELECT': 1.0, 'OPERATE': 1.2}


def result(results, observer, arm, op, k=8):
    return next(r for r in results if (r['observer'], r['arm'], r['operation'], r['k']) == (observer, arm, op, k))


def test_labels_are_devices_and_bad_inputs_are_refused():
    with pytest.raises(ValueError, match='two devices'):
        df.run({'SEL-751': rows_for(SEL)})
    with pytest.raises(ValueError, match='at least 1'):
        df.run({'SEL-751': rows_for(SEL), 'OpenDNP3': rows_for(SOFT, seed=1)}, ks=(0,))
    out = df.run({'SEL-751': rows_for(SEL), 'OpenDNP3': rows_for(SOFT, seed=1)})
    assert out['labels'] == ['OpenDNP3', 'SEL-751'] and out['chance'] == 0.5 and out['label'] == 'device'
    assert all(r['operation'] in OPERATIONS for r in out['results'])      # the operation conditions, never labels
    assert not any(r['observer'] == 'retrained' and r['arm'] == 'off' for r in out['results'])   # no duplicate rows


def test_duplicate_device_names_are_refused(tmp_path):
    with pytest.raises(SystemExit):
        df.main(['--device', 'A=x.csv', '--device', 'A=y.csv', '--output', str(tmp_path / 'o')])


def test_native_timing_identifies_the_device_and_timing_hides_it():
    out = df.run({'SEL-751': rows_for(SEL), 'OpenDNP3': rows_for(SOFT, seed=1)}, ks=(8,))
    for op in OPERATIONS:
        native = result(out['results'], 'pre_deployment', 'off', op)
        assert native['ba']['estimate'] == 1.0 and not native['saturated']
        # pre-deployment on the timing arm: every value overflows, so chance means "unseen timing", and is flagged
        unseen = result(out['results'], 'pre_deployment', 'timing_only', op)
        assert unseen['saturated'] and unseen['overflow_test'] == 1.0
        # the retrained observer is the real test: it sees the timing arm and still cannot tell the devices apart
        retrained = result(out['results'], 'retrained', 'timing_only', op)
        assert not retrained['saturated'] and retrained['ba']['estimate'] == pytest.approx(0.5, abs=0.15)


def test_a_residual_offset_under_timing_is_still_found_by_the_retrained_observer():
    """If one device's obfuscated CLRT kept a 0.2 ms offset, retraining must expose it (the test is not a tautology)."""
    sel = rows_for(SEL)
    for r in sel:
        if r['arm'] == 'timing_only':
            r['clrt_ms'] += 0.2
    out = df.run({'SEL-751': sel, 'OpenDNP3': rows_for(SOFT, seed=1)}, ks=(8,))
    assert result(out['results'], 'retrained', 'timing_only', 'READ')['ba']['estimate'] > 0.9
    assert result(out['results'], 'pre_deployment', 'timing_only', 'READ')['saturated']   # blind, and says so


def test_one_training_outlier_does_not_erase_the_fingerprint():
    a, b = rows_for(SEL), rows_for({op: v + 0.3 for op, v in SEL.items()}, seed=1)
    next(r for r in a if r['arm'] == 'off' and r['split'] == 'train' and r['operation'] == 'READ')['clrt_ms'] = 400.0
    out = df.run({'A': a, 'B': b}, ks=(8,))
    r = result(out['results'], 'pre_deployment', 'off', 'READ')
    assert r['ba']['estimate'] > 0.95 and r['above_h_train'] >= 1


def test_a_repetition_missing_a_device_is_skipped_and_recorded():
    soft = [r for r in rows_for(SOFT, seed=1) if not (r['arm'] == 'timing_only' and r['repetition'] == 12)]
    out = df.run({'SEL-751': rows_for(SEL), 'OpenDNP3': soft}, ks=(8,))
    r = result(out['results'], 'retrained', 'timing_only', 'READ')
    assert r['skipped_repetitions'] == [12] and r['ba']['blocks'] == 7


def test_mismatched_d_values_are_reported_not_silently_dropped():
    out = df.run({'SEL-751': rows_for(SEL, d_ms=10), 'OpenDNP3': rows_for(SOFT, d_ms=5, seed=1)}, ks=(8,))
    assert out['results'] == [] and out['skipped'] and all('no train or test windows' in s['reason'] for s in out['skipped'])


def test_windows_never_mix_devices_blocks_arms_or_operations():
    rows = rows_for(SEL, reps=2, per_op=20)
    windows = df.windows('SEL-751', rows, 8)
    assert windows and all(len(w['values']) == 8 for w in windows)
    assert len(windows) == 2 * 2 * 3 * (20 // 8)            # blocks x arms x operations x full windows
    assert {w['device'] for w in windows} == {'SEL-751'}


def test_piggybacked_exchanges_are_excluded():
    rows = rows_for(SEL, reps=2, per_op=8)
    for r in rows[:1]:
        r['piggyback'] = 1                       # one piggybacked exchange removes exactly its (full) window
    assert len(df.windows('SEL-751', rows, 8)) == len(df.windows('SEL-751', rows_for(SEL, reps=2, per_op=8), 8)) - 1
    assert all(len(w['values']) == 8 for w in df.windows('SEL-751', rows, 8))


def test_signature_is_formby_eq1():
    sig = df.signature([0.0, 0.5, 0.99, 1.0, 5.0], high=1.0)
    assert sig.shape == (200,) and sig.sum() == 5 and sig[199] == 2 and sig[0] == 1
