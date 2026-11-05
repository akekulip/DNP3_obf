"""power_two_device: sample-size simulation for the defended two-device campaign (step-2 R13). Synthetic rows in the
native_clrt_rows schema; the label is always the DEVICE (CLAUDE.md)."""
import math
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import device_fingerprint  # noqa: E402
import power_two_device as power  # noqa: E402


def device_rows(name, centre, reps=16, per_block=64, spread=1.0, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    for rep in range(1, reps + 1):
        for seq in range(per_block):
            value = float(abs(rng.normal(centre, spread)))
            rows.append(dict(block_id='%s_r%02d' % (name, rep), block_index=rep, d_ms=0, repetition=rep, arm='off',
                             split='train' if rep <= 8 else 'test', operation='READ', seq=seq, piggyback=0,
                             clrt_ms=value, ack_ms=value, rt_ms=value, req_len=18, resp_len=134))
    return rows


def test_binomial_floor_matches_the_closed_form():
    floor = {(r['block_exchanges'], r['k']): r for r in power.binomial_floor((8, 64), (64, 32), (8,))}
    assert floor[(64, 8)]['per_repetition_sd'] == 0.125                 # w = 8: 1/sqrt(64)
    assert floor[(64, 8)]['n_test_blocks_for_target'] == math.ceil((power.Z * 0.125 / 0.05) ** 2) == 25
    assert (32, 64) not in floor                                         # K above the block: no window


def test_per_repetition_scores_reproduce_device_fingerprint_run():
    devices = {'A': device_rows('A', 3.0, seed=1), 'B': device_rows('B', 3.6, seed=2)}
    rows, check = power.native_cell((devices, 'clrt_ms', 64, 8, (2, 8)))
    assert check is None                                                 # consistency is recorded at m = 128 only
    rows128, check128 = power.native_cell(({'A': device_rows('A', 3.0, per_block=128, seed=1),
                                            'B': device_rows('B', 3.6, per_block=128, seed=2)}, 'clrt_ms', 128, 8,
                                           (8,)))
    assert check128['per_repetition_mean'] == check128['run_estimate']
    assert rows128[0]['subsets'] == 1 and rows128[0]['estimate_median'] == check128['run_estimate']


def test_native_cell_enumerates_every_test_subset_and_skips_k_above_block():
    devices = {'A': device_rows('A', 2.0, spread=0.2, seed=3), 'B': device_rows('B', 6.0, spread=0.2, seed=4)}
    rows, _ = power.native_cell((devices, 'clrt_ms', 64, 8, (2, 4)))
    assert [r['subsets'] for r in rows] == [math.comb(8, 2), math.comb(8, 4)]
    assert all(r['excludes_chance_above'] == 1.0 for r in rows)          # well separated devices
    skipped, _ = power.native_cell((devices, 'clrt_ms', 32, 64, (2,)))
    assert 'skipped' in skipped[0]


def test_swap_null_centres_on_chance_for_identical_devices():
    devices = {'A': device_rows('A', 3.0, seed=5), 'B': device_rows('B', 3.0, seed=6)}
    rows = power.null_swap_cell((devices, 'clrt_ms', 64, 8, (8,), 40))
    assert abs(rows[0]['estimate_mean'] - 0.5) < 0.05


def test_single_relay_null_trains_on_pairs_1_to_4_only():
    rows = device_rows('A', 3.0, seed=7)
    sets = power.block_windows('A', rows, 8, 64, 'clrt_ms')
    labelled = power.relabel(sets[1], 'pseudo_A', 4, 'train') + power.relabel(sets[2], 'pseudo_B', 5, 'test')
    assert {(w['repetition'], w['split']) for w in labelled} == {(4, 'train'), (5, 'test')}
    out = power.null_single_cell((rows, 'A', 'clrt_ms', 64, 8, (2,)))
    assert out[0]['train_blocks_per_device'] == 4 and out[0]['count'] == 256 * math.comb(4, 2)


def test_check_design_flags_a_value_that_differs_from_the_report():
    report = dict(native=[dict(feature='clrt_ms', k=8, n_test_blocks=2, lower_median=0.61)])
    cite = dict(table='native', match=dict(feature='clrt_ms', k=8, n_test_blocks=2), field='lower_median')
    assert power.check_design(dict(a=dict(value=0.61, source=cite)), report)['problems'] == []
    assert power.check_design(dict(a=dict(value=0.70, source=cite)), report)['problems']


def test_windows_never_mix_devices_after_relabel():
    rows = device_rows('A', 3.0, seed=8)
    windows = device_fingerprint.windows('A', rows, 8)
    assert all(w['device'] == 'A' for w in windows)
    assert all(w['device'] == 'B' for w in power.relabel(windows, 'B'))


def test_block_order_is_abba_counterbalanced_per_d_and_parses_in_eval_rows():
    order = power.block_order(16, [5, 10, 15, 20], ['SEL-751', 'SEL-787'])
    assert order['ids_parse'] and order['blocks'] == 128
    assert set(order['first_in_pair_per_d_device'].values()) == {8}          # each device first in half the pairs
    seq = ''.join('A' if s['device'] == 'SEL-751' else 'B' for s in order['steps'][:8])
    assert seq == 'ABBAABBA'
    assert len({s['id'] for s in order['steps']}) == 128                     # unique step IDs, device not in the ID
    assert (order['train_blocks_per_device_d'], order['test_blocks_per_device_d']) == (8, 8)


def test_late_fraction_counts_clrt_above_d():
    rows = [dict(clrt_ms=v, piggyback=0) for v in (1.0, 4.0, 6.0, 30.0)] + [dict(clrt_ms=99.0, piggyback=1)]
    out = {r['d_ms']: r for r in power.late_fraction({'A': rows}, [5, 20])}
    assert (out[5]['above_d'], out[20]['above_d'], out[5]['exchanges']) == (2, 1, 4)


def test_check_design_reaches_nested_fields():
    report = dict(projection_null_swap=[dict(feature='clrt_ms', k=8, empirical_half_width_at={'32': 0.0512})])
    cite = dict(table='projection_null_swap', match=dict(feature='clrt_ms', k=8), field='empirical_half_width_at.32')
    assert power.check_design(dict(v=dict(value=0.051, source=cite)), report)['problems'] == []
    assert power.check_design(dict(v=dict(value=0.06, source=cite)), report)['problems']
