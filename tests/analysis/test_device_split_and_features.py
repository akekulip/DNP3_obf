"""Step-2 T6 (failure #12 and R12): one combined rows file split by its device column, and the extra observers
(ack_ms, rt_ms) on the same windows. The CLRT defaults must reproduce the committed native two-relay results."""
import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import device_clustering  # noqa: E402
import device_fingerprint  # noqa: E402
import eval_common  # noqa: E402

NATIVE = ROOT / 'results/hardware/native/clrt_two_relays_20261104_01'
ROWS = {name: NATIVE / 'rows' / ('rows_%s.csv' % name) for name in ('SEL-751', 'SEL-787')}


def devices():
    return {name: eval_common.load_rows(path) for name, path in ROWS.items()}


def combined(tmp_path):
    """Both relays' native rows in one file, each row carrying its device."""
    path = tmp_path / 'rows.csv'
    with path.open('w', newline='') as stream:
        writer = None
        for name, src in ROWS.items():
            for row in csv.DictReader(src.open()):
                row['device'] = name
                writer = writer or csv.DictWriter(stream, fieldnames=list(row))
                if stream.tell() == 0:
                    writer.writeheader()
                writer.writerow(row)
    return path


def test_clrt_defaults_reproduce_the_committed_native_results():
    fp = json.loads((NATIVE / 'analysis/device_fingerprint/device_fingerprint.json').read_text())
    got = json.loads(json.dumps(device_fingerprint.run(devices(), ks=(8, 32, 64)), sort_keys=True))
    assert got == {k: v for k, v in fp.items() if k != 'inputs'}
    cl = json.loads((NATIVE / 'analysis/device_clustering/device_clustering.json').read_text())
    got = json.loads(json.dumps(device_clustering.run(devices(), ks=(8, 32, 64, 128)), sort_keys=True))  # as committed
    assert got == {k: v for k, v in cl.items() if k != 'inputs'}


def test_a_combined_file_splits_by_device_into_the_same_result(tmp_path):
    split = eval_common.rows_by_device(eval_common.load_rows(combined(tmp_path), combined=True))
    assert sorted(split) == ['SEL-751', 'SEL-787']
    assert device_fingerprint.run(split, ks=(8,)) == device_fingerprint.run(devices(), ks=(8,))


def test_a_row_without_a_device_is_refused(tmp_path):
    rows = eval_common.load_rows(combined(tmp_path), combined=True)
    rows[5]['device'] = ''
    with pytest.raises(ValueError, match='device'):
        eval_common.rows_by_device(rows)


def test_the_extra_observers_read_their_own_field():
    rows = devices()
    for feature in ('ack_ms', 'rt_ms'):
        w = device_fingerprint.windows('SEL-751', rows['SEL-751'], 8, feature=feature)[0]
        first = sorted((r for r in rows['SEL-751'] if not r['piggyback']), key=lambda r: (r['block_id'], r['seq']))
        assert w['values'][0] == next(r[feature] for r in first if r['block_id'] == w['block_id'])
        report = device_fingerprint.run(rows, ks=(8,), feature=feature)
        assert report['feature'].startswith(feature) and feature in report['h_rule']
        assert device_clustering.run(rows, ks=(8,), feature=feature)['feature'].endswith('%s per window of K (Formby Sec. IV-A3)' % feature)
    with pytest.raises(ValueError, match='feature'):
        device_fingerprint.run(rows, ks=(8,), feature='resp_len')


def test_reports_record_their_command(tmp_path):
    for tool, name in ((device_fingerprint, 'device_fingerprint'), (device_clustering, 'device_clustering')):
        argv = ['--rows', str(combined(tmp_path)), '--output', str(tmp_path / name), '--k', '8']
        assert tool.main(argv) == 0
        report = json.loads((tmp_path / name / (name + '.json')).read_text())
        assert report['command'] == argv and sorted(report['inputs']) == ['rows']


def test_every_single_device_tool_refuses_a_file_with_two_devices(tmp_path):
    """eval_figures (eval_tables, figs_main), overhead_v2 and padding_policy load through eval_common.load_rows: two
    relays in one file are refused there by default, never pooled (failure #12)."""
    path = combined(tmp_path)
    with pytest.raises(ValueError, match='2 devices'):
        eval_common.load_rows(path)
    assert len(eval_common.load_rows(ROWS['SEL-751'])) > 0                 # one device, no device column: unchanged
