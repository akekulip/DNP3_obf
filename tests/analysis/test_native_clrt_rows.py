"""native_clrt_rows: collection -> eval_rows CSV per device, readable by eval_common.load_rows."""
import json
import math
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import eval_common  # noqa: E402
import native_clrt_rows as ncr  # noqa: E402


def exchange(kind, clrt=2.0, retx=False):
    x = dict(t_req_ns=0, req_len=18, request_retransmitted=retx, response_retransmitted=False, resp_len=140, kind=kind)
    if kind != 'incomplete':
        x.update(ack_ms=1.0, rt_ms=1.0 + (clrt if kind == 'separate' else 0))
    if kind == 'separate':
        x['clrt_ms'] = clrt
    return x


def collection():
    blocks = []
    for rep in (1, 2):
        for device in ('A', 'B'):
            blocks.append(dict(device=device, repetition=rep, exchanges=[
                exchange('separate'), exchange('piggybacked'), exchange('incomplete'), exchange('separate', retx=True)]))
    blocks.append(dict(device='B', repetition=3, error='connect: refused', exchanges=[]))
    return dict(schema='native-clrt-two-relays-v1', repetitions=2, blocks=blocks)


def test_rows_keep_piggybacks_flagged_and_drop_incomplete_or_retransmitted(tmp_path):
    rows, counts = ncr.rows_by_device(collection())
    assert counts['A'] == dict(blocks=2, exchanges=8, separate=2, piggybacked=2, incomplete=2, retransmitted=2,
                               block_errors=0)
    assert counts['B']['block_errors'] == 1
    assert [r['piggyback'] for r in rows['A']] == [0, 1, 0, 1]
    assert math.isnan(rows['A'][1]['clrt_ms'])
    assert [r['split'] for r in rows['A']] == ['train', 'train', 'test', 'test']
    assert {r['arm'] for r in rows['A']} == {'off'} and {r['operation'] for r in rows['A']} == {'READ'}


def test_written_csv_loads_with_eval_common(tmp_path):
    source = tmp_path / 'collection.json'
    source.write_text(json.dumps(collection()))
    assert ncr.main([str(source), '--output', str(tmp_path / 'out')]) == 0
    loaded = eval_common.load_rows(tmp_path / 'out/rows_A.csv')
    assert len(loaded) == 4 and loaded[0]['clrt_ms'] == 2.0 and loaded[0]['block_id'] == 'A_r01'


def test_other_schemas_are_refused():
    with pytest.raises(ValueError, match='native two-relay'):
        ncr.rows_by_device(dict(schema='something-else'))
