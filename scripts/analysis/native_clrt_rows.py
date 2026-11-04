#!/usr/bin/env python3
"""Turn a native two-relay CLRT collection (collect.py, schema native-clrt-two-relays-v1) into one eval_rows CSV per
device, for device_fingerprint.py and device_clustering.py.

  $RESEARCH_PYTHON scripts/analysis/native_clrt_rows.py COLLECTION.json --output OUT_DIR

Every row is arm 'off', d_ms 0, operation READ (class 0). The first half of each device's repetitions is 'train', the
rest 'test'. A piggybacked exchange keeps piggyback=1 with clrt_ms NaN, so the classifiers exclude it. An incomplete
exchange, or one whose request or response TCP retransmitted, is left out of the rows and counted in summary.json.
"""
import argparse
import csv
import json
import math
from pathlib import Path

FIELDS = ('block_id', 'block_index', 'd_ms', 'repetition', 'arm', 'split', 'operation', 'seq', 'piggyback', 'clrt_ms',
          'ack_ms', 'rt_ms', 'req_len', 'resp_len')


def rows_by_device(collection):
    """{device: [row]}, {device: counts}."""
    if collection.get('schema') != 'native-clrt-two-relays-v1':
        raise ValueError('not a native two-relay CLRT collection')
    half = collection['repetitions'] // 2
    rows, counts = {}, {}
    for index, block in enumerate(collection['blocks']):
        device = block['device']
        tally = counts.setdefault(device, dict(blocks=0, exchanges=0, separate=0, piggybacked=0, incomplete=0,
                                               retransmitted=0, block_errors=0))
        tally['blocks'] += 1
        if block.get('error'):
            tally['block_errors'] += 1
            continue
        for seq, x in enumerate(block['exchanges']):
            tally['exchanges'] += 1
            if x['kind'] == 'incomplete':
                tally['incomplete'] += 1
                continue
            if x['request_retransmitted'] or x['response_retransmitted']:
                tally['retransmitted'] += 1
                continue
            tally[x['kind']] += 1
            rows.setdefault(device, []).append(dict(
                block_id='%s_r%02d' % (device, block['repetition']), block_index=index, d_ms=0,
                repetition=block['repetition'], arm='off', split='train' if block['repetition'] <= half else 'test',
                operation='READ', seq=seq, piggyback=int(x['kind'] == 'piggybacked'),
                clrt_ms=x.get('clrt_ms', math.nan), ack_ms=x['ack_ms'], rt_ms=x['rt_ms'], req_len=x['req_len'],
                resp_len=x['resp_len']))
    return rows, counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('collection', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    rows, counts = rows_by_device(json.loads(args.collection.read_text()))
    args.output.mkdir(parents=True, exist_ok=False)
    for device, items in rows.items():
        with (args.output / ('rows_%s.csv' % device)).open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(items)
    (args.output / 'summary.json').write_text(json.dumps(dict(source=str(args.collection), counts=counts), indent=1) + '\n')
    for device, tally in counts.items():
        print(device, tally)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
