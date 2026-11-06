#!/usr/bin/env python3
"""Pool eval_rows.py outputs of several campaigns into one rows.csv (one header; refused if headers differ or a block
id comes from two inputs), with pool_manifest.json binding each input by SHA-256.

  python3 scripts/analysis/pool_rows.py ROWS.csv [ROWS.csv ...] --output OUT_DIR
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def pool(inputs, output):
    output.mkdir(parents=True, exist_ok=False)
    header, seen, rows = None, {}, []
    for index, path in enumerate(inputs):
        with Path(path).open() as stream:
            reader = csv.DictReader(stream)
            if header is None:
                header = reader.fieldnames
            elif reader.fieldnames != header:
                raise ValueError('%s: header differs' % path)
            for row in reader:
                if seen.setdefault(row['block_id'], index) != index:
                    raise ValueError('block %s in inputs %d and %d' % (row['block_id'], seen[row['block_id']], index))
                rows.append(row)
    with (output / 'rows.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)
    record = dict(schema='pooled-rows-v1', rows=len(rows), blocks=len(seen), rows_sha256=sha(output / 'rows.csv'),
                  inputs={str(p): sha(p) for p in inputs}, tool_sha256=sha(__file__))
    (output / 'pool_manifest.json').write_text(json.dumps(record, indent=1) + '\n')
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('rows', nargs='+', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    record = pool(args.rows, args.output)
    print('pooled %d rows of %d blocks, sha256 %s' % (record['rows'], record['blocks'], record['rows_sha256']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
