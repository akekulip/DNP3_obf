#!/usr/bin/env python3
"""Compare the compiler's aggregate per-stage resource counts, without byte estimates."""
import argparse
import hashlib
import json
from pathlib import Path


def read_resources(path):
    path = Path(path)
    raw = path.read_bytes()
    lines = raw.decode().splitlines()
    start = next(i for i, line in enumerate(lines) if '| Stage Number |' in line)
    headings = [cell.strip() for cell in lines[start].split('|')[1:-1]]
    rows = []
    for line in lines[start + 1:]:
        values = [cell.strip() for cell in line.split('|')[1:-1]]
        if len(values) == len(headings) and values[0].isdigit():
            rows.append(dict(zip(headings, [int(value) for value in values])))
        elif rows and not line.startswith('-'):
            break
    if [row['Stage Number'] for row in rows] != list(range(12)):
        raise ValueError('expected the complete 12-stage aggregate table: ' + str(path))
    return {
        'path': str(path.resolve()),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'per_stage': rows,
        'totals': {key: sum(row[key] for row in rows) for key in headings[1:]},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    baseline, candidate = read_resources(args.baseline), read_resources(args.candidate)
    if baseline['totals'].keys() != candidate['totals'].keys():
        raise ValueError('compiler resource table columns differ')
    result = {
        'schema': 'lin-mau-resource-comparison-v1',
        'scope': 'aggregate stage resources of the selected pipe, including ingress and egress',
        'units': 'compiler-reported resource units; not bytes, throughput, or timing measurements',
        'baseline': baseline,
        'candidate': candidate,
        'candidate_minus_baseline': {
            key: candidate['totals'][key] - value for key, value in baseline['totals'].items()
        },
    }
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps(result['candidate_minus_baseline'], indent=2))


if __name__ == '__main__':
    main()
