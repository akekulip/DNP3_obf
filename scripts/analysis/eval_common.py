#!/usr/bin/env python3
"""Shared evaluation helpers: arm and class names, the seed, the rows.csv loader and the block bootstrap.

Operation names (READ, SELECT, OPERATE) are data labels for per-class CLRT reporting, never a classifier target
(CLAUDE.md).
"""
import csv
from pathlib import Path

import numpy as np

CLASSES = ('READ', 'SELECT', 'OPERATE')
ARMS = ('off', 'timing_only', 'size_only', 'combined')
SEED = 20261027
BOOTSTRAP_RESAMPLES = 10000


def block_bootstrap(per_block, seed=SEED, resamples=BOOTSTRAP_RESAMPLES):
    """95% interval of the mean over test blocks, resampling blocks with replacement."""
    keys = sorted(per_block)
    values = np.array([per_block[k] for k in keys], dtype=float)
    rng = np.random.default_rng(seed)
    sampled = values[rng.integers(0, len(values), size=(resamples, len(values)))].mean(axis=1)
    low, high = np.quantile(sampled, [0.025, 0.975])
    return dict(estimate=float(values.mean()), lower=float(low), upper=float(high), blocks=len(values),
                resamples=resamples, seed=seed)


def rows_by_device(rows):
    """{device: rows} from one combined rows file's `device` column (eval_rows, step-2 T6); a row without a device is
    refused, never pooled."""
    out = {}
    for row in rows:
        if not row.get('device'):
            raise ValueError('row %s/%s seq %s has no device' % (row.get('block_id'), row.get('arm'), row.get('seq')))
        out.setdefault(row['device'], []).append(row)
    return out


def by_read_class(rows):
    """READ rows relabelled READ:<read_class>, the secondary strata of results/analysis/two_device_design/DESIGN.json
    (analysis plan item 7). The device stays the only label; the input rows are not modified."""
    return [dict(r, operation='READ:%s' % r['read_class']) if r['operation'] == 'READ' else r for r in rows]


def load_rows(path, combined=False):
    """rows.csv as typed dicts. A file whose rows name more than one device is refused unless combined=True (then split
    it with rows_by_device): every single-device tool would otherwise pool two relays (step-2 failure #12)."""
    rows = []
    with Path(path).open() as stream:
        for row in csv.DictReader(stream):
            for field in ('clrt_ms', 'ack_ms', 'rt_ms'):
                row[field] = float(row[field])
            for field in ('d_ms', 'seq', 'req_len', 'resp_len', 'piggyback', 'block_index'):
                row[field] = int(row[field])
            row['repetition'] = int(row['repetition']) if row['repetition'] else None
            rows.append(row)
    devices = sorted({row.get('device') for row in rows} - {None, ''})
    if len(devices) > 1 and not combined:
        raise ValueError('%s holds rows of %d devices (%s); split them by device first'
                         % (path, len(devices), ', '.join(devices)))
    return rows
