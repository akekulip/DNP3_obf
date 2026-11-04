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


def load_rows(path):
    rows = []
    with Path(path).open() as stream:
        for row in csv.DictReader(stream):
            for field in ('clrt_ms', 'ack_ms', 'rt_ms'):
                row[field] = float(row[field])
            for field in ('d_ms', 'seq', 'req_len', 'resp_len', 'piggyback', 'block_index'):
                row[field] = int(row[field])
            row['repetition'] = int(row['repetition']) if row['repetition'] else None
            rows.append(row)
    return rows
