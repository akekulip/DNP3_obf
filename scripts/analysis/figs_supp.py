#!/usr/bin/env python3
"""Supplementary evaluation figures S01-S03, S07, S11 and S12: one file per D where D matters, at most two panels
each, in the same P4USE style as the main figures. They carry the per-D detail that the main figures summarize.
"""
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fig_style as fs  # noqa: E402
import figs_main as fm  # noqa: E402
from eval_tables import CLASSES, DS, ci, pick  # noqa: E402

PAIR_ARMS = ('off', 'combined')


def cdf_pair(rows, out, name, d):
    fig, axes = fs.pair(sharey=True)
    for ax, arm in zip(axes, PAIR_ARMS):
        lo, hi = (d - 3, d + 3) if arm in fm.TIMED else (0, fm.UNTIMED_AXIS_MS)
        xs = np.arange(lo, hi + 0.005, 0.01)
        for c in CLASSES:
            m = fs.block_cdf(pick(rows, d_ms=d, arm=arm, operation=c), xs)
            if m is not None:
                ax.step(xs, m, where='post', color=fs.CLASS_COLOR[c], ls=fs.CLASS_STYLE[c], lw=1.3)
        if arm in fm.TIMED:
            fs.event_line(ax, d)
        ax.set_xlim(lo, hi)
        ax.set_ylim(0, 1.02)
        ax.set_yticks([0, 0.5, 1], ['0', '0.5', '1'])
        ax.set_xticks(np.arange(lo, hi + 0.5, 1 if arm in fm.TIMED else 2))
        ax.set_xlabel('CLRT (ms)')
    axes[0].set_ylabel('Cumulative fraction')
    fs.panel_titles(axes, [fs.ARM_LABEL[a] for a in PAIR_ARMS])
    fs.legend_below(fig, fs.class_handles())
    fs.save(fig, out, name)


def stability_pair(rows, out, name, d):
    """Per-block median CLRT with 25th-75th percentile whiskers, against block repetition at this D."""
    fig, axes = fs.pair()
    for ax, (arms, residual) in zip(axes, ((('off', 'size_only'), False), (fm.TIMED, True))):
        for i, arm in enumerate(arms):
            cell = pick(rows, d_ms=d, arm=arm)
            reps = sorted({r['repetition'] for r in cell})
            q = [np.percentile([r['clrt_ms'] - (d if residual else 0) for r in cell if r['repetition'] == rep],
                               [25, 50, 75]) for rep in reps]
            est = [(v[1], v[0], v[2]) for v in q]
            fm.errorbars(ax, np.array(reps) + (i - 0.5) * 0.25, est, arm, line=False)
        ax.set_xticks([1, 4, 8, 12, 16])
        ax.set_xlabel('Block repetition at D = %d ms' % d)
        fs.plain_numbers(ax)
        ax.set_ylabel('Median CLRT − D (ms)' if residual else 'Median CLRT (ms)')
    fs.panel_titles(axes, ['No obfuscation and Size', 'Timing and Timing+Size'])
    fs.legend_below(fig, [fs.arm_handle(a, line=False) for a in fs.ARM_ORDER])
    fs.save(fig, out, name)


def request_sizes(rows, out, notes):
    fig, ax = fs.single(height=1.9)
    groups = {'All arms': fm.class_sizes(rows, 'off', 'req_len')}
    notes['S11_request_sizes/equal_in_every_arm'] = all(fm.class_sizes(rows, arm, 'req_len') == groups['All arms']
                                                        for arm in fs.ARM_ORDER)
    fm.size_bars(ax, groups, ['#7F7F7F'], 'S11_request_sizes', notes)
    ax.set_ylabel('Request payload (B)')
    ax.set_ylim(0, 55)
    fig.tight_layout()
    fs.save(fig, out, 'S11_request_sizes')


def request_to_ack(rows, out, notes):
    fig, ax = fs.single()
    shift = fm.offsets(fs.ARM_ORDER, 0.35)
    for arm in fs.ARM_ORDER:
        est = []
        for d in DS:
            cell = pick(rows, d_ms=d, arm=arm)
            est.append(ci([float(np.median([r['ack_ms'] for r in cell if r['block_id'] == b]))
                           for b in sorted({r['block_id'] for r in cell})]))
        m = fm.errorbars(ax, np.array(DS) + shift[arm], est, arm)
        notes['S12_request_to_ack_vs_D/%s' % arm] = {'D%d' % d: float(v) for d, v in zip(DS, m)}
    ax.set_xticks(DS)
    ax.set_xlabel('D (ms)')
    ax.set_ylabel('Median request-to-ACK\ntime (ms)')
    fs.plain_numbers(ax)
    ax.set_ylim(0, 7)                                      # zero-based
    fs.legend_below(fig, [fs.arm_handle(a) for a in fs.ARM_ORDER], ncol=2)
    fs.save(fig, out, 'S12_request_to_ack_vs_D')


def render(rows, out, notes):
    out = Path(out) / 'supplementary'
    for d in DS:
        if not pick(rows, d_ms=d):
            continue
        fm.hist_pair(rows, out, 'S01_clrt_histogram_D%d' % d, d, PAIR_ARMS, notes)
        fm.hist_pair(rows, out, 'S02_clrt_histogram_D%d_timing_size' % d, d, ('timing_only', 'size_only'), notes)
        cdf_pair(rows, out, 'S03_clrt_cdf_D%d' % d, d)
        stability_pair(rows, out, 'S07_block_stability_D%d' % d, d)
    request_sizes(rows, out, notes)
    request_to_ack(rows, out, notes)
