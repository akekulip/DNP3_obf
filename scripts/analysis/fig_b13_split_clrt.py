#!/usr/bin/env python3
"""Two figures for Dr. Lin's questions (docs/SPLIT_ANSWERS_20261105.md, docs/HW_RESULTS_b13_eval_20261105.md).

  $RESEARCH_PYTHON scripts/analysis/fig_b13_split_clrt.py --s2 S2_sel751.json S2_sel787.json --rows ROWS.csv --output DIR

fig_split_timeline: per relay, one native large READ response (the one with the median gap between its two TCP
packets, from split_answers.py): the master's request, the relay's ACK, piece 1, the master's ACK of piece 1, piece 2,
in ms after the request.
fig_clrt_ecdf: per relay, the empirical CDF of CLRT over all READs at D = 20 ms, (a) off arm (x cut at 12 ms; the
curves reach about 0.97 there), (b) timing_only arm.
Style: fig_style (P4USE); relay colours validated with the dataviz palette checker (SEL-787 orange needs labels: every
series is labelled and has its own marker and line style).
"""
import argparse
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_common  # noqa: E402
import fig_style as fs  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

NAMES = {'192.168.10.7': 'SEL-751', '192.168.10.8': 'SEL-787'}
DEVICE_NAMES = {'devices/schweitzer_0030a7024ca2.json': 'SEL-751', 'devices/schweitzer_0030a7232fea.json': 'SEL-787'}


def median_split(report):
    """The two-piece exchange whose inter-piece gap is the median (lower middle for an even count)."""
    two = sorted((e for e in report['exchanges'] if len(e['pieces']) == 2), key=lambda e: e['gaps_ms'][0])
    return two[(len(two) - 1) // 2]


def timeline(reports, out):
    fig, axes = fs.pair(height=1.9, sharey=True)
    for ax, report, style in zip(axes, reports, fs.DEVICE_STYLE):
        e = median_split(report)
        t0 = e['request']['t_ns']
        ms = lambda t: (t - t0) / 1e6                                                       # noqa: E731
        p1, p2 = e['pieces']
        ack = min((a for a in e['acks_between'] if a['ack'] == (p1['seq'] + p1['len']) % 2 ** 32), key=lambda a: a['t_ns'])
        master = [(0.0, 'READ'), (ms(ack['t_ns']), 'ACK')]
        relay = [(ms(e['first_ack']['t_ns']), 'ACK'), (ms(p1['t_ns']), '%d' % p1['len']), (ms(p2['t_ns']), '%d' % p2['len'])]
        ax.plot([x for x, _ in master], [1] * len(master), ls='none', marker='s', color=fs.EDGE, label='master')
        ax.plot([x for x, _ in relay], [0] * len(relay), ls='none', marker=style['marker'], color=style['color'],
                markeredgecolor=fs.EDGE, markeredgewidth=0.6)
        for (x, text), y in [(m, 1) for m in master] + [(r, 0) for r in relay]:
            ax.annotate(text, (x, y), xytext=(0, 6), textcoords='offset points', ha='center', fontsize=8)
        ax.annotate('', xy=(ms(p2['t_ns']), -0.35), xytext=(ms(p1['t_ns']), -0.35),
                    arrowprops=dict(arrowstyle='<->', color=fs.EDGE, lw=0.7))
        ax.text((ms(p1['t_ns']) + ms(p2['t_ns'])) / 2, -0.62, 'gap %.2f ms' % e['gaps_ms'][0], ha='center', fontsize=8)
        ax.set_yticks([0, 1])
        ax.set_yticklabels(['relay', 'master'])
        ax.set_ylim(-0.9, 1.6)
        ax.set_xlabel('ms after the READ request')
        ax.grid(False)
    fs.panel_titles(axes, ['%s, %d octets' % (NAMES[r['outstation_ip']], median_split(r)['octets']) for r in reports])
    handles = [plt.Line2D([], [], ls='none', marker='s', color=fs.EDGE, label='master segment')] + [
        plt.Line2D([], [], ls='none', marker=s['marker'], color=s['color'], markeredgecolor=fs.EDGE,
                   label='%s segment' % NAMES[r['outstation_ip']]) for r, s in zip(reports, fs.DEVICE_STYLE)]
    fs.legend_below(fig, handles)
    fs.save(fig, out, 'fig_split_timeline')


def ecdf(rows, out, d_ms=20):
    devices = eval_common.rows_by_device(rows)
    fig, axes = fs.pair(height=2.0, sharey=True)
    for ax, arm in zip(axes, ('off', 'timing_only')):
        for (device, mine), style in zip(sorted(devices.items()), fs.DEVICE_STYLE):
            v = np.sort([r['clrt_ms'] for r in mine if r['arm'] == arm and r['d_ms'] == d_ms and r['operation'] == 'READ'])
            ax.step(v, np.arange(1, len(v) + 1) / len(v), where='post', color=style['color'], ls=style['ls'],
                    label='%s (n = %d)' % (DEVICE_NAMES[device], len(v)))
        if arm == 'timing_only':
            fs.event_line(ax, d_ms)
            ax.set_xlim(d_ms - 2, d_ms + 3)
        else:
            ax.set_xlim(0, 12)
        ax.set_xlabel('CLRT (ms)')
    axes[0].set_ylabel('share of READs')
    fs.panel_titles(axes, ['No obfuscation', 'Timing, D = %d ms' % d_ms])
    fs.legend_below(fig, axes[0].get_legend_handles_labels()[0])
    fs.save(fig, out, 'fig_clrt_ecdf')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--s2', nargs=2, type=Path, required=True)
    ap.add_argument('--rows', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args(argv)
    fs.setup()
    timeline([json.loads(p.read_text()) for p in a.s2], a.output)
    ecdf(eval_common.load_rows(a.rows, combined=True), a.output)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
