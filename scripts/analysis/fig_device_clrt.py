#!/usr/bin/env python3
"""Native CLRT of two relays, in Formby et al.'s two views (NDSS 2016, Figs. 6a and 6b/9).

  $RESEARCH_PYTHON scripts/analysis/fig_device_clrt.py --device SEL-751=ROWS.csv --device SEL-787=ROWS.csv \
      --clustering device_clustering.json --output OUT_DIR [--k 32]

(a) Each point is one window of K consecutive exchanges, at its CLRT mean and variance (variance on a log axis). The
    crosses are the centres of the full-covariance GMM that device_clustering.py fitted to these points without labels.
(b) The share of exchanges in each 0.25 ms CLRT bin, averaged over blocks, with the share above the last bin noted.
Two relays only; colours, markers and line styles follow fig_style (P4USE).
"""
import argparse
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import device_fingerprint  # noqa: E402
import eval_common  # noqa: E402
import fig_style as fs  # noqa: E402

STYLE = {0: dict(color='#4472C4', marker='o', ls='-'), 1: dict(color='#ED7D31', marker='D', ls='--')}
BIN_MS, TOP_MS = 0.25, 12.0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--device', action='append', required=True, metavar='NAME=ROWS_CSV')
    parser.add_argument('--clustering', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--k', type=int, default=32)
    args = parser.parse_args(argv)
    devices = {name: eval_common.load_rows(path) for name, path in (item.split('=', 1) for item in args.device)}
    if len(devices) != 2:
        parser.error('this figure draws exactly two devices')
    gmm = next(r for r in json.loads(args.clustering.read_text())['results'] if r['k'] == args.k and r['method'])
    fs.setup()
    fig, (ax_a, ax_b) = fs.pair()
    handles, bins = [], np.arange(0.0, TOP_MS + BIN_MS, BIN_MS)
    for index, (name, rows) in enumerate(sorted(devices.items())):
        style = STYLE[index]
        rows = [r for r in rows if not r['piggyback']]
        windows = device_fingerprint.windows(name, rows, args.k)
        means = [np.mean(w['values']) for w in windows]
        variances = [np.var(w['values']) for w in windows]
        ax_a.scatter(means, variances, s=18, color=style['color'], marker=style['marker'], edgecolors=fs.EDGE,
                     linewidths=0.4, alpha=0.85, zorder=3)
        share, _spread = fs.block_hist(rows, 'clrt_ms', np.append(bins, np.inf))
        above = 100 * share[-1]
        ax_b.step(bins[:-1], 100 * share[:-1], where='post', color=style['color'], ls=style['ls'], lw=1.4)
        handles.append(fs.plt.Line2D([], [], color=style['color'], ls=style['ls'], marker=style['marker'],
                                     markeredgecolor=fs.EDGE, markeredgewidth=0.4,
                                     label='%s (%d windows, %.1f%% > %g ms)' % (name, len(windows), above, TOP_MS)))
    for centre in gmm['gmm_means'].values():
        ax_a.scatter([centre[0]], [centre[1]], s=60, marker='x', color='#262626', linewidths=1.4, zorder=4)
    handles.append(fs.plt.Line2D([], [], color='#262626', marker='x', ls='none', markeredgewidth=1.4,
                                 label='GMM centres (no labels)'))
    ax_a.set_yscale('log')
    ax_a.set_xlabel('Window mean CLRT (ms), K = %d' % args.k)
    ax_a.set_ylabel('Window variance (ms$^2$)')
    ax_b.set_xlabel('CLRT (ms), %.2f ms bins' % BIN_MS)
    ax_b.set_ylabel('Exchanges (%)')
    ax_b.set_xlim(0, TOP_MS)
    fs.panel_titles((ax_a, ax_b), ('Formby features: mean and variance', 'CLRT distribution'))
    fs.legend_below(fig, handles, ncol=3)
    fs.save(fig, args.output, 'fig_device_clrt')
    fig.savefig(args.output / 'fig_device_clrt.png', dpi=200)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
