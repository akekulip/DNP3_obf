#!/usr/bin/env python3
"""Evaluation figures and tables from rows.csv.

Figures follow the P4USE (IEEE TDSC 2026) and in-network ML survey (IEEE COMST 2024) style set out in fig_style.py:
one message per figure and at most two panels. main/ holds fig01-fig03 and fig06-fig08 (no obfuscation against
Timing+Size, D on the x-axis of every trend, D = 5 ms for the distribution figures); supplementary/ holds S01-S03, S07,
S11 and S12, one file per D where D matters. Tables T1, T3, T4 and T4b, the sufficiency gate and the verdicts come from
eval_tables.py and are written next to them. figure_notes.json records every number a caption cites and the number of
data panels per figure. Request->ACK and request->response are descriptive only (outside the D contract).

  $RESEARCH_PYTHON scripts/analysis/eval_figures.py ROWS_CSV --output OUT_DIR
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import eval_common  # noqa: E402
import fig_style  # noqa: E402
import figs_main  # noqa: E402
import figs_supp  # noqa: E402
from eval_tables import (DS, ARMS, CLASSES, size_verdict, stats, sufficiency, tables,  # noqa: E402,F401
                         timing_verdict)

__all__ = ['main', 'setup', 'save', 'render_figures', 'input_problems', 'statuses', 'stats', 'sufficiency',
           'tables', 'size_verdict', 'timing_verdict', 'DS', 'ARMS', 'CLASSES']   # tables/verdicts: eval_tables
TRAIN_REPETITIONS = 8          # DESIGN.json split: repetitions 1-8 train, 9-16 test

setup, save = fig_style.setup, fig_style.save


def input_problems(rows):
    """Reasons the rows cannot be used (audit 2026-10-28, section 4.4)."""
    problems = []
    if {r['operation'] for r in rows} != set(CLASSES):
        problems.append('rows carry classes %s, expected %s' % (sorted({r['operation'] for r in rows}), CLASSES))
    wrong = [r for r in rows if r['split'] != ('train' if int(r['repetition']) <= TRAIN_REPETITIONS else 'test')]
    if wrong:
        problems.append('%d rows have a split that disagrees with the design (repetitions 1-%d train)'
                        % (len(wrong), TRAIN_REPETITIONS))
    return problems


def statuses(gate, size, timing):
    """Data sufficiency, transformation correctness and hypothesis support, kept as separate statuses."""
    cells = timing.get('cells', {}).values()
    return dict(data_sufficient=bool(gate['gate_passed']), transformation_correct=not size['falsified'],
                hypothesis_supported=dict(spread_cells=len(cells),
                                          spread_cells_falsified=sum(bool(c['spread_falsified']) for c in cells)))


def render_figures(rows, out):
    """Write main/ and supplementary/ figures under out; return the caption notes (incl. panels per figure)."""
    notes = {}
    fig_style.AXES_PER_FIGURE.clear()
    clean = [r for r in rows if not r['piggyback']]   # descriptive figures; piggyback reported in T3
    verdict = timing_verdict(rows)
    figs_main.render(clean, out, notes, verdict)
    figs_supp.render(clean, out, notes)
    notes['axes_per_figure'] = dict(sorted(fig_style.AXES_PER_FIGURE.items()))
    return notes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('rows', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    setup()
    rows = eval_common.load_rows(args.rows)
    for row in rows:
        for field in ('retx_out', 'retx_in', 'kernel_drops', 'app_ok', 'observed_at_ns'):
            row[field] = int(row[field])
    problems = input_problems(rows)
    if problems:
        print('refusing incompatible inputs:\n  ' + '\n  '.join(problems))
        return 4
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    notes = render_figures(rows, out)
    tables(rows, out)
    gate = sufficiency(rows)
    (out / 'sufficiency.json').write_text(json.dumps(gate, indent=1) + '\n')
    verdicts = dict(size=size_verdict(rows), timing=timing_verdict(rows),
                    sufficiency_gate_passed=gate['gate_passed'])
    (out / 'verdicts.json').write_text(json.dumps(verdicts, indent=1, default=float) + '\n')
    status = dict(statuses(gate, verdicts['size'], verdicts['timing']),
                  inputs=dict(rows_sha256=hashlib.sha256(args.rows.read_bytes()).hexdigest()))
    (out / 'status.json').write_text(json.dumps(status, indent=1, sort_keys=True) + '\n')
    (out / 'figure_notes.json').write_text(json.dumps(notes, indent=1, default=float) + '\n')
    print('figures and tables written to', out, '| sufficiency gate', 'PASS' if gate['gate_passed'] else 'FAIL')
    return 0 if gate['gate_passed'] else 3


if __name__ == '__main__':
    raise SystemExit(main())
