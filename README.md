# DNP3 current implementation

## Current lab implementation · November 29, 2026

The matched ADD/SPLIT build is the current implementation for the two qualified integrity READ layouts. The Tofino run covered the SEL-751A and SEL-787 with one active relay profile at a time. On each relay the protected TCP session completed five READs and five SELECT/OPERATE pairs. Sizing and timing applied to READ replies. The commands completed with their native DNP3 content and lengths. The previous source and its qualification records remain available for historical reproduction.

[Current P4 source](p4/matched_integrity/response_only.p4). [Hardware qualification](results/matched_add_split_20261129/README.md) and [capture summary](results/matched_add_split_20261129/summary.json). Full PCAPs, SDK checks, compile output and replay tools are in the [Gambit lab archive](onr_review/output/NOMAD_Mixed_Qualification_20261129/RESULT.md).

This checkout contains the current SEL-751 response-obfuscation implementation and manuscript.

- `p4/`: editable P4 and the current semantic profile (`p4/README.md`: pipeline layout and build).
- `scripts/`: supported build, model, hardware and checking tools (`scripts/hardware/README.md`: the master and a
  guarded hardware block).
- `tests/`: current behavioral regressions and minimal fixtures.
- `paper/`: current manuscript, sections, tables, figures and build tools.
- `results/`: current build/model/hardware/paper results, including logs, PCAPs and JSON evidence.
- `Archive/`: historical material; excluded from normal commands and search.

Read `PLAN.md` for the active task and `HANDOVER.md` for verified state. `CLAUDE.md` contains operating rules.
Current evidence is indexed by `results/current.json`. Do not use archived instructions or scripts as current commands.
