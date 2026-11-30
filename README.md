# DNP3 current implementation

## Current lab implementation · November 29, 2026

The matched ADD/SPLIT build is the current lab implementation, with source `p4/matched_integrity/response_only.p4`. It rewrites integrity READ replies from the SEL-751A and SEL-787 so that both relays send either a 167 B reply (ADD) or a 154 B + 20 B pair of link frames in one 174 B TCP segment (SPLIT). Each READ reply is held 5 ms after the relay's TCP ACK. On the Tofino, each relay completed five protected READs and five native SELECT/OPERATE pairs on one TCP connection, one relay at a time.

The protection is narrower than that run shows. The rewrite tables match only READ replies at DNP3 application sequence 0–4 with the two native lengths. Each ADD/SPLIT choice is drawn once per sequence slot and kept until the program is reloaded. The READ object ranges (G30V4 0–20 vs 0–22), the request → ACK interval, command timing, TCP timestamps and IP ID still differ between the relays.

[Hardware qualification, limits and known defects](results/matched_add_split_20261129/README.md). [Capture summary](results/matched_add_split_20261129/summary.json). `scripts/matched_integrity/regenerate.py` rebuilds the source from committed inputs, and `scripts/matched_integrity/audit_pcaps.py` recomputes every number from the committed captures.

The rest of this checkout holds the earlier SEL-751 response-obfuscation line (c72, b13) and the manuscript.

- `p4/`: editable P4 and the current semantic profile (`p4/README.md`: pipeline layout and build).
- `scripts/`: supported build, model, hardware and checking tools (`scripts/hardware/README.md`: the master and a
  guarded hardware block).
- `tests/`: current behavioral regressions and minimal fixtures.
- `paper/`: current manuscript, sections, tables, figures and build tools.
- `results/`: current build/model/hardware/paper results, including logs, PCAPs and JSON evidence.
- `Archive/`: historical material; excluded from normal commands and search.

Read `PLAN.md` for the active task and `HANDOVER.md` for verified state. `CLAUDE.md` contains operating rules.
Current evidence is indexed by `results/current.json`. Do not use archived instructions or scripts as current commands.
