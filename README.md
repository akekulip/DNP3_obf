# DNP3 current implementation

## Current lab implementation · November 29, 2026

The current single-Tofino lab image is [the checksum-validated, hold-bounded matched ADD/SPLIT source](p4/matched_integrity/safety_candidate.p4), SHA-256 `d581b215…`. It rewrites the two tested integrity READ layouts from the SEL-751A and SEL-787, while keeping genuine point bytes. On each relay, 10 native and 10 protected READs ran on one connection per mode, with one native SELECT/OPERATE pair after each READ. The four arms produced eight full unfiltered PCAPs; the protected arm used 167 B ADD or 154 B + 20 B SPLIT link frames and a roughly 5 ms ACK-to-first-reply interval.

[Hardware result, source and exact evidence](results/matched_safety_hardware_20261129/README.md). The TCP-checksum and 100 ms held-packet expiry fault cases passed in the SDK model for both relay profiles. The hardware run used valid relay traffic and restored the reference switch configuration after every arm. The matched layouts still contain synthetic points, and plaintext values, request-to-ACK, command timing, TCP timestamps and IP IDs can still identify the relay. This is a fixed integrity-READ profile, not universal DNP3 coverage.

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
