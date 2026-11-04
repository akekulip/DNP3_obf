# Split READ ACK source/software audit

This directory retains four actual local audit executions. None runs the
compiler, SDE model, endpoints, BFRT, or hardware.

- `mutable_input_refusal/result.json`: FAIL before any checks. The reviewed E
  hash was `d2f8c768...`; concurrent E work had changed the working source to
  `8f3a52f1...`. The original audit script and exact command are retained beside
  this result. This was an input-identity refusal, not a failed packet test.
- `frozen_e16/result.json`: PASS against the immutable E16 source snapshot
  `results/builds/lin_e_functional_16/source/response_only_split_e_functional.p4`
  with the exact reviewed `d2f8c768...` hash. N, T, x, the planner, independent
  decoder, and both vector files are also SHA-256 pinned before and after the
  audit. `inputs.json`, `command.json`, `command.txt`, and the exact audit script
  snapshot accompany the result.
- `frozen_e17/result.json`: PASS after E17 froze at `8f3a52f1...`. An additional
  exact source guard permits only the two IP-prefix parser substitutions and
  their added extraction/rejection states relative to E16. It compares all 256
  first-octet predicate values. The remaining source, including ACK tables,
  state actions and deparser, is unchanged after ignoring comments/whitespace.
  All primary audit counts below remain unchanged. This establishes the E17
  source rebind; the earlier scripts/results remain intact.
- `frozen_e17_compat_local/result.json`: PASS on Python 3.12 after the Python
  3.8 compatibility repair. E now defaults to the immutable
  `results/builds/lin_e_functional_17/source/response_only_split_e_functional.p4`
  snapshot with the same `8f3a52f1...` hash. The result preserves every prior
  primary check count. Existing retained scripts/results were not changed.
  `compatibility_checks.json` records a missing-`sys.orig_argv` simulation and
  Python 3.8 grammar check; it explicitly does not claim execution on Python
  3.8. Actual Python 3.8 execution remains a separate check.

All three PASS runs reproduced these software comparisons:

| Check | Actual count |
|---|---:|
| E inverse-table evaluations, including modular wrap | 34,950 |
| Replay output-offset comparisons | 50 |
| N offset/owner-phase event-table evaluations | 4,194 |
| Additional valid boundary event-table evaluations | 18 |
| Descriptor-fault event-table evaluations | 54 |
| Fresh archived planner constructions | 32 |
| Retained application-byte/partial-ACK comparisons | 4,106,560 |

These are repeated software-fixture and source-table comparisons, not observed
network exchanges. The five separately run targeted N unit tests from the
earlier review are not rerun or counted by this script.

The policies compared here are native/unexpanded identity mapping and the new
377-to-409-byte split construction. Padding maps output offsets 0 through 315
to native offset 0, offsets 316 through 408 to native offset 292, and offset 409
to native offset 377. First-only release has a valid extent of 316 output bytes;
both-child release has an extent of 409. Without padding the corresponding
extents are 292 and 377 and the mapping is identity.

Every ACK enumerated is within the released output extent. Source rows are
evaluated in source order with selected ACK/sequence arithmetic. This does not
establish compiler priority, compiled execution, register-state transitions,
kernel progress, window/loss liveness, or hardware behavior. T and x are pinned
context, not exercised controls. Legacy one-child profiles and the historical
prefix-only 377-to-401-byte construction are outside this audit.

To reproduce the current pinned audit without changing retained evidence, run
from the isolated source root:

```text
python -B lin/ack_safety_audit.py
```

A later E source needs another separately reviewed rebind. The current script does
not silently accept a changed source. Optional evidence output creates a new
directory under this directory and refuses to overwrite an existing run.
