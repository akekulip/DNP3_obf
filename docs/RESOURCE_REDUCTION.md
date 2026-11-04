# Existing MAU, register and stage reduction

The strongest tested reduction removes one ACK-association register bank from
c72. It compiles and passes the focused SDK model checks, all 17 existing
regression drivers and the initialization dry-run comparison. No stage
reduction has been established.

## Actual compiler results

Reference: c72, SHA-256
`97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`.
Candidate: `p4/response_only_ack_compact.p4`, SHA-256
`8118721fb5c23ebfc73a7bb5430e62805f2854e47b7b814236a3eca151c732d8`.
Compiler: SDE 9.13.2, binary SHA-256
`787631a6498d593be3d9dd4ca1c69f93e3e0ec5b11562859789275d550059c14`.

| Measurement | c72 | ACK-bank candidate |
|---|---:|---:|
| T logical stateful objects, each with one physical allocation | 7 | 6 |
| p1 match tables | 33 | 32 |
| p1 SRAM resource units | 36 | 33 |
| p1 Map RAM resource units | 14 | 12 |
| p1 Meter ALU resource units | 7 | 6 |
| p1 TCAM resource units | 36 | 34 |
| p1 logical table IDs | 36 | 35 |
| p0 ingress / egress stages | 10 / 10 | 10 / 10 |
| p1 ingress / egress stages | 8 / 4 | 8 / 4 |

These are final compiler allocations. Resource totals cover both directions
of p1 and use the compiler's units, not byte estimates or throughput
measurements. Ternary input-crossbar usage increases from 151 to 155; the
complete comparison retains that trade-off rather than reporting only savings.

`evidence/ack_compact_resources_02.json` records the initial raw report hashes
and all 12 per-stage rows. The fresh gate's compilation independently reproduces
the same differences in `evidence/ack_compact_resources_03.json`. Reproduce that
arithmetic with:

```
python3 lin/compare_mau_resources.py \
  results/builds/c72/compile_local/out/p1/logs/mau.resources.log \
  evidence/ack_compact_gate_02/results/builds/ack_compact/compile_local/out/p1/logs/mau.resources.log \
  /path/to/new/comparison.json
```

Both compiled contexts retain one ACK-completion bank at stage 4, one
timestamp bank at stage 5 and one response-completion bank at stage 6. The
candidate removes `ack_commit_gen_reg`; it uses the real `ack_done_reg` as
the generation association and explicitly excludes generation zero. It
does not alias an absent BFRT bank or manufacture a reset value.

## Behavior and validation

The reduction depends on ordered processing through the same physical ACK
and timestamp banks, saturating generations and no concurrent controller
reset during traffic. A response that observes the ACK-completion write
must reach the later timestamp bank after that ACK's write. Compiler
placement and model checks support this particular candidate; they are
not a general proof for arbitrary future placements or state changes.

Private model runs of unchanged c72 and the candidate each pass 13 cases
with 190 assertions. They cover generation zero, no ACK, ACK-first and
response-first at D = 5/10/15/20 ms, duplicates, stale traffic, timing off,
sealed epochs, reconnect guards and generation exhaustion. These are
actual simulator observations, not hardware timing or capacity results.

The first broader gate copy stopped all 17 drivers at the source-identity
preflight; it ran no packet tests. Its failure remains in
`evidence/ack_compact_gate_01/`. The fresh rerun uses an explicit candidate
observation-map derivation and a six-file validation-only adaptation for
the removed bank. Canonical checks are preserved. The completed rerun at
`evidence/ack_compact_gate_02/evidence/validation.json` reports all 17 drivers
exit 0, both focused runs exit 0 and unchanged copied source inputs. The
executed runner is retained at that gate's `evidence/runner.py`, SHA-256
`6cd46d2c14be699c8f17661902d8d223d62d7f5ec4a07f8797814f9fd9a1f203`.
Later source-identity hardening of the runner was tested separately; it was
not the version that executed this gate. The actual candidate is the exact
reviewed source above.

The independent initialization matrix passed all 32 actual CLI dry-runs
(both builds, four configurations, four D values) in a private network
namespace. All 16 paired comparisons retained identical ordered operations,
including complete packet-generator buffer bytes and optional enable plans.
The sole compiled/reset/readback inventory removal is
`p1.t_Ingress.ack_commit_gen_reg`, whose original reset value is `0xffffffff`.
All surviving reset values match. This verifies offline plan/schema parity;
it does not execute those operations on a switch. Evidence is retained at
`results/lin_runs/validation/ack_initialization_01/`.

## Other removal opportunities

The source audit found 13 unapplied table declarations and eight unused T
actions. All 13 tables are absent from the successful c72 BFRT and both final
compiled contexts (`evidence/dead_table_compiled_audit_01.json`). Removing them
would simplify source, but it would not establish an additional MAU or
stage saving. Exact names, shared-helper cautions and observation-map
consumers are in `lin/mau_register_audit.md`.

All 26 original source register banks have live consumers; no dead bank
can simply be deleted. E's native frontier, cached image bounds and stream
accounting have different update conditions. Merging them merely because
their values sometimes coincide would break replay or TCP mapping.

A separate full-tag two-piece timing candidate compiles at ten timing
ingress stages, exceeding the permitted eight. Its private timing/binding
diagnostic passes, but its resource gate fails. A generation/tag pairing
experiment also compiles at ten T ingress stages: one bank is saved, but
an added decode dependency prevents a stage saving. The paired struct-output
probe fails compilation. Pairing the full tag with the epoch has no demonstrated
four-action implementation and has unresolved generation-order dependencies.
None of these experiments establishes that the integrated two-piece candidate
fits. Their failed gates and source snapshots are retained.

The separate pre-T SBO candidate now compiles at p0 ingress/egress 10/11 and
p1 8/6 after a header-CRC residue repair and folding provenance selection into
the existing T verdict actions. The latter removes its exploratory ninth T
stage, returning T to c72's eight stages. E and x still exceed the limits.
Earlier 10/12 and 9/9 attempts remain retained. Compiler success therefore
remains a failed resource gate, with no integrated behavior or hardware
qualification implied. The final split x-only probe (x17) compiles at five
egress stages, also exceeding its four-stage cap. N07, tail06 and the bounded
quick-allocation probe each timed out without final allocation evidence; the
E packing probes fail PHV allocation despite recognized packing constraints.

These failed gates prevent acceptance of the full Lin candidate. The successful
ACK-bank experiment is separate from those prototypes. Historical diagnostic
unit failures remain retained; 119 current selected source/software checks
include two explicit expected failures of older designs and do not constitute
an integrated model pass. The complete final compiler inventory is
`evidence/compiler_inventory_final_01.json`.

This work did not modify the research checkout, runtime package or presentation.
No candidate has been deployed or qualified on hardware.
