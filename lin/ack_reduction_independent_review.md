# Independent review of the ACK-bank reduction

Read-only review, 2 November 2026. This note is the only persistent file written
by this review. No P4, runner, test, initialization or observation file was edited.

## Finding and disposition

The available evidence supports a real compiled resource reduction for the
specific reviewed candidate. It does not support a stage reduction or a passed
full regression gate. No evidence fabrication was found in the supplied records.

Canonical c72 SHA-256:
`97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`.

Reviewed candidate SHA-256:
`8118721fb5c23ebfc73a7bb5430e62805f2854e47b7b814236a3eca151c732d8`.

The candidate P4, its copied compiler source and the compiler manifest agree on
that candidate identity. The canonical source retains its original identity.

## Resource evidence checked

I read the actual context allocations and resource logs, rather than relying
only on the summary JSON. Both raw p1 resource log hashes match
`evidence/ack_compact_resources_02.json`. The candidate context hash matches its
compile manifest. That manifest records compiler 9.13.2 and exit code 0.

| Resource | c72 | ACK candidate |
|---|---:|---:|
| Physical T stateful allocations | 7 | 6 |
| p1 SRAM resource units | 36 | 33 |
| p1 Map RAM resource units | 14 | 12 |
| p1 Meter ALU resource units | 7 | 6 |
| p1 TCAM resource units | 36 | 34 |
| p1 ternary input crossbar units | 151 | 155 |

Resource totals are compiler units aggregated across p1 ingress and egress,
not bytes or measured throughput. The crossbar increase is a real trade-off;
the result should not be described as reducing every resource.

Physical occupancy remains N/E = 10/10 and T/x = 8/4. There is no stage saving.
`ack_commit_gen_reg` is absent from the candidate context; each surviving T
register has one physical allocation. In both builds, `ack_done_reg` occupies
stage 4, `ack_commit_at_reg` stage 5 and `resp_done_reg` stage 6. The removed
c72 generation-association bank occupied stage 5.

Sources inspected:

- `results/builds/c72/compile_local/out/p1/context.json`
- `results/builds/c72/compile_local/out/p1/logs/mau.resources.log`
- `results/builds/lin_ack_compact_01/out/p1/context.json`
- `results/builds/lin_ack_compact_01/out/p1/logs/mau.resources.log`
- `results/builds/lin_ack_compact_01/manifest.json`
- `results/builds/lin_ack_compact_01/compile.log`

## Source and ordering review

The P4 diff is confined to T. It removes the extra association bank, its two
RegisterActions, access table, metadata difference and invocation. The response
decision instead uses `ack_done_reg`'s observed generation and explicitly rejects
generation zero (`response_only_ack_compact.p4:1888`). The genuine-ACK eligibility,
completion operation and timestamp table retain their existing bodies and
predicates (`:1667`, `:1848`, `:1864`).

The zero exclusion is necessary: completion initializes to zero, while c72's
separate association initialized to 0xffffffff. It preserves the no-genuine-ACK
case rather than treating initial state as a release permission.

The equivalence relies on fixed packet order through the shared completion and
timestamp access sites (`:2011`). An ACK preceding a response at the completion
bank also precedes that response at the timestamp bank. A response preceding
the ACK sees no association and retries. The reviewed source and physical
allocations are consistent with that argument, without a replicated state bank.

The abstract regression explores ordered overlapping schedules through length
five and includes wrap-sensitive timestamps. It abstracts epoch/readiness
eligibility and assumes fixed bank ordering; it is not an independent hardware
pipeline model. Its source-level timing layout is abstract rather than an exact
reproduction of every physical stage. The focused compiled driver also waits
between several stimuli. Neither is a load/capacity or real TCP-progress test.

## Adapter review

The six-file validation patch explicitly removes the obsolete bank from
inventory/readback and reads the actual surviving `ack_done_reg` for the commit
association. Its existing independent completion-transition assertion remains.
It does not provide a BFRT alias or invent a value for the removed bank.

The new observation derivation (`lin/run_ack_compact_validation.py:34`) first
checks the reference map binding and all 61 declared action-body hashes. All
32 mapped action names are included in that hashed set. Semantically, the only
JSON field changed is `source_sha256`; the other event mappings remain intact.
The candidate-only source diff and derivation hashes are recorded. The four
negative/positive derivation tests pass when run as a script.

**Concrete hardening opportunity:** action-body equality is not transitive
semantic equality. Helpers such as `release_ack` and `export_held` are not in
the hashed set, while the mapped `release_ack_commit` action calls `release_ack`.
In an ephemeral fixture, I changed the helper's output port from
`t_FORWARD_PORT` to 17; derivation still succeeded because the mapped wrapper's
body was unchanged. No canonical or candidate file was modified in this check.

The currently reviewed candidate leaves those helpers unchanged, so this does
not invalidate its evidence. For reuse, pin the approved candidate/diff hash or
verify that every retained dependency is unchanged except the expressly
reviewed reduction. The derivation alone must not be described as proof of
unchanged action semantics for arbitrary source changes.

There is also a minor test invocation issue:
`python -B -m unittest lin.test_ack_validation_runner` fails because its import
uses `from run_ack_compact_validation ...` (`test_ack_validation_runner.py:9`).
`python -B lin/test_ack_validation_runner.py -v` passes all four tests. This is
an invocation limitation, not a passing result for the failed invocation.

## Model evidence and limits

Both focused reports in `evidence/ack_compact_gate_01/results/models/` contain
13 cases and 190 true assertions. Their source bindings distinguish c72 from
the candidate and their BFRT checks distinguish the present versus removed
association bank. Cases cover no ACK, generation zero, ACK-first and
response-first at all four D values, duplicates/stale held ACKs, timing off,
OPEN/RESET/seal handling and generation saturation.

These are private T events with opaque payloads and directly initialized state,
as the driver states (`scripts/model/driver_ack_compact.py:127`, `:166`). They
are not complete N/x/E, receiver-valid DNP3, genuine TCP or two-piece READ
qualification. The 190 assertions are not 190 independent workloads.

The full 17-driver run in `ack_compact_gate_01` remains a failure:

- `validation.json` records `complete: true`, `passed: false`.
- All 17 gate commands exit 1.
- All 17 console hashes are identical and their traceback rejects the
  observation source SHA in preflight, before model launch.
- Thus no packet cases from that full gate ran. The earlier focused model
  runs did execute and pass; those are separate evidence.

The current runner propagates nonzero exits into its final failed status
(`lin/run_ack_compact_validation.py:164`) and preserves failure logs. I found
no path in the reviewed code that relabels this preflight refusal as a pass.

The newer gate-02 workspace was not present in the local evidence available
to this review. Its result must be inspected separately before claiming a
passed full gate. Do not replace or omit the gate-01 failure record.

## Fresh checks performed by this review

- Canonical and candidate identities checked, including the compiled source.
- Resource-summary hashes compared with both actual raw p1 resource logs;
  physical state allocations inspected in both contexts.
- `lin.test_ack_compact`: all 20 source/ordering/adaptation tests passed in the
  combined unittest invocation; the separate derivation module failed import
  in that invocation as recorded above.
- Direct derivation-test script: 4/4 passed.
- Ephemeral helper-mutation check reproduced the derivation limitation.

No compiler, model or hardware run was launched by this review. The compiled
and model findings above refer to retained, inspected evidence, not fresh
execution by this reviewer. Full-gate qualification remains pending the new
run; hardware timing, capacity and qualification remain outside this result.

## Resolution after runner hardening

I re-read the updated runner and tests and ran the package-style test command
again. The two adapter findings above are resolved for this specific candidate:

- `derive_observations` now requires the complete reference SHA to equal the
  pinned c72 identity and the complete candidate SHA to equal the independently
  reviewed `8118721f...` identity. The latter check follows the mapped-action
  checks and precedes writing the derived observation map. An unreviewed helper,
  table or other source mutation can no longer pass this derivation merely by
  leaving mapped wrapper bodies unchanged.
- A new regression mutates the unmapped `release_ack` helper and verifies the
  approved-source guard rejects it.
- The test import now supports both package and direct-script invocation.
  Fresh command `python -B -m unittest lin.test_ack_validation_runner -v`
  passed all five tests in this review.

This hardening changes validation code, not the compiled P4 candidate. It does
not retroactively claim the earlier gate runs executed the hardened runner.
Retain each executed runner snapshot with its run identity; assess gate-02's
actual results separately. The resource and focused-model findings above still
refer to the same candidate identity, and this resolution does not change the
recorded gate-01 preflight failure or establish a hardware result.
