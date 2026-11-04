# Independent review: T-only SBO provenance format folding

Read-only source review, 2 November 2026. No production source or tests were
changed for this review. Scope is the format-folding delta; it does not certify
the broader SBO candidate or target behavior.

## Sources and result

- Current `p4/response_only_sbo_compact_view.p4`, raw SHA-256:
  `acb7a821691fbcb53bad2845d8b375e91f0f0708cdb40aa450ef082b261a191f`.
- Immutable compiled13 source at
  `results/builds/lin_sbo_compact_13/source/response_only_sbo_compact_view.p4`,
  raw SHA-256:
  `1fdf69d7bb6d574f8758e0e622ab9da1d35ba7550b866d8cb9cb0e0f59fd3a5b`.

No source-level blocker found in this bounded delta. The deleted trailing
formatter is folded into three compact-specific verdict rows and two terminal
actions. State access, time computation and successful packet outputs retain
their prior source semantics. Compiler placement and model equivalence remain
separate required gates.

## Output equivalence

Source anchors below refer to the current P4 unless prefixed compiled13.

| Path | Before and after |
|---|---|
| Native fresh forward | `passthrough_tev_forward` at 1942 keeps the incoming full TEV and forward port. Compiled13 constructed a temporary compact provenance and its trailing formatter invalidated it. The new action leaves that initially invalid header untouched. |
| Native held release | `export_held` at 2018 preserves the complete TEV assignments: epoch from ladder budget, zero wgen/t0q, kind 0xe3, zero stage/reserved, then invalid ladder. Only creation of the compact alternative was removed. ACK and response wrappers/ports are unchanged. |
| Compact fresh forward | `passthrough_compact_forward` at 1945 emits `f7 || epoch32 || kind8`, invalidates TEV and uses the same forward port. This equals compiled13's former forward action followed by compact format selection. |
| Compact held release | `release_compact_response` at 2089 emits `f7 || ladder.budget32 || e3`, invalidates TEV/ladder and uses the same forward port. This equals the old response-release wrapper, export and compact formatter at its externally emitted boundary. |
| Holds | Admission at 1927/1934 and rewait actions are unchanged. Compact response child 128, native child 0, queue selection and ladder contents are preserved. Neither provenance header is emitted during a hold. |
| Drops | The original drop verdicts and drop control are unchanged. A fresh compact drop may now retain TEV validity internally where the deleted formatter previously invalidated it; drop control suppresses the packet. This is an internal validity difference, not an emitted-byte equivalence claim for dropped headers. No new clone operation is introduced. |

The parser at 1601 never extracts `cprov`, so it starts invalid on each ingress.
Compact fresh admission at 1631-1633 requires response kind 11, stage 0 and LIN3;
compact held admission at 1634-1638 requires child 128 and response-held role 15.
Consequently, the new compact actions do not replace native ACK/reset/request
outputs or blocker generation. Header definitions, parser and deparser are
byte-for-byte unchanged from compiled13.

## Row priority, defaults and state

`tin_verdict` at 2112 grows from 26 to 28 rows. Its two compact rows immediately
precede the corresponding original disabled-forward and completed-response
forward rows. `held_verdict` at 2157 grows from 18 to 19 rows; its compact release
row immediately precedes the original response release. Each original row has
only a wildcard final `ceth.isValid()` key appended and otherwise retains its
exact terms, arguments and relative order. Both defaults remain
`drop_old_epoch()`. Earlier duplicate/stale/old-epoch decisions retain priority.

The existing structural test at `lin/test_sbo_pre_t.py:645` checks restoration
of keys, rows, action sets and defaults and immediate adjacency of replacement
rows. Independent comparison against the frozen compiled13 source additionally
confirmed:

- Every byte outside `t_Ingress` is identical, including E/x, carrier layout,
  CRC handling and T parser/deparser.
- The complete T declaration/action prefix preceding `admit_request` is exact,
  including all seven register declarations, their RegisterActions, lifetime
  and generation handling, configuration and time sampling.
- Every register `.execute(...)` call and its order is unchanged.
- Every other remaining T table is exact. Only `provenance_format_t` is removed.
- The complete apply block at 2181 is exact after removing its final
  `provenance_format_t.apply()` call. No commit/ACK/replay/timing access moved.
- Only two existing action bodies change: `passthrough_tev_forward` and
  `export_held`; both remove temporary compact-header construction. The two
  formatter actions are replaced by the two compact terminal actions.

No live references to the removed formatter/table actions were found under
`scripts/` or `lin/` outside the source-test and explanatory-note material.

## Fresh verification and limits

`python -B -m unittest lin.test_sbo_pre_t -q` completed in 2.738 seconds:
31 tests, 29 successful and the same two documented expected failures. Those
expected failures preserve rejected full-copy/prepared-only diagnostic designs;
they are not successful behavior gates.

The existing `test_t_verdict_actions_preserve_provenance_bytes` at 688 also
passed separately with its source variable rebound in memory to compiled13
and to the current candidate. It passed again with current outputs compared
against frozen13 as its native reference. No test file was changed. These
fixtures execute every distinct native terminal action and compact fresh/held
grids covering enablement, completion, duplicates, old/stale epochs, holds,
ports and emitted provenance bytes.

The tests begin at verdict inputs and interpret source assignments/table rows.
They do not execute registers, actual match hardware, parser placement, timing
or the target pipeline. The exact unchanged state prefix/apply sequence supports
the narrow source-equivalence conclusion, not hardware qualification.

Compiled13's retained manifest records p4c 9.13.2 (SHA 1baf055), exit 0, stages
p0 ingress/egress 10/11 and p1 ingress/egress 9/6. It therefore did not meet the
resource caps. This review does not claim that removing the format table saves
a stage or that compact14 fits; the actual fresh compiler/model evidence must
decide that.
