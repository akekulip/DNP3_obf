# Existing-resource audit of the pinned c72 source

Read-only audit, 2 November 2026. Source: `p4/response_only.p4`, SHA-256
`97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`.
No P4, initialization, model expectation or research file was changed for this audit.

The findings below distinguish source deletion from compiled resource reduction.
This audit did not run the compiler or inspect physical placement; those checks
belong to the root validation lane. No stage saving is claimed here.

Follow-up: the ACK-association experiment below now has passing compiler,
17-driver model and initialization dry-run evidence for one removed bank.
See `docs/RESOURCE_REDUCTION.md` and `lin/ack_reduction_final_review.md`.
The original hypotheses and cautions below remain as the audit record.

## Source that is not executed

These thirteen table declarations have no `apply()` call in their enclosing
control. P4 tables cannot be made executable by installing control-plane rows.
The corresponding names were also searched in `scripts/` and `tests/`; no N/E
configuration consumer was found for these tables. The identically named
`x_Egress.in_rb0_t` is a separate, live table and must be retained.

| Control | Table | Source line |
|---|---|---:|
| n_Ingress | syn_shapes | 244 |
| n_Ingress | short_shapes | 248 |
| n_Ingress | available_t | 276 |
| n_Ingress | epoch_guard | 340 |
| n_Ingress | read_request_profile | 445 |
| n_Ingress | rd_second_crc_t | 455 |
| n_Ingress | rd_request_crc_t | 458 |
| n_Ingress | rd_tail_crc_t | 468 |
| r_Egress | in_rb0_t | 878 |
| r_Egress | in_rb1_t | 881 |
| r_Egress | in_rt_t | 884 |
| r_Egress | crc_read_tail_t | 1154 |
| r_Egress | crc_read_b_t | 1157 |

Delete each table with its exclusively referenced helper action/hash instance,
after checking shared helpers. For example, `eligible` is shared by live profile
tables and must remain; `poly` is shared by live CRC computations. Metadata used
by a dead helper is not automatically dead: N's `crc1`, for example, also receives
live shallow-admission results (`read_shallow_admit`, line 466).

Eight T actions have no reference beyond their own definitions inside T:

| Action | Source line |
|---|---:|
| peek_gen | 1628 |
| admit_gen | 1629 |
| reset_bump_gen | 1630 |
| bypass_request | 1776 |
| stop_blocking_off | 1833 |
| flush_ack_off | 1900 |
| flush_response_off | 1932 |
| unmatched | 1943 |

Three of these names remain in `scripts/model/action_observations.json`:
`bypass_request` (line 5), `stop_blocking_off` (line 21) and `unmatched` (line 69),
with source-body hashes at lines 198, 212 and 215. A pruned candidate needs its own
explicit observation-map derivation; do not rewrite retained c72 observations or
treat a missing source symbol as a passed observation check.

These removals reduce source complexity. The compiler is expected to discard
unapplied tables and unused actions already. Only a before/after compiler report
can establish whether any physical resource changes.

## Identical live actions that can be consolidated

These are exact body matches within the same control, after stripping comments
and whitespace. Consolidating them preserves packet operations if table keys,
entry order and predicates remain intact.

- N drop operations: `deny` (229), `busy_drop` (510), `busy_exhausted` (517),
  `retry_stale` (518), `refuse_n_ack_return` (527).
- N CRC-success assignment: `input_tail` (256), `response_crct` (273).
- N response next-sequence assignment: `next_response` (313),
  `next_read_response` (315).
- N lifecycle update: `claim_synack` (342), `claim_ack` (343), `publish_syn`
  (344), `publish_synack` (345).
- N quarantine update: `close_pending` (348), `quarantine_abort` (350).
- N response-owner update: `claim_response` (353), `publish_response` (355).
- N final owner update: `publish_read_rsp` (361), `publish_response_op` (363).
- N duplicate classification: `first_operate_dup` (392), `first_request_dup` (393).
- N empty actions: `count_refused` (396), `count_resent` (397),
  `count_replay_refused` (398), `busy_pass` (511).
- N busy-retry continuation: `busy_retry_next` (513), `busy_retry_rst_next` (515).
- T identical drop operations: `drop_duplicate_response` (1795), `drop_clone`
  (1797), `stop_blocking` (1830), `stop_blocking_stale` (1831),
  `stop_blocking_tmo` (1832), `flush_ack_stale` (1899), `flush_response_stale`
  (1931), `drop_request_duplicate` (1935), `drop_tin` (1937), `drop_old_epoch`
  (1938), `drop_exhausted` (1942), `drop_foreign` (1946).
- T release helpers: `release_ack` (1871), `release_response` (1924).

Action names are also an observation interface. For example,
`model_connection_fix.py:29-33` distinguishes retry names, and
`model_response_ready.py:453` and `:649-655` distinguish release events. Preserve
that evidence distinction in a candidate-specific observation mapping or infer
events from table/role/state, rather than silently renaming expected events.
This audit does not claim action deduplication removes a stage.

## Register liveness and the strongest consolidation candidate

There are 26 source-level Register declarations: 11 in N including the nested
expected-work record, eight in E, and seven in T. No clearly unused register bank
was found. Their live purposes are:

| Domain | Banks and defining lines | Why they remain live |
|---|---|---|
| N work/lifecycle | `work`:30, `counter`:223, `owner`:225, `epoch`:277, `retry_epoch`:284 | Full-generation work ownership, lifecycle CAS, stale epoch/retry rejection. |
| N stream/binding | `client`:297, `server`:304, `pair_real_links_native_start`:413, `pair_real_tcp_dst_real_tcp_ports`:421, `pair_native_end_server_start`:428, `application_state`:474 | Sequence progress, SELECT/OPERATE binding and READ identity; not measurement counters. |
| E lifecycle | `epoch`:893, `master_isn`:940, `mode`:977 | Epoch/provenance checks, protected reconnect identity and native/mapped mode transition. |
| E stream mapping | `front`:992, `acct`:1011, `img_end`:1037, `img_start`:1058, `img_wend`:1112 | Native frontier, outstanding output bytes, cached native interval and cached wire end. |
| T lifecycle | `cur_epoch_reg`:1555, `gen_alloc_reg`:1599 | Sealed epoch and nonwrapping generation qualification. |
| T readiness/release | `ack_done_reg`:1668, `ack_commit_at_reg`:1692, `ack_commit_gen_reg`:1703, `resp_done_reg`:1713, `child_seen0_reg`:1731 | Genuine ACK commitment, D anchor/association, response replay and readiness. |

**Best focused experiment:** investigate removing `ack_commit_gen_reg` by using
the ACK-completion generation already stored in `ack_done_reg`.

`ack_done_try` writes `cur_gen` only when `ack_go==1` (1672-1673). Its access is
restricted to the held ACK (1677-1681). `commit_generation_access` writes the
same `cur_gen` for that eligible held ACK when the previous `ack_diff` is nonzero
(1887-1894). After a genuine first ACK commit, the stored generations coincide;
OPEN/RESET advances `gen_alloc_reg` without clearing either association.

This is not yet a proven deletion. Required proof and tests:

1. Startup differs: `ack_done_reg` initializes to 0, while
   `ack_commit_gen_reg` initializes to 0xffffffff (1700-1703). Generation 0 must
   never become a false genuine-ACK association. An explicit zero-generation
   exclusion is one possible repair, but its table width and placement cost
   must be compiled.
2. Preserve timestamp/write/read ordering with interleaved ACKs, responses,
   recirculated copies, OPEN and RESET. State equality at a transaction boundary
   alone is insufficient proof for packets already in the pipeline.
3. Exercise no-ACK, ACK-first, response-first, duplicate ACK, stale held ACK,
   delayed ACK, epoch seal/reopen, generation exhaustion and wrap-sensitive time
   cases. Verify both register transitions and actual SDK release actions.
4. Update candidate initialization/readback and register assertions explicitly.
   `scripts/hardware/readback.py:9-11` and
   `scripts/model/model_response_ready.py:309` require the existing bank.
5. Compile before/after with SDE 9.13.2. If successful, this removes one logical
   32-bit register bank and an access table; actual MAU/stage saving still needs
   resource evidence.

Any register/action consolidation must retain the Tofino limits of at most four
RegisterActions per bank and one access to a bank per traversal. Fewer source
banks do not justify violating either constraint.

Do not merge E's `front` and `img_end` merely because their values can coincide:
`front_step` advances on every in-order native frontier (995-996), while
`end_commit` updates only on a granted image commit (1040-1055). Ungranted native
progress makes them different. Likewise, cached `img_wend` and `acct.lo` have
different update conditions and replay roles.

## Other bounded opportunities

- The installed hardware row builder explicitly selects E slot 0 only
  (`scripts/hardware/rows.py:67`); E's eight banks currently have 16 entries and
  `r_slot_t` is 4 bits (`response_only.p4:621`). Reducing this to one supported
  slot can reduce declared capacity, but the reusable control-plane API still
  supports 16 (`scripts/model/response_path_cp.py:24`, `:76-79`). It is an API
  change and may save no physical SRAM bank or stage because of allocation
  granularity. Do not present it as a free dead-register removal.
- The mode bank stores only 0, 1 and 2 (977-980), so a narrower representation can be
  considered. Metadata already uses 2 bits (667). A 2-bit source declaration may
  still allocate the same hardware width; compile evidence is required.
- N's five decoy action parameters are assigned but not consumed by the
  response-only N (`configure`,250). The existing readback code explicitly
  marks them compiler-not-stored (`scripts/hardware/readback.py:34-41`). Removing
  them cleans the API, not an existing physical register bank. Update both row
  builders and initialization dry-runs if doing so.

Recommended order: prune proven unexecuted source in an isolated derivative;
compile and run the existing gate; then test the ACK-association bank reduction
as a separate change. Keep duplicate-action consolidation separate from
state-layout changes so failures remain attributable.

## Audit method and limits

The source hash was read before inspection. Searches used `rg`; a scoped lexical
check stripped comments, enumerated each control's table/action declarations,
found absent apply/name references, and compared normalized action bodies.
Live register actions, application consumers, initialization and model-observation
references were inspected directly. This is a source/call-site audit, not an
exhaustive formal reachability proof or compiled-resource measurement.
