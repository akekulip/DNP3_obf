# Offline implementation record

This workspace implements the approved 2 November 2026 plan. It is isolated
from the research checkout, its concurrent c76 lane, the runtime package and
the edited presentation. No hardware traffic or switch configuration is
authorized for this work.

## Fixed contracts

- Measured reference: c72, source SHA-256
  `97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`.
  c76 remains pending and is not incorporated.
- Preserve the four configurations and legacy wire images: 91 -> 141 B,
  134 -> 158 B and SBO 49 -> 60 B.
- Padding planner: bounded static catalogue, existing group/variation types
  first, exact encoded targets, explicit unreachable/unsupported outcomes.
  Receiver acceptance is a separate check.
- Split fixture: one application fragment; native TCP children [292,85] B;
  prepared children [316,93] B; DNP3 frames [24,292,93] B. Preserve original
  application bytes and the value continuing between original frames.
- Timing threshold is one matching genuine ACK commitment plus D. Child 0
  need not wait for child 1. Child 1 does not restart D. Completion is separate
  from first-response release.
- Final E retains stream commitment/replay authority. A preparation flag alone
  is not permission to expand a TCP stream.
- Compiler: SDE 9.13.2. The latest user direction is functionality first and
  stage reductions afterward. c72 allocations p0 10/10 and p1 8/4 are resource
  comparisons, not hardware limits or current rejection thresholds. The actual
  target resource report provides 12 stages. Compiler failure and real resource
  overflow remain failed gates; report stage increases explicitly.
- CLRT evidence describes timing reshaping in one relay's workload groups.
  Historical hardware results and new model/software results remain separate.

## Evidence rules

Every reported result must identify its input, command and retained output.
Expected values, executable specifications, static source tests and model
observations are distinct forms of evidence. A software construction does not
qualify P4 support, and model timing does not qualify hardware timing.

No check is reported as passed before it has run. Failed and unrun cases stay
visible. Partial implementation is not a completed acceptance gate.

## Verified checkpoints and open gates

This is a partial implementation. The integrated candidate has not passed its
acceptance gates and is not ready for deployment.

| Checkpoint | Observed result | Scope and retained evidence |
|---|---|---|
| Fresh c72 baseline | All 17 drivers exit 0; gate complete | `evidence/baseline_gate.json`; isolated SDK model, not hardware |
| Bounded planner | 21 unit tests pass; 98 independently enumerated target/image cases have zero mismatches | `evidence/planner_review_02/`; bounded software catalogue only |
| Pinned 377â†’409 construction | Independent software decoding and unchanged OpenDNP3 master accept original values and five added binary points | `evidence/receiver_02/`; two kernel TCP legs, not P4 TCP translation |
| Shared-threshold T primitive | Compiler fits p0 10/10 and p1 8/4; second private model run passes its eight diagnostic cases | `results/builds/lin_t_checkpoint_03/`, `results/models/lin_T_private_02/`; N/E/x integration absent |
| First T diagnostic | Failed its admission-to-release upper-bound assertion | `evidence/t_private_01.console.log`; failure retained; model traversal time cannot be treated as hardware precision |
| Confirmation-dependent application series | Separate fragmenting outstation and unchanged master complete a captured three-fragment response with two matching application CONFIRMs | `evidence/fragment_series/`; software characterization only; no candidate support added |
| Archived gap and c72 CLRT/cost analysis | Reproduced derived statistics and retained original figures | `evidence/analysis/`; historical hardware and software capture origins distinguished in reports |
| SBO compatibility reconstruction before T | Compact18 compiles at p0 10/10, p1 8/4; actual artifact verification succeeds | `results/builds/lin_sbo_compact_18/`; model and initialization parity unqualified; earlier failed builds retained; this subtask does not establish READ padding |
| Full-tag T binding | Compiles at p0 10/10 and p1 10/4, within the actual 12-stage budget; second private binding diagnostic passes 11 cases | `results/builds/lin_split_t_bound_03/`, `results/models/lin_T_binding_diagnostic_02/`; private T only, no integrated qualification |
| Existing ACK-bank reduction | Compiles within existing stages; T allocations decrease from seven to six; both focused checks pass 13 cases/190 assertions and all 17 regression drivers exit 0 | `evidence/ack_compact_resources_02.json`, `evidence/ack_compact_gate_02/`; gate01 preflight failure retained separately; no stage saving |
| Full software object catalogue | Unchanged receiver accepts nine qualifier-01 types in both tested flag policies; original values and bytes preserved | `evidence/catalog_receiver_01/`, `lin/catalog_receiver_notes.md`; added indices remain visible; software only |
| ACK-bank initialization parity | All 32 actual CLI dry-runs pass; 16 paired full-plan comparisons match; sole removed bank and surviving reset values verified | `results/lin_runs/validation/ack_initialization_01/`; private namespace, no operations applied |
| Historical two-child N/E/x probes | x17 compiles at five egress stages; its earlier four-stage comparison criterion is retired. E11 fails PHV allocation; N07/tail06/quick probe each time out at 600 s | `results/builds/lin_split_*`; no end-to-end P4 support claim; transaction/replay/retirement gates remain open |
| Functional E compilation | E01â€“E17 retain their allocation, operand, frontend and parser failures. E18 fails assembly of masked SALU comparisons; E19's memory slice is rejected by the target. E20 fails `split_context_t` input-crossbar placement. E21 and E22 reach assembly but fail with duplicate instruction slot 6 in `split_context_first_0` | `results/builds/lin_e_functional_18/` through `lin_e_functional_23/`; E21 and E22 compiler processes return 0, but required artifacts are missing and the evidence verifier correctly rejects them. E22's 104 local source/software checks do not establish compiler success. E23 clears that instruction conflict but fails actual assembly because it requires 20 stages against the target's physical 12. E22 also allocated 20 stages. E23's 112 source/software checks pass; no complete E compilation or execution has succeeded |
| Complete first-piece N parsing | N01â€“N05 expose deparser, checksum, compiler-internal and action-condition failures. N06â€“N08 time out. N09 fails negative-extract resolution; N10 aborts on historic parser data. N11 repairs context copying, N12 repairs retirement capture and N13 removes an extra checksum-condition table. N11â€“N13 each time out after 600 s without a successful allocation | `results/builds/lin_n_functional_01/` through `lin_n_functional_13/`, `evidence/n_functional_source_14/`; 33 source/software checks pass for N13. A separate quick-PHV diagnostic also times out at 180 s. Neither timeout proves resource overflow or a fit |
| Pre-T padding diagnostic | Original probes compile under both flag policies. Model attempts01/02 stop at guards; attempt03 reaches the actual SDK packet path and fails with no expected output. Compiled parser/model logs expose narrow-field restoration and checksum-boundary faults | `results/builds/lin_read_padding_diag_00/`, `lin_read_padding_diag_01/`, `results/models/lin_read_padding_diag_00_03/`; no positive packet case passed |
| Functional padding parser repair | Effective no-overlay, explicit rejection, MAU protocol restoration and early exact-length guards compile at p0 10/10, p1 8/6. Both synthetic-point settings pass all 108 SDK cases each: byte-exact valid packets and malformed rejection, including the previously failed truncated tail. Neither model log contains checksum-engine errors | `results/builds/lin_x_functional_08/`, `lin_read_padding_functional_15/`, `lin_read_padding_functional_16/`, `results/models/lin_read_padding_functional_15_01/`, `lin_read_padding_functional_16_01/`; 216 actual private-model cases pass for x construction only; integrated N/T/E execution remains open; all earlier failures remain retained |
| Public-path and kernel TCP test harnesses | Public driver/support pass 16 local tests; kernel fault harness plus public-driver tests pass 34. The harness requires actual delayed/lost ACK, retransmission and window effects rather than configured effects alone. Neither has yet run on an integrated candidate. The native Linux 40-byte SYN-ACK differs from the currently admitted SEL-751 44-byte profile | `evidence/functional_read_driver_source_01/`, `evidence/kernel_read_source_02/`, `lin/kernel_read_model_notes.md`; no genuine end-to-end progress or zero-window qualification claim |
| Isolated native Linux handshake characterization | Genuine SYN/data/FIN exchange passes across two private namespaces, with matching captured bytes. Client MSS1460/WS7 matches the existing profile; server MSS1460/WS0 uses the proposed 40-byte Linux SYN-ACK. The current candidate declares 44 bytes and is incompatible | `evidence/linux_handshake_probe_01/`; real kernel software traffic only, no P4/SDK execution or candidate TCP-progress qualification |
| Honest two-child packaging | Fourteen local tests pass for explicit 377â†’409 geometry, component/source hashes, closure verification, observation-map tamper rejection and rejection of fabricated compile evidence. No integrated package has yet been generated | `evidence/functional_package_source_03/`, `lin/package_functional.py`; artifact pins remain empty until an actual successful compilation |
| Genuine software endpoint fixture | The failed source-10 SDK case and relative-path preflight failure remain retained. A fresh endpoint build changes only the two link-address configuration literals to 0 and passes the unchanged receiver checks. Its genuine captured response now supplies four extra SDK cases under each synthetic-point flag policy: 112 pass for each policy, with no model checksum errors | `results/builds/lin_receiver_source0_01/`, `evidence/receiver_source0_01/`, `results/models/lin_read_padding_functional_15_04/`, `lin_read_padding_functional_16_02/`; 224 current SDK component cases pass. Original measurements are preserved and five synthetic binary points remain visible |
| Receiver acceptance of actual SDK output | Both flag policies pass the captured-input receiver gate using the exact bytes emitted by the SDK padding probe. Fresh capture-input and receiver-gate tests pass 44 checks | `evidence/captured_receiver_source0_point0_01/`, `captured_receiver_source0_point1_01/`, `captured_receiver_source0_source_01/`; this establishes padding-component receiver acceptance, not integrated N/T/E execution or end-to-end TCP translation |
| Legacy-gate compatibility helpers | Independent review found and repaired a scalar readback type loophole. Exact integer readbacks, startup ordering, source/artifact closure and independent summary/launcher binding pass the current combined 58-test suite on Windows and Linux Python 3.8 | `evidence/functional_constructor_source_02/`, `functional_constructor_linux_source_02/`, `lin/functional_legacy_gate_review.md`; these helper tests do not establish an integrated functional 17-driver SDK model result |
| Native-first N carrier | N14 carries the first piece without compact network-header copies, retains the qualified compact tail and preserves all four N visits. N15 adds three data-only exclusivity annotations, excluding unconditional checksum destinations. N16 adds retained-mode normalization proofs in the existing 28-byte envelope. All three compile attempts time out at 600 s during PHV allocation | `results/builds/lin_n_functional_14/` through `lin_n_functional_16/`; neither fit nor overflow is proved. The 16 local carrier checks include 768 byte-preservation paths; N16's combined local suite passes 23 checks. N17 and its separately compiled shared-CRC parser probe are reported below |
| Shared CRC parser representation | Tiny probe02 compiles in 7.292 s with verified artifacts. SDK attempt01 passes 325 cases then fails short-input attribution. After a bounded checker repair, attempt02 passes 380 cases then forwards a 291-byte truncation that was required to drop; six cases remain unrun. Full N17 passes 31 source/byte checks but its actual compilation times out at 600.041 s. N18 consolidates identical CRC actions; its normal compile times out at 600.036 s, and a separately labelled quick-PHV diagnostic times out at 240.005 s | `results/builds/lin_split_crc_shared_probe_02/`, `results/models/lin_crc_shared_probe_02_01/`, `lin_crc_shared_probe_02_02/`, `results/builds/lin_n_functional_17/`; failures and raw bytes remain retained. No full 387-case success, full N fit, or absolute checksum qualification is claimed. The model log shows the missing native byte was read from its four-byte FCS suffix. A direct ingress `pkt.length()` legality probe fails target compilation with unresolved extraction source; an egress intrinsic measurement is pending. CRC action consolidation did not resolve allocation |
| Native-first padding component | x compiles at p0 10/10, p1 8/6. Its two actual SDK probes pass 398 cases each, including genuine software-endpoint input, transport-sequence wrap, varied native headers and malformed-input rejection | `results/builds/lin_x_functional_10/`, `lin_read_padding_functional_19/`, `lin_read_padding_functional_20/`, `results/models/lin_read_padding_functional_19_01/`, `lin_read_padding_functional_20_01/`; 796 component cases pass, not an integrated N/T/E or timing result |
| Receiver acceptance of native-first SDK output | Both padding-byte settings pass independent complete-fragment checks and the configured OpenDNP3 receiver using actual captured SDK bytes. Original values/bytes remain unchanged; the five synthetic points remain visible | `evidence/native_first_captured_receiver_point0_01/`, `native_first_captured_receiver_point1_01/`, `native_first_captured_receiver_matrix_01/`; four actual preflight/receiver commands exit 0. Fresh combined checker/receiver tests pass 41 checks. The gate preserves the earlier compact-carrier bindings |
| ACK safety software audit | Immutable source/fixture pins and full-width mapping, replay, descriptor and ACK-boundary checks pass on Windows and Linux Python 3.8 | `evidence/ack_safety_source_02/`, `ack_safety_linux_source_01/`; these are source/software checks, not compiled register execution or genuine TCP progress |
| Linux40 source qualification | The kernel harness recognizes only the complete reviewed N/E parser-state extension; partial or mutated extensions fail closed. Current kernel/functional source suites pass 37 checks on Windows and Linux | `evidence/kernel_linux_source_01/`, `kernel_linux_source_02/`; the proposed extension is not yet compiled into the integrated candidate |
| Genuine Linux window characterization | All four native/prepared, constrained/zero cases complete their byte exchanges, but none observes the requested window effect; each exits 2. Clamp readback is 1,152 B while data ACKs continue advertising 64,000 B. The actual 5.15 kernel lacks `tcp_shrink_window` | `evidence/linux_window_matrix_01/`, the four `linux_window_*_01/` captures, and `linux_window_feature_01/`; requested configuration is not observed qualification. Constrained/zero-window progress through P4 remains unmet |

| Small initial Linux receive buffer | Both native and prepared constrained-window runs exit 0, preserving the exact two pieces, matching 40-byte handshake profiles and cross-veth bytes. Actual first-child ACKs advertise 768 B; tail ACKs advertise 1,024 B. Both report the required constrained-window effect with no blockers | `evidence/linux_window_small_initial_matrix_01/`, `linux_window_native_small_initial_01/`, `linux_window_prepared_small_initial_01/`; real isolated Linux endpoints only, no P4 or SDK execution. Zero-window/reopen remains unqualified |

| Additional public scenario verifier | Revised scenario driver passes 36 combined local tests and independent review rejects 439 held-capsule byte mutations plus the former unrelated-ACK reproduction. It binds genuine ACK, epoch, N tag, distinct T generation, child interval and actual release; terminal extra output is rejected | `evidence/split_scenarios_source_02/`, `evidence/functional_timing_proof_source_01/`; source/software verification only. The shared strict proof has now been promoted into the focused driver: 61 combined focused/scenario/kernel checks and 34 fixture CLI preflights pass, with independent review rejecting the 439 byte mutations and unrelated ACK reproduction. Kernel edits are verified as the helper hash pin only. Integrated SDK, application-sequence wrap and retained-child reset coverage remain open |

Compiler attempts use immutable source snapshots and logs. Failed prototypes,
static source checks, software specifications and actual model observations
remain distinct. A later repair does not turn its earlier failed run into a pass.

## Current implementation priority

The user explicitly directs: get the implementation working first, then focus
on stage cuts. Stop baseline-matching allocation probes. First qualify complete
padding before existing timing, including the approved two-piece READ, genuine
TCP progress and preserved legacy behavior. Record resource costs while using
the real target budget. Earlier failed baseline comparisons remain historical
results; they are not evidence of hardware capacity failure.

The user's correction restores the full padding-before-timing objective.
SELECT-before-OPERATE is a transaction sequence, not a synonym for sizing.
Qualify the READ padding construction first: object inventory, exact encoded
increase, existing-type preference, approved-type fallback, then complete
framing and CRC reconstruction before timing admission. The bounded planner
already implements software policy selection; P4 admits only qualified fixed
profiles, not the planner's entire catalogue.

The two-piece READ remains in scope. Its compiler/model failures remain open;
software receiver acceptance cannot fill those gaps. Pause the SBO-specific
adapter/runner and preserve its unfinished state. Keep the existing timing
policy while testing padding-only behavior, then verify the combined path.
See `lin/SIZING_BEFORE_TIMING.md` for the corrected order and evidence boundary.

The READ-only `lin_read_padding_focus_01` build compiles successfully at p0
10/10 and p1 8/5; all 26 stateful allocations match x17. Its actual SDK resource
report states 12 stages. Five x stages are within that reported stage budget;
the additional stage is a measured cost. This compiler result does not yet
establish P4 packet correctness or integrated progress.

## Resource reduction investigation

The user additionally requested removal of unnecessary existing MAU work,
registers and stages. The first read-only audit found unused source declarations
that are already absent from compiled BFRT and both final contexts; deleting them alone does not
establish a physical resource reduction. The ACK completion and ACK commit
generation consolidation now has real compiler, focused-model, full regression
and initialization dry-run evidence.
It removes one physical stateful allocation while keeping stages unchanged.
The evidence covers startup state, generation zero, stale packets, pipeline
ordering and genuine ACK commit timing for this isolated legacy candidate.
It does not qualify the unintegrated two-piece candidate or hardware behavior.
`docs/RESOURCE_REDUCTION.md` separates observed savings from unqualified changes.

## Attribution

Any commits use Philip's configured research Git identity alone. No co-author
or contributor trailers are added. Source provenance and third-party license
notices remain intact.
