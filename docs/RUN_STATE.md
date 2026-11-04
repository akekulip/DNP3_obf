# RUN_STATE — 12-hour offline run (started 2026-11-03 19:21 EST) — COMPLETE 2026-11-04 02:15 EST

Plan: /home/philip/.claude/plans/pasted-content-id-574d-understand-the-parallel-lamport.md
Resume: read this file, check jobs below (PID alive? output complete?), re-run the last unrecorded exit check,
continue with "Next action". Never restart a running gate; a dead gate = new attempt id from the same snapshot.

## Baseline
- lean_b11.p4 = p4/response_only_lean.p4 = c87e5bc3754f0aff; c72 p4/response_only.p4 = 97812585d64146dd
- b11 gate_b11_01: 17/17 rc 0, passed:false (lane edited during run) -> clean regate in Phase 0

## Phase status
| Phase | Status | Exit check verdict |
|---|---|---|
| 0 housekeeping + clean b11 regate | DONE | PASS: gate_b11_02 complete+passed, 17/17 rc 0, source and copied files unchanged; evidence/frames_c72_vs_b11_02.json 4,129 cases byte-identical; fast set 92 passed |
| 1 planner procedure | DONE | PASS: 75 fast tests; planner_review_03 618 checks 0 failures (planner 0745170c); boundary_01 decode PASS (293 [202,91], 294 [160,134]) |
| 2 feasibility probe | DONE | PASS: probe_boundary_x_01 exit 0; p1 egress FDE 118/192; all zero fields in one 8-bit zero container (PHV 80); x stages 3 (=b11); 0 overlays |
| 3 b12 boundary images | DONE | PASS (final code): gate_b12_05 (snapshot src_b12_05, workspace in scratchpad outside the synced home; record results/lin_runs/validation/gate_b12_05_record) complete+passed 17/17, 0 overlays; evidence/frames_c72_vs_b12_05.json: 16 paired drivers, 3,406 cases (2,354 identical, 1,052 explained), 0 unexplained, 0 one-sided; rearm 1,558 cases all ok; init_parity_b12_05 PASS 32/16; fast set 113. Earlier attempts: b12_01/02 driver dump limit (fixed), b12_03 PASS before the 2nd review, b12_04 rearm model stall |
| 4 multi-packet delay analysis | DONE | PASS: lin/analyze_archived_gap.py self-test 5 OK; rerun -> evidence/analysis/archived_gap_02.json (200 pairs, p50 41.15 ms, ACK-before-2nd 200/200, equal to archived_gap.json); docs/MULTI_SEGMENT_DELAY.md cites it |
| 5 hardware-ready package | DONE | PASS (rebuilt from gate_b12_05): the prep copy ../DNP3-lin-hwprep (since moved into this repo) campaign lin_b12_qual_20261104_01; profile verify match; model_summary model_gate_passed; configs bind images 293/294, padding 162/62 and padding objects G1V2 1024-1185 / G30V4 1024-1085; freeze 582 files; check OK 0 changed 0 missing (01, 06, 09, 10); dry-run 01/06/09 rc 0, no BLOCKED; ownership.json 68035227 unchanged; prep fast set 112 passed 1 skipped |
| 6 close-out | DONE | PASS: two cold reviews, all High/Medium findings fixed (Lows fixed or documented); final gate gate_b12_05 17/17; frames + parity; package rebuilt and dry-run clean; fast set 113 (lane) / 112+1 skip (prep); docs voice PASS and Layer A 0 marks; RUN_REPORT_20261103.md; memory updated |

## Background jobs
- b12 FULL gate attempt 3: task (see console) workspace results/lin_runs/validation/gate_b12_03, snapshot src_b12_04
  (518 files), console gate_b12_03.console.log, started ~21:27 EST.
- gate_b12_02: FAIL 15/17 -- dup fixed; control_timing+response_ready failed 'single_child_response_roleNone_child1_
  compiled_ingress_branch' ("actual child model ingress differs from the complete injected frame/port"): 375-octet
  child stimulus vs 256-octet log record, full-frame equality at model_response_ready.py:88/491. Same root cause.
  Fix covers every whole-frame site (88, 184, 491, 764) via dump_is/dump_starts; short-pattern sites unchanged (their
  patterns sit in headers). Replayed: old False, new True, corrupted False. Test file 4 tests; fast set 104 passed.
  3-strike note: attempts 1-2 hit two sites of ONE cause; attempt 3 is the systematic fix. Another dump-limit failure
  => stop and re-plan.
- Done: b11_02 PASS; frames PASS; gate_b12_sub_01 PASS; gate_b12_01 FAIL (control_timing, dup, response_ready).

## Attempt ids used
- gate_b11_02 (snapshot src_b11_02)
- gate_b12_derive_01 (lane, --derive-only), gate_b12_sub_01 (snapshot src_b12_01, drivers smoke policy two_read_robust packets)
- gate_b12_01 (snapshot src_b12_02, full 17): FAIL 14/17
- init_parity_b12_01 (build gate_b12_sub_01/results/builds/b12): PASS
- gate_b12_02 (snapshot src_b12_03, full 17): FAIL 15/17
- gate_b12_03 (snapshot src_b12_04, full 17): PASS 17/17
- init_parity_b12_final (build gate_b12_03/results/builds/b12): PASS

## Done in Phase 0
- 0.1 three tests name their build (LIN_PROFILE_SOURCE via monkeypatch); temp file cleaned: fast set 71 passed.
- 0.2 stale doc lines corrected (EFF lean_01 hash, b2, b5; FIX b5 14 drivers, compact19 3,384+745, b5a flag).
- 0.3 snapshot + regate started (job above).

## Done in Phase 1
- padding_planner.py: placement='prefix' (switch construction), _prefix_geometry (even-prefix, framing-gap reasons),
  target_policy (step 2: smallest switch-buildable image > 292), _legacy bypass removed. G1V2-restricted prefix mode
  reproduces all 8 c72 images byte-for-byte and x's CRC deltas 29526/18553.
- Procedure picks: mixed G1V2 q01 1024-1185 (162 pts, LEN 0xAF, delta 11485); integrity G30V4 q01 1024-1085
  (62 pts, LEN 0x89, delta 54922); no new types; all prefix blocks zero; slot 00000000.
- Evidence: evidence/planner_review_03/enumeration.json, evidence/boundary_01/ (lin/boundary_evidence.py).

## Done in Phase 2
- lin/derive_boundary.py: x derived from evidence/boundary_01 manifests (fail-closed on unsupported layouts).
- FINDING: b6's N change (m.tcp_sum constant moved into parser state finish_shallow) makes bf-p4c warn 'Tofino does
  not support clear-on-write ... m.tcp_sum assigned in finish, previously in read_response_fb' (10 warnings; 0 in
  b5a). Model gates passed, but hardware semantics are at risk and the change bought no stage -> REVERT in b12
  (restore crc_head_first_shallow in crc_t).

## Phase 3 progress (19:50 EST)
- lean_b11r.p4 = b11 with m.tcp_sum back in crc_t (crc_head_first_shallow); lean_b12.p4 = derive_boundary(b11r).
- derive_boundary.derive_e: E parser LEN, leff_t, read_profile, set_ina, fwd_prep_read, out_zero_img_293/294 (+ list,
  classify_fwd), classify_rev covers (negative_range_cover reproduces c72's 141/158 rows exactly).
- b12 compile (results/builds/lean_b12): exit 0; N/E/T/x stages 10/9/7/3 = b11; 0 overlays; clear-on-write warnings
  1 (T md.epoch_delta, same as b5a) vs 3 in b11.
- Expectations: lin/boundary_expectations.py -> tests/fixtures/vectors/constants_two_read_relay_boundary.json +
  p4/profile_boundary.json; rp.construct == planner on all 4 captured natives; rp.check_read_image type-generic
  (padding_point: group/variation/point octets from constants; c72 defaults unchanged, golden test passes).
- run_candidate_gate.py --profile (packages a named template; its sha is in validation.json and the integrity check).
- lin/lean/observation_review_boundary.json; tests/p4/test_boundary_derivation.py 13 passed; fast set 92 passed.
- gate_b12_derive_01 (--derive-only, from the lane): complete+passed.

- Snapshot src_b12_01 (inventory src_b12_01.sha256, 516 files; lean_b12 d9de3e95, profile_boundary 60214f43).
- lin/compare_boundary_frames.py (+ lin/test_compare_boundary_frames.py, 2 passed): every c72->b12 frame
  difference must be the oracle image of the case's sent native + seq/ack shifts a*152+b*136; c72 self-compare
  4,129 cases identical.

## Phase 5 prep done early
- campaign_base.installer_sources and campaign.EXTRA_FILES now carry profile_rows.py + device_profile.json (cp.py
  loads them; the switch copy lacked them).
- Dry-run safety read: guarded_block --dry-run runs freeze_gate check + `<tool>.py plan` only; plan uses DryRunner
  (executes nothing); campaign.py/campaign_base.py never import evaluation_campaign; matrix.py takes testbed_guard
  only with apply. So ownership.json is not written; the exit check still compares its sha before/after.

- Hardware path read c72's images from constants (survey + own check): matrix.py:267-268 config generation,
  campaign.py:161 profile validator, standards.SEL751_IMAGES[True] in campaign_base strict/length checks,
  relay_loss.py:40 (loss rule ip_len). Now: matrix reads read_images/read_padding from the build's inputs.json;
  campaign.py requires config == profile (images, padding); standards.sel751_images(build, padded) (undeclared ->
  c72 record; real configs always declare); relay_loss.parse_drop(read_image) + vision_run --read-image +
  campaign_base.pad_expect_arg passes it on single-class schedules. tests/hardware/test_build_declared_images.py
  6 passed. tests/hardware+checks: failure set == b11 snapshot's (83 pre-existing: lane lacks results/ data; 4 fail
  only in the snapshot, "current supported profile is missing"); no new failures.
- Phase 5 order (survey): copy b12 -> p4/response_only.p4 and profile_boundary -> profile_template in the prep copy;
  profile.py compile+verify; model gate evidence must live in the prep copy's results/models/<build>/ (bind the same
  compile manifest) + model_summary.py --write; matrix.py prepare BEFORE freeze_gate write (freeze.json lives in
  the matrix output and lists its configs); native observation relay_wire.json (+pcaps) inside the copy, from the
  main repo's results/hardware/native/c72_native_20261027_0{1,2}/ (read-only copy).

## Cold review (code-reviewer, 20:05) and fixes
- H1 FIXED: active_harness/dnp3_codec.validate_response accepted only c72's G1V2 26/4 padding (the live master and
  relay_check would reject 293/294). Now semantic: padding = points at index >= 1024 (PADDING_FIRST_INDEX), one
  contiguous object from 1024, all bytes zero, mixed/integrity READ only; count follows from the image length, which
  the campaign checks against the build (sel751_images). Checked: native/c72/b12 both classes accepted; non-zero
  padding and start 1025 rejected. Disclosed limit: an alternative same-length padding (G1V2 x124) also passes the
  codec; only the model gate pins exact bytes.
- M1 FIXED: compare_boundary_frames now verifies candidate IPv4/TCP checksums, allows a seq shift only toward the
  master (port 9), ack shift never; pairs image-named cases (READ_141 -> READ_293). Tests extended (2 passed).
  b12 subset vs c72: 900 cases, 604 identical, 296 explained, 0 unexplained.
- M2 FIXED: model_summary._response_ready_problems takes read_images from the build's inputs.json (c72 images on
  b11 results: 0 problems; b12 images on b11 results: 16 -> it discriminates). corrected_v3.py (c72-era analysis)
  left as is.
- M3 (scope): hardware/checks edits are deliberate Phase 5 work; noted in FIX_LOG. Checker closure hash changes in
  the lane only.
- Low, open: derive-only report has no derive_only flag; test_e_and_x_constants is generated-vs-manifest (the
  independent evidence is the dnp3_std decode + planner_review_03); padding octet 0x00 (c72) vs c76's ONLINE 0x01 is
  Philip's call (G30V4 has no flags field); image_ip_len assumes 32-octet TCP header (SEL-751 timestamps).
- Fast set (8 files) 100 passed after the fixes.

## gate_b12_01 failure diagnosis (20:45-20:55)
- control_timing, dup, response_ready failed one case each, the same check: '_T_clock_whole_response_ACK_full_D'
  -> 'actual T ACK/response arrival order was not measured' (response_arrival_units None). Only READ point
  (mixed 91->293); ACK commit/release stamped; master got exact ack+response; all CONTROL points found.
- Root cause: the Tofino model log prints at most 256 octets of a packet. The image reached T as a 256-octet record
  (image at offset 82, 174 octets printed); model_response_ready.py:711 searched for the image's FULL hex. c72's
  141/158 always fit. Measurement limit, not a datapath fault.
- Fix: model_response_ready.dump_shows (truncation-aware, exact on the printed part, only when the dump hits
  MODEL_DUMP_OCTETS=256). Replayed on gate_b12_01's log: old match none, new match the 256-octet T record; a corrupted
  image byte rejected. tests/model/test_model_dump_limit.py 3 passed; fast set 103 passed.

## Frame-comparison refinements (from gate_b12_01's 14 passing drivers)
- Port 48 (N ACK return) frames carry N's 16-octet envelope; only work_generation differs, by +152 (image growth).
  Rule added (port from profile port_map.n_ack_return). Direction now from TCP source port 20000 (outstation), not
  switch port. Native recovered from c72's image when a case did not send it (exact round trip required).
  Case names carrying image lengths +-1 renamed. rearm declared PARAMETERIZED (sweep around image lengths; 1,498
  candidate cases, 0 not ok). Result on gate_b12_01: all paired drivers 0 unexplained except the 3 aborted ones.
  lin/test_compare_boundary_frames.py 2 passed (new negatives: master-side shift, non-c72 reference payload).

## Second cold review (22:30) and fixes (resumed after the usage-limit pause)
- H1: standards._sel751_observed used SEL751_IMAGES for the observed side -> _context_images shared by expected and
  observed; relay_check CLI --padded 1 now needs --read-images (no c72 default; its test updated).
- M1: the 256 limit is our launch flag (--pkt-log-len 256). rac.ingress_header parses the true length
  "(N bytes)" (6,471/6,471 records: printed == min(N, 256), N includes the 4-octet trailer); dump_is/starts/shows take
  the record and require the true length; records without length must print whole (old results unchanged).
- M2: codec pins the padding object when given the build's {group, variation, first, last}; structural rule now
  also requires ONE pure padding object placed FIRST. matrix writes read_padding_objects (from the sha-checked
  constants file of the build; CODE_ROOT, not the test-patchable ROOT); campaign.py requires them to match the
  counts; campaign_base and standards pass them to relay_check (analyze, master_checks, strict) on padded arms.
- M3: compare_boundary_frames and compare_gate_frames key repeated names '#k'; rename merges raise; rearm counts
  every case (1,558, all ok). b11 vs c72 recompared: 4,144 occurrences byte-identical
  (evidence/frames_c72_vs_b11_02_all.json); b12_03 vs c72: all explained incl. the 15 repeated.
- Low: model_summary reports a build without read_images instead of crashing.
- Tests: test_build_declared_images 11, test_model_dump_limit 4, test_compare_boundary_frames 6; fast set 113;
  hardware+checks failure set == baseline (83 pre-existing env failures, 347 passed).
- Not changed (documented): relay_loss.restore_owned cannot restore a loss-rule state file written by pre-b12 code
  (fails loudly); vision_run validates --read-image only inside parse_drop.

## gate_b12_04 (01:07): 16/17, rearm FAIL -> model stalls, likely syncthing
- rearm failed 8 consecutive inverse-normalization cases (distance 243-244): 7 empty 0.5 s windows, then 8 at once.
  Model log wall-clock gaps 7.67 s / 7.56 s. Probe uses packet capture, not the changed parser; same P4 + rearm code
  passed 1,558/1,558 in gate_b12_03.
- Solo rerun (model_rearm_b12_02, 01:15): FAIL, same signature at distance 104-105; log gaps 8.77 s and 15.17 s.
- Host: syncthing (PID 1815) syncs the whole home directory with fsWatcher, at 181% CPU at 01:16, presumably hashing
  the GBs of model logs this run wrote (validation workspaces, the prep copy ../DNP3-lin-hwprep (since moved into this repo)). Not changed by me (Philip's
  setup). Controlled test: wait for syncthing idle, rerun rearm once (model_rearm_b12_03). Falsifier: a failure with
  syncthing idle means the stall is not syncthing -> investigate, no further reruns.
- Other gate_b12_04 checks: frames (16 paired drivers, 3,406 cases, 0 unexplained); init_parity_b12_04 PASS.
- Refined test (01:20): syncthing's .stignore excludes only .cache, so it also hashes the 1.8 GB rearm model log a run
  writes; a rerun in place stays confounded. Stopped that wait (no rerun happened). Now: task waits for syncthing
  idle (4 x 15 s < 15% CPU, max 3 h; log results/lin_runs/validation/gate_b12_05.wait.log), then FULL gate attempt
  5 from src_b12_05 with workspace OUTSIDE the synced home: scratchpad /tmp/claude-1002/.../scratchpad/gate_b12_05.
  Falsifier: model-log stalls (>1 s gaps) or rearm failure there => not syncthing; investigate, no more reruns.
  Host: 32 cores (CPU starvation unlikely; IO/compaction more likely). validation dir 62 GB + hwprep 7.4 GB are synced
  to Philip's devices: flag in the report.

## gate_b12_05 (controlled, 01:21-02:03): PASS 17/17
- Gap classification: long model-log gaps in PASSING runs (c72, b12_03, b12_05) are the model idling ("Waiting for
  packets", startup filter clear), so the >1 s-gap falsifier was the wrong metric. The FAILING runs each contain one
  mid-processing stall inside a packet (3.73 s, 3.35 s) ~= 7 x 0.53 s driver windows -> exactly the 7 empty cases.
  Cause of the in-packet stall not proven; consistent with the model blocking on its own (1.8 GB) log writes under
  disk contention while syncthing hashed the run's files. Mid-processing stalls per rearm run: b12_05 0, b12_03 0,
  c72 0; failing b12_04 attempt 1: 1 (3.73 s), attempt 2: 1 (3.35 s). The stall is the discriminator.

## Next action
COMPLETE. Waiting on Philip: hardware qualification go-ahead (docs/HARDWARE_PACKAGE_b12.md), padding value
0x00 vs ONLINE, syncthing exclusion of the validation folders. Scratchpad gate workspace gate_b12_05 (~4 GB, outside
the synced home) is temporary; its record is in results/lin_runs/validation/gate_b12_05_record and its build/models
are in the prep copy ../DNP3-lin-hwprep (since moved into this repo).

# Hardware run 2026-11-04 (Philip: "plan and execute the hardware run"; padding 0x00 per Dr. Lin)
Plan: /home/philip/.claude/plans/pasted-content-id-574d-understand-the-parallel-lamport.md. Executed from
the prep copy ../DNP3-lin-hwprep (since moved into this repo). Main repo untouched.
- Phase A PASS (read-only, 02:4x EST):
  - local: ownership inactive and safe; active.lock free; 0 running dnp3-eval units or jobs; 0 hardware/model
    processes.
  - switch: bf_switchd up 4d14h on case4_response_path_conf.json (production); hugepages 124/196 free; disk 43%; R
    dir, launch script and SDE present.
  - Vision: run dir present; sudo -n python3 ok; 192.168.10.1 up; disk 38%.
  - switch-gate audit: 16 literal table/register names; 2 absent in b12 (n_Ingress.count_first,
    r_Egress.diag_egress_ts). Both are optional reads in snapshot_counters.py (skipped or None when absent) and are
    absent in c72 too. 0 blocking.
- Phase B: native probe b12_native_20261104_01, master port 59412 (blocks use 59950-59976 and 60000-60003; c72's
  probe used 59411).
- Phase B PASS: the first native-probe call had no --apply, so it ran as a dry run (no contact; plan gap). The real
  run (--apply) observed the native profile, issued no SELECT/OPERATE, found production unchanged, and left ownership
  inactive and safe. relay_wire ok. Natives 91/134 with the same object types and point counts as the templates
  (24/69).
- Phase C PASS: campaign lin_b12_qual_20261104_02.
  - freeze: 582 files; check OK for all 10 configs.
  - dry-run: all 10 exit 0, no BLOCKED; outputs in <campaign>/dry_run/; ownership unchanged.
  - argv tails equal lab.json for every block; 2,440 expected exchanges.
  - superseded _01 (never initialized) removed.
- Phase D: re-checked production and the lock, then init and start at 09:16:59 EST. Controller
  dnp3-eval-lin_b12_qual_20261104_02-3aae6014d59e-controller-1. Campaign dir
  results/hardware/campaigns/lin_b12_qual_20261104_02/lin_b12_qual_20261104_02.
  - Watcher: the Monitor task runs scratchpad/watch_campaign.py (read-only status).
  - To stop: `evaluation_campaign.py stop-after-current <D>` ONLY. Never systemctl stop.
- Block 01 smoke: completed rc 0, restore verified (09:19:58). Hardware confirms READ mixed 293 = 202+91 and
  integrity 294 = 160+134, one TCP segment each. Padding objects: G1V2 1024-1185 (0x00) and G30V4 1024-1085
  (0x0000); the pinned check finds 0 problems. SBO 60. Master outcomes OK; standards ok.
- lin/hw_qualification_summary.py (lane) summarizes per block and arm, against c72's rc01_hw_c72_20261027_02 (main
  repo, read-only).
- Phase D/E result: campaign stopped after block 09 (phase stopped, result INCOMPLETE, stop_reason block_failed).
  - Blocks 01-08 completed rc 0.
  - Block 09: rc 1, restore verified. t3 (SELECT response dropped): OPERATE TIMEOUT. SELECT→OPERATE took 1018.6 ms (request to
    request, at the master NIC; set by the relay's TCP retransmission of the dropped response), on the relay's select window. c72 got SUCCESS at 1004.3 ms (b09 t3) and TIMEOUT at 1017.4 ms (b10 t3).
  - Block 10 not run.
  - Final state: switch on case4_response_path_conf.json; ownership inactive and safe; 0 running units.
- Phase F: lin/hw_qualification_summary.py -> evidence/hw_qualification_b12_20261104.json (c72 matrix included).
  - b12, 9 blocks: 21 trials on 27 connections, 20 ok; 2,286 exchanges, 2,285 ok.
  - Every padded READ is 293 = 202+91 or 294 = 160+134; native READs are 91/134 (including reconnect c2); SBO is
    60/49; 0 padding problems.
  - c72, 10 blocks: 28 trials, 27 ok; 2,440 exchanges (= planned).
  - Write-up: docs/HW_RESULTS_b12_20261104.md.
- WAITING ON PHILIP: block 10 alone? Treat the select-response-loss trial as relay-bound?
- Block 10 alone (Philip: "run block 10 alone"), 11:2x EST. Campaign lin_b12_qual_20261104_03 in the prep copy ../DNP3-lin-hwprep (since moved into this repo).
  - Setup: block 10's config copied from _02 (identical); fresh freeze (573 files, check OK); one-step manifest
    (run id lin_b12_qual_20261104_03_10_d20_loss_full, 154 expected exchanges); dry-run rc 0, no BLOCKED, loss rule
    --read-image 294.
  - Preflight PASS: ownership safe, 0 units, switch production, Vision ok.
  - Observable: padded integrity READs are 294 = 160+134 and recover from each injected loss (7 trials, one class
    dropped each).
  - Known risk: t3 drops the SELECT response, so the relay's select-window race may answer the OPERATE with TIMEOUT
    (as in b12 block 09 and c72 block 10). That is not a b12 fault.
  - Falsifier for b12: a wrong size, frame split or padding object; an unrecovered loss in another trial; or a restore
    that does not verify.
- Block 10 result (11:31): rc 1, restore verified, ownership safe. 5/7 trials ok; t3 relay select-window race at
  1018.0 ms. t2 not executed: vision_run.wait_relay_port_free matches ':PORT ' in any column of `ss -tan`, so a
  peer-port collision falsely reported 59972 busy for 80 s. The padded-integrity-READ-loss case is untested.
  120/120 integrity READs = 294 (160+134), 0 padding problems.

## Consolidation, merge and SEL-787 (4 Nov, afternoon)
- Consolidation (Philip: "everything ... should be in /home/philip/Projects/DNP3"):
  - lane code into main (35 changed, 66 new files);
  - gate workspaces into results/lin_runs/;
  - the b12 build and models into results/builds|models/b12;
  - the hardware evidence into results/hardware/.

  The siblings were deleted after a check that nothing remained only there. Records commit: 29f78ac1e.
- Merge tests:
  - 31 of main's tests broke on the new read_padding_objects field. They were fixed test-side with c72's own values
    (tests/hardware/historical_c72.py); a cold review verified that no test was weakened.
  - New tests cover the refusal of a config without padding objects, and the reconnect second connection.
- c72 gate:
  - The scratch-workspace rerun (17/17) is not admissible.
  - The in-place rerun is running (results/lin_runs/c72_inplace_gate_20261104/).
  - Falsifier: any failed driver verdict other than a recorded start failure, or any blocked summary reason. Then no
    commit and no rerun.
- SEL-787 (192.168.10.8, 00:30:a7:23:2f:ea): reachable.
  - DNP3 closed by the relay 2.3 ms after accept. The master IP is not allowed yet (DNPIP1).
  - probe_v2.py is ready for the separate-ACK question.
- Evening:
  - In-place c72 gate: 17/17 passed on the first attempts; summary `model_gate_passed`, 0 blocked.
  - Lane test change: the 0x01 case of test_prefix_placement_restricted_to_g1v2 is dropped, because c76's fixture is
    archived.
  - SEL-787 run 02: link address 0, separate ACK on 5/5 READs (ACK 1.0–4.4 ms, response 4.9–14.1 ms).
