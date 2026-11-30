# Current execution journal

## 2026-11-30 · one-Tofino metadata and timeout qualification

The current fixed-profile lab image is [`metadata_candidate.p4`](p4/matched_integrity/metadata_candidate.p4), source SHA-256 `7ac58866…`, generated from the sealed matched image. It checks the incoming TCP checksum before rewriting, bounds held ACKs and replies with a 300 ms fallback, and sets DF plus IPv4 ID zero on protected, atomic relay packets. The SDK passed both relay profiles: 520/520 checks per off arm, 633/633 per protected mixed READ/SELECT/OPERATE arm, 109/109 per checksum/expiry fault arm, and 633/633 in the mirror-disabled control. The compiler used pipe 0 ingress/egress 10/12 stages and pipe 1 12/5. The earlier 100 ms guarded candidate failed valid software-model sessions when event logging consumed the deadline; this change is a bounded fallback, not a proof of a production-master timeout.

The [one-Tofino hardware campaign](results/matched_metadata_hardware_20261130/README.md) completed all four arms: each relay ran ten native and ten protected integrity READs with ten G12V1 SELECT/OPERATE pairs per mode on one TCP connection. Eight full unfiltered PCAPs had zero kernel drops. Protected ADD/SPLIT counts were 5/5 on the SEL-751A and 4/6 on the SEL-787. All 80 command replies succeeded. The protected ACK-to-first-READ medians were 5.015 and 5.017 ms; request-to-ACK medians were still 7.711 and 2.782 ms. All 63 relay-origin master-side packets per protected arm have DF set and IPv4 ID zero. Four switch restorations passed full configuration comparison; only volatile counters or port statistics changed. The eight PCAPs, exact compiler image, SDK reports, install readbacks, snapshots and hashes are committed with the result. `results/current.json` points here.

The privacy and receiver gaps remain explicit. TCP timestamp residues modulo 30 are still 14 versus 0, the relay IP addresses and genuine DNP3 values remain visible, and protected command timing differs. The current ADD/SPLIT image inserts synthetic points. An [offline OpenDNP3 replay](results/representation_master_20261130/README.md) accepted all eight no-synthetic-point qualifier masks per relay and preserved every genuine point, but that rewrite is not implemented or compiled on Tofino; ingress stage use is already at the 12-stage limit. The present hardware result is not a device-indistinguishability or production-master plug-and-play result. PRT feedback was not measured.

## 2026-11-29 · master replay and observer limit

Replayed the four retained one-Tofino capture arms into an unchanged OpenDNP3 2.x master through the repository's localhost replay server. All 40 READ tasks succeeded with zero link/transport errors. The SOE callback received 46 synthetic points across ten protected SEL-751A READs and 24 across ten protected SEL-787 READs; the native arms delivered none. This is an offline receiver result, not a new hardware run. A production point database, alarm configuration and historian are still untested. `results/matched_master_replay_20261129/` contains exact packet numbers, changed replay bytes, stack counters and a hash-bound observer audit. The protected frame-pattern counts have empirical TV 0.20, but G30V4 21–22 values separate all 20 protected replies. Equalizing a frame size is no longer the objective; the observation model and preserved endpoint semantics determine what can be hidden.

The guarded hardware runner now refuses a protected READ more than 0.1 ms from its configured 5 ms ACK-to-first-reply gap and refuses missing ADD/SPLIT coverage. Its full offline test file passed 12/12 on Gambit. This is a future-run acceptance gate; no P4 image or prior PCAP was changed.

## 2026-11-29 · unchanged-master compatibility review

The test master deliberately permits padding indices >=1024; that acceptance does not prove an unchanged production master ignores them. Ignition documents automatic mapping of supported points returned by integrity polls. `docs/POINT_PADDING_COMPATIBILITY_20261129.md` records the receiver risk and a representation-only alternative. `python scripts/analysis/representation_padding_probe.py` rechecked all ten native READ observations per relay: recoding the SEL-751A G1V2 and G10V2 static range headers as 16-bit ranges changed 109 application / 134 link bytes to 113 / 140, matching the SEL-787's 113 / 140 without adding points. CRC parsing, repository READ validation, and exact point-byte preservation passed offline. This is not a Tofino build or a production-master result; a DNP3 parser can still see the different qualifiers and measurements.

## 2026-11-29 · exact-image safety fixes and one-Tofino rerun

Generated `p4/matched_integrity/safety_candidate.p4` from the sealed source through `build_review_fixes.py`, ingress-witness insertion and `build_safety.py`. Source SHA-256 d581b215…; Intel SDE 9.13.2 compiled p0 10/12 and p1 12/5 ingress/egress stages. The parser now checks the entire 134/140 B READ response TCP checksum before rewrite. Held ACKs and replies have a 100 ms recirculation deadline; expired packets commit, while blocker packets stop. SDK fault reports: 107/107 per relay, including bad checksum, missing ACK/reply and recovery. The four normal SDK arms and mirror-disabled control passed 520/520 or 613/613 checks.

On the one physical Tofino, each relay ran 10 native and 10 protected integrity READs, with 10 SELECT/OPERATE pairs per mode, in two batches of five. Eight full unfiltered PCAPs had zero kernel drops. Protected actions: SEL-751A 6 ADD / 4 SPLIT; SEL-787 4 ADD / 6 SPLIT. Both relays used 167 B ADD or 154 B + 20 B SPLIT link frames. The protected ACK-to-first-response medians were 5.015 and 5.011 ms. Paired ingress/master audit preserved every genuine point and matched object layouts per action. Four restoration receipts passed full reference-configuration comparison. See `results/matched_safety_hardware_20261129/README.md` and its captures, SDK reports, manifest and run command.

Limits: the invalid-checksum and expiry fault cases ran in the SDK, not on live relays; the hardware run used a custom master and one integrity READ profile. The added ONLINE binary and synthetic SEL-751A analog points need production-master interoperability work. Plaintext values, timing other than ACK-to-first-reply, addresses and IP/TCP fields remain visible. Do not describe the relays as indistinguishable.


## Current lab implementation · November 29, 2026

The command parser now admits the native command request and routes its reply through the existing TCP accounting path. The sealed image passed five READs and five command pairs per relay with sizing and timing enabled. [Current P4 source](p4/matched_integrity/response_only.p4). [Hardware qualification](results/matched_add_split_20261129/README.md) and [capture summary](results/matched_add_split_20261129/summary.json).

Review the same evening (three read-only expert passes; load-bearing claims re-checked against the source and the raw captures):
- The numbers in the hardware summary are correct. The scope was overstated: only READ replies at application sequence 0–4 with the two native lengths are rewritten, the protected arm was ordered to fit that, and each ADD/SPLIT choice is kept per sequence slot until reload.
- The relays still differ in the READ object ranges (G30V4 0–20 vs 0–22; found by Philip's second review), request → ACK, command ACK → reply, TCP timestamps and IP ID. Defects not reached by the five-READ run: admission stops at generation 0xffff, a corrupted final block is re-signed, held ACKs and replies have no timeout. Every protected reply carries padding points at index 1024 and above, sent ONLINE; their effect on a production master is untested.
- Git: origin's `64833ca` came from a detached release worktree; local `main` now merges it (`a333b4af6`), not pushed. The `paper/figures/nomad/` deletions stay uncommitted.
- Reproducibility: the build generators, the base source, a rewritten text-helper module (proven by regenerating `f3a16d8a…` byte for byte), the captures and receipts, an independent PCAP audit and its tests are now committed.
- Phase D (model first, no hardware): `scripts/matched_integrity/build_review_fixes.py` applies named fixes to the
  sealed source. D1 generation_wrap and D4 every_sequence compile (stages unchanged; p1 TCAM 10.07 → 12.15%, SRAM
  5.94 → 4.90%). First D4 attempt failed with "PHV allocation creates an invalid container action" (header byte copied
  into metadata beside constants); fixed by reading the byte inside the RegisterAction. D2 tail_crc_check compiles (p1 TCAM 11.81%).
  SDK model (scripts/matched_integrity/model/): candidate 4564476b… passes 362/362 on each relay over 20 READs across the
  sequence and generation wraps, and 154/154 with a corrupted tail forwarded unchanged; the sealed build fails both
  controls (request dropped at generation 0xffff; corrupted tail re-signed). Evidence: results/matched_review_candidate_20261129/.
  Pushed at Philip's request once these passed (57587bf96; temporary staging branch deleted by Philip).
- Philip's decisions, 29 Nov evening: one Tofino at the outstation, no second switch or de-padding; keep the timing
  release (ACK when the response is in, then D; D = 5/10/15/20 ms were evaluated); keep padding; make the protected
  READ object layouts identical across relays for ADD and for SPLIT, then prove it on hardware with relay-side and
  master-side captures. Implementation: the SEL-751A recipes take the SEL-787 layout (G30V4 0–22, points 21–22 added).
  Result in the SDK model: candidate 519a6d58… (four fixes) passes 462/462 on each relay over 20 READs with distinct
  nonzero analog values (every layout equal to the SEL-787's per action; every genuine value delivered once, unchanged)
  and 189/189 with a corrupted tail. Measurements still differ by device (plaintext values). Hardware needs the
  installers and SDK certificate step updated for the pair decision register, then Philip's go.

### Earlier matched-layout qualification (local Gambit record)

- Pushed eefc94b42 (Philip). Hardware prep, PREPARE THEN ASK (Philip, 29 Nov): no switch/relay contact until he
  approves the run plan. New bench under scripts/matched_integrity/bench/, derived from the as-run copies in
  results/matched_add_split_20261129/evidence/runner/ (those ran; the onr_review bench copy differs in 3 files):
  1 modes_installer + matched_installer: pair-aware decision read (Switch.register returns only .f1 fields), fresh
    {app, choice} = {0, 0} check, readback of the two relay slots (0, 8).
  2 witness: ingress_witness.derive (pipe 0 only) on 519a6d58; installer derivation expects the sizing line, so adapt
    for mode "both"; mirror session 101, relay port 64 -> port 10 -> Vision enp59s0f1np1 (same Tofino).
  3 probe + acquire: integrity READs interleaved with SELECT/OPERATE across the sequence wrap, same cadence both arms.
  4 SDK model: long-session driver gains the command exchanges and the mirror copy check; certify both relays.
  5 protected_run gate: bind the long-session reports (source, manifest, inputs, pins, 5 ms, all checks, layout and
    value checks) instead of the 5-case certificate; new modes_installer pin.
  6 audit: per-transaction relay-side (witness) vs master-side values, layouts equal per action across relays.
  7 dry runs: qualification-only protected_run, test_protected_run, exact argv printed. Then ask Philip.

- The 29 Nov hardware-preparation gate is complete. The ingress-only image `4276d3da…` compiled under SDK
  9.13.2 and passed the four relay/mode model sessions. The same-image mirror-disabled control preserved the
  master-facing ADD/SPLIT packets and emitted zero copies. The installer dry runs and audit tests passed.
  [Qualification and run command](results/matched_witness_qualification_20261129/README.md). Philip approved the exact command and the single-Tofino campaign passed.
- Hardware qualification of `4276d3da…`: all 40 integrity READs and 40 SELECT/OPERATE pairs completed, with
  one application sequence wrap per arm. Both protected profiles produced the matched ADD and SPLIT layouts.
  The paired ingress and master PCAPs verified every original point byte. The configured 5 ms ACK-to-READ gap
  measured 5.012 ms median on the SEL-751A and 5.008 ms on the SEL-787. The two protected first READs had longer
  request-to-ACK intervals, 76.896 ms and 49.546 ms respectively.
- Recovery: the first invocation stopped at import, before switch mutation. The first baseline then finished but
  teardown was referenced at the wrong path. A locked, read-only reconciliation compared all 403 Tofino tables,
  NIC offloads and relay reachability. We retained that baseline and used the same command for the remaining arms.
  Corrected teardown and all final restoration checks passed.
  [As-run reports and captures](results/matched_witness_hardware_20261129/README.md).


Earlier diary preserved byte-exactly at Archive/tracked/root/WORKING_NOTES.md and Git anchor63833e020.

## 2026-10-26 — approved repository simplification and stage-cut work

Current target:N<=10/E<=10, behavior preserved, then17models and one fresh2440-exchange matrix. Source promotion
verified byte-exact to c69. Immutable source/compiler comparison bundle copied to results/builds/c69_baseline.
Root navigation now describes only the current task. Paper relocation, current packaging/models and the raw-wire
status checker repair run as separate owned slices; no bulk source archival until their active dependencies detach.
No new hardware traffic. Per-slice results are under results/analysis/.

Repository migration is now complete:212,662 historical files moved by original tracked/local status; every move
verified. Archive inventory records242,403,444,964 logical bytes. All508 adjacent XZ/raw comparisons matched;
70,817,137,063 duplicate raw bytes pruned, with compressed copies and SHA proofs retained. Paper builds alone;
scientific prose/assets unchanged. Current checker derives CROB status from captured bytes and rejects forged claims.

Final comment-clean source97812585…83d887e compiles atN10/E10/T8/p1egress4 (c72_ne_14). Pipe0 physical savings:
12SRAM,7TCAM,4Map RAM,2stateful ALUs,7PHV containers; pipe1 unchanged. Raw state decreases64bits, with no extra
passes. The last cuts fused sequence classification and return-phase dispatch into existing keyed decisions.
Final named c72 package/model gate now being prepared. Lint caught missing visible-CLRT report definitions before
hardware; the checker owner is repairing them. No model or new hardware verdict yet. No commit/push in this task.

User requested pause until tomorrow. c72 smoke02 passed30/30; first attempt failed during SDK startup before
packets. Full17-model gate/hardware/reproduction/commits remain. Owned SDK processes/namespaces are stopped;
hugepages196 returned. Launcher config portability and conservative stdout retention edits need final checks
before smoke03. Read HANDOVER.md for exact resume instructions. No new hardware contact, commit or push.

Pause-time hook audit: remove make_conf.py's unused --offline vendor-check bypass. The only active caller runs
it on the switch and already checks PCI vendor identity. Lock missing/mismatched-vendor refusal and successful
verified generation with regression tests; make no model/hardware launches and keep the broader task paused.
Audit resolved while paused: removed unused make_conf.py --offline option and bypass guidance. Missing or
incorrect switch PCI vendor identity refuses config generation. RED: bypass regression failed; GREEN:30 targeted
hardware/config tests passed, pyflakes clean. No model or hardware launch; broader work remains paused.

## 2026-10-27 — resumed: harness closed, 17-driver model gate PASSED

Harness edits closed test-first (retention stdout rules, private model config): 6/6 mutations caught, suite 177/177,
paper 16/16 (results/analysis/harness_close_red_green.log). Smoke attempt03 PASS 30/30. Gate: 16/17 first pass; abandon
attempt01 FAILED only under ABANDON_T=1, an uncommitted relocation-time coverage change (committed gate and c69 ran
T=0).
A/B: c72 T=0 PASS 12/12; c69 T=1 control invalid (historical fixture path). Philip chose original T=0 coverage; abandon
attempt02 PASS 12/12; model_summary --enforce model_gate_passed. T-enabled abandoned-SELECT behavior is UNCHARACTERIZED
(results/analysis/abandon_ab/). Next: hardware per PLAN step 2, approved to proceed by Philip 2026-10-27.
Hardware started. Native READ c72_native_20261027_01 PASS (2 READs OK, IIN 80 00, production unchanged, owner released
safe). Campaign _01 refused at dry-run: persistence --fixtures default separate_ack; lab.json also lacked c69's
--reconnect-policy protected. Both restored test-first (suite 178/178). Campaign rc01_hw_c72_20261027_02: freeze-check
10/10, exact-argv dry-run 10/10, 2,440 exchanges; controller launched. Results: results/hardware/campaigns/.

## 2026-10-28 — evaluation campaign complete

Qualification matrix 9/10 (block 10 loss_full t3 FAIL: relay select-window race, restoration verified). Evaluation
campaign 64/64 blocks, 49,408 exchanges, sufficiency gate PASS; analysis, figures, captions and report under
results/analysis/evaluation/ (REPORT.md). Two independent reviews (code, figures) fixed before delivery. Findings to
decide: first-request loss vs RO3; exploratory SELECT/OPERATE tail residual under Timing+Size. See HANDOVER.md.

## 2026-10-28 — final checks before commit

Third figure review and a numbers audit (both independent): figure and caption defects fixed, REPORT/HANDOVER wording
corrected (CROB count, size-only latency at D5, KS test count, first-request evidence). Figures are byte-stable.
Replay pre-check: the frozen replay.py cannot replay qualification blocks 06-08 (scenario.json, not result.json);
fixing it breaks the bound checker hash, so it was reverted; decision in HANDOVER open item 3. Tests: repository 199,
analysis 32, paper 16.
Shaded std bands removed from the histogram, signature and CDF figures at Philip's request (lines only); spread
stays in the box plots, F7, the bootstrap intervals and T1.
Committed b2634701d (layout, tooling, qualification) and 4e76d9f1f (evaluation), local only. Clean-checkout
reproduction of 4e76d9f1f: compile and model gate reproduced, frozen replay 2,242/2,440 (HANDOVER).

## 2026-10-28 — figure redesign (P4USE style)

Philip found the grid figures crowded and supplied two reference papers (Archive/papers/). Approved plan: 8 main
figures (fig01-fig08, at most two panels, D as x-axis, D = 5 ms for distributions) and 39 per-D supplementary figures
(S01-S12), P4USE colours, legend below, no bands, captions with one result sentence. New modules fig_style.py,
figs_main.py, figs_supp.py; eval_figures.py is now the driver. Tables, verdicts and REPORT_NUMBERS byte-identical;
figures byte-stable across runs. Tests: repository 199, analysis 35, paper 16.

## 2026-10-28 — handover update and push

An independent review of the redesigned figures fixed the Fig. 7/REPORT pause wording (26.6-26.8 ms after READ,
0.8-1.0 ms after SELECT/OPERATE) and added the joint-feature residual to the Fig. 4 caption; committed 986320d0a.
HANDOVER, PLAN, current.json and these notes updated; Philip asked for main to be pushed to origin.

## 2026-10-28 — audit correction-and-validation pass (plan: ~/.claude/plans/we-were-on-tract-expressive-planet.md)

Philip's order: A/B/C plus read-only D1 now; then the observation path (D2-D3), recovery (E), confirmation (F).
Done so far:
- A1/A1b frozen-tree replay: original stops at 1,934; the adapter accounts for 2,440 with block 10 still FAIL.
- A4 figure-input binding refuses a mismatched classifier artifact.
- A5 coverage report: abandon ran only with ABANDON_T=0.
- A6 tshark decode: 49,408 and 2,440 responses identical in both parsers. tshark cannot reassemble the 63->0
  transport wrap; 384 padded responses go through a control copy.
- D1: no tap or SPAN; dev 10 is very likely Vision enp59s0f1np1 (LLDP cadence); to be confirmed in D3.
Then:
- A2/A3 reassembly v3: 0 differences over 290 connections, with a frozen-v2 control.
- B classifier v2: CLRT unchanged; joint 0.667-0.875 under Timing+Size; ack/rt show no reduction.
- C padding: size-only BA 0.667 under every attainable assignment except a full merge; frames +6.4%.
- Independent code review: 0 critical/high. Its 5 medium findings are fixed (report statuses, summary wording,
  reassembly guard tests, replay audit buckets, wrap-test bytes), plus the cheap low ones.
Tests: repository 202, analysis 75, paper 16. Next: D2 diagnostic mirror build, after Philip confirms.

Philip (2026-10-28, later): proceed with D2, then the gated capture and preservation experiments. 7cec084b4 is not yet
independently inspected by him, so its results are reported, not reviewed.
- Independent-decode wording separates TShark reassembly, failures at 63->0 and content agreement.
- opendnp3 (pydnp3) replay of the exact retained READ wrap responses: 128/128 reassembled, 8,320/8,320 READ delivered,
  renumbered control equal, a bad second segment rejected. SELECT/OPERATE wraps (256) not replayed: the subagent
  stopped on a safety check; reported to Philip, not attempted another way.
- Padding summary: +2.91 B/txn is a workload average; each affected mixed READ +17 B; full merge not proposed.
- E3 recovery as three single-block definitions (recovery_r1/r2/r3) so a failed block cannot leave the others unrun.
  The three-block campaign dir rc01_hw_c72_recovery_20261028_01 is superseded and was never initialised.
Committed 115592bd7. Tests: repository 209, analysis 75 (research Python; overhead_v2 needs scapy 2.7), opendnp3 9.
- D2 c72_diag_mirror committed c78363905: 13 insertions, pipe 0 only, stages as c72; model fidelity on/off/absent
  passes; all 17 c72 drivers identical with sessions absent. Freeze gate refuses it (non-canonical source, no
  model_gate_passed by construction); a narrow diagnostic admission is being built.
- E1 preservation checker committed a7de5b039 (synthetic tests only so far).
- E4: editing model_abandon.py blocked the c72 gate closure; restored byte-for-byte and the T=1 scenario moved to
  model_abandon_t1.py (f2c32cf2a). c72 model T=1 abandoned SELECT 14/14 (attempts 01, 02). The gate's earlier T=1
  attempt model_abandon_c72_01 (no relay SELECT ACK in the stimulus) failed 6/12 and stays recorded.
- D3/E1/E2 registered before traffic: results/analysis/diag_mirror_d3/DESIGN.json (8+8 mirror on/off, 32 E2).
Next: freeze-gate admission + diag definitions, runtime hooks (installer --diag-mirror, Vision mirror capture),
D3 analysis tool; then commit, freeze, dry-run, and run E3 (c72) and D3/E1/E2 (diag build).
- 2026-10-29 E3 done (c72): r1 D20 combined 5/6 SUCCESS (t3 TIMEOUT: OPERATE request itself retransmitted +214 ms),
  r2 D20 size_only 6/6, r3 D5 combined 5/6 (t2 TIMEOUT, single OPERATE copy at 1004.7 ms). Relay retransmits the
  dropped SELECT response at 998-1023 ms in every trial, so OPERATE leaves ~1.0 s after the
  SELECT request (relay timeout not read).
  results/analysis/recovery_e3/SUMMARY.md. TODO after hardware: move scratch e3_extract.py to
  scripts/analysis/recovery_e3.py and regenerate e3_trials.json (must be identical).
- D3 first trial: dev10 -> Vision enp59s0f1np1 (i40e 0000:3b:00.1) CONFIRMED; off-arm copies byte-identical
  (198/198 requests, 389/389 responses). TODO after the diag campaigns: fix copy-direction attribution in
  diag_mirror_capture.py (src == master MAC -> egress, else ingress): a third device (70:49:a2:6b:6c:89) broadcasts
  DHCP Discover on the relay segment and was counted as egress (D3c 200 vs 199). Do not edit scripts/ before then.
- 2026-10-29 d3on done (diag build, 8/8 trials ok, restore ok). Preliminary (pre-fix analysis): D3a 8/8; D3b off arm
  1,173/1,173 copies byte-identical; E1 772/772 responses and 772/772 requests content-identical after removing the
  declared padding, translation 776/776. combined t0: original FIRST REQUEST reached the switch (dev9 RX) but left
  no egress copy (dev64 TX one lower); master retransmitted at 217.7 ms -> loss INSIDE the switch. off t1: handshake
  final ACK also dropped inside the switch. E1's 3 "header differences" in combined t0 pair the original request
  with the relay-side copy of the retransmission (ip.id/TSval) -> fix E1 pairing after the campaigns.
- d3off done (8/8 ok; sessions off -> 0 copies in every trial). D3d (pre-fix tool): delivery and response sizes
  identical on vs off in every arm/class; timed-arm median CLRT (relay ACK -> complete response) differs by -231..+142.5
  us, 4 of 8 timed cells over the REGISTERED 50 us bound -> D3d FAILS as registered. Context: c72 eval D=20 timed arms
  have repetition-median spans of 266-1,085 us over 16 reps (IQR 1.3-1.6 ms), so the bound was tighter than the
  system's own block-to-block variation; no mirror effect detectable, no equivalence claimed. D3d gates mirror TIMING
  use only; E1 (content) and E2 (copy presence/order) stay usable.
- 2026-10-29 Part 1 DONE. E2 complete (32/32); analysis fixed (master-MAC direction, IP-ID pairing, explained missing
  copies, counter narrowing) -> 04e29045d. E4b applied with review M1/M2 tests (563b9efee) and run 6/6 (3bd4baefb).
  results/analysis/validation/REPORT.md answers the four questions; HANDOVER rewritten. Next: tag
  c72-validation-final, then Part 2 (purge + c73 in worktree; inventories in the scratchpad SUMMARY_FOR_PART2.md files).

- Correction 2026-10-29: the connection-start drops are 5 final handshake ACKs (d3on off t1 and size_only t0; E2 t0,
  t17, t27) plus 3 first requests = 8 of 40 mirror-on fresh connections (earlier notes and commit 04e29045d said 4
  and 7: the size_only t0 case was missed because completeness is gated only in the off arm). fig_validation.py
  counts it from the retained captures.
- Part 2: Python purge committed cafc0adcd (scripts/ 32,692 -> 31,087 lines; c72 gate still passes; tests 471/138).
  c73 (optimised P4, variant D2 cumulative) running in the detached worktree scratchpad/c73_wt; merge after its
  17-driver model gate and the comparison with c72.
- 2026-10-29 Part 2 DONE: purge cafc0adcd + review follow-up 3897ea9df; c73 candidate 4ff48b19c (model 17/17,
  identical verdicts; independent P4 review: behaviour-preserving). c72 stays canonical; results/builds/c73/
  canonical_switch.patch switches after Philip approves hardware qualification. Final checks: repository 474, build 48,
  c72 live gate passed. Running: offline investigation of the connection-start drop (E2 mechanism), scratch only.
- 2026-10-29 evening: Step 0 record corrections committed 1433c5c31. Step 5 (SELECT/OPERATE wrap replay): a safety
  check stopped the work again; not attempted further, handed to Philip (HANDOVER open item 3). Probe fact: the
  opendnp3 master writes the SELECT CROB header with qualifier 0x28 (recorded SEL-751 traffic uses 0x17).
  Strict-workload builder and model-reproduction agent stopped on the usage limit (reset 21:50); resume then.
- 2026-10-29 night, Philip: run overnight and finish. Plan updated (Step 4b): before/after padding pcaps from the
  retained diag mirror evidence (mirror.pcap ingress = native relay frames; in.pcap = padded at the master), then the
  same for c74. Order: pcaps now; at 21:50 resume strict-workload builder + model reproduction; baseline runs; fix;
  gate; integration; SEL-751 confirmation; report. Step 5 stays stopped.
- Step 4b curated pcap script: stopped by a safety check; not attempted again. The retained captures already hold
  before/after per trial: relay side = mirror.pcap (diag d3on trials), master side = in.pcap/out.pcap.
- Philip: he will share the P4 and the master/run scripts -> plan Step 6 (last, after hardware): READMEs, entry
  points, lab-specific strings. Inventory (no secrets found): testbed IPs 192.168.10.1/.7 in sbo_driver.py:36,
  installer_base.py:90, campaign_base.py:704, vision_run.py:404; SDE paths with user names in build.py:20,
  matrix.py:203, installer_base.py:75; Vision run-dir default campaign_base.py:462; host addresses/users only in
  lab.json common.hosts. P4 "token" hits are generator tokens, not secrets.
- Step 2 DONE 5979e3654: H1 (READ busy_drop), H2/H2r (late ACK -> first_event default NoAction, code 255 ->
  abort) reproduced by genuine processing for both READ lengths; collision rule reproduced (non-causal setup);
  H1' forced control separate. Step 3 (c74 fix: request retry + narrow late-ACK acceptance, regressions, 17-driver
  gate) running in worktree scratchpad/c74_wt. Strict-workload builder still running on main.
- 2026-10-30 01:5x: strict workload + ordered-transaction gate committed 87b1184cb (review: no crit/high; 14/14
  mutants killed; tests 604). c72 baselines running sequentially (stop on unverified restoration):
  rc01_hw_c72_sc20_20261030_01, rc01_hw_c72_sc5_20261030_01 (strict, combined arm, 4 trials each),
  rc01_hw_c72diag_e2c_20261030_01 (32 combined-arm fresh connections, mirror). c74 fix in worktree c74_wt.
- c74 (worktree c74_wt) model-qualified: const-entry rows only (busy_t retries for READ/SELECT/OPERATE; guard
  go_retry rows; 4 first_event forward_original rows for a late handshake ACK); resources identical to c72; gate
  17/17 identical verdicts over 6,339 cases; 40-case regression (25 fixed vs c72, 11 unchanged). DECISION FOR PHILIP:
  H2 rows also forward R1 (old ACK delayed behind the next READ; c72 drops it) and R2 (pure ACK at ISN-1 / ISN+3, not
  produced by a conforming master); excluding them needs new state (new binary). Proceeding with c74 as built.
  Running: independent P4 review; c74 integration + c74_diag_mirror + confirmation definitions in the worktree.
- 2026-10-30 c72 baselines DONE (results/analysis/strict_cycle/SUMMARY_c72_baseline.md; counts from the new
  scripts/analysis/confirmation_summary.py): strict d20/d5 8/8 trials, order 8/8, sizes 1,024/1,024, CROB 512/512,
  CLRT medians at D; one first-request retransmission (sc20 t3, 212.5 ms). Combined-arm connection starts on
  c72_diag_mirror: 5 of 32 (3 handshake ACKs t17-t19, 2 first requests t0/t30); off-arm E2 also 5 of 32
  (c72_e2_off_starts.json). These are the comparison baselines for c74.
- 2026-10-30 independent c74 P4 review (no critical findings): H1 (request retry) is correct and covers the 4 c72
  first-request losses; resources byte-identical to c72 on an independent compile. HIGH H-1: the H2 rows forward the
  late handshake ACK after the READ; the relay may answer it with an extra ACK that reaches T as an extra
  response-ready ACK, which is untested in the model. c72's dropped handshake ACKs cost nothing (0 of 6
  retransmitted). Decision: run c74 as built with a registered observable (relay and master pure ACKs before the
  first response; c72 1/1 in 64/64 starts; late forward flag; first CLRT), and report any change as an H2-row defect.
  An H1-only variant is the fallback. The integration agent has the README and DESIGN corrections; the tool update is
  in 070440efc.
- 2026-10-30 c74 merged to main as bffcf6339 (cherry-pick of the worktree commit): c74 canonical (source c7e37eff…),
  c74_diag_mirror admitted as diagnostic against its own base, confirmation definitions and DESIGN
  (results/analysis/c74_confirmation/DESIGN.json, with the late-ACK observable and frame-named falsifier). Ignored
  compile outputs and model logs copied from the worktree. Agent-reported suites in the worktree: repository 646 + 2
  path-bound failures, build 53, model 137, analysis 138; fidelity and gate compare pass. Running on main: suites,
  then prepare/freeze/dry-run of 8 blocks (scratchpad c74_prepare.sh), then campaigns (c74_run.sh).
- 2026-10-30 c74 SEL-751 runs. Suites on main before the runs: repository 648, analysis 145 (+2 skipped). Strict d20
  and d5 (rc01_hw_c74_sc20/sc5_20261030_01): 8/8 trials, order 8/8, sizes 1,024/1,024, CROB 512/512, 0
  retransmissions, CLRT medians at D, one master ACK before every first response. Combined-arm starts on
  c74_diag_mirror (rc01_hw_c74diag_e2c_20261030_01): 0 of 32 start frames not forwarded (c72: 5 of 32), 0 of 32
  first-request retransmissions (c72: 2 of 32), 32/32 trials ok. Late handshake ACK forwarded in 4 of 32 (t4, t7,
  t12, t15); the relay answered each with a second ACK (H-1 confirmed on hardware); the master still received one ACK
  and the first CLRT stayed at D. Mirror completeness 31/32 (t11: one non-connection copy not made by the switch).
- STOPPED 11:25: the block's final restore failed. switch_swap.sh SIGTERM did not stop bf_switchd (pid 3735291,
  c74_diag_mirror t31 composite, still serving :50052 at 15:27 UTC); production case4_response_path never launched;
  port replay, relay slot and ping failed after it. ownership.json: unsafe_restoration true. Remaining 5 blocks not
  run (off-arm starts, recovery r1-r3, E4b). No hardware writes since. Restoration needs Philip's decision.
- 2026-10-30 restoration of rc01_hw_c74diag_e2c_20261030_01 (Philip: SIGKILL fallback, recorded repair, reviewed
  reconcile path). switch_process_repair.py (c67e08018, 1386493e2, d9cd7132f; three independent reviews, 66 tests):
  first --apply (switch_process_repair_20261030T155946Z): pid 3735291 re-identified, pre-signal state saved, SIGTERM
  rc 0 but no exit in 61 s, SIGKILL ended it in 0.76 s; production launch, port replay and relay slot rc 0; the
  re-run Vision restore exited 1 (its baseline was consumed by the runner's passed restore; my design error), ping
  not run. Independent reverify_20261030T160235Z: every current check passes. Tool limited to the four failed steps;
  --complete (switch_process_repair_20261030T160918Z) ran the ping on production, bound to the first record. Philip
  approved reconcile on that basis; reconcile_..._20261030T161214Z cleared the flag. The never-run _01 preparations
  of e2o, recovery r1-r3 and e4b are superseded (stale freezes, not committed); the five blocks run as _02 with fresh
  freezes and dry-runs.
- 2026-10-30 c74 hardware DONE (e540da881). Off-arm starts 0 of 32 lost (c72 5), one forwarded late ACK whose relay
  reply reached the master as a duplicate ACK (t24, registered falsifier fired). E3 13/18 vs c72 16/18, same recovery
  path, TIMEOUTs in the ~1.0 s band where both outcomes occur: open. E4b identical to c72. Exact binary: 0 of 32
  first-request retransmissions (c72 1). Testbed released safe. Records updated: c74_confirmation/SUMMARY.md,
  validation/REPORT.md section 5, HANDOVER, PLAN. Decisions for Philip: forward vs drop the late handshake ACK; the
  E3 difference.
- 2026-10-30 Philip's review of c08c66fac -> new phase (plan rewritten, approved): c75 = c72 + request retries only
  (no late-ACK rows), explicit ACK-behaviour tests on c72/c74/c75 (obsolete ACK = seq, ack, window and options all
  covered by a later forwarded segment; window updates incl. zero-window, keepalives, timing on/off, endpoint
  progress), offline bound of the E3 difference (relay TSval 30 ms ticks: OPERATE 34 ticks after SELECT in 34/36
  trials whatever the outcome), expected-outcome stop policy for recovery blocks, then the eight blocks on c75.
  Wrap replay stays Philip's item (safety stop). Model track running in worktree scratchpad/c75_wt. Step 0 record
  corrections done (c74 README status, 62/64 completeness, classifier = c72 only, wrap coverage precise, stop rule).
- 2026-10-30 evening: model track done and cherry-picked (0e13d7030..b4f5c1013). c75 source 5ca9168d (c72 lines
  519/529 changed; c74 lines 404/405 restored), compiled once, resources identical to c72, gate model_gate_passed with
  verdicts identical to c72, 40-case three-way as predicted (reconnect matches c74: B's READ takes the retry path).
  ACK runs on c72/c74/c75: window update, zero window/reopen (READ outstanding) and keepalives suppressed on all
  three builds (rule violation, inherited); no progress break, but the review showed the model gate cannot fire
  for those (scripted relay ignores windows, no timers): not testable in the model, not cleared (14430daf3).
  Retained hardware captures: 0 such master segments in 498 trials. No c76 (Philip's rule: fix only a demonstrated
  break; no speculative rows). c75 made canonical in the tree; c75_diag_mirror derived and compiled (be52635641),
  static checks pass, resource deltas = c74's; its model evidence (fidelity + 17 drivers) running from
  scratchpad/c75/diag_overlay. Next: diag_gate_compare, README, integration commit, suites, D=date c75_prepare.sh
  then c75_run.sh (scratchpad/c75/).
- 2026-10-30 Philip's scope freeze: c75 is the final candidate; finish the mirror gate, commit c75 as the source
  selected for testing (current_build status selected_for_testing; hardware_qualified only if the existing acceptance
  criteria pass), run the eight blocks once, compare with the existing analysis, wrap replay BLOCKED with its exact
  blocker, one FINAL_RECORD answering his five questions. Window updates/keepalives stay documented, unqualified.
  c75_diag_mirror gate: 17/17 exit 0 first try, verdicts identical to c75 (gate_vs_c75_01.json); differences only the
  T timestamp, re-wait and old-epoch classes of the c75-vs-c72 compare. Suites: 772 passed; analysis 161 passed, 2
  skipped. Procedure scripts in results/analysis/c75_confirmation/procedure/ (E4b and first-request counters reproduce
  the published c72/c74 numbers).
- 2026-10-30 20:10 Philip stopped the c75 run ("scrub everything beyond c72 and lets stop"; chose: revert to c72,
  keep history). Three blocks ran (122797910): strict D20/D5 pass; combined-arm starts 0/32 first requests lost (c72
  2), 7 obsolete handshake ACKs suppressed, no extra relay ACK (c74 4). Run loop stopped after the running block
  restored (verified). c72 restored in p4, current_build and the observation binding; c75 and freeze-gate diagnostic
  tests moved to the historical c75 context. Suites 772 passed; analysis 161 passed, 2 skipped. Closing note in
  results/analysis/c75_confirmation/CLOSING_NOTE.md.
- 2026-10-30 evening: pushed at Philip's request (origin/main c08c66fac -> 1a4cacd74; tag c72-validation-final
  unchanged). HANDOVER rewritten for the stop: c72 is the build, c75 section, open items (wrap replay BLOCKED with
  both causes; window updates/keepalives documented, unqualified). No task open.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-10-31T01:16:23Z -->
### Compaction handoff — 2026-10-31T01:16:23Z
- Git: branch `main`, 10 uncommitted file(s): results/analysis/c74_confirmation/runs/rc01_hw_c74_e4b_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r1_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r2_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r3_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74diag_e2o_20261030_01/ results/hardware/campaigns/rc01_hw_c74_e4b_20261030_01/ results/hardware/campaigns/rc01_hw_c74_recovery_r1_20261030_01/ results/hardware/campaigns/rc01_hw_c74_recovery_r2_20261030_01/ results/hardware/campaigns/rc01_hw_c74_recovery_r3_20261030_01/ results/hardware/campaigns/rc01_hw_c74diag_e2o_20261030_01/ 
- Last verification run recorded: 2026-10-31T00:22:23Z	cd /home/philip/.claude/projects/-home-philip-Projects-DNP3/memory && sed -i 's/origin\/main = 1a4cacd74 (c72 restored a
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.
- 2026-11-02 Philip opened c76: c72 with the READ padding points ONLINE (flags octet 0x01, value 0) instead of
  0x00, so a passive observer cannot pick the padding out by its Offline flag; the master ignores points >= 1024 by
  index. Scope: derive from results/builds/c72/response_only.p4 (pipe-1 egress only: plu.padobj2, plz w0-w2 with
  their block CRCs, the 4 continuation points written over rh appctrl/func/iin, the 32w0 inputs of crc_pl_uc and
  crc_co_c0, and the mixed checksum constant folded into m.len_delta); new constants
  tests/fixtures/vectors/constants_two_read_relay_online.json (never edit existing vectors, profile.py, build.py or
  the template: they are every build's package closure); read_policy_expect.construct takes the continuation points
  from the constants. Then package, compile once (SDK 9.13.2), pin, 17-driver model gate, compare with c72.
  Hardware NOT in this step: dnp3_codec.py:391 (requires 00) sits in the bound checker closure and needs Philip's
  go, as does any SEL-751 run. Before/after pcaps for c72: results/builds/c72/padding_pcaps/ (untracked).

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-02T22:40:50Z -->
### Compaction handoff — 2026-11-02T22:40:50Z
- Git: branch `main`, 20 uncommitted file(s): PLAN.md WORKING_NOTES.md scripts/model/read_policy_expect.py results/analysis/c74_confirmation/runs/rc01_hw_c74_e4b_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r1_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r2_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r3_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74diag_e2o_20261030_01/ results/analysis/c76_model_gate_console.log results/builds/c72/padding_pcaps/ results/builds/c76/ results/hardware/campaigns/rc01_hw_c74_e4b_20261030_01/ 
- Last verification run recorded: 2026-11-02T20:08:37Z	python3 -I -c " import json;d=json.load(open('tests/fixtures/vectors/read_class_templates.json'))['databases'] for db,v 
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-03T19:54:51Z -->
### Compaction handoff — 2026-11-03T19:54:51Z
- Git: branch `main`, 20 uncommitted file(s): PLAN.md WORKING_NOTES.md scripts/model/read_policy_expect.py results/analysis/c74_confirmation/runs/rc01_hw_c74_e4b_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r1_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r2_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r3_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74diag_e2o_20261030_01/ results/analysis/c76_model_gate_console.log results/builds/c72/padding_pcaps/ results/builds/c76/ results/hardware/campaigns/rc01_hw_c74_e4b_20261030_01/ 
- Last verification run recorded: 2026-11-03T19:51:16Z	cd /home/philip/Projects/DNP3-lin-offline; B=results/builds/lean_rows; rm -rf $B; mkdir -p $B/source; cp p4/response_onl
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-04T00:37:33Z -->
### Compaction handoff — 2026-11-04T00:37:33Z
- Git: branch `main`, 20 uncommitted file(s): PLAN.md WORKING_NOTES.md scripts/model/read_policy_expect.py results/analysis/c74_confirmation/runs/rc01_hw_c74_e4b_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r1_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r2_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r3_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74diag_e2o_20261030_01/ results/analysis/c76_model_gate_console.log results/builds/c72/padding_pcaps/ results/builds/c76/ results/hardware/campaigns/rc01_hw_c74_e4b_20261030_01/ 
- Last verification run recorded: 2026-11-04T00:36:50Z	cd /home/philip/Projects/DNP3-lin-offline; python3 - <<'EOF' from pathlib import Path p=Path('docs/RUN_STATE.md'); s=p.r
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-04T16:32:44Z -->
### Compaction handoff — 2026-11-04T16:32:44Z
- Git: branch `main`, 20 uncommitted file(s): PLAN.md WORKING_NOTES.md scripts/model/read_policy_expect.py results/analysis/c74_confirmation/runs/rc01_hw_c74_e4b_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r1_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r2_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r3_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74diag_e2o_20261030_01/ results/analysis/c76_model_gate_console.log results/builds/c72/padding_pcaps/ results/builds/c76/ results/hardware/campaigns/rc01_hw_c74_e4b_20261030_01/ 
- Last verification run recorded: 2026-11-04T16:32:41Z	cd /home/philip/Projects/DNP3-lin-offline && python3 - <<'EOF' from pathlib import Path p = Path('docs/HW_RESULTS_b12_20
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

## 2026-11-04 — Lin lane on hardware, one repository, classifier correction, SEL-787

- b12 qualified on the SEL-751 except the select-window trial (blocks 9 and 10, t3) and the unrun block 10 t2. Every
  padded READ was 293/294 octets with the declared object. Results: docs/HW_RESULTS_b12_20261104.md.
- Philip: everything lives in this repo. The sibling lane, validation and prep folders were moved in (index:
  docs/README.md) and then deleted. The records are commit 29f78ac1e; bulk data is in git-ignored results/lin_runs/.
- Classifier: the operation-target classifier was removed (4744ec3b9) and the paper placeholders added (de95f75a3);
  the device classifier is a5973eba7. The CLAUDE.md rule says the label is the device.
- Lane code merge: uncommitted, test fixes done.
  - c72's gate rerun in place is running (results/lin_runs/c72_inplace_gate_20261104/record.json).
  - Commit only if summarize_v3(results/builds/c72) passes with no blocked reasons.
  - c76's untracked files were moved to Archive/c76_wip/; they blocked every gate closure.
- SEL-787 at 192.168.10.8: ARP and ping OK; DNP3 closed by the relay before any request.
  - Waiting on Philip to set DNPIP1 = 192.168.10.1.
  - Then run results/hardware/native/sel787_first_contact_20261104_01/probe_v2.py, which reports separate versus
    piggybacked ACK.
- Next action: wait for the in-place gate. Then re-pin tests/model/test_abandon_timed.py GATE_RUN to
  results/models/c72/model_abandon_c72_03, rerun the full suites against the baseline, and commit the merge by
  explicit paths.
- Evening:
  - c72's in-place gate passed 17/17 and `model_summary --enforce` reports `model_gate_passed`. The lane merge is
    committed (see git log).
  - SEL-787 (DNP3 address 0): separate ACK on 5/5 READs; record results/hardware/native/sel787_first_contact_20261104_02/.
  - Next: Philip decides the scope of device fingerprinting. Native SEL-751 vs SEL-787 is possible now; the defended
    arms need switch support for relay .8.
- Native CLRT, both relays, 15:17–15:22: 16 alternating blocks × 128 class 0 READs each, all separate ACKs.
  - Naive Bayes BA 0.73/0.84/0.91 (K 8/32/64). Formby GMM (mean, variance) at chance.
  - Record and figure: results/hardware/native/clrt_two_relays_20261104_01/.
  - PRT waits on Philip: control points, unsolicited responses, physical loop.
- Philip: CLRT only for now; PRT later (plan in docs/PRT_PLAN.md).
- Defended plan step 1 done: device profiler (scripts/devices/, devices/), both relays defendable. Next: step 2 (multi-device profile rows + installer).
- Step 2 of the defended two-relay plan (docs/DEFENDED_TWO_RELAY_STEP2_PLAN.md; direction in
  docs/LIN_UNIT_PATTERN_NOTES.md):
  - Done: the standing rule "nothing from memory" (b903bb593); the package-closure guard and the canonical sweep
    (d1dfb5044); the corrected notes (003c58619); T1, the device registry (dda6b7fd3, qa-verifier running).
  - Next: T4 (master and checkers take the device: IP filters, iptables state, integrity schema, per-device sizes),
    then T2a, T3 and T6.
  - Waiting on Philip: where the 147+147 = 294 integrity construction is. Not found in the repo, its history, the
    local data or the c76 archive.
- Step 2 T4 done:
  - checkers (3d56cd673): relay_check, standards, campaign_base and persistence take the block device's IP, READ
    contracts and natives;
  - Vision side (052f124e7): vision_run --device, relay_master, relay_loss state with IPs, the widened capture
    filter in device mode, and the false 'port busy' fix.
  - Configs without a device take exactly the old paths; the byte-identical tests pass.
  - Suite 998 passed, 2 pre-existing errors; c72 model_gate_passed.
  - Next: T2a (explicit response pairing in profile_rows and servable(); this stales c72's gate), T3 (freeze binds
    the device file, preflight readback, MAC check, one device per block, symlink hardening), T0b (TCP profile
    probe, read-only hardware), T6 (analysis device column). Last: c72 gate rerun in place.

- Step 2 T2a, T3, T0b and T6 done (4 Nov, evening):
  - T2a (261c37e53): READ responses paired with image actions by name; servable() refuses b12 + SEL-787.
  - T3 (682deb1ea, 1c14842f6): freeze binds the device file; MAC check per unit; installed rows read back and
    compared with servable(); build refusal before contact; one device per block.
  - T0b (c21fcfda1, 2859aa8f5, 5ce42babd, 46bf9bdf7): TCP profile per device; two read-only re-profiles;
    observer view in results/devices/README.md. Both relays fit the 52-octet header layout. DF (clear vs set) and the
    TCP timestamp value differ on every segment: padding and timing cannot hide them. Scope decision for Philip.
  - T6 (65cfc1cf3): eval_rows device column (legacy rows reproduce sha 29b02822...), split loader, two-device files
    refused by every single-device tool, ack_ms/rt_ms observers on native data (rt_ms BA 0.94 at K 64; ack_ms weak).
  - Deferred to step 3 with b13: T2b, T5, matrix.prepare's device part, per-device watchdog/table/figure sizes.
  - Philip (4 Nov): always invoke karpathy-guidelines for code and tofino-p4 for Tofino work, and improve both
    skills; a draft of the skill changes is in progress (proposals only, reviewed before install).
  - Cold review of step 2 (2 High, 4 Medium, 6 Low) fixed in 46322f97b and 0aa046f98: Vision now gets --device and
    the device files; the standards gate judges the named device; installed rows are checked before traffic; other
    relay-leg hosts are reported; device files name their observation; the canonical sweep has a committed script.
    Not changed, with reasons in 46322f97b: L2, L5, L6 (a per-device CLRT gate needs Philip's decision).
  - c72 in-place gate rerun: 17/17 rc 0, model_gate_passed (7626fa6ef).
  - Step 2 is closed. Philip (4 Nov): b13 normalizes DF and TSval; the integrity image equalizes size and frame
    split (docs/DEFENDED_TWO_RELAY_PLAN.md decisions).
- Step 4 software part (55e65000c): planner placement='split'; both relays 147 + 147 with one g30v4 padding object;
  accepted by dnp3_std, the master's dnp3_codec and the unchanged OpenDNP3 master (lin/split_receiver_gate.py,
  results/devices/split_receiver_20261104). Pre-existing lin failures (split_e*, split_crc_shared, linux_* probes)
  do not import any file changed here.
  - Next: plan b13 with Philip (runtime READ shapes, split re-framing with data CRCs recomputed, DF/TSval).
- b13 common framing (Philip 4 Nov: keep equal size AND framing; prep before timing admission; prefix = fallback):
  - x alone cannot (measured): 243/249 B (228/234 B compact) vs the 160 B egress limit; best of 225 two-frame
    splits 228 B; the natives differ mod 16. Budget map: scripts/devices/split_budget.py, results/devices/README.md.
  - Ingress parses the whole frame (512 B compiles); pipe 0 has no room; the re-cut compiles standalone and inside
    T's pass (b13_probe_t_recut: pipe-1 ingress 9 stages, PHV 88.8%, all tagalong used, new epoch_delta
    clear-on-write warning). See docs/B13_PLAN.md "Assessment so far".
  - Next: add the IPv4/TCP length and checksum, x's 147-octet frame 1, DF/TSval to the probe; else option (B), the
    extra pass. Then model the preparation latency per device.
  - Experiment design draft + power simulation: results/analysis/two_device_design/ (DESIGN.json open_for_philip).
    At D=5 ms, 20.4% / 12.2% of native CLRTs exceed D: b13's handling of late responses decides that leak.
- b13 (Philip 4 Nov: READ only, no SBO, two relays, prefix first): derived from b12 (fd6bc13f2), made canonical
  (8e1031d3a), model diagnostic 62/62 with both relays' real bytes (results/models/b13_diag/model_b13_read_02).
  - 4-5 Nov: the template declares the SEL-787 integrity shape (`derive_b13.py --template`), b13 re-packaged with
    its compile byte-identical (results/builds/b13/PACKAGING.md). **b13's in-place 17-driver model gate passed**
    (results/builds/b13/model_summary_v3.json; runs results/lin_runs/b13_gate_20261104_04; control_timing 02 was a
    bf_switchd start-up timeout, FAILURE note resolved by 03). results/analysis/stage_cut/current_build.json -> b13.
  - Installer and campaign take a block's device (bringup_composite --device/--integrity-action; servable shapes;
    campaign.py per-device padding; matrix native-probe --device). Gate run 03 was refused because the c72 template
    fixture rewrote p4/profile_template.json; the fixture now redirects reads and never writes the file.
  - 5 Nov hardware experiment (Philip: an experiment, not the final): b13_two_relay_read_20261105_02 passed 10/10
    blocks on both relays (docs/HW_RESULTS_b13_20261105.md); _01 stopped on rows.endpoints refusing .8 (fixed).
  - Evaluation running (Philip 5 Nov: 16 repetitions, READ only); see "HANDOFF 5 Nov" below.

## HANDOFF 5 Nov 2026 ~08:40 (session may drop; resume from here)

**Running on hardware, independent of any session** (systemd user unit, linger on):
- Campaign `b13_two_relay_eval_20261105_01`: 128 blocks (64 relay pairs, A-B-B-A), 33,280 READs, started 07:05,
  ~400 s/block, expected end ~21:20. At 08:32: 12/128 completed rc 0, no failure.
- `C=results/hardware/campaigns/b13_two_relay_eval_20261105_01/b13_two_relay_eval_20261105_01`
  - status: `/usr/bin/python3 scripts/hardware/evaluation_campaign.py status $C`
  - stop cleanly: `/usr/bin/python3 scripts/hardware/evaluation_campaign.py stop-after-current $C`
  - It stops at the first failed block (no retries); an unverified restore stops all hardware.
- **Until it ends, do NOT edit any file under scripts/, tests/fixtures/, results/models/, results/builds/b13** (the
  freeze is re-checked before every block). Docs, WORKING_NOTES, lin/ and NEW files are safe.

**After it ends (in order):**
1. Fix `scripts/analysis/eval_rows.py` EXPECTED (fixed c72 READ 65 / SELECT 64 / OPERATE 64; flags every READ-only
   trial). READY and validated on an in-memory copy: `python3 results/lin_runs/post_campaign_b13_eval/apply_eval_rows_patch.py`
   adds `planned(config)` (reads_per_trial + checks.planned_controls); its test is
   `results/lin_runs/post_campaign_b13_eval/test_eval_rows_planned.py` -> copy to tests/analysis/, run, commit.
   Also commit `results/hardware/control/freeze_checks/b13_two_relay_*` with the evidence.
2. `$RESEARCH_PYTHON scripts/analysis/eval_rows.py $C --output results/analysis/b13_eval/rows`
3. F1/F3 per relay x class: `lin/hw_qualification_summary.py . b13_two_relay_eval_20261105_01 --out ...` (device-aware).
4. F4/F5/F6: `scripts/analysis/device_fingerprint.py --rows rows.csv` (positive control, off arm) and
   `scripts/analysis/fingerprint_permutation.py rows.csv --output ... [--feature clrt_ms | ack_ms | rt_ms]`
   (within-pair permutation, Westfall-Young; calibrated 8/200 at 0.05). ACK delay = `--feature ack_ms` (Philip: measure first).
5. F2 (DF, TSval) is expected to FAIL (b13 normalizes neither); report as residual with the frame split.
6. Write docs/HW_RESULTS_b13_eval_<date>.md from committed scripts; commit blocks, campaign dir and control log
   (`results/hardware/control/run_block.log`) by explicit paths.
7. Rerun the cost sweep on the b13 off-arm rows of both relays (power_cost_sweep.py, check 1 in its JSON).

**Preview at 58/128 blocks (exploratory; git-ignored results/lin_runs/b13_eval_preview; Philip chose to run all 128):**
- Formby's unsupervised GMM on window (mean, variance) does NOT separate the relays even on the off arm (accuracy
  0.53-0.55, ARI ~0, K 8/32/64): CLRT clusters cannot show the defence on this pair; use the supervised observer.
- Supervised naive Bayes, exploratory split (train reps 1-4, test 5-7; NOT the pre-stated 1-8/9-16), K = 8:
  CLRT off 0.60-0.73, size_only 0.63-0.77, timing_only 0.50-0.54. ACK delay (ack_ms): off/size_only ~chance,
  timing arms 0.54-0.71 (K 32: 0.58-0.83) -> the held ACK moves the leak from CLRT to request->ACK (rule R target).

**Done today (commits):** cb3293b86 installer admits the --device relay; a86d4905b/dd297672d 10-block experiment on
both relays (docs/HW_RESULTS_b13_20261105.md); e1ba3dbc6 CLRT spread is not ACK jitter or a release tick
(scripts/analysis/clrt_anchor_check.py); ae29996aa evaluation definition + stated falsifiers (docs/B13_PLAN.md);
e12bb4081 F5/F6 permutation test; 0f4895d72 ACK-delay design; 361e9525b cost sweep.

**Philip's decisions 5 Nov:** draft 10-block matrix; claim scope "equal size, framing differs"; hardware go (probes,
matrix, evaluation 16 reps); ACK delay measured first as a residual; CLRT-spread cause later; "this is an experiment
and not the final"; do not stop agents.

**Research results (for Philip's decisions):**
- ACK delay (docs/ACK_DELAY_DESIGN_20261105.md): b13 releases the relay's ACK when the response reaches T
  (p4/response_only.p4:4201), so request->ACK = the relay's response time (TV distance between relays 0.207 vs
  0.079 for the native ACK). Recommended rule R: ACK at request + A (A = 10 ms), response D after; late 36/24 of
  2,048 at D = 5 (mostly first READs). DECISION NEEDED: it reintroduces the request anchor removed 25 Oct.
- Cost (results/analysis/two_device_design/cost_sweep_20261105/): precision is set by pairs, not READs; keep 16
  pairs; use 130 READs/arm (+0.36 h, better on every measure); 97.5% of block time is 4 cold bring-ups per block.
- Framing: the relays' integrity responses differ only in the last object, g30v4 21 vs 23 points (4 app octets ->
  134 vs 140 on the wire). Equal framing still needs a full re-parse of the native frame (Tofino cannot append after
  unparsed payload) -> step 2 after SBO removal.
- CLRT spread +/-1.7 ms about D (same in b12, both relays): not relay ACK jitter (corr ~0), not a periodic tick
  (normal-like); cause UNVERIFIED (needs switch-side release timestamps).

**Research finished 5 Nov (committed):**
- a941dded5 step 2 probe: b14 = b13 without SELECT/OPERATE compiles (180 named removals; one parser-checksum parity
  fix W1); pipe-0 PHV 122 -> 100 (32-bit 64 -> 58), pipe-1 PHV 107 -> 85; the T-pass equal-framing re-cut FITS on b14
  (PHV 79.9% vs 89.7% on b13). Not yet run on the model (wait for the campaign's freeze to lift). Open: frame-2
  length/checksum, x's 147-octet frame 1; b14 forwards a length-97 FIN/RST that b13 dropped.
- d5ccadbe4 one-bring-up design (docs/ONE_BRINGUP_DESIGN_20261105.md): four arms as consecutive connections on one
  install and port; block ~205-236 s vs 394 s (campaign 7.5-8.6 h vs 14.2 h); needs RST close between arms (graceful
  TIME-WAIT 62-64 s) and a new set_padding.py; four concurrent ports do not fit (N connection tables 4/2/2).
  DECISIONS: RST close for evaluation arms; keep the arm rotation or use a balanced (Williams) order.

## STOP 5 Nov 15:43: evaluation stopped at block 77/128 (unsafe_restoration, unrelated port)

- `b13_two_relay_eval_20261105_01` phase `stopped`, stop_reason `unsafe_restoration`: 76 blocks completed rc 0,
  `e077_d15_r10` failed rc 2, 51 unexecuted (state.json; watcher output 15:45).
- e077's four arms all ran rc 0 (run_block_run.out); freeze check ok (freeze_check.json, 728 files, none changed).
- The ONLY restoration failure: `$PORT` differs from the pre-run snapshot. Diff of
  `..._e077_d15_r10_prerun.json` vs `restore_verify_postrun.json`: dev_port 10 (15/2, 25G) `$PORT_UP` True -> False;
  config fields identical; the other 19 port entries equal. dp9 (Vision 15/1) and dp64 (relay 33/0) up in both.
- dp10 is not on the experiment path (ports 9, 64, loops 48/180/182). It has been up and unidentified since October
  (memory sel787-discovery). Across all 77 blocks dp10 was up before and after, except e077 after.
- Not a restore-timing race: post-run snapshot is 62.5 s after the last arm's after-snapshot in e077, same as all
  blocks (62.3-63.8 s). Cause of the link drop UNVERIFIED (needs a switch/neighbour read).
- Reviewed recovery: `evaluation_campaign.py reconcile $C e077_d15_r10` reruns restore_verify afresh (read-only
  switch/Vision contact) and clears the flag only if it passes, i.e. only if dp10 is up again. `resume` then starts
  at e078; e077 stays failed (no rerun). Deadline = start + 24 h. BOTH need Philip's go (hardware contact).
- Interim analysis on the 76 blocks (git-ignored, frozen scripts untouched): patched COPY
  `results/lin_runs/eval_rows_interim.py` -> `results/lin_runs/b13_eval_interim_76/rows` (19,760 READ rows, 0 problems).

- Interim results on the 76 blocks (EXPLORATORY: pre-stated split train 1-8 / test 9-16, but only test rep 9
  complete and rep 10 for D5/D10; at D15/D20 one test rep, so bootstrap intervals collapse to a point):
  - F1 sizes: every padded READ 293 (202+91) / 294 (.7 160+134, .8 154+140); native 91 / 134 / 140; 308/308
    trials ok, standards ok in all 77 blocks incl. e077 (`b13_eval_interim_76/qualification`).
  - F5 (perm_*.log, 10,000 permutations): no cell family-wise significant for clrt_ms, ack_ms or rt_ms
    (min p_fw 0.17). F6 pooled: none within 0.05 of chance; rt_ms combined 0.677 [0.635, 0.719], timing_only
    0.667 [0.635, 0.708] (request->response still leaks, consistent with the held ACK).
  - Positive control (off arm, clrt_ms, pre_deployment, K 8) only 0.59-0.69: the test set is too small to judge.
  - => the remaining 51 blocks carry most of the test set; the stated F4-F6 analysis needs them.

- 15:53 reconcile (Philip: "Reconcile now"; "Continuation, 50 blocks") REFUSED, flag still set
  (`campaigns/b13_two_relay_eval_20261105_01/reconcile_e077_d15_r10_20261105T205327Z/`): Vision unreachable (ssh
  rc 255, "No route to host" from gambit) and `$PORT` now 15/2 (dp10) DOWN, 15/3 (dp11) UP (pre-run: dp10 up, dp11
  down). Philip: "Vision is off and may need a restart". Vision was up at 15:43 (e077's restore ping rc 0).
- `resume` cannot continue a stopped campaign ("campaign is terminal; no replacement or retry",
  evaluation_campaign.py launch_controller). Continuation = new campaign:
  - 9d7d5fc67 eval_rows planned(config) (the post-run step 1; campaign terminal so its freeze no longer gates).
  - b6124f8b4 definition `b13_two_relay_eval_cont` = the same expansion from block 79 (e079_d20_r10..e128_d20_r16,
    25 pairs, 13,000 READs; ids/ports/configs as _01 planned; pair D15 r10 not repeated).
  - Prepared offline (prepare + freeze + 50 plan-only dry runs, same commands as _01):
    `results/hardware/campaigns/b13_two_relay_eval_cont_20261105_01`. NOT init/started.
- To launch (needs: Vision back, then a passing reconcile of e077):
  1. Read-only check of Vision after its restart: mgmt address (.19 or .166), `ip netns` has ns_vepa_a/ns_vepa_b,
     mvB route 192.168.10.0/24 src .62, offloads/coalescing vs scripts/hardware/restore_baseline/*. Aug lesson:
     runtime `ip addr add` addresses did not survive a reboot; the namespace setup script is no longer in the tree.
  2. Switch lanes must match the pre-run snapshot again (15/2 up, 15/3 down) or Philip decides on the baseline.
  3. `/usr/bin/python3 scripts/hardware/evaluation_campaign.py reconcile $C e077_d15_r10`
  4. `evaluation_campaign.py init $CONT/manifest.json && evaluation_campaign.py start $CONT/b13_two_relay_eval_cont_20261105_01`
     (~50 x 403 s = 5.6 h).

- 16:00-16:07 (Philip: "Rebuild, reconcile, start"):
  - Vision back 16:00:55 on 10.10.54.19 (rebooted; kernel unchanged 6.8.0-147). Previous boot's journal ends
    20:43:43 UTC = e077's last check, no shutdown sequence (abrupt stop; cause UNVERIFIED).
  - Namespaces were gone; rebuilt with Vision's `/home/decps/pad58b_20261011/vepa_namespaces.py` (sha256 92d2efe6 =
    committed d3d2fe634 copy): `--check` "as recorded". Coalescing/offloads/CPU latency match baselines.
  - Continuation prepared: freeze 658 files; 50/50 dry runs clean (25 per relay, right actions); its 50 configs
    equal _01's planned configs except the campaign name. NOT init/started.
  - Reconcile 21:06 UTC REFUSED (`reconcile_e077_d15_r10_20261105T210628Z`), two differences left:
    1. `$PORT`: 15/1 (dp9) up as before; 15/2 (dp10) down + 15/3 (dp11) up, vs pre-run 15/2 up + 15/3 down.
       15/3 was already live at 20:53 while Vision's OS was off (NIC standby; dp9 also kept receiving), and
       15/2 has been dark since 15:43 => most likely Vision's second SFP now sits on the leg for 15/3.
    2. ns_vepa_b route now `proto kernel` (kernel connected route) vs baseline user route; same forwarding.
  - Philip's answers: "Vision as 2 sfp ports and both are up"; "15/1 is up". OPEN for Philip: move the second SFP
    back to 15/2 (then I rewrite the route as a user route and reconcile), or a reviewed reconcile extension that
    accepts link changes only on ports outside the experiment, or stop.
  - (21:05 refusal `..._210553Z`: "evaluation units still running" = the continuation's dry-run reservations.)

- 16:15 lane watcher started as user unit `b13-cont-launch`
  (`results/lin_runs/b13_cont_launch/launch_when_lanes_match.py`: read-only `aux/live_snapshot.py` every 90 s; when
  15/0 down, 15/1 up, 15/2 up, 15/3 down, 33/0 up twice 30 s apart -> route rewrite, Vision state = baseline,
  reconcile e077, init + start _cont; stops on any mismatch). At 16:15 the lanes read 15/0 up, 15/1 DOWN, 15/2 down,
  15/3 up (master port dp9 down while cables were being moved). Philip: cables are numbered 1-4; told him cables
  2 (master SFP) and 3 (second SFP) in Vision, 1 and 4 unplugged (assumes cable n = lane 15/(n-1); unverified).
- 16:17 PAUSED (Philip: "pause so we fix the testbed"): watcher stopped before any action; no campaign, snapshot or
  watcher process running; testbed ownership active False, unsafe_restoration True (blocks every campaign start).
  To resume: `systemctl --user reset-failed b13-cont-launch; systemd-run --user --unit=b13-cont-launch
  --working-directory=$PWD /usr/bin/python3 $PWD/results/lin_runs/b13_cont_launch/launch_when_lanes_match.py`
  After _cont starts: `post_run_analysis.py` (same dir) waits for it to end, then eval_rows on both campaigns,
  qualification, pooled rows (refuses a block id from two inputs), device_fingerprint + fingerprint_permutation x3.

- 16:22 RESUMED (Philip: "cables 2 is on first port and cable numbered 3 is in second. Calbes 1 and 4 are
  unplugged"): lanes 15/0 down, 15/1 up, 15/2 up, 15/3 down, 33/0 up = e077 pre-run state (so cable n = lane 15/(n-1)).
  - Vision: up 22 min, namespaces "as recorded". ns_vepa_b route rewritten via `sudo -n python3` (sudo -n allows
    python3 only, not ip): `ip netns exec ns_vepa_b ip route replace 192.168.10.0/24 dev mvB scope link src
    192.168.10.62` -> one route, `proto kernel` gone. `vision_run.py state` == restore_baseline/vision_state.txt.
    (launch_when_lanes_match.py's `sudo -n ip ...` would have failed; it was not used.)
  - Reconcile PASSED: `reconcile_e077_d15_r10_20261105T212249Z/reconciliation.json`; restore_verify ok, no
    failures, ping .1 -> .7 0% loss. Ownership: active False, unsafe_restoration False.
  - Continuation STARTED 16:22: `b13_two_relay_eval_cont_20261105_01` (controller unit
    dnp3-eval-b13_two_relay_eval_cont_20261105_01-f28d9704be11-controller-1), first block e079_d20_r10, ~5.6 h.
    Watch: `watch -n 30 /usr/bin/python3 ~/Projects/DNP3/results/lin_runs/watch_b13_cont.py`
  - Post-run analysis unit `b13-post-run` (post_run_analysis.py) waits for it to end, then writes
    results/analysis/b13_eval/{rows_01,rows_cont,rows_pooled,qualification_*,fingerprint_*,perm_*}; log
    results/lin_runs/b13_cont_launch/post_run.log. Then: review, write docs/HW_RESULTS_b13_eval_<date>.md, commit.

## OVERNIGHT 5-6 Nov (Philip: "I will leave you to run overnight") -- plan: docs/B13_PLAN.md "Overnight plan" O1-O6

- Split questions (S1-S2, evidence rule: real relays and hardware captures only; no software-endpoint or synthetic pcap):
  - S1 DONE (486f85b97): `scripts/analysis/split_answers.py --trials` on all 304 `_01` trials ->
    `results/analysis/split_answers/S1_eval_20261105_01.json`: 19,760 READ responses, every one ONE TCP packet; padded
    293 = 202+91 (both), 294 = 160+134 (.7) / 154+140 (.8), one application fragment (FIR..FIN) across both frames.
  - S2 driver `scripts/devices/split_probe.py` (6d9616cd1); unit `b13-s2` (results/lin_runs/b13_cont_launch/
    s2_after_eval.sh) runs it after the continuation ends -> results/hardware/split/s2_20261105_01/<relay>/{in,out}.pcap
    and results/analysis/split_answers/S2_<relay>_20261105_01.json; log s2.log.
- Units running: dnp3-eval controller (_cont), `b13-post-run` (analysis after the run), `b13-s2` (split capture after the run).
- Next offline (no frozen file edits before the run ends): O5 efficiency audit, O4 full-run resource review; O3 after O1.
- Evening progress: HANDOVER.md top section rewritten for 5 Nov night (8c962d200).
  - O5 draft `docs/EFFICIENCY_REVIEW_20261106.md` (5e8e261ff, b906dcf73): p0 32-bit PHV 64/64 is the binding limit;
    SBO costs p0 42 SRAM / 6 W containers / 15 tables; only N has stage slack (10 placed vs depth 8); evidence storage
    860 MB = master.json 41% (each response hex x5, pretty-printed) + switch snapshots 40% (pre-run identical across
    30 blocks) vs pcaps 1.1%; 7 DNP3 CRC copies (several deliberate: standalone agents, independent checkers, bound
    closures).
  - O4 draft `docs/FULL_RUN_RESOURCE_REVIEW_20261106.md`: measured block pace c72 READ+SBO 404.1 s vs b13 READ 400.8 s,
    so SBO ~3 s/block; bring-ups dominate; one-bring-up 7.5-8.6 h vs 14.4 h; SEL-787 SBO never run (smoke first).
  - split_answers.py now reuses dnp3_std.frame_length (d5eedf1eb, S1 unchanged).
- R (Philip: code review + cut inefficiencies BEFORE the two-relay READ+SBO run) added to the plan as a required
  gate (6ac405e76). R1 `docs/CODE_REVIEW_20261106.md` (88efb03b3, f55ef5ad7):
  - b13 already carries SBO and gates; what is missing is headroom (p0 32-bit PHV 64/64).
  - SBO's p0 cost = 7 x 32-bit identity-compare inputs + decoy_on/off (b14 derivation). Options keeping SBO: A hash
    of the tuple (probabilistic; Philip decides), B move the check to pipe 1 (28 free W there), C overlay pragmas.
  - The compiler ALREADY overlays SBO compares with READ CRC fields by live stage (W39/W40/W44), so C adds little;
    remaining targets W46 (m.compare_real_links) and W55 (m.compare_real_tcp_ports): probe b15_probe_pair_inputs
    after O1-O2.
  - CORRECTIONS tonight: (1) phv.json does not list stateful-ALU inputs as reads, so "no read" != dead; (2) the 14
    "Ignoring pragma" warnings are per pipe and each pragma still applies in the other pipe: none is dead (8eb2104ac).
  - Compile probe cost: about 67 s (b14 manifest elapsed_seconds 66.8, nice -n 19).

## NIGHT RESULTS 5 Nov (O1-O3 DONE)

- `_cont` 50/50 rc 0 (16:23-21:58). Pooled 126 blocks / 63 pairs / 32,760 READs, rows sha256 9a12ccbe...
  (reproducible from scratch with scripts/analysis/pool_rows.py). Evidence c80a42f8f, analysis 41745b1ec.
- docs/HW_RESULTS_b13_eval_20261105.md (f25fb77ee): F1 holds (293/294 both relays), F2 fails as expected (DF clear
  on .7, set on .8; TSval ~1000/s both), F3 holds (medians D+0.002..0.011 ms), F4 passes (off arm K8 0.69-0.85, all
  intervals > 0.5), F5 not falsified (8 cells, min p_fw 0.396), F6 within 0.05 of chance (0.482 / 0.492). Residual:
  ack_ms pooled ~0.586, rt_ms combined D20 p_fw 0.0093 -> rule R. Formby GMM degenerate (retransmission outliers),
  separates nothing even on off.
- docs/SPLIT_ANSWERS_20261105.md (90d795197): our padding >292 = 2 link frames in 1 TCP packet (32,760/32,760); each
  relay's own large READ (347 = 292+55, 369 = 292+77) = 2 TCP packets, one fragment, gap median 0.677 / 0.528 ms,
  each piece ACKed by the master, seq contiguous; CLRT ends at the last piece; whether the relay waits for the ACK is
  not decided by this capture. Test pinned on S2 (9b1aac4bc).
- R5 DONE (5d7ab3c7a): vision_run writes master.json compact without received_frames_hex, received_wire_hex,
  response_objects (1.71 MB -> 0.16 MB on a real trial, identical relay_check report). A first 5-field version broke
  relay_check (run-time names `prefix + '_frames_hex'`); the real-trial test caught it.
- R2/R3: no b15 built: no behaviour-preserving, measurable data-plane cut (docs/CODE_REVIEW_20261106.md status);
  options A/B (SBO identity hash / pipe 1) wait for Philip.
- Cost sweep rerun on all 76 `_01` blocks -> results/analysis/two_device_design/cost_sweep_20261106 (running).
- O6 DONE: docs/MORNING_REPORT_20261106.md (7570ce072). Also: secondary strata by read class (d33f34f54: CLRT
  defended in both classes; ack_ms family-wise significant in 4 of 16 cells, 0.80-0.84) and two figures for Monday
  (297879026: fig_split_timeline, fig_clrt_ecdf). Overnight plan complete; decisions wait for Philip (morning report).

## b15 (DF normalization) 6 Nov, after the morning report

- F2 residual (DF 0 on the SEL-751, 1 on the SEL-787): b15 = b13 + DF set on every relay-to-master packet (E, m.dir == 1;
  dir 1 = relay->master, verified: classify_fwd commits padded images on dir 1, rev_conn sets 2). First probe used
  dir 2 (wrong direction) and an OR in the deparser condition (Tofino needs one bit); both corrected before compiling.
- Compile: stages/32-bit PHV as b13; +1 PHV container, +1 table, +1 gateway (results/builds/b15_probe_df). Package
  verified (3e63a2cf1). Model gate REFUSED before any driver: action_observations.json pins b13's source sha; re-pinning
  invalidates b13's gate -> Philip's decision (results/builds/b15/PACKAGING.md step 3).
- Model vectors are built with DF set (scripts/model/vectors.py:24,46); drivers replaying SEL-751 captures (DF 0) are
  where a mismatch could show. If a driver fails on DF, stop: fixing expectations edits the c72/b13 gate closures.
- Rule R (ACK delay) not implemented: Philip's decision (reintroduces the request anchor).

## CURRENT STATE 6 Nov morning (resume here)

- Overnight plan O1-O6 complete; summary docs/MORNING_REPORT_20261106.md; state in HANDOVER.md (top section).
- Results: docs/HW_RESULTS_b13_eval_20261105.md (CLRT defence holds on both relays), docs/SPLIT_ANSWERS_20261105.md
  (Dr. Lin's questions, relay pcaps), figures results/analysis/b13_eval/figures/.
- Open residuals: ACK delay (rule R, Philip) and DF (b15 built and tested, `3e63a2cf1`/`1d437fa51`; its model gate needs
  the observation map re-pinned, which invalidates b13's gate -> Philip).
- Nothing running; testbed free and safe; nothing pushed (origin main 182e13625).
- Waiting for Philip: the six decisions in the morning report. Do not start hardware, edit gate-closure files or change
  the current build before he decides.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-05T20:39:20Z -->
### Compaction handoff — 2026-11-05T20:39:20Z
- Git: branch `main`, 368 uncommitted file(s): PLAN.md results/hardware/control/run_block.log 2026_NSDI_Defending Image results/analysis/c74_confirmation/runs/rc01_hw_c74_e4b_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r1_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r2_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74_recovery_r3_20261030_01/ results/analysis/c74_confirmation/runs/rc01_hw_c74diag_e2o_20261030_01/ results/builds/b13_w1_check/out/bfrt.json results/builds/b13_w1_check/out/events.json results/builds/b13_w1_check/out/frontend-ir.json 
- Last verification run recorded: 2026-11-05T19:45:19Z	/usr/bin/python3 /home/philip/Projects/DNP3/results/lin_runs/watch_b13_eval.py; date +%T; grep -E '"active"|unsafe' ~/.l
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

## 7 Nov: NSDI-style schematics (figures only; paper text untouched)
- Philip asked for Securitas (NSDI'26) Figs. 4-7 redrawn for NOMAD in draw.io. New folder
  `paper/figures/nsdi_adapt/`: four `.drawio` sources + SVG/PDF/PNG, `build.sh`, `check_figures.py` (gates),
  `PROVENANCE.md` (every label -> b13 source/device file/paper line), `preview.pdf` (IEEEtran, natural size).
- Content is b13 (Philip's choice). Not wired into `paper/main.tex`; nothing committed.
- 8 Nov: workflow figure redrawn as Dr. Lin's board chain, as functions: U = E(P), P' = R(U), O = T_D(P'); D marked in the output.
  Formulas are HTML rich text (Times italic, <sub>/<sup>; MathJax dropped: it rendered differently in the editor),
  so that figure is exported straight to PDF by draw.io (`--scale 1.3888889` = 1 pt per unit);
  `gen_workflow.py` generates it and asserts causal timing. Independent audits of all four figures done.

## 10 Nov: repository review and index fix
- `results/current.json` indexed c72; it now indexes b13 and keeps the c72 record under `previous_c72` (4f7f08253).
- `.gitignore` covers the SDK `out/` trees of four compile probes (90d900013); uncommitted paths 218 -> 33.
- Not done: moving the `p4/response_only_*` variants. About 30 `lin/` tests and two `scripts/model` files name those paths.
- Open: `paper/figures/nomad/` is deleted in the working tree, while `paper/sections/03_overview.tex:68` and
  `05_strategies.tex:31` still include two of its figures. Restore with `git checkout -- paper/figures/nomad`, or rewire.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-10T16:11:13Z -->
### Compaction handoff — 2026-11-10T16:11:13Z
- Git: branch `main`, 33 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-10T15:17:08Z	S=/tmp/claude-1002/-home-philip-Projects-DNP3/bd1675df-e394-4d10-82cf-1e62a0582c1b/scratchpad; timeout 200 git grep -h -
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-12T05:20:37Z -->
### Compaction handoff — 2026-11-12T05:20:37Z
- Git: branch `main`, 33 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-12T05:18:30Z	cd /home/philip/Projects/DNP3-primitives && cat > scripts/devices/model_length_class_read.py <<'EOF' #!/usr/bin/env pyth
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-12T13:30:28Z -->
### Compaction handoff — 2026-11-12T13:30:28Z
- Git: branch `main`, 33 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-12T12:32:39Z	cat >> /home/philip/.claude/projects/-home-philip-Projects-DNP3/memory/general-read-primitive-20261110.md <<'EOF' **12 N
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-12T23:45:49Z -->
### Compaction handoff — 2026-11-12T23:45:49Z
- Git: branch `main`, 33 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-12T23:38:29Z	cd /home/philip/Projects/DNP3-primitives && python3 -m py_compile scripts/devices/model_concurrency_limit.py && echo "co
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-13T09:01:46Z -->
### Compaction handoff — 2026-11-13T09:01:46Z
- Git: branch `main`, 33 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-13T08:54:46Z	cd /home/philip/Projects/DNP3-primitives; python3 - <<'EOF' from pathlib import Path p=Path('/home/philip/Projects/DNP3-
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-13T17:53:10Z -->
### Compaction handoff — 2026-11-13T17:53:10Z
- Git: branch `main`, 33 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-13T16:59:10Z	cd /home/philip/Projects/DNP3-primitives; cat >> WORKING_NOTES.md <<'EOF' - 13 Nov ~17:05Z CHECKPOINT (primitive lane, m
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-14T13:51:38Z -->
### Compaction handoff — 2026-11-14T13:51:38Z
- Git: branch `main`, 33 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-14T13:31:37Z	cd /home/philip/Projects/DNP3-primitives; python3 - <<'PYEOF' from pathlib import Path p = Path('docs/G4B_DESIGN.md'); s
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

## 2026-11-27 — ONR review deck: draw.io figures and two results slides

Workspace copied from Windows to `onr_review/` (821/821 files match its SHA256SUMS; untracked). New deck
`onr_review/output/ONR_Project_Review_20261127/ONR_Project_Review_Problem_and_Results.pptx` (12 slides) built from the
26 Nov deck by `onr_review/tmp/onr_review/{pcap_recompute,build_review_figures,assemble_deck}.py`; draw.io source
`ONR_Review_Figures.drawio`; hashes and commands in that folder's `MANIFEST.json`. Slides 3 and 6 and all slide text
unchanged (Philip). Independent PCAP decode agrees with verified.json on all 20 READs. Open point for Philip: the
protected replies use qualifiers 0x17 and 0x18 for static objects; IEEE 1815-2012 Tables 4-7, 14-2 and 14-4 list
00/01 for these, so other masters may reject them. No hardware traffic, no commit.

Update (Philip): data charts come from matplotlib, diagrams from draw.io. Slides 10-12 now use
`onr_review/tmp/onr_review/plot_review_results.py` (writes `figures/chart_data.json`); the draw.io file keeps the
four diagram pages of slides 4 and 7, whose PNGs are byte-identical to the previous build. MANIFEST refreshed.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-27T14:27:08Z -->
### Compaction handoff — 2026-11-27T14:27:08Z
- Git: branch `main`, 34 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-27T13:33:08Z	cd ~/Projects/DNP3; cat >> WORKING_NOTES.md <<'EOF' ## 2026-11-27 — ONR review deck: draw.io figures and two results sli
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.

## 2026-11-28 — ONR review deck v3: size story, 10 slides

Philip asked for a size-only rebuild: background, polling, DNP3 objects and control events, padding, ADD/SPLIT and
the probability model, the Tofino pipeline, and a Formby-style size plot (mean vs variance), before and after.
Deck: `onr_review/output/ONR_Project_Review_20261128/ONR_Project_Review_Size.pptx`. Diagrams are in
`ONR_Size_Diagrams.drawio`; commands and hashes are in that folder's `MANIFEST.json`. Scripts are in
`onr_review/tmp/onr_review/`: `size_fingerprint.py`, `build_v3_diagrams.py`, `plot_v3_results.py`,
`assemble_v3_deck.py`. All 800 Poll Privacy and Four Modes replies were re-decoded from 160 PCAPs and matched their
ledgers.

**Finding for Philip:** after ADD/SPLIT, 5-reply windows of Poll A and Poll B overlap. The means still differ by
about 2 B (83.3–83.6 vs 85.5–85.8), so 25-reply windows separate on the SEL-751A. The SEL-787 windows still touch at
84.52. Closing the gap would need s/P chosen per poll. No hardware traffic, no commit.
Update the same day, after the Windows handoff (`onr_review/output/ONR_Poll_Privacy_20261128/handoff/ADD_SPLIT.md`).
My decode matches its numbers. Changes to the deck:
- Slide 4 has the IEEE Figure 4-9 back.
- Slide 7 shows s_i as +2/+2/+1.
- Slide 8 states its population and gives the 39 % plainly; the tests and their populations are in the notes, and the
  six-size test gives p = .033 on the SEL-787.
- Slide 9 now says the paired build rewrote 200 of 200 replies (I had said 300).
- Slide 10 leads with 59/100 and 67/100 shared sequences.
Second update (Philip's review):
- Reused figures: the threat-model figure (`fig_observation`), the August testbed row on slide 6 (this replaces Dr.
  Lin's Figure 2) and `Tofino Pipeline2`, with only its size label changed to ADD / SPLIT.
- Result charts redone in plain matplotlib in the NSDI 2026 paper's style.
- Slides 4 and 5 decluttered, run dates removed from slides, and reply counts dropped from slide 8.
- Slide 6 is now text only: 'The idea' and 'Why it matters' (Philip, same day).
- 2026-11-29: the deck file on Gambit had been overwritten with a truncated copy (425,984 B, not a zip) at 21:37:44 on 28 Nov, after the build; Syncthing mirrors /home/philip. Rebuilt from the unchanged scripts; assemble_v3_deck.py now saves atomically.
- 2026-11-29: Philip's edited deck kept as is; corrected copy ONR_Project_Review_Size_20261129.pptx (finalize_v3_deck.py): empty click removed (s2), sentences finished (s3, s5, s9), s9 chart states aligned, conclusion slide written, notes restored.
- 2026-11-29: per Philip, no speaker notes and footer 'Project Review' only (slide master); corrected deck regenerated.
- 2026-11-29: slide 4 now carries the paper's Definitions 1 and 2 (network event, control event) on its single click.

<!-- AUTO-HANDOFF (PreCompact/auto) 2026-11-29T16:46:21Z -->
### Compaction handoff — 2026-11-29T16:46:21Z
- Git: branch `main`, 34 uncommitted file(s): PLAN.md WORKING_NOTES.md paper/figures/nomad/SCHEMATICS.sha256 paper/figures/nomad/fig_nomad_components.drawio paper/figures/nomad/fig_nomad_components.pdf paper/figures/nomad/fig_nomad_components.png paper/figures/nomad/fig_nomad_components.svg paper/figures/nomad/fig_nomad_timeline.drawio paper/figures/nomad/fig_nomad_timeline.pdf paper/figures/nomad/fig_nomad_timeline.png paper/figures/nomad/fig_nomad_timeline.svg paper/figures/nomad/fig_psa_pipeline.drawio 
- Last verification run recorded: 2026-11-29T15:52:02Z	cd /home/philip/Projects/DNP3/onr_review/output/ONR_Project_Review_20261128 && S=/tmp/claude-1002/-home-philip-Projects-
- RESUME: re-read the Task/Status/Next-action sections above; trust this file over recollection.
