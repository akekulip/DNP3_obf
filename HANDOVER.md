# Current handover (2026-11-30)

For a single, dated entry point with the present code, one-switch topology, exact PCAP and SDK evidence, receiver checks, presentation sources, Git state, verification commands and outstanding work, start with [CLAUDE_HANDOFF.md](CLAUDE_HANDOFF.md). The older sections below remain historical records.

The current one-Tofino fixed-profile lab image is [metadata_candidate.p4](p4/matched_integrity/metadata_candidate.p4), source SHA-256 `7ac58866e589418eece08228a47448541f19689b4a4d588731cc74aa41428b5d`. [Its hardware record](results/matched_metadata_hardware_20261130/README.md) includes the exact compiled image, SDK reports, eight unfiltered PCAPs, four strict transaction audits, full switch snapshots, readbacks, and restoration receipts. On each of the SEL-751A and SEL-787, NOMAD off and on completed ten integrity READs plus ten G12V1 SELECT/OPERATE pairs per mode on one connection. The physical setup is **one Tofino at the outstation**: port 64 receives from the relay, port 9 forwards directly to the unchanged master, and port 10 is a passive ingress capture copy. No second switch or master-side de-padding exists. All four reference switch restorations passed.

The new image validates the incoming TCP checksum before rewriting, bounds the held ACK/reply fallback at 300 ms, and makes protected atomic relay IPv4 IDs zero with DF set. The SDK fault and long-session checks passed on both relay profiles. On hardware, protected ADD/SPLIT counts were 5/5 and 4/6, all 80 SELECT/OPERATE replies reported success, and ACK-to-first-READ medians were 5.015/5.017 ms. This is one matched integrity workload with synthetic points; it does **not** prove device indistinguishability or plug-and-play receiver behavior. Protected request-to-ACK medians are 7.711/2.782 ms, TCP timestamp residues and genuine plaintext values differ, and no physical PRT feedback was measured. An [offline OpenDNP3 qualifier replay](results/representation_master_20261130/README.md) accepted eight no-synthetic-point encodings per relay, but that candidate has not been compiled or run on Tofino.

Next design gate: state the observer features and test device-model prediction on independent connections; stop using a single equal frame length as a privacy proxy. To meet unchanged-master compatibility, replace synthetic points only after a compiled, live-value-preserving representation or genuine-point split passes a configured-master database/alarm test. Do not infer production behavior from the custom lab master or the offline OpenDNP3 callback. The P4 ingress already uses 12 stages, so test compiler fit before proposing a qualifier-width recipe. Other relay responses still pass through and general DNP3 coverage remains open. Read [device privacy scope](docs/DEVICE_PRIVACY_SCOPE_20261129.md) before making a new claim.

## Previous one-Tofino safety image · 29 November

The preceding single-Tofino lab image is [the checksum-validated, hold-bounded matched ADD/SPLIT source](p4/matched_integrity/safety_candidate.p4), SHA-256 `d581b215…`. It rewrites the two tested integrity READ layouts from the SEL-751A and SEL-787, while keeping genuine point bytes. On each relay, 10 native and 10 protected READs ran on one connection per mode, with one native SELECT/OPERATE pair after each READ. The four arms produced eight full unfiltered PCAPs; the protected arm used 167 B ADD or 154 B + 20 B SPLIT link frames and a roughly 5 ms ACK-to-first-reply interval.

[Hardware result, source and exact evidence](results/matched_safety_hardware_20261129/README.md). The TCP-checksum and 100 ms held-packet expiry fault cases passed in the SDK model for both relay profiles. The hardware run used valid relay traffic and restored the reference switch configuration after every arm. The matched layouts still contain synthetic points, and plaintext values, request-to-ACK, command timing, TCP timestamps and IP IDs can still identify the relay. This is a fixed integrity-READ profile, not universal DNP3 coverage.

An independent [OpenDNP3 replay of the hardware bytes](results/matched_master_replay_20261129/README.md) accepted all 40 READs, but delivered every synthetic point to the application callback: 46 added-point callbacks for the protected SEL-751A arm and 24 for the SEL-787. It did not test a configured operator database, alarms, or historian. The protected plaintext G30V4 values at indices 21–22 were `(0, 0)` versus `(10, 60)` in all ten replies per relay. The current result does not establish device indistinguishability. [Compatibility analysis and an earlier representation-only probe](docs/POINT_PADDING_COMPATIBILITY_20261129.md) remain offline evidence, not a current size target.

An explicit-range OpenDNP3 replay asked only for G1V2 point 0 on each scan. All 20 protected scans succeeded, and the same 70 added-point callbacks arrived. Thus the independent test stack accepted these bytes but did not discard unrequested points before its application handler. The test master suppresses startup scans and ignores the captured restart IIN; an unchanged operator master remains untested.

## Earlier matched-layout hardware run (local Gambit record)

The matched-layout image `4276d3da…` passed the one-Tofino bench campaign. Each relay completed ten integrity
READs and ten G12V1 SELECT/OPERATE pairs per mode. Both protected relays produced the same ordered object
layout for ADD (167 B) and for SPLIT (154 B + 20 B in one TCP segment). Counts were 6 ADD and 4 SPLIT
for the SEL-751A and 4 ADD and 6 SPLIT for the SEL-787. The paired ingress and master captures verify that
each genuine point was delivered once with its original bytes.

The protected median TCP ACK-to-first-READ intervals were 5.012 ms and 5.008 ms. Request-to-ACK and command
timings still varied. The original reference switch program and port settings were restored. The capture-only
mirror used port 10 on the same Tofino as the forwarding path from port 64 to port 9.

[Local hardware measurements, eight raw PCAPs and as-run receipts](results/matched_witness_hardware_20261129/README.md).
[Local exact-image SDK qualification](results/matched_witness_qualification_20261129/README.md). The older
sealed `f3a16d8a…` hardware result and reproduction remain in `results/matched_add_split_20261129/`.

Read [the current hardware record](results/matched_safety_hardware_20261129/README.md) first. Older b13 decisions remain in PLAN.md, docs/MORNING_REPORT_20261106.md and docs/B13_PLAN.md; the newest journal entry is at the top of WORKING_NOTES.md.

## State (6 Nov, morning)

- **Build:** b13 is the current build (`results/analysis/stage_cut/current_build.json`; source `2fcc678c...`, in-place
  17-driver model gate passed). READ only, SEL-751 (192.168.10.7) and SEL-787 (192.168.10.8), per-device prefix images.
- **Evaluation done** (docs/HW_RESULTS_b13_eval_20261105.md): `_01` 76 blocks (stopped at block 77 on an unrelated
  switch lane; recovered at the rack) + `_cont` 50/50 = 126 blocks, 63 relay pairs, 32,760 READs.
  - CLRT defence holds on both relays: F5 not falsified (smallest family-wise p 0.396), F6 within 0.05 of chance
    (0.482 / 0.492), F4 control passes (off arm 0.69-0.85); F1 and F3 hold.
  - Open residuals: ACK delay (per read class it names the relay at 0.80-0.84 in 4 of 16 defended cells, family-wise
    p 0.006-0.019); IP DF (F2: clear on the SEL-751, set on the SEL-787).
- **Dr. Lin's split questions** (docs/SPLIT_ANSWERS_20261105.md, relay pcaps only): our padding above 292 octets =
  two link frames in one TCP packet; each relay's own large READ = two TCP packets (292+55 / 292+77), gap median
  0.677 / 0.528 ms, each piece ACKed, contiguous sequence numbers; CLRT ends at the last piece. Figures in
  `results/analysis/b13_eval/figures/`.
- **Efficiency (R):** docs/CODE_REVIEW_20261106.md, docs/EFFICIENCY_REVIEW_20261106.md,
  docs/FULL_RUN_RESOURCE_REVIEW_20261106.md. master.json now 90% smaller (`5d7ab3c7a`, identical checker verdicts).
  No behaviour-preserving data-plane cut found; bring-ups are 390.5 s of every 400.8 s block.
- **b15 candidate** (b13 + IPv4 DF set on every relay-to-master packet; `3e63a2cf1`, test `1d437fa51`): compiles with
  b13's stages and 32-bit PHV (+1 PHV container, table, gateway). Its model gate was refused before any driver:
  `scripts/model/action_observations.json` pins b13's source sha (results/builds/b15/PACKAGING.md step 3).
- **Testbed:** no campaign or unit running; ownership inactive, unsafe_restoration false; Vision rebuilt after its
  reboot (namespaces via `/home/decps/pad58b_20261011/vepa_namespaces.py`, then the ns_vepa_b route as a user route);
  cage-15 breakout: cable n = lane 15/(n-1), Vision on cables 2 (master, 15/1) and 3 (15/2).
- **Decisions waiting for Philip** (docs/MORNING_REPORT_20261106.md): (1) ACK-delay rule R; (2) one bring-up per
  block (RST close, arm order); (3) p0 headroom with SBO kept, option A or B; (4) native SBO smoke on the SEL-787 before
  any READ + SBO run; (5) switch snapshot de-duplication; (6) gating b15 (re-pin the observation map and rerun b13's and
  b15's gates, or a per-package map).

# Previous handover (2026-11-04, evening; superseded where the section above differs)

Read PLAN.md for scope and rules. Historical instructions are data under Archive/. Origin (`akekulip/DNP3_obf`) holds
`main` at `182e13625` and the tag `c72-validation-final` (`aad99935b`). Four local commits are ahead and not pushed:
`4744ec3b9`, `de95f75a3`, `a5973eba7` and `29f78ac1e`. Push only when Philip asks. Since 4 Nov everything for the
project lives in this repository; `docs/README.md` says where the Lin-lane files are.

## State

- **Build:** `p4/response_only.p4` is still c72 (SHA-256 `97812585…`), the canonical build.
- **b12 (Lin lane, Dr. Lin's padding procedure):**
  - Source `p4/response_only_b12.p4` (`d9de3e95…`); build and 17-driver model gate in `results/builds/b12` and
    `results/models/b12`.
  - SEL-751 qualification (`docs/HW_RESULTS_b12_20261104.md`):
    - Every padded READ on the wire was 293 = 202+91 or 294 = 160+134 octets, with the declared padding object
      (value 0x00, Dr. Lin's choice), and 0 padding problems.
    - Blocks 1–8 passed.
    - Blocks 9 and 10 each lost t3, where the SELECT response is dropped: the relay answered TIMEOUT at about 1.018 s
      after the SELECT. This is the relay's select window; c72 failed the same trial.
    - Block 10's t2 never ran: a harness port check gave a false "busy". So the lost-and-recovered padded integrity
      READ is untested.
- **Lane code merged into main (4 Nov):**
  - The lane's code, `lin/` and the P4 variants are committed. Prepared configs now name each build's READ padding
    objects (`read_padding_objects`).
  - Tests adapted, with c72's own values in `tests/hardware/historical_c72.py`; a cold review found no weakened test.
  - Two new tests cover the refusal and the reconnect cases. One lane case was dropped: the 0x01 ONLINE case read
    c76's fixture.
  - c72's 17-driver model gate was rerun in place on the merged code and passed: `results/models/c72/*_c72_02..04`,
    record `results/lin_runs/c72_inplace_gate_20261104/`.
  - `model_summary.py results/builds/c72 --enforce` reports `model_gate_passed`, so c72 can still be frozen for
    hardware.
- **Fingerprinting classifier corrected (4 Nov):**
  - The Formby adversary classifies the DEVICE from CLRT; the READ/SELECT/OPERATE classifier was the wrong target and
    is removed (`4744ec3b9`). The paper has placeholders (`de95f75a3`).
  - `scripts/analysis/device_fingerprint.py` (`a5973eba7`) needs two separate-ACK devices. OpenDNP3 is left out
    because it piggybacks its ACK.
- **SEL-787, the second device:** 192.168.10.8, MAC `00:30:a7:23:2f:ea`, DNP3 link address 0, on the relay-leg
  switch behind Tofino dp64. Philip set its DNP3 master IP to 192.168.10.1.
  - **It sends a separate ACK.** In five class 0 READs, the relay's first segment was always a bare ACK (1.0–4.4 ms),
    then the 140-octet response (4.9–14.1 ms); CLRT 2.3–11.5 ms.
  - Record: `results/hardware/native/sel787_first_contact_20261104_02/`. It is a second Case A device for
    `device_fingerprint.py`.
- **c76:** its work uncommitted since 2 Nov was moved to the git-ignored `Archive/c76_wip/` (nothing deleted), because
  its untracked fixture blocked every gate closure. Its edits to PLAN.md and WORKING_NOTES.md remain in the working
  tree; the WORKING_NOTES paragraph is kept as the journal record.
- **Local-only data (git-ignored):** gate workspaces and lane builds are in `results/lin_runs/` and in
  `results/builds|models/{lean,lin}_*`, about 90 GB. Syncthing syncs all of it.
- **Earlier builds:**
  - c75 was c72 plus the request retries; it is not hardware-qualified.
  - c74 is a hardware-tested checkpoint with open findings (`results/analysis/c74_confirmation/SUMMARY.md`).
  - c73 is parked.

## Open items for Philip (4 Nov)

1. **Native device fingerprinting, done (4 Nov):** 2,048 class 0 READs per relay, all separate ACKs
   (`results/hardware/native/clrt_two_relays_20261104_01/README.md`).
   - Formby's naive Bayes on 200-bin CLRT signatures separates the relays: balanced accuracy 0.73 / 0.84 / 0.91 at
     K = 8 / 32 / 64.
   - Formby's full-covariance GMM on (mean, variance) stays at chance (accuracy 0.51–0.59, ARI ≈ 0): it splits
     windows that contain a long-tail outlier from the rest.
   - PRT: deferred by Philip ("only CLRT for now"). The plan and relay prerequisites are in `docs/PRT_PLAN.md`.
2. **Device fingerprinting under defence (SEL-751 and SEL-787):** native CLRT for both can be collected now, read-only, through
   the production program. The defended arms need a switch build that serves a second relay identity: the builds
   bind relay 192.168.10.7 on dp64, and both relays now share that port. Decide the scope.
3. **c76's remaining edits:** its PLAN.md edits are still uncommitted in the working tree; c76's files are in
   `Archive/c76_wip/`.
3. **b12 block 10 t2:**
   - `scripts/hardware/vision_run.wait_relay_port_free` matches `:PORT ` in any column of `ss -tan`; it should match
     only the master's local socket.
   - The fix changes frozen code, so it needs a new freeze before t2's case can run alone.
4. **The select-response-loss trial:** it failed three times at the relay's ~1.01 s select window. Either report it
   as relay-bound or change the scenario's spacing; a new spacing means a new qualification definition.
5. **Which build is canonical:** b12 or c72. Then share `docs/HW_RESULTS_b12_20261104.md` with Dr. Lin.
6. **Lab network:** an unknown device (`b0:26:28:59:70:62`) answers for 192.168.10.1 on the lab segment (not the
   relay leg). The Zyxel at 192.168.1.1 on the relay leg is probably that switch's management interface.
7. **Syncthing:** model runs in the synced home stalled twice on b12. Exclude `results/lin_runs/` and the model output
   folders?

## c75 and the stop (2026-10-30)

c75 was c72 plus the request retries only: c74 without its four late-ACK forwarding rows. It was derived exactly,
compiled once with SDK 9.13.2 and pinned, and its resources are identical to c72's
(`results/builds/c75/README.md`).
- **Model:**
  - The 17-driver gate gives verdicts identical to c72's.
  - In the 40-case connection-fix comparison (`results/models/c75_connection_fix/compare_c72_c74_c75.json`), the
    retry cases behave as on c74 and the late-ACK cases as on c72.
  - `reconnect` matches c74, because connection B's READ takes the retry path. That was predicted before the run, and
    it is recorded as a deviation from the plan's expectation.
- **ACK behaviour** (`results/analysis/ack_behaviour/`):
  - Obsolete handshake ACKs are suppressed on c72 and c75 and forwarded on c74.
  - On all three builds, N drops a master window update or zero-window advertisement while a READ is outstanding,
    and drops keepalives.
  - The model cannot show the end-to-end effect: its scripted relay ignores windows and runs no timers.
  - In 498 retained hardware trials the supported master sent no such segment (`hardware_master_ack_scan.json`).
  - This is documented, unqualified behaviour.
- **Diagnostic build:** `c75_diag_mirror`, source `be526356…`. All 17 of its gate drivers exited 0, with verdicts
  identical to c75's.
- **SEL-751, three of eight blocks** (`results/analysis/c75_confirmation/CLOSING_NOTE.md`):
  - strict workload at D = 20 and 5 ms: 4/4 trials each, strict order, 512/512 class sizes, 256/256 CROB SUCCESS, no
    retransmission;
  - combined-arm connection starts, 32 of them: 0 first requests lost (c72: 2), 7 obsolete handshake ACKs
    suppressed, no extra relay ACK (c74: 4);
  - all three restorations verified.
- **Stop:** Philip stopped the run during the third block. That block finished and restored the switch, and the
  remaining five (off-arm starts, recovery r1–r3, E4b) were prepared and frozen but not run. He then chose to restore
  c72 as the build and keep history (`1a4cacd74`). c75 is not hardware-qualified.

## The connection-start fix: c74 (2026-10-30)

Philip set the priority on 2026-10-29: a c72-derived fix for the connection-start loss, verified on the SEL-751 with
timing and padding enabled. The plan is `~/.claude/plans/we-were-on-tract-expressive-planet.md`.
- **Model:** the busy-cell request drop and the late-ACK abort were reproduced on the c72 model by genuine processing
  (`results/models/c72_connection_start/`). c74 fixes both; independent review found nothing critical.
- **Strict workload:** an opt-in strict cycle (mixed READ → SELECT → OPERATE → integrity READ) with an order-checking
  gate.
- **SEL-751, c72 baselines then c74** (`results/analysis/c74_confirmation/SUMMARY.md`):
  - start frames lost: 10 of 64 mirror-observed starts on c72, 0 of 64 on c74;
  - first-request retransmissions: 5 of 96 fresh connections on c72, 0 of 96 on c74;
  - strict workload: order, sizes and CROB status all pass on both;
  - E4b: identical on both;
  - E3: 13/18 on c74 against 16/18 on c72, which stays open.
- **Late handshake ACK:** forwarded in 5 of 64 starts, and the relay answered each with a second ACK. With timing off
  (one start), that ACK reached the master as a duplicate pure ACK; the registered falsifier records it as a defect of
  the late-ACK rows.
- **Restoration incident:** the final restore of `rc01_hw_c74diag_e2c_20261030_01` failed because bf_switchd did not
  stop after SIGTERM.
  - `scripts/hardware/switch_process_repair.py` was written test-first and reviewed three times. It ended the process
    with SIGKILL and finished the four failed restore steps. The runner's Vision restore had passed, so it was not
    repeated.
  - An independent reverify and reconcile then cleared the flag. Philip approved the reconcile.
  - The runner result stays FAILED. The never-run `_01` preparations of the later blocks are superseded and
    uncommitted.
- **Shareable package:** `p4/README.md` and `scripts/hardware/README.md`.

## The audit correction-and-validation pass (2026-10-28/29)

The answer to the audit is `results/analysis/validation/REPORT.md`. It covers four questions:
- does the mechanism work;
- does communication survive;
- is the feature less useful;
- what does it cost.

Every claim is labelled c72, diagnostic or model.

**Offline corrections:**
- **Checkers:** `replay_frozen.py` replays recorded verdicts from the git-bound tree. The original replay stops at
  1,934 exchanges; the scenario adapter accounts for 2,440, and block 10 keeps its FAIL. Reassembly v3 finds 0
  differences over 290 connections.
- **Bindings and decode:**
  - figure inputs are bound;
  - the coverage record marks the abandoned SELECT with timing on as not covered by the gate;
  - TShark decode agrees on all 49,408 responses (wrap responses decoded only on copies with renumbered transport
    sequence); opendnp3 reassembles the 128 READ 63→0 wraps.
- Removed 2026-11-04: operation-target classifier results (not the Formby device-fingerprinting threat model; see CLAUDE.md).
- **Padding policy:** five named plans of one restricted construction (READ prefix, SBO reframing); `full_merge`
  (162 octets) costs +84.25% request-plus-response payload. This is not a minimum cost over all padding designs.
  Removed 2026-11-04: operation-target classifier results (not the Formby device-fingerprinting threat model; see CLAUDE.md).
  Overhead: payload +18.21%, captured frames +6.40%, wire estimate +5.18%.

**Hardware, each block a single-block campaign with a fresh freeze, a dry-run and verified restoration:**

| Experiment | Build | Campaigns | Result |
|---|---|---|---|
| E3 SELECT-response loss | c72 | `rc01_hw_c72_recovery_r{1,2,3}_20261028_01` | 16/18 OPERATE SUCCESS; OPERATE leaves about 1.0 s after the SELECT request; the relay select timeout was not read (`recovery_e3/SUMMARY.md`) |
| D3 mirror validation | diagnostic | `rc01_hw_c72diag_d3on/_d3off_20261028_01` | mapping, fidelity (1,173/1,173) and completeness pass; mirror on/off timing fails its registered 50 µs bound; no timing equivalence is claimed and the mirror is used for presence and content only |
| E1 preservation | diagnostic | d3on | 772/772 responses and 772/772 requests content-identical across the padding |
| E2 first request | diagnostic | `rc01_hw_c72diag_e2_20261028_01` + d3 | 3/48 first requests lost inside the switch; 5 more final handshake ACKs not forwarded (`diag_mirror_d3/SUMMARY.md`) |
| E4 abandoned SELECT, timing on | model | `results/models/c72_e4_abandon_t1/` | 14/14 |
| E4b SELECT without OPERATE | c72 | `rc01_hw_c72_e4b_20261029_01` | 6/6; 24/24 READs after an abandoned SELECT answered (`e4b_select_only/SUMMARY.md`) |

## Part 2: refactor and purge (2026-10-29)

**Python.** Proven-dead code outside the c72 model-gate closure was removed. `scripts/` went from 32,692 to 31,087
lines (−1,605) across 21 paths: 3 dead files, the unreachable old software-outstation paths in `vision_run.py`, the
uncalled calibration and host-diagnostic helpers in `capture_observation.py`, the capture-side `loss.py` chain, and
unused helpers. Every change, with its evidence of no use, is in `results/analysis/purge/PURGE_LOG.json`. The 58
closure files were left alone on purpose, because the c72 gate binds them byte for byte. Tests unchanged: repository
471, analysis 138.

**P4: candidate c73** (`results/builds/c73`, source SHA-256 `3e7dbb38…`; model-qualified only).
- **How it was made:** `derive_c73.py` removes provably dead or no-op code from c72: 13 unapplied tables, 8 uncallable
  T actions, 36 never-read fields, unreachable parser states, never-valid headers, never-selected const actions and a
  no-op table.
- **Size:** 2,256 → 2,100 lines.
- **Resources:** stages unchanged (p0 10/10, p1 8/4); p0 PHV −9 bits, egress tagalong containers 48 → 35, VLIW
  119 → 115, SRAM 158 → 154, hash bits 1,017 → 977.
- **Model gate:** 17/17, with case names and verdicts identical to c72 over 6,339 cases. The only differences are T
  timestamps and hold-wait counts, which also differ between runs of the same T binary.
- **Independent review:** behaviour-preserving, no critical or high finding. E4 passes 14/14 on c73 too. One open
  gap: no gate driver sends an IHL ≠ 5 packet, so the `odd_ip_t` removal rests on a static proof.
- **Parked (Philip, 2026-10-29).** It frees no stage, so it is housekeeping, not the next milestone. Its integration
  is unfinished: with `results/builds/c73/canonical_switch.patch` applied on current main, 27 tests fail plus 19
  errors and 8 build-test errors, and the diagnostic mirror path and diagnostic definitions stop working. The model
  closures would match (all 737 files of its 19 runs), which is not the same as an integrated candidate. c72 stays
  canonical; "every test green" describes the c72-canonical tree only.

## Open items for Philip (before 4 Nov, unchanged)

1. **Connection-start loss on c72.** c72, the build again, still loses a first request at about 2 in 32 connection
   starts per arm; the master's retransmission recovers it about 210 ms later. c75 removed it in the 32 starts it ran,
   but it is not qualified.
2. **E3 difference.** c74 gave 13/18 against c72's 16/18, on the same recovery path. No captured field separates
   TIMEOUT from SUCCESS (`results/analysis/recovery_e3/COMPARE_c72_c74.md`). The relay's select timeout was not read.
3. **SELECT/OPERATE wrap replay: BLOCKED.** There are two independent causes:
   - a safety check stopped the offline SelectAndOperate replay twice (2026-10-28 and 2026-10-29);
   - the opendnp3 master writes its SELECT CROB header with qualifier 0x28 where the SEL-751 traffic uses 0x17, so
     `opendnp3_wrap_check.py`'s request-equality check would fail on every SELECT/OPERATE.

   The original 63→0 bytes of the 256 SELECT/OPERATE wrap responses have no independent reassembly. TShark agreed
   only on renumbered copies; opendnp3 reassembled all 128 READ wraps. Unblocking needs an opendnp3 harness that sends
   the recorded 0x17 request bytes, run outside this agent environment.
4. **Window updates and keepalives:** documented, unqualified behaviour on every build, c72 included (see c75 above).
5. **The bf_switchd shutdown that did not finish:** its cause is not established, and it is not shown to be
   mirror-specific.
6. **SELECT/OPERATE residual.** The residual SELECT/OPERATE CLRT difference under timing+size remains open, as do the
   native request sizes.
7. **Environment.** `pip-audit` lists 44 advisories in the shared research venv (Pillow); unchanged.

## Tooling added in this pass (all test-first)

- **Analysis:** `replay_frozen.py`, `replay_scenario_adapter.py`, `corrected_v3.py`, `independent_decode.py`,
  `opendnp3_wrap_check.py`, `padding_policy.py`, `overhead_v2.py`, `preservation_check.py`,
  `diag_mirror_d3.py`, `recovery_e3.py`.
- **Hardware:**
  - freeze-gate diagnostic admission;
  - installer `--diag-mirror`;
  - Vision `--mirror-iface` with receive-aggregation restore;
  - single-block definitions (recovery, diag, e4b);
  - the `traffic.sbo_select_only` scenario.
- **Model:** `model_abandon_t1.py` / `run_abandon_t1.py`; the diagnostic mirror drivers; `model_connection_fix.py`;
  the master-ACK behaviour driver (`model_ack_behaviour.py`, `ack_rule.py`).
- **Added 2026-10-30:**
  - `switch_process_repair.py`;
  - `recovery_compare.py`, `master_ack_scan.py`;
  - the obsolete-ACK start classes in `confirmation_summary.py`;
  - declared expected recovery outcomes in `campaign_base.py`;
  - the c75 procedure scripts in `results/analysis/c75_confirmation/procedure/`.
- **Tests:** repository 772, analysis 161 with 2 skipped (research Python; the opendnp3 tests need the system Python's
  pydnp3).

## Safety state

- No campaign is running.
- **Last hardware block:** `lin_b12_qual_20261104_03_10_d20_loss_full`, which ended `block_rc=1 restore_verify_rc=0`:
  failed, restore verified (`results/hardware/control/run_block.log`).
- **Ownership:** `~/.local/state/dnp3-evaluation/tofino1-testbed/ownership.json` is inactive and safe. Its
  `campaign_dir` still names the deleted prep path; that campaign now lives at
  `results/hardware/campaigns/lin_b12_qual_20261104_03/`.
- **SEL-787 contact:** read-only so far. ARP, ping, and one TCP open that the relay closed itself; no DNP3 frame was
  answered. The testbed lock was held during the DNP3 attempt.
- **Checker identity:** later scripts changes give future runs a new identity. Retained verdicts replay through
  `scripts/analysis/replay_frozen.py`.
- **Freezes:** the retained campaign freezes report the files changed since each run. That is expected after later
  commits.
