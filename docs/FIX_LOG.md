# Fix log (Claude, from 2026-11-03)

Plan: `~/.claude/plans/pasted-content-id-574d-understand-the-parallel-lamport.md` (approved 3 Nov). Order: fix the
failures (F0 runner, F1 N, F2 E, F3 combined program, F4 legacy gate, F5 two-piece on full program, F6 TCP), then
improve (I1 SBO-in-x alone, I2 size result, I3 note for Lin). Offline only; no commits without Philip's word.

## Status

| Step | State | Evidence |
|---|---|---|
| F0 runner | written: `lin/run_candidate_gate.py` (generalizes `run_ack_compact_validation.py`; CRLF normalization; observation review file) | review for compact18: `lin/observation_review_compact18.json` |
| F0/F4 c72 reference gate | PASS, all 17 drivers in this tree: 11 in `gate_c72_ref_01`, plus the 6 whose model never started (hugepages) rerun in `gate_c72_ref_02` | `results/lin_runs/validation/gate_c72_ref_01/`, `gate_c72_ref_02/` |
| I1 compact18 (SBO-in-x) gate | FAILS: abandon 11/12, abort 80/84, contention SELECT sweeps; every failure is a SELECT/OPERATE response | `results/lin_runs/validation/gate_compact18_01/` |
| I1 compact19 = compact18 + E restores ip.version/ihl/proto in `select_compact_prepared/native` | quick gate PASS: abandon 12/12, relay_sbo 1069/1069. `gate_compact19_01` stopped by me after abort 82/84: the two failures are the T clock proof finding no `release_response_counted` record (packets and T outcomes equal c72's). `gate_compact19_02` runs with the validation-only alias adapter `scripts/model/driver_compact_adapter.py` | `results/lin_runs/validation/gate_compact19_quick_01/`, `gate_compact19_01/` (partial), `gate_compact19_02/`; source `p4/response_only_sbo_compact_view_19.p4` sha256 7e0dc508… |
| I1 compact19 initialization parity | PASS: 32 dry runs, 16 paired comparisons, identical ordered plans, register inventory and reset values. Needed `scripts/hardware/bringup_composite.py` to accept the `response_format` peek state for the master port (no-op for c72) | `results/lin_runs/validation/init_parity_compact19_02/` (`_01` = failed port check before that change); tool `lin/verify_initialization_parity.py` |
| F1 N18 uncapped compile | FAILS after 43 min 17 s: `PHV allocation was not successful` (unsatisfiable slicing group: split_u0.w*, first.w*, TCP fields, compare metadata). N18 does not fit; restructure needed | `/tmp/claude-1002/-home-philip-Projects-DNP3/3b1aa775-0dfd-43ef-8af1-3abd9d0e9f3d/scratchpad/n18_uncapped/compile.log` |
| F2 E restructure | agent stopped by Philip after move 1: `lin_e_restructured_01` uses 20 stages (worse than E24's 19); `_02` incomplete. Paused | `p4/response_only_split_e_restructured.p4`, `results/builds/lin_e_restructured_01/` |

## Findings so far

- compact18 is stored with CRLF line endings (Windows). The gate copy is LF-normalized; both hashes are in
  `validation.json` (`candidate_sha256`, `gated_source_sha256`).
- compact18 changes 13 observed `r_Egress` action bodies only by adding the checksum-selection flags
  `m.checksum_plain`, `m.checksum_compact_n` and `m.checksum_compact_p`. It also releases SELECT/OPERATE through
  the new `t_Ingress.release_compact_response`, the compact twin of `release_response_counted`: same verdict row
  plus `hdr.ceth` valid, and provenance in `hdr.cprov` instead of `export_held()`. The review maps it to the same
  T outcome. Registers are unchanged (26 in both).
- The size-security study already exists in the main repo (`results/analysis/padding_policy/SUMMARY.md`).
  - The 0.667 three-class size score is the ceiling: SELECT and OPERATE responses are the same size, so padding
    can only lower it by merging READ with SBO (`full_merge`, +84%).
  - The cheap win is `merged_read`: mixed READ goes to 158 B, the same as integrity. That takes the workload size
    classifier from 1.0 to 0.5 for +2.9 B per transaction, but it needs new x prefix constants (67 B prefix, 41 points).

- compact18 bug, found by its first full-program run: the SELECT/OPERATE response leaves E with IPv4 byte 0 = 0xe7
  (want 0x45) and protocol = 0xa7 (want 0x06); the DNP3 60 B image is correct. In the compiled PHV map
  (`phv.json`), `hdr.ip.version/ihl/proto` are written only by parser states `ip` and `response_format`, so the
  constant writes in `compact_ip` were never placed. Fix (compact19): set them in the two E actions that finish
  every compact packet. This is the same bug class Codex fixed in its x probe.

- Model concurrency: each bf_switchd model holds about 72 of the host's 196 hugepages. A third concurrent model
  fails with "bf_switchd gRPC (50052) never came up" (exit 3, no verdict). c72_ref_01 lost fin_busy, packets,
  policy, policy_boundary, rearm and relay_sbo this way; they are rerun, not counted. `lin/run_candidate_gate.py`
  now waits for 80 free pages before each driver and retries a driver once only on that start failure.
- Drivers look up T release actions by name in the model log (`model_repeat.repeat_clock_proof`,
  `model_response_ready`, `model_dup`, `model_rearm`, `model_contention`). An SBO-in-x build releases through
  `release_compact_response`, so the adapter records the canonical name beside it in the two shared log parsers,
  adding and never removing.

- Efficiency, dependency, coverage and hardcoding audit: `docs/EFFICIENCY_AUDIT.md`; coverage evidence
  `evidence/coverage_c72_17of17.json` (tool `lin/coverage_audit.py`).

- compact19 full gate with the compact adapter (`gate_compact19_02`): 14 of 17 drivers pass. control_timing (4/6),
  dup (26/28) and response_ready (4/6) fail at the same check: their T-clock proof finds the response's arrival
  at T by searching T's ingress frame for the native or padded bytes, and compact19 carries a private compact
  layout there. Every received frame that both runs compared, 3,384 cases over 17 drivers (plus 745 seen on one side only), is byte-identical to
  c72 (`evidence/frames_c72_vs_compact19.json`). The 'one_side' cases are those the three failing drivers never
  reached after aborting. Not pursued further for now: Philip's priority is debloating, and compact19 adds
  pipe-1 tables and PHV.

- Gate results, 4 Nov:
  - **b2: 17/17** (`gate_b2_01`).
  - **b3: 16/17** (`gate_b3_01`). Contention failed 3 of 339 cases at `abort_held_SELECT_plus50`.
- Cause of the b3 failure, from the model log: host load, not the dataplane.
  - The model logged no pass at all for 6.2 s (14:55:37.55–43.72). This began 3 s after the concurrent b2 gate
    stopped its `fin_busy` model and started `packets`.
  - plus48's closing master RST was therefore taken 7.6 ms before plus50's SYN. The driver separates the two by
    at least 0.3 s plus a register read.
  - `settled()` had read the work cell as idle because the RST had not yet been ingested.
  - N then dropped the SYN by c72 logic: the work cell was busy with the RST's close, so `abort_work` →
    `terminal_abort`.
  - The frame the driver saw as stray is that master RST, flags 0x14.
  - b3's two changes (`ack_native_t`, `ack_go_check`) cannot delay ingest from an external port. In this run the
    plus48 case before the stall had outcome deltas identical to c72's.
- One solo re-run of contention on b3 (`gate_b3_02_contention_solo`, no other model running) decides it. If the
  same case fails there, it is a defect.
- Solo contention re-run on b3 (`gate_b3_02_contention_solo`): 457/457, including `abort_held_SELECT_plus50`. b3 is
  17/17. b2 frames against c72 (`evidence/frames_c72_vs_b2.json`): 4,129 compared, all identical.
- **b5 gate (`gate_b5_01`, stopped after 14 drivers, all failed): every driver dropped every packet, starting with the first SYN.**
  - Cause: a PHV overlay.
    - bf-p4c placed E's `m.has_mss` in bit 4 of p0 container 83. Bits 4–6 of that container hold
      `eg_intr_md_for_dprsr.drop_ctl`.
    - The parser sets `has_mss = 1` on every SYN and SYN-ACK.
    - On paths where no action writes `drop_ctl`, the deparser reads that bit and drops the packet.
    - E's match-action trace was identical to b2's. The packet vanished after E's deparser: "Tx Pkt to port 48"
      is missing.
  - Why it appeared now: c72, b4 and b2 never had such an overlay. b5's smaller PHV footprint and the removed SBO
    pragmas changed the allocation.
  - Fix (b5a): `@pa_no_overlay("egress","eg_intr_md_for_dprsr.drop_ctl")` on E. Resources are unchanged.
  - Prevention:
    - `lin/overlay_audit.py` flags any deparser or traffic-manager intrinsic that shares bits with another field.
      It reports 0 overlays for c72, b4 and b5a, and 1 for b5.
    - `lin/run_candidate_gate.py` now runs it after compiling and stops before any model starts.
- **b5a: 17/17 drivers** (`gate_b5a_01`; its `passed` flag is false only because lane files were edited during the run, `original_copied_files_unchanged:false`; b11's first gate has the same flag). **b9: 17/17, passed** (`gate_b9_01`). Each: 4,129 compared frames, all byte-identical to
  c72, no driver missing (`evidence/frames_c72_vs_b5a.json`, `evidence/frames_c72_vs_b9.json`). So SBO preparation in
  x (b5a) and everything through Phase C1 (b9) changed no frame any driver observed.
- **Initialization parity** (`lin/verify_initialization_parity.py`, 32 dry-run hardware plans, 16 pairs against c72):
  - b5a PASS (`init_parity_b5a_03`).
  - b9 PASS (`init_parity_b9_04`). The plan equals c72's except the declared profile writes: 10 in the size arms
    (N 7, x 3), 7 in the off/timing arms (N only; x needs no profile without `p1_conn`).
- **Two hardware bring-up breaks hidden since lean_01/02b** (model gates do not use this path):
  - `scripts/hardware/build_ports.py` required `t_N_RETURN`, a T constant no T logic used. lean_01 removed it as
    dead. It is now optional; when declared it is still checked against N's `RETURN_PORT`.
  - It also read E's dispatch from a `: eth` select that exists only in c72's never-instantiated `r_IgParser`.
    `bringup_composite.candidate_ports` already normalises the live `: provenance` dispatch. A value-set dispatch
    (b11) is now recorded as `e_ports = 'runtime'`; `cp.e_parser_rows` always writes N's lap port.
  - The parity tool now takes declared differences: `LIN_PARITY_ADDED_TABLES` (only those tables may gain writes,
    and across the run each must be written), `LIN_PARITY_REMOVED_PORTS`, and `LIN_PARITY_RUNTIME_PORTS`. Each rule
    was tested with synthetic failing cases.
- My own harness bug: a chained gate waited with `pgrep -f '<pattern>'` and matched its own command line, so it
  never started (about 50 minutes lost). Chains now wait on a PID (`kill -0`).
- **Independent cold review of b4 → b11, the control plane, the hardware bring-up and the gate tools** (code-reviewer
  agent; read-only plus CRC arithmetic and unit tests). No high-severity findings. Criteria 1–8 met; 6–8 with gaps:
  1. *Medium, open by design:* busy-account (grant 0) SBO forwards the prepared 60 B, while E's account grows by
     49. This is the same as c72's READ, and no driver exercises it. Next test to write: one SBO response arriving
     while the previous image is unacknowledged, checking `out_translate`/stale bytes and the sequence space.
  2. *Medium, fixed:* parity checked which tables gained writes but not what was written.
     - Value-set ports written must now equal c72's compiled dispatch ports plus its relay departure (a check
       independent of the builder).
     - Profile writes must equal `profile_rows.rows()`: all N rows in every arm; x rows all or none.
     - Six synthetic failing cases fail. b9 and b11 pass again (`init_parity_b9_final`, `init_parity_b11_final`).
  3. *Low, open:* a merged retransmission that starts with a native SBO frame no longer gets `ctl_shape`. It is
     still dropped, but under reason OVERLAP instead of MERGED. No checker reads the reason.
  4. *Low, fixed:* `LIN_PROFILE_SOURCE` is popped in `run_candidate_gate.py` and `run_model.gate_environment`, so
     models decide only from `PORT_MAP`'s build.
  5. *Low, fixed:* the value-set path in `bringup_composite.candidate_ports` now also requires the reserved-zero
     provenance state. A missing `t_N_RETURN` stays accepted, but it is checked whenever declared.
  6. *Low, fixed:* `cp.e_parser_rows` now parses E's parser dispatch. A literal port gives no rows; a declared
     value set gives rows for that set's name; anything else raises. A renamed set can no longer silently bypass
     the mapper.
  7. *Low:*
     - fixed: the CRC residue is a constant of the algorithm (`profile_rows.DNP3_CRC_RESIDUE`), not a device value;
     - open (C2): E's `read_profile` ctl row and `leff_t` rows still name the CROB shape.
  8. *Low, fixed:*
     - `lin/test_profile_rows.py` now has 6 tests, adding gating (c72 none, b11 all, no source refuses, unrecognised
       dispatch refuses) and a schema test against b11's `bfrt.json` (key order, ternary masks, priorities, actions);
     - `overlay_audit` raises when it finds no compiler logs.
  9. *Unverified:* a ParserValueSet `entry_get` readback on the physical switch. Readback compares `action_name`
     `None` to `None`; whether SDE 9.13.2 reads a value set from hardware needs one supervised check before use.

## 2026-11-03 evening: Dr. Lin's padding procedure and the boundary READ images (b12)

Run plan and live status: `docs/RUN_STATE.md`. Results below cite the command or file that produced them.

- **Planner follows the procedure on the switch's own construction.** `lin/padding_planner.py`
  `placement='prefix'`:
  1. inventory the native objects;
  2. pick the smallest switch-buildable target above one maximal link frame (`target_policy`, 292 floor, even
     prefix);
  3. try existing group types first (knapsack);
  4. use catalogue types only if needed.
  The `_legacy` bypass is gone. Restricted to G1V2, the mode reproduces all 8 c72 images byte for byte and x's CRC
  deltas 29526/18553. Picks:
  - mixed 91 → 293: G1V2 q01 1024–1185, frames 202 + 91;
  - integrity 134 → 294: G30V4 q01 1024–1085, frames 160 + 134.
  Checks:
  - `lin/test_padding_planner.py`;
  - `lin/review_planner_enumeration.py`: 618 checks, 0 failures;
  - `lin/boundary_evidence.py` (independent `dnp3_std` decode): PASS.
- **b12 is derived, not hand-edited.**
  - `lin/derive_boundary.py` writes every image-dependent constant of x and E from `evidence/boundary_01`.
    - x: prefix header, zero blocks, CRC delta, `ip.len`, `len_delta`.
    - E: parser LEN, `leff_t`, `read_profile`, `set_ina`, `fwd_prep_read`, `out_zero_img_293/294`, and the
      `classify_rev` covers.
  - `negative_range_cover` reproduces c72's own 141/158 `classify_rev` rows exactly.
  - `tests/p4/test_boundary_derivation.py`: 13 tests.
  - b11→b12 changes only E and x lines.
- **b6's N parser change reverted** (`lin/lean/lean_b11r.p4`).
  - Problem: setting `m.tcp_sum` in parser state `finish_shallow` drew 2 more bf-p4c "Tofino does not support
    clear-on-write" warnings (3 in b11, 1 in b5a), because `read_response_fb` writes the same field.
  - Fix: the constant moved back to `crc_head_first_shallow` in `crc_t`, and b12 is back to b5a's warning profile.
  - Cost: none. The move had bought no stage.
- **b12 compile** (`results/builds/lean_b12`): exit 0.
  - Stages N/E/T/x are 10/9/7/3, the same as b11.
  - x SRAM 25 → 23.
  - p1 PHV 8/16/32 is 23/47/36.
  - 0 intrinsic overlays.
- **Model expectations derived from the same manifests.**
  - `lin/boundary_expectations.py` writes `tests/fixtures/vectors/constants_two_read_relay_boundary.json` and
    `p4/profile_boundary.json`.
  - `read_policy_expect.construct` equals the planner on all 4 captured relay natives.
  - `check_read_image` is type-generic through `padding_point`: group, variation and point octets come from the
    constants, and the c72 defaults are unchanged (golden-hash test passes).
  - It rejects an integrity image padded with the wrong object.
- **Gate tooling.**
  - `run_candidate_gate.py --profile` packages a named template; its SHA-256 enters `validation.json` and the
    integrity check.
  - `lin/compare_boundary_frames.py` explains every c72→b12 frame difference: the oracle image of the case's sent
    native, plus seq/ack shifts of a·152 + b·136. Anything else counts as unexplained.
  - The c72 self-compare reports 4,129 cases identical. `lin/test_compare_boundary_frames.py` checks that a payload
    octet, TTL, window, a wrong shift and a missing native are each rejected.
- **Switch copy lists.** `campaign_base.installer_sources` and `campaign.EXTRA_FILES` now include `profile_rows.py`
  and `device_profile.json`. `cp.py` loads both since b9; without them the installer would fail to import on the
  switch.
- **Dr. Lin's multi-packet delay question.** See `docs/MULTI_SEGMENT_DELAY.md` and
  `evidence/analysis/archived_gap_02.json`.
  - Software outstation: 200 pairs, median gap 41.15 ms, master ACK before packet 2 in 200/200.
  - The SEL-751 READs are one packet, and b12's images stay one packet.
- **The hardware path hard-coded c72's images.** A cold review plus my own check found five places; the model gate
  sees none of them. Each now reads the build, or applies a rule that is not specific to any build:
  - `matrix.py` takes `read_images`/`read_padding` from the build's `inputs.json`;
  - `campaign.py` requires the config to match its profile;
  - `standards.sel751_images(build, padded)` (a config that declares nothing falls back to c72's record);
  - `relay_loss.parse_drop(read_image)` via `vision_run --read-image`, passed by `campaign_base.pad_expect_arg`;
  - `active_harness/dnp3_codec.validate_response`: padding is one contiguous object of all-zero points from index
    1024, in any group, on a mixed/integrity READ. The point count follows from the image length, which the campaign
    checks against the build.

  Check: the codec accepts native, c72 and b12 images, and rejects non-zero padding and a shifted start. Limit: a
  same-length alternative padding (G1V2 × 124) also passes the codec; only the model gate pins exact bytes.

  Tests: `tests/hardware/test_build_declared_images.py` has 6. The hardware+checks failure set equals the b11
  snapshot's: 83 tests fail on missing `results/` data in both, and no new failure appears.
- **`model_summary._response_ready_problems`** takes `read_images` from the build. On b11's results it reports 0
  problems with c72's images and 16 with b12's.
- **gate_b12_01 failed 14/17, from a measurement limit, not a datapath fault.** control_timing, dup and
  response_ready each failed `_T_clock_whole_response_ACK_full_D` ("arrival order was not measured").
  - Cause: the Tofino model log prints at most 256 octets of a packet. The 293-octet image reached T as a 256-octet
    record, and `model_response_ready.py` searched for the image's full hex.
  - Fix: `dump_shows` matches the printed part exactly, and only when the dump stops at `MODEL_DUMP_OCTETS = 256`.
  - Checks: replayed on that run's log, the new match finds the record and rejects a corrupted byte. A unit test is
    in `tests/model/test_model_dump_limit.py`. The new attempt is gate_b12_02, from snapshot src_b12_03.
- **`compare_boundary_frames` tightened (review M1 and the gate_b12_01 frames):**
  - candidate checksums are verified;
  - shift direction comes from TCP source port 20000;
  - N's 16-octet envelope on the ACK-return port may differ only in `work_generation` (+152 observed);
  - the native is recovered from c72's image, with a round-trip check;
  - case names carrying image lengths are paired;
  - rearm is reported unpaired (its sweep is image-relative), and every one of its cases must be `ok`.
- **A second cold review blocked again; every finding below is fixed.**
  - **H1:** `standards._sel751_observed` still held observed responses to c72's sizes, so every padded b12 trial
    would have failed its verdict. Expected and observed sides now share `_context_images`. The `relay_check`
    command line now needs `--read-images` for a padded arm; there is no c72 default.
  - **M1:** the 256-octet print limit is our own `--pkt-log-len 256` launch flag.
    - Records now carry the true length from the log header (`rac.ingress_header`). In 6,471 records, the printed
      length equals min(length, 256).
    - Packet comparisons require that length to match exactly. A record without it must have been printed whole,
      so results written before this change keep their verdicts.
  - **M2:** the host-side trial checker now pins the build's padding object exactly: type, index range, a single
    object, placed first.
    - Data path: `matrix` writes `read_padding_objects` from the build's sha-checked constants; `campaign.py`
      validates them; `campaign_base` and `standards` pass them to `relay_check`, which passes them to the codec.
    - The codec without a contract (the live master) still checks the structure.
  - **M3:** both frame-comparison tools now compare every occurrence of a repeated case name, and the renaming
    refuses to merge two different names.
    - b11 vs c72 recomputed: 4,144 occurrences, all byte-identical (`evidence/frames_c72_vs_b11_02_all.json`).
      The earlier figure of 4,129 counted each name once.
  - Re-gate: gate_b12_04 from snapshot src_b12_05.
- **gate_b12_04 failed 16/17, from model stalls on the host, not from b12.** rearm missed 7–8 consecutive
  inverse-normalization windows of 0.5 s each, then received all the events at once.
  - Model log: wall-clock gaps of 7.7 s and 7.6 s in the gate run; 8.8 s and 15.2 s in a solo rerun, where the
    failures moved to different distances.
  - The same P4 and the same rearm code passed 1,558/1,558 in gate_b12_03.
  - Likely cause: syncthing syncs all of `/home/philip` (`.stignore` excludes only `.cache`) and was at 140–245% CPU,
    hashing the gigabytes of model logs this run wrote. 62 GB sit under `results/lin_runs/validation` and 7.4 GB
    under the prep copy `../DNP3-lin-hwprep` (moved into this repo on 4 Nov); a single rearm model log is 1.8 GB.
  - I did not change syncthing. The controlled test is gate attempt 5: it starts after syncthing is idle and keeps
    its workspace outside the synced tree.
  - Result of the controlled run (gate_b12_05, workspace outside the synced home, started with syncthing idle):
    17/17 passed, and rearm 1,558/1,558.
  - Long idle gaps are normal and appear in passing runs too. What separates passing from failing runs is a stall
    in the middle of processing one packet: 0 in c72, gate_b12_03 and gate_b12_05; one in each failing run (3.73 s
    and 3.35 s). That is about the length of 7 of the driver's 0.53 s windows, which matches the 7 empty cases.
  - The cause of that in-packet stall is not proven. It fits the model blocking on its own 1.8 GB log writes while
    the disk was busy.

## 2026-11-04: b12 on the SEL-751 (qualification `lin_b12_qual_20261104_02`)

- **Padding value 0x00, per Dr. Lin.** No change was needed: b12 already pads with 0x00.
- **Fresh native observation:** the relay still answers 91 and 134 octets, with the same objects as before.
- **Matrix:** blocks 01–08 passed, block 09 failed one trial of seven (rc 1, restore verified), and block 10 was not
  run.
  - The failed trial drops the SELECT response. The relay retransmits that response after its TCP timeout (about
    980–995 ms), and the master sends the OPERATE 1 ms later, about 1.0 s after the SELECT request (master-NIC times).
    That is on the relay's select window: 1018.6 ms gave TIMEOUT.
  - c72's matrix shows the same boundary: 1004.3 ms passed and 1017.4 ms failed.
- **On the wire:** every padded READ was 293 = 202+91 or 294 = 160+134, carrying exactly the declared padding object.
  The tables are in `docs/HW_RESULTS_b12_20261104.md`.
- **Plan gap, caught by a dry-run:** the first native-probe call lacked `--apply`, so it ran as a dry run with no
  contact. The real call followed.
