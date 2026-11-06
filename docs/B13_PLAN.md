# b13 plan (step 5 of docs/DEFENDED_TWO_RELAY_PLAN.md) — draft for Philip's approval, 4 Nov 2026

Standing rule: nothing from memory. Every number below cites a file:line read on 4 Nov; items marked UNVERIFIED are
arithmetic or leads, each with the check that settles it. No P4 is edited before Philip approves this plan.

## Philip's direction (4 Nov 2026, after Finding 1)

"Keep equal size and equal framing as b13's goal." Map the exact parser-byte budget and CRC dependencies for both
relay profiles; check split_x_17's compact-header approach and CRC placement in free stages; run a focused offline
compile probe; if x alone cannot fit, assess ingress-assisted preparation or a bounded additional preparation pass.
"All padding, framing and CRC reconstruction must finish before timing admission. Do not assume extra processing
is hidden inside D." The device-specific prefix constructions stay a documented fallback, not the common-framing
design.

## Assessment so far (4 Nov 2026; evidence in results/devices/README.md and results/builds/b13_probe_*)

- **x alone cannot fit (measured).** A 147 + 147 split needs each relay's whole native frame parsed: 243 B
  (SEL-751) and 249 B (SEL-787) on x's egress parser; 228 B and 234 B even with split_x_17's 51-octet compact network
  carrier. The compiler reports exactly these depths against the 160 B limit, and its 160 / 161 B boundary
  confirms the 27 B intrinsic accounting.
  - Over all 225 two-frame splits of 294 valid for both relays, the best worst-case depth is 228 B. The relays'
    native user lengths differ mod 16 (110 vs 114), and a verbatim, block-aligned tail cannot end both last frames.
  - Compacting fixed fields saves 15 B, and split_x_17 itself failed its four-stage x gate.
- **Ingress can parse the whole frame.** It compiled at 512 B in a probe; the 160 B cap is egress-only.
- **Pipe 0 is ruled out:** N already uses all 12 ingress stages and 64/64 32-bit containers.
- **Pipe-1 ingress has room:** T uses 7 stages, PHV is 47.3%, stages 2-11 have no hash use, and 4 tagalong
  collections are free.
- **The re-cut costs, standalone:** an ingress program that turns each relay's native frame into the common
  frame 2 compiles (`b13_probe_ig_recut`): 9 stages, 15 CRC hash units, normal PHV 36.4% plus 7 tagalong collections.
  Its cuts reproduce the planner's frame 2 for both relays.
- **Two placements, both in pipe-1 ingress:**
  - (A) Same pass as T. x prepends frame 1 as it prepends today's prefix; T's ingress parses past it, re-cuts frame
    2, then admits. No extra traversal, but more PHV (frame 1 passes through).
  - (B) A bounded extra preparation pass. N sends the response through a new pipe-1 loopback, pipe-1 ingress
    re-cuts, then x prepends frame 1 and T admits. Leaner PHV, one more traversal.
  - Either way, reconstruction completes in the pipeline before T's admission and the TM hold.
- **Timing (not assumed):** the preparation delay must be measured per device: model timestamps, then switch
  counters for late or fallback responses. A response must be ready before ACK + D with a stated margin.
- **(A) compiles beside T (`results/builds/b13_probe_t_recut`, b12 patched by `scripts/devices/b13_t_recut_probe.py`;
  only additions plus one parser transition).**
  - Stages: final pipe-1 allocation 9 ingress and 3 egress, against b12's 7 and 4, out of 12.
  - CRC hash units: the 15 re-cut units sit in stages 6-8.
  - PHV: 88.8% of containers and 95.3% of 32-bit; all 8 tagalong collections are used. Little room is left.
  - Warning "Tofino does not support clear-on-write semantic on re-assignment to field ingress::md.epoch_delta":
    CORRECTION, it is not new. b12's own compile.log carries it once (grep, 4 Nov); the probes print it twice.
- **Not in the probe yet:**
  - IPv4 length and TCP checksum for the grown frame 2;
  - x building the 147-octet frame 1 instead of today's prefix;
  - DF and TSval;
  - model and receiver qualification;
  - the preparation latency. If (A)'s PHV cannot also hold the checksum work, compile (B).

## Decision (Philip, 4 Nov 2026, after the pressure measurements)

"Just do only READ and no SBO using the 2 profiled devices"; "Prefix first". Every equal-framing variant probed
added pipe-1 pressure (`results/builds/b13_probe_t_recut*`). The per-device prefix images add none.

- **Step 1 (now): b13 = b12 serving both profiled relays' READs with their own prefix images.** Mixed is shared
  (202 + 91). Integrity is SEL-751 160 + 134 and SEL-787 154 + 140. Only READ traffic runs. b12's SBO code stays but
  is unused (no SBO rows, no SBO traffic): fewer edits and no new pressure. Source: `p4/response_only_b13.p4`, a
  copy of b12. Each SEL-751 integrity constant in N, E and x gets its SEL-787 counterpart, derived from the device
  file and the existing 134 entry's formula, never typed from memory.
  - Verify: compile; READ model drivers for both relays (device templates under `tests/fixtures/devices/`);
    resources no higher than b12.
- **Step 1 result:** `scripts/devices/derive_b13.py` writes `p4/response_only_b13.p4` from b12. Its formulas
  reproduce b12's SEL-751 literals; six b12 lines change (4 table sizes, x's ip_len select, x's prefix dispatch),
  everything else is added. SDE 9.13.2 compiles it with 0 errors and 56 warnings, the same kinds as b12
  (`results/builds/b13_dev`).
  - Pipe 0 is identical to b12.
  - Pipe 1: ingress and egress stages unchanged at 7/4; PHV 47.3% -> 47.8%; one more hash unit (stage 1, 2 -> 3,
    for the SEL-787 block-0 CRC).
  - **b13 is the canonical package** (Philip, 4 Nov; 8e1031d3a): b12's template recovered exactly from b12's
    inputs; `results/builds/b13` verifies in place. c72-era builds verify against their recorded template through
    `tests/hardware/historical_template.py`.
  - **Model, both relays: 62/62 PASS** (`results/models/b13_diag/model_b13_read_02`;
    `scripts/devices/run_b13_diag.py`, driver `scripts/devices/model_b13_read.py`). On b13's compiled program
    every exchange left as one exact frame:
    - SEL-751: mixed 202 + 91, integrity 160 + 134, each byte-equal to b12's own construction;
    - SEL-787: mixed 202 + 91, integrity 154 + 140, byte-equal to the planner's image;
    - the master's ACK of each image mapped back to the native end, and the close passed.
    - Attempt 01 failed only two bookkeeping records (60/62).
    - This is a diagnostic driver: the SEL-787's rows were added to the default SEL-751 rows on one connection.
  - **In-place model gate: PASSED** (4-5 Nov; `results/builds/b13/model_summary_v3.json`, runs
    `results/lin_runs/b13_gate_20261104_04`). Before it, the template declared the SEL-787 integrity shape
    (`read_shapes.full_sel787`, from `derive_b13.read_shape`; `python3 scripts/devices/derive_b13.py --template`) and
    b13 was re-packaged with its compile byte-identical (`results/builds/b13/PACKAGING.md`). The 17 drivers exercise
    the SEL-751 path; the SEL-787 READs are covered by the 62/62 diagnostic above.
    - control_timing attempt 02 never started (bf_switchd gRPC not up within launch_model.sh's 15 s; it initialized at
      19 s against 12 s in attempt 01); attempt 03 passed 417/417 (FAILURE note in the 02 directory, resolved).
    - `results/analysis/stage_cut/current_build.json` names b13 (stages p0 10/9, p1 7/4; freeze compile check clean).
  - Installer and campaign take each block's device: `bringup_composite.py --device FILE --integrity-action ACTION`
    (refused unless the device is the installer's `--relay-ip`); the campaign resolves the action from the build's
    declared shape before contact (`servable.declared_shape`, `servable.integrity_action`), ships the device file
    sha-checked, and checks the block's padding per device (`campaign.py`); `matrix.py native-probe --device`.
  - Next: `matrix.prepare` device blocks; the two-relay READ-only definition (Philip decides repetitions, the READ
    schedule and the claim scope: with prefix images the integrity framing still differs, 160+134 vs 154+140, so
    falsifier F1 of `results/analysis/two_device_design/DESIGN.json` cannot pass as written); a native probe per
    relay; then hardware with Philip's go.
- **Step 2 (later):** remove SBO, then try the common split on the resources that frees, measured against b12.
- **Hardware experiment, approved 5 Nov 2026** (Philip: the draft matrix, the claim "equal size, framing differs",
  go for probes then matrix; "this is an experiment and not the final"). Stated before any contact:
  - **Native probes** (`matrix.py native-probe results/builds/b13 --device <relay> --apply`, 2 READs, no
    SELECT/OPERATE, production program unchanged). Observable: each relay answers READ mixed 91 and integrity 134
    (SEL-751) / 140 (SEL-787) octets in the sel751_ts TCP layout, and result.json names the device. Mechanism:
    vision_run --device through the production program. Falsifier: any other size, layout or device, or production
    changed afterwards: stop.
  - **Matrix** `b13_two_relay_read` (10 blocks, 1304 READs, SBO off). Observable: on size_only and combined every READ
    leaves as one segment of 293 octets (202 + 91) or 294 (SEL-751 160 + 134, SEL-787 154 + 140) carrying the declared
    padding object (mixed G1V2 1024-1185; integrity G30V4 1024-1085 / 1024-1083); on timing arms CLRT sits at D for
    both relays; off arms carry the natives. Mechanism: b13's per-device prefix images and T's release at D.
    Falsifier: any padded READ of another size, split or padding object, a timing-arm CLRT not at D, or any trial
    failure. The campaign stops at the first failed block (no reruns); an unverified restore stops all hardware.
  - **Result (5 Nov, docs/HW_RESULTS_b13_20261105.md):** both native probes passed (91/134 and 91/140). Campaign `_01`
    stopped at the first SEL-787 block in the install dry run (rows.endpoints refused .8; fixed in cb3293b86).
    Campaign `_02`: 10/10 blocks, 22/22 trials, 1304/1304 READs, padded sizes 293/294 on both relays with the declared
    splits and padding objects, timing-arm CLRT medians within 0.31 ms of D for both relays.
- **Evaluation, approved 5 Nov 2026** (Philip: 16 repetitions; ACK delay measured first, as a residual feature; the
  spread's cause later). Definition `b13_two_relay_eval` (`scripts/hardware/lab_b13_two_relay_eval.json`): c72's 64
  evaluation blocks as 64 time-matched relay pairs in the design's A-B-B-A order, READ only; 128 blocks, 33,280 READs,
  about 14 h. Stated before contact, from `results/analysis/two_device_design/DESIGN.json` with two changes:
  - F1 is size only (claim scope): on size_only and combined, any READ of a class whose size differs between the
    relays or from 293/294 falsifies it. The integrity split (160 + 134 against 154 + 140) is reported as a residual.
  - F2 (IP DF, TCP TSval rate) is EXPECTED to fail: b13 step 1 normalizes neither (SYN-ACK DF clear on the SEL-751,
    set on the SEL-787, devices/*.json). Reported as residual features.
  - F3 (timing-arm CLRT medians at D within the off-arm spread; late fractions alike), F4 (positive control on the off
    arm), F5 (PRIMARY: retrained observer, CLRT, K = 8, permutation test) and F6 (pooled bound) as in the draft.
  - Residual features measured with the same analysis: request-to-ACK delay (Philip, 5 Nov), frame split, DF, TSval.
  - Run under `scripts/hardware/evaluation_campaign.py` (no retries; stop at the first failed block; an unverified
    restore stops all hardware).

## Goal

One binary that serves both relays from runtime profile rows: padding, framing, lengths and CRCs before T; the
ACK-plus-D meaning and all four configurations kept; DF and the TCP timestamp normalized (Philip, 4 Nov).

## Finding 1: the 147 + 147 split hits Tofino-1's egress parse depth

- **Where re-framing happens:** b12 pads in pipe-1 egress (x), with a prefix frame before the relay's unchanged
  native frame. Native frame blocks 1.. are never parsed; their data CRCs stay valid. Only native block 0 is
  re-CRC'd (`p4/response_only_b12.p4:4820-4822`).
- **Why a split needs more:** a common split moves the native objects across the 16-octet CRC blocks. Moving the
  padding cannot keep both relays aligned, because their object regions differ by 4 octets. So every native-bearing
  block of at least one frame needs a new CRC, which means parsing the whole native frame (134/140 octets) after
  Ethernet, IP, TCP and x's handoff header.
- **The limit:** "longest path through parser (178B) exceeds maximum parse depth (160B)", for x_EgParser in an
  earlier split-x build (`results/builds/lin_split_x_00/compile.log:103`).
- **Hash budget:** x already uses all of pipe-1 stage 0's hash distribution units (100.00%,
  `results/builds/b12/compile_local/out/p1/logs/mau.resources.log:32`), for 8 CRC Hash externs.
- **UNVERIFIED:** the exact parse depth a split re-framer needs (about 200-250 B by header arithmetic), and whether a
  two-pass design helps. A pass still cannot reach bytes beyond its own parse depth. The check is probe P1 below.

The split itself is valid DNP3 and receiver-accepted (`results/devices/README.md`, 55e65000c). The limit is the
switch parser, not the protocol.

## Finding 2: pipe 0 has no 32-bit room for TSval arithmetic

- **Where the state is:** per-connection state for both directions lives in E (pipe-0 egress). `conn` maps the
  5-tuple to a 16-slot index (`p4/response_only_b12.p4:3098-3113`), and both directions use the same slot.
- **The limit:** pipe-0 32-bit PHV is 64 of 64 containers (2020 of 2048 bits, 98.6%;
  `results/builds/b12/compile_local/out/p0/logs/phv_allocation_summary_3.log:1208`). A 32-bit TSval offset and the
  TSval/TSecr arithmetic need 32-bit containers.
- **DF:** DF needs only the 3-bit flags and the IPv4 checksum, which E already recomputes when it pads
  (`p4/response_only_b12.p4:3790-3793`); 16-bit PHV is 31.2% used. Normalizing DF on every relay-to-master segment
  means always running that update.
- **UNVERIFIED:** whether pipe 1 sees every segment of both directions (x sees only READ responses on port 180,
  `p4/response_only_b12.p4:4746-4750`). The check is probe P2.

## Finding 3: what is compiled in for the SEL-751 (all from p4/response_only_b12.p4)

About 25 places: the N and x parser accept sets (IP length 143/186/101, link LEN 0x4c/0x73/0x26; :427-437, :667-669,
:4761, :4777-4779), N const tables (next_seq_t :1285-1293, read_input_t :2283-2284, first_event with 401 entries and
-91/-134/-49 offsets, compare actions :2101-2150), E const tables (read_profile :3196, leff_t :3153, ina_img_t :3389,
acct_t :3424, fwd_prep :3498-3518, classify_fwd :3567, classify_rev :3662), and x const default actions
(prefix_mx/prefix_full :4855-4898, prepare_ctl :4950-4981). Runtime today: the seven profile tables profile_rows
fills, plus the connection tables. x read_profile has size 2; serving mixed (shared) plus two integrity shapes
needs 3. The only parser value_set in the repo is 9 bits wide (provenance_ports, :2928).

## Options for the integrity frame split (Philip decides)

- **A. Size per device now; split as a measured residual (recommended for b13).** b13 uses each device's prefix
  image (SEL-751 160 + 134, SEL-787 154 + 140; both 294). The frame split and object headers are reported as what an
  observer still reads. The software result shows the split is protocol-valid, so the limit is attributed to the
  switch.
- **B. Probe first (P1, one offline compile).** A minimal x re-framer that parses the native frame and re-CRCs its
  blocks. It reports the exact parse-depth and hash failure, or a fit. It can run alongside A.
- **C. Multi-pass study (recirculation).** A research item with latency inside T's hold, its own parse-depth limits
  per pass, and no repo precedent. Only if A's residual is unacceptable and P1 shows a path.

## b13 work, in order (each test-first; each compile offline with the local 9.13.2 bf-p4c)

1. **Probes (offline compiles, no hardware), each with an observable and a falsifier:**
   - P1, split re-framer. Observable: the parse-depth/hash result. Falsified if it compiles within 160 B and fits.
   - P2, TSval offset placement. Pipe-0 E against pipe 1: does either pipe see every segment both ways and have
     32-bit room? Falsified if E fits.
   - P3, DF normalization in E with the always-on IPv4 checksum update.
   - P4, parser value_set on 16-bit IP length and 8-bit link LEN (wider than the 9-bit precedent).
2. **Runtime READ shapes.** Turn the parser accept sets into value_sets (P4) or the narrowest runtime mechanism that
   compiles. Turn the N, E and x const tables listed above into runtime rows from `images.<class>.switch`
   (profile_rows T2b, servable checks). Raise x read_profile to at least 3.
3. **DF and TSval** per P2/P3, with SYN-ACK, data, ACK and FIN segments in both directions.
4. **Model (T5).** Device templates from the captured bytes, carrying the relays' real DF and TCP options, under
   `tests/fixtures/devices/`, never `vectors/` (R2). Packaged into b13's inputs by `scripts/devices/package_devices.py`.
   Note: `scripts/model/vectors.py:24,46` hard-codes DF set and `read_policy_expect.py:38-40` uses synthetic
   timestamps; the b13 drivers must use the device bytes instead.
5. **Qualification.**
   - Compile; initialization and readback plans; the in-place model gate for b13, the first build gate-able in this
     tree (R1).
   - Receiver regressions for both device profiles: dnp3_codec, OpenDNP3 gate, and observer_view on b13's images.
   - Then hardware, only with Philip's go: the one fresh ten-block matrix rule; guarded points {1,3}.
6. **Multi-packet completion** stays its own gate (Philip's step 6). Ordering and stream mapping are preserved;
   first-response, completion and inter-piece times are measured without restarting D.

## Choices made here (reversible, stated)

- DF is normalized to **set**: the SEL-787 already sets it, so only the SEL-751's segments change. The alternative
  is clear.
- TSval offset: per connection, chosen at the SYN-ACK so that relay timestamps start from one value shared by every
  device. The master's TSecr echo has the offset added back before it reaches the relay. The clock rate stays the
  relay's own: about 1 kHz on both, with the difference unresolved over a 2.4 s span (`devices/README.md`).

## Split questions for Monday (Dr. Lin, meeting of 2 Nov; Philip, 5 Nov: "answers and pcap evidence")

Dr. Lin's questions, as Philip put them on 5 Nov:
1. When our padding takes a response above one DNP3 link frame (292 octets), is it split?
2. Will a relay split its own response when it is above 292 octets?
3. Is there a delay between the pieces?
4. Which piece determines the timing used for CLRT?
5. When a response travels as 2-3 TCP packets, is each acknowledged, and with what consequence?
6. Does each piece carry the same TCP sequence number?

Fixed definitions, stated before running:
- CLRT = the relay's first ACK of the request -> the **complete** response, i.e. its last piece
  (`scripts/checks/relay_check.py:585-586`); each piece must acknowledge the request (line 579).
- A link frame carries at most 250 octets of user data, 249 of them application octets; frame octets =
  10 + (1 + a) + 2 x ceil((1 + a) / 16) for a application octets (`lin/padding_planner.py` CATALOGUE sizes per point).

**S1, our padding above 292 (existing hardware evidence; no new run).**
- Observable: per padded response in the evaluation `in.pcap` files of both campaigns: TCP segments, payload length,
  link frames, TCP sequence numbers.
- Mechanism: b13's x egress writes the padded image (two link frames) into the one TCP segment it received.
- Prediction: 293 = 202 + 91 and 294 = 160 + 134 (SEL-751) / 154 + 140 (SEL-787), always one TCP segment, so no gap.
- Falsifier: any padded response spread over more than one TCP segment, or a frame split other than the declared one.

**S2, the relay's own large response (new run, READ only, both relays).**
- Request: one READ of g1v2, g10v2, g30v4, g30v1 and g30v2, all points (qualifier 0x06); 20 per relay, with the
  campaign's integrity READ (g60v2/3/4/1) as the control. Read-only probe agent (`scripts/devices/probe_agent.py`:
  READ, link status and application CONFIRM only), full pcap with tcpdump on Vision's master NIC, under the testbed
  lock with the switch on its production program `case4_response_path`.
- Prediction from each relay's object map: application data 287 / 307 octets -> link frames 292 + 55 (SEL-751) and
  292 + 77 (SEL-787), i.e. the relay must use two link frames.
- Observable: per response: link frames, transport FIR/FIN, application fragments (FIR/FIN/CON), TCP segments with
  sequence numbers, lengths and times, the master's ACKs between pieces, gaps between pieces, and CLRT to the first
  and to the last piece.
- Mechanism (hypotheses, not facts): (a) the relay writes the whole response at once, so one TCP segment (MSS 1460
  both ways, `devices/*.json` tcp_profile) and no gap; (b) it writes each frame separately, so two segments, and a
  gap if the second waits for the master's ACK.
- Falsifiers: an "object unknown" IIN for g30v1 or g30v2 (the size prediction then fails; repeat with g30v3); sizes
  other than predicted; any response that does not decode as one complete application fragment series.

Evidence rule (Philip, 5 Nov): real relays and hardware captures only. No software-endpoint capture and no
synthetic pcap is used, as evidence or as test data.

Which question each answers: 1 <- S1; 2 <- S2; 3 <- S1 and S2; 4 <- the CLRT definition plus S2's first and last
piece; 5 and 6 <- S2 if a relay sends its response as more than one TCP packet, plus S1's consecutive sequence
numbers. If neither relay ever uses more than one TCP packet, 5 is reported as not observable on these relays.
Tool: `scripts/analysis/split_answers.py` (pcap -> per-response pieces, frames, sequence numbers, ACKs, gaps, CLRT
first and last), tested on hardware captures only (S1 now; S2's capture once it exists). Results: `docs/SPLIT_ANSWERS_20261105.md`.

## Overnight plan, 5-6 Nov (Philip, 5 Nov: "I will leave you to run overnight")

Standing rules for the night: nothing from memory (every number from a committed script on committed data or a
cited file:line); hardware captures and real relays only as evidence; main only, explicit staging paths, no push, no
history rewrite; c76's uncommitted PLAN.md lines stay uncommitted; any unsafe restoration or ownership refusal stops
all hardware and is reported, never rerun-until-pass; no edit to a freeze-bound file while a campaign runs; no new
hardware campaign beyond O1 and O2 without Philip's go; no change to a file inside a qualified build's package or model
gate closure (c72, b13) without a planned gate rerun (R2).

**O1. Finish the evaluation (running).** `b13_two_relay_eval_cont_20261105_01` (e079-e128) ends about 22:00; unit
`b13-post-run` then writes `results/analysis/b13_eval/` (rows of both campaigns, pooled rows, qualification,
fingerprint, permutation). Then: check every output's problems, judge F1-F6 against the falsifiers stated above,
write `docs/HW_RESULTS_b13_eval_20261105.md` from those outputs, commit the continuation's evidence and the analysis.

**O2. Split questions with hardware captures (S1-S2 above).** After O1's last block: S2 `scripts/devices/split_probe.py`
on both relays (READ only, testbed lock, production program); `scripts/analysis/split_answers.py` on its pcaps; S1 rerun
on the continuation's trials; answers with pcap file, packet numbers and SHA-256 in `docs/SPLIT_ANSWERS_20261105.md`.
If a relay never uses more than one TCP packet, questions 5-6 are reported as not observable on these relays.

**O3. Classification and clustering on the full data (offline).**
- Pre-stated: F4 supervised observer (`device_fingerprint.py`, K 8/32/64) and F5/F6 (`fingerprint_permutation.py`) on
  clrt_ms, ack_ms and rt_ms; positive control on the off arm.
- Clustering: Formby GMM (`device_clustering.py`) per arm and K on the pooled rows.
- Further observers, labelled exploratory: the residual features of R12 (frame split, object ranges) and a combined
  timing feature. Each reports what an observer can still read, by arm.

**O4. Resources for a full READ + SBO run on both relays (review, no run).**
- Hardware time: the measured per-block cost (`power_cost_sweep.py` on the b13 off-arm rows), the one-bring-up design
  (`docs/ONE_BRINGUP_DESIGN_20261105.md`), and the repetitions the power simulation needs; hours per design.
- Data plane: what a two-relay SBO run needs that b13 lacks (per-device SBO images, both relays' select windows,
  guarded points {1,3}), measured against compile headroom.
- Output: `docs/FULL_RUN_RESOURCE_REVIEW_20261106.md` with options, hours and the decisions only Philip can take.

**O5. Efficiency and refactoring audit (feeds R1 below).**
- Data plane (compile reports only, offline): stages, PHV, match-action tables, SRAM, TCAM, action data and parser
  states per pipe for b13 and the b14 probe; the largest consumers, dead or duplicated tables and fields, and what each
  cut saves. Candidate cuts are compiled as probes under results/builds/; none is loaded on the switch or replaces b13.
- Code: duplicated helpers (pcap and DNP3 frame parsing exist in several scripts), dead paths, oversized modules.
  Refactor only outside the c72/b13 package and gate closures, test-first, one change per commit; inside them, list
  the change and the gate rerun it would need.
- Storage and metadata: what the 841 MB of `_01` evidence is made of (per-block snapshots and master.json dominate),
  duplicated artifacts, git-ignored scratch; propose a leaner record format for future runs. Nothing committed is
  deleted or rewritten.
- Output: `docs/EFFICIENCY_REVIEW_20261106.md` with measured savings and what was changed.

**R. Code review and resource reduction: a REQUIRED gate before the two-relay READ + SBO run (Philip, 5 Nov).**
Fact first: b13 already compiles and gates with the SBO path, but p0 has no free 32-bit PHV container (64/64) and
N carries 2 stages of placement crowding (docs/EFFICIENCY_REVIEW_20261106.md). The two-relay READ + SBO run waits
for a leaner build with stated headroom. O5's draft is R1's input.
- **R1 Code review** (`docs/CODE_REVIEW_20261106.md`, findings with file:line):
  - P4 (b13 source): per control, every table, action, register and metadata field: used or dead; declared size
    against rows installed; what fills p0's 64 32-bit containers; keyless single-action tables; computations repeated
    across N, E, x and T; dead pragmas and deprecated calls (57 compiler warnings).
  - Control plane and harness: installer rows, campaign bring-ups (97.5% of block time), recorders (master.json and
    switch snapshots are 81% of evidence storage), duplicated helpers.
- **R2 Cut probes:** each candidate cut compiled alone, offline (bf-p4c 9.13.2), under `results/builds/b15_probe_*`,
  measured with `scripts/devices/b14_resource_compare.py` and `lin/resource_inventory.py`; a cut is kept only if it
  compiles and frees something measurable.
- **R3 Candidate b15** = b13 + the kept cuts, READ for both relays plus SBO. Written as a new file while `_cont` runs
  (`p4/response_only.p4` is bound by its freeze), moved into `p4/response_only.p4` after it ends, packaged as in
  `results/builds/b13/PACKAGING.md`. Acceptance: stages no more than b13 (p0 10/9, p1 7/4); PHV, SRAM and TCAM no
  more than b13, with the freed amounts stated, at least one free 32-bit container in p0; both relays' READ images and
  the SBO image byte-identical to b13's on the model; all four arms.
- **R4 Model gate:** in-place 17-driver gate on b15, `model_summary --enforce`; whether the SBO drivers cover the
  SEL-787's SBO bytes is checked, and a gap is stated, not hidden.
- **R5 Harness:** lean recorders (compact master.json, snapshots stored once by content hash), each with tests,
  landing between campaigns; a two-relay READ + SBO matrix definition with dry runs.
- **R6 Hardware, Philip's go only:** a native SBO smoke on the SEL-787 (points {1,3}), then the two-relay READ + SBO
  run (one bring-up per block if Philip approves RST close).
- Tonight: R1 and R2 now; R3 and the start of R4 after `_cont` ends; R5 where it does not touch a frozen file.

**O6. Morning report.** One page for Philip: what finished, each answer with its evidence, what failed or was skipped
and why, and the decisions waiting for him. WORKING_NOTES carries the progress through the night.

Order: O1 and O2 first (they hold the hardware); R1-R2 now, offline; R3-R4 after `_cont` ends; O3 and O4
offline in between; O6 last. No two-relay READ + SBO run before R4 passes and Philip says go.
