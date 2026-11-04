# Run report, 3–4 November 2026 (offline, no hardware contact)

## Outcome

b12 pads the two SEL-751 READs past one DNP3 link frame, using Dr. Lin's procedure: mixed 91 → 293 octets (link
frames 202 + 91) and integrity 134 → 294 octets (160 + 134), both inside one TCP segment. Sizing happens in x and
timing in T afterwards, as before.

- **Model gate:** b12 passes all 17 drivers (gate_b12_05, record in `results/lin_runs/validation/gate_b12_05_record`).
- **Frames:**
  - Every received frame either equals c72's or differs only by the declared image change: 3,406 paired cases, 0
    unexplained. The rearm sweep runs around the image lengths, so its 1,558 cases cannot be paired with c72's;
    all of them pass.
  - Initialization plans match c72 in all four arms (off, size, timing, both) at D = 5, 10, 15 and 20 ms, apart
    from the declared runtime-profile writes, which carried over unchanged from b11.
- **Hardware package:** the prep copy `../DNP3-lin-hwprep` (moved into this repo on 4 Nov) holds a frozen qualification package (campaign
  `lin_b12_qual_20261104_01`). Its dry-run plans pass, and the testbed ownership file did not change.

## Dr. Lin's procedure in code

`lin/padding_planner.py placement='prefix'` runs the four steps:
1. Read the response's group objects.
2. Pick the target (`target_policy`): the smallest size the switch can build above one 292-octet frame.
3. Pad with the response's own group types first (knapsack).
4. Add catalogue types only if those do not fit.

For mixed it chose G1V2 points 1024–1185. For integrity it chose G30V4 points 1024–1085, a type the response already
carries, so no new types were needed.

Restricted to G1V2, the same code rebuilds every c72 image byte for byte. A brute-force enumeration (618 checks) and
an independent decoder agree with it.

`lin/derive_boundary.py` writes every image-dependent P4 constant of x and E from the planner's manifests. A test
regenerates b12 and compares it byte for byte.

## Costs

- Stages: N/E/T/x stay at 10/9/7/3, the same as b11.
- x SRAM drops 25 → 23. Pipe-1 PHV is 23/47/36 (8/16/32-bit).
- The p1 egress deparser uses 118 of 192 entries.
- No table, SALU or hash is added.

## What failed on the way, and why

- **b11's parser change.** b6 had moved N's `m.tcp_sum` constant into a parser state, which raised Tofino
  "clear-on-write" warnings. b12 moves it back into `crc_t`.
- **gate_b12_01 and gate_b12_02 failed on the model log, not the switch.** We launch the model with
  `--pkt-log-len 256`, so the log prints at most 256 octets of a packet, and the driver compared whole 293-octet
  images against those cut-off dumps. The driver now compares the true length from the record header plus every
  printed octet.
- **Two cold reviews blocked the hardware path. It hard-coded c72's images in six places the model gate never runs:**
  - matrix config generation;
  - the campaign validator;
  - both sides of the standards checks;
  - the loss rule;
  - the live master's decoder;
  - the response-ready summary.

  Each now reads the build's own values. The trial checker also pins the padding object's type, range and position.
  Without these fixes, every padded b12 trial on hardware would have failed its verdict.
- **gate_b12_04 failed rearm twice, from a stall in the model process, not from b12.**
  - Each failing run has one stall of about 3.5 s in the middle of a packet, and none of the passing runs has one.
  - During those runs syncthing was hashing the gigabytes of model logs this run wrote, since it syncs the whole
    home directory.
  - A gate with its workspace outside the synced tree passed 17/17 (gate_b12_05).
  - The stall's cause is not proven.
- **The frame-comparison tools skipped repeated case names.** Both now compare every occurrence. b11 is
  byte-identical to c72 across all 4,144.

## Dr. Lin's question on multi-packet responses

The archived software-outstation capture answers it. When a 377-octet response leaves as two packets, the second
follows after a median 41 ms, and in all 200 pairs only after the master's ACK of the first.

The SEL-751 READs we pad are single packets, and b12's images stay single packets, so padding adds no such gap.

Details are in `docs/MULTI_SEGMENT_DELAY.md`, with output in `evidence/analysis/archived_gap_02.json`.

## Decisions for Philip

1. **Hardware qualification: run on 4 November** (`docs/HW_RESULTS_b12_20261104.md`).
   - 9 of 10 blocks ran; 20 of 21 trials passed.
   - Every padded READ on the wire was 293 = 202+91 or 294 = 160+134, with the declared padding object.
   - The one failure is the relay's select-window race in the SELECT-response-loss trial; c72 also failed it.
   - Open: whether to run block 10 on its own.
2. **Padding value: settled at 0x00** (Dr. Lin). Synthetic points stay distinguishable from real ones: real G1V2
   points carry ONLINE, and G30V4 padding sits at reserved indices 1024 and above.
3. **Syncthing.** About 70 GB of gate workspaces and model logs (this run's and earlier ones) sit in synced folders:
   `results/lin_runs/validation` (62 GB) and the prep copy `../DNP3-lin-hwprep` (moved into this repo on 4 Nov) (7.4 GB). Excluding them in `~/.stignore` would
   stop the transfer and probably the model stalls. I left the configuration alone.
4. **N stays at 10 stages.** Nothing changed here.

## Where things are

- Run state and resume: `docs/RUN_STATE.md`.
- Change log with evidence: `docs/FIX_LOG.md`.
- Resource numbers: `docs/EFFICIENCY_AUDIT.md`.
- Hardware package: `docs/HARDWARE_PACKAGE_b12.md`.
- Nothing is committed. The main repository (`/home/philip/Projects/DNP3`) was not edited.
