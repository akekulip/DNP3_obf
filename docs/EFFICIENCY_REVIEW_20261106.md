# Efficiency review, b13 (O5 of the overnight plan, docs/B13_PLAN.md) — DRAFT, 5 Nov evening

Every number below comes from a committed tool or a command recorded here. Nothing was cut or rewritten yet; each
item says what a change would save and what it would cost (gate reruns, checker rebinding, hardware requalification).

## 1. Data plane (bf-p4c 9.13.x compile reports)

Source: `scripts/devices/b14_resource_compare.py b13=results/builds/b13/compile_local/out
b14=results/builds/b14_nosbo_probe/out b14_recut=results/builds/b14_nosbo_probe_t_recut/out --json
results/analysis/efficiency_20261106/resource_compare.json`; table by `results/analysis/efficiency_20261106/make_table.py`.

| build | pipe | ingress stages | egress stages | critical path | PHV 32b containers | PHV all | SRAM | TCAM | Meter ALU | Logical TableID | VLIW Instr | Hash Dist Unit | Gateway |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| b13 | p0 | 10 | 9 | 9 | 64 (100.0%) | 122 (54.5%) | 168 | 73 | 19 | 94 | 111 | 22 | 49 |
| b13 | p1 | 7 | 4 | 7 | 36 (56.2%) | 107 (47.8%) | 52 | 33 | 7 | 43 | 46 | 9 | 24 |
| b14 | p0 | 10 | 9 | 9 | 58 (90.6%) | 100 (44.6%) | 126 | 66 | 16 | 79 | 92 | 20 | 38 |
| b14 | p1 | 7 | 4 | 7 | 27 (42.2%) | 85 (37.9%) | 38 | 33 | 7 | 37 | 44 | 5 | 18 |
| b14_recut | p0 | 10 | 9 | 9 | 58 (90.6%) | 100 (44.6%) | 126 | 66 | 16 | 79 | 92 | 20 | 38 |
| b14_recut | p1 | 9 | 3 | 7 | 52 (81.2%) | 179 (79.9%) | 40 | 33 | 7 | 55 | 51 | 20 | 35 |

What it says:
- **p0's binding limit is 32-bit PHV:** all 64 normal 32-bit containers are used in b13. Any p0 addition that needs a
  32-bit field has to free one first (consistent with docs/B13_PLAN.md Finding 2).
- **SBO is the largest removable consumer:** b13 -> b14 frees 42 SRAM, 6 32-bit and 22 PHV containers, 15 logical
  tables and 3 stateful ALUs in p0, and 14 SRAM and 22 PHV containers in p1.
- **Stages do not fall with removal:** p0 stays 10/9 and p1 7/4 because the critical paths (9 and 7) are dependency
  chains, not crowding. Fewer stages need shorter chains (docs/EFFICIENCY_AUDIT.md lists c72's chains), not fewer tables.
- **The equal-framing re-cut costs p1:** +2 ingress stages and +94 PHV containers (85 -> 179) on b14.

## 1c. Compiler warnings (results/builds/b13/compile_local/compile.log: 57; grouped in results/analysis/efficiency_20261106/b13_compile_warnings.txt)

- "No matching PHV field in the pipe ... Ignoring pragma" (14 fields): CORRECTED 5 Nov — not dead. A pragma
  applies to the whole program; each of the 14 fields is ignored in exactly one pipe (the one that lacks it) and
  still applies in the other (`md.clone_ses`, `m.in_rb0` and the TCP checksum field in p0 only; the other 11 in p1
  only). None is ignored in both pipes, so there is nothing to delete.
- 6 uses of the deprecated `checksum.get()` (the compiler names `subtract_all_and_deposit` as the replacement).
- Any P4 edit makes a new build that needs its own model gate before hardware, so these are listed, not applied.

## 2. Storage and metadata (`_01` evidence, 860.4 MB in 6,468 files)

| record | MB | share | files |
|---|---|---|---|
| master.json | 354.3 | 41.2% | 308 |
| pre-run switch snapshot | 210.9 | 24.5% | 77 |
| post-restore switch snapshot | 131.7 | 15.3% | 77 |
| relay_wire.json | 98.9 | 11.5% | 308 |
| in.pcap + out.pcap (the primary evidence) | 9.7 | 1.1% | 616 |

- master.json: 65 records per trial; each response appears as hex five times (wire, application, frames, received
  frames, received wire) plus decoded objects, and the file is pretty-printed: 316 KB compact against 1.15 MB on disk
  (e001 off trial).
- Pre-run snapshots: identical across 30 sampled blocks once the volatile tables (`$PORT_STAT`, log/debug counters)
  are left out (one SHA-256 for all 30).
- Proposal for future runs (not applied; nothing committed is rewritten): compact JSON; one hex copy per message, the
  rest derived; snapshots stored once by content hash with a per-block reference and the volatile tables kept per
  block. To be sized exactly before any change to the recorders (vision_run.py, restore_verify.py and campaign_base.py
  are bound by every campaign freeze, so a change lands between campaigns, with tests).

### 2a. R5 change, applied after the campaigns ended (scripts/hardware/vision_run.py, test tests/hardware/test_lean_master.py)

- master.json is now written compact and without three record fields no reader uses: `received_frames_hex`,
  `received_wire_hex`, `response_objects` (`vision_run.lean_master`). The pcaps keep the same bytes.
- First attempt dropped five fields and the test caught it: relay_check builds field names at run time
  (`rec[prefix + '_frames_hex']`, `scripts/checks/relay_check.py:362-364`) and cross-checks the request/response frames
  copies against the wire and application copies, so those two stay. A plain grep had missed it.
- Proof on a real SEL-787 padded trial (e002 combined): relay_check, called with the campaign's arguments, gives the
  same report on the lean file as on the original (apart from the file's own hash); the original reproduces the stored
  relay_wire.json verdict. Size 1,710,370 -> 163,458 bytes (9.6%). tests/hardware + tests/devices + tests/checks: 708
  passed.

## 2b. Disk outside git (du, 5 Nov evening)

| area | size | largest parts |
|---|---|---|
| Archive/ (git-ignored, historical) | 228 GB | Archive/local 216.9 GB, Archive/tracked 9.2 GB, Archive/c76_wip 1.4 GB |
| results/models | 79 GB | c72 20.7, c72_diag_mirror 10.6, b13 8.4, c73 8.0, b12 7.3, c75 6.9 GB |
| results/lin_runs (git-ignored) | 69 GB | validation 61.1, gate_c72_merge_01 3.8, lane_c72_model_runs 3.8 GB |
| results/builds | 26 GB | b12, b13 and about 20 b13/b14 compile probes |
| .git | 15 GB | |

All of it is synced by Syncthing, which has stalled model gates before (memory note lin-offline-debloat). Proposal,
not applied: keep the gate records each qualified build's summary binds (results/models/<build> files listed by its
model_summary) and the committed evidence; move superseded probe outputs (compile `out/` trees of rejected probes),
superseded model workspaces (c73, c75, c72_diag_mirror) and results/lin_runs/validation out of the synced tree or
into compressed archives. Philip decides what is superseded; nothing is deleted here.

## 3. Code duplication (inventory; see the cost column before merging anything)

- DNP3 CRC (0xA6BC): 7 implementations — scripts/checks/pcaptk.py, scripts/checks/wire_check.py,
  scripts/devices/probe_agent.py, scripts/hardware/active_harness/dnp3_codec.py, .../wire_builders.py,
  scripts/model/dnp3_std.py, scripts/model/rrc.py.
- Link-frame parsing (0x05 0x64): about a dozen modules across scripts/ and lin/.
- Not all duplication is waste:
  - probe_agent.py and the active harness run standalone on Vision (standard library only, sent over ssh).
  - independent_decode.py and the checker closure exist to be independent of the encoder.
  - scripts/checks/*.py is the bound checker closure (changing it changes every retained verdict's checker hash);
    scripts/model/*.py is inside model-gate closures (changing it re-identifies c72's and b13's gates).
- Done tonight: scripts/analysis/split_answers.py reuses dnp3_std.frame_length instead of its own copy (d5eedf1eb).

## 1b. Stages per control (lin/resource_inventory.py; output results/analysis/efficiency_20261106/per_control_b13_b14.txt)

| control | b13 stages | dependency depth | logical | SRAM | TCAM | SALU | b14 SRAM |
|---|---|---|---|---|---|---|---|
| N (p0 ingress) | 10 | 8 | 42 | 114 | 43 | 11 | 72 |
| E (p0 egress) | 9 | 9 | 31 | 52 | 30 | 8 | 52 |
| T (p1 ingress) | 7 | 7 | 12 | 26 | 33 | 7 | 26 |
| x (p1 egress) | 3 | 3 | 17 | 24 | 0 | 0 | 10 |

Only N has stage slack: 2 stages above its dependency depth, from crowding in p0's early stages (SRAM per stage
14 / 24 / 34 / 30 in stages 0-3, resource_compare.json). Removing SBO frees 42 of N's 114 SRAM but N stays at
10 stages. E, T and x sit at their dependency depth.

## Still to do tonight

- Per-table placement for b13 (which tables sit later than their minimum stage, keyless single-action tables), as
  docs/EFFICIENCY_AUDIT.md did for c72.
- Unused registers, fields and actions in b13 (compile warnings, context.json users).
- Repo: git-ignored scratch size, duplicated build outputs.
