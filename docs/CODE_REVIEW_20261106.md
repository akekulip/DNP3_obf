# Code review for resource reduction (R1, docs/B13_PLAN.md "R") — b13, 5 Nov

Goal (Philip, 5 Nov): remove inefficiencies and free resources before the two-relay READ + SBO run. Each finding
cites the compiler output or source line it rests on; each proposed cut is measured by a compile probe (R2) before it
is kept.

## What the two-relay READ + SBO run strictly needs, and what is headroom

- b13 already compiles and passes its model gate with the SBO path in it (p0 SRAM 168, of which SBO is 42;
  docs/EFFICIENCY_REVIEW_20261106.md). Both relays' native SELECT/OPERATE responses are 49 octets, so the SBO image
  is the same shape for both. Resource-wise, b13 can carry a two-relay READ + SBO run; the run's own prerequisites are
  the SEL-787 SBO smoke, the SBO device path in the harness and model coverage (docs/FULL_RUN_RESOURCE_REVIEW_20261106.md).
- Headroom is what is missing: p0 has 0 free 32-bit PHV containers (64/64), so anything later that needs a 32-bit
  value in p0 (ACK rule R, TSval work, docs/B13_PLAN.md Finding 2) cannot be added without freeing one.

## Finding 1 — where p0's 32-bit containers go (results/analysis/code_review_20261106/phv32_p0_b13.txt)

64 normal 32-bit containers: 41 ingress (N), 23 egress (E); 2,470 field bits in 2,048 container bits, so the
compiler already overlays heavily. Headers that must be parsed (IPv4 addresses, TCP seq/ack/ports, DNP3 link header,
request objects) take about half; the rest is metadata.

**Method rule learned here:** `phv.json` does not list stateful-ALU inputs as reads. Fields such as
`m.compare_real_links` (read at `p4/response_only.p4:1985`), `m.ina` (3416, 3420), `m.t` (3616) and `m.expected`
(819-826) show no reads in `phv.json` but feed RegisterActions. "No read in phv.json" is not evidence of a dead field;
the source must be checked.

## Finding 2 — SBO's pipe-0 cost is its identity compares (results/builds/b14_nosbo_probe/derivation.json)

SBO-only metadata in N includes seven 32-bit compare inputs (`compare_real_links`, `compare_native_start`,
`compare_real_tcp_dst`, `compare_real_tcp_ports`, `compare_native_end`, `compare_server_start`,
`compare_application`) and `decoy_on` / `decoy_off`. They feed the pair registers
`pair_real_links_native_start`, `pair_real_tcp_dst_real_tcp_ports` and `pair_native_end_server_start`, which tie an
SBO response to its recorded connection and request. Removing SBO entirely freed 6 of p0's 32-bit containers.

Options that keep SBO (each changes how SBO responses are verified; Philip decides; R2 measures):
- **A. One hash instead of seven fields:** compare a CRC-32 of the tuple. Frees most of those containers; the check
  becomes probabilistic (a 32-bit collision per compare). Whether that is acceptable for SELECT/OPERATE is a design
  and safety decision.
- **B. Move the identity check to pipe 1** (T or x), where 28 of 64 32-bit containers are free. Larger change; pipe 1
  then needs the inputs carried across the loopback.
- **C. Overlay SBO-only with READ-only metadata** (`@pa_mutually_exclusive`): a packet is either a READ or an SBO
  exchange, so the two sets are never live together. No behaviour change if the claim is true; a wrong pragma
  corrupts silently, so the full model gate decides.

### Finding 2b — the compiler already overlays SBO compares by live stage (p0/logs/phv.json)

| container | SBO-only field (live in stage 5) | shares the container with |
|---|---|---|
| W39 | m.compare_native_start | m.crc1 (stages 2-4) |
| W40 | m.compare_native_end | m.tcrc (stages 1-4) |
| W44 | m.compare_application | m.hcrc, m.output_port, m.stage |

So Option C (pragmas) mostly repeats what live-range overlay already does. The targets that remain:
`m.compare_real_links` (W46) and `m.compare_real_tcp_ports` (W55) each hold a whole 32-bit container and
`phv.json` records no stage for either (writes at `p4/response_only.p4:2113, 2129, 2138` for the ports copy; reads in
the pair RegisterActions at 1985 and 2034). First probe: find why they get dedicated containers and whether the
pair registers can take those values from fields already in PHV (`hdr.tcp.sport/dport` share W50).

### Finding 2c — why W46/W55 exist (source read; probe not run)

The input-selection tables (`compare_select_inputs_t`, `compare_operate_inputs_t`, `compare_response_inputs_t`,
`p4/response_only.p4:2112-2160`) build direction-normalized copies one stage before the pair tables
(`real_links_t`, `real_tcp_dst_t`, `native_end_t`, from 2007) execute the RegisterActions. A RegisterAction takes a
fixed pair of 32-bit PHV inputs, and the same register is written in the request's orientation and compared in the
response's (kinds 5, 6, 7 select the action), so the copies are structural. Removing them would need the value read
in the stage that writes it; expected gain at most 2 containers. Not probed: the measurable p0 levers stay Option A
(hash) and Option B (pipe 1), both Philip's decision.

**Where the full READ + SBO run gains most** (docs/FULL_RUN_RESOURCE_REVIEW_20261106.md): time (bring-ups are 97.5%
of a block; one bring-up per block halves the campaign) and storage (81% of evidence is redundant records). b13's
data plane already fits READ + SBO.

## Finding 3 — stages (lin/resource_inventory.py; results/analysis/efficiency_20261106/per_control_b13_b14.txt)

N is placed in 10 stages against a dependency depth of 8 (crowding in p0 stages 0-3); E, T and x sit at their
depth. Stages are not the limit for READ + SBO; they matter only if a later feature needs another p0 stage.

## Finding 4 — source hygiene (57 compiler warnings; results/analysis/efficiency_20261106/b13_compile_warnings.txt)

The 14 "Ignoring pragma" warnings are per pipe: each field is ignored only in the pipe that lacks it and the
pragma still applies in the other, so none is dead (an earlier draft called them dead, wrongly).
What remains: 6 deprecated `checksum.get()` calls and table keys with slices the compiler widens. Cleanup only.

## Finding 5 — harness and storage (docs/EFFICIENCY_REVIEW_20261106.md sections 2 and 3)

Bring-ups are 97.5% of block time; master.json and switch snapshots are 81% of evidence storage; the DNP3 CRC exists
in 7 copies, several of them deliberately independent.

## R2 probes (one cut each, compiled with scripts/devices/b14_compile_probe.py's compiler and flags)

| probe | cut | expected | status |
|---|---|---|---|
| (dropped) | Finding 4 has no dead pragma to remove | - | none to run |
| b15_probe_pair_inputs | Finding 2b: W46/W55 inputs | at most 2 containers | not run: structural (2c) |
| b15_probe_overlay | Option C pragmas | likely little (2b) | lower priority |
| b15_probe_hash_identity | Option A | frees most SBO compare containers | design first; Philip decides |

## Status at the end of the night (R2-R5)

- **R2/R3 data plane: no b15 built.** No candidate cut is both behaviour-preserving and measurable: the 14 ignored
  pragmas apply in the other pipe (Finding 4), the compiler already overlays SBO compares by live stage (2b), and the
  W46/W55 copies are structural to the two-input pair registers (2c). The cuts that free p0 32-bit containers with SBO
  kept are Option A (hash identity, probabilistic) and Option B (identity check in pipe 1); both change how SBO
  responses are verified, so they wait for Philip. b13 already carries READ + SBO.
- **R5 storage: done** (`5d7ab3c7a`): master.json compact and without three unread fields, 1,710,370 -> 163,458 bytes
  on a real trial with an identical relay_check report. Snapshot de-duplication is left as a proposal: it changes the
  reviewed restoration path (reconcile binds exactly one pre-run snapshot per block).
- **Time (the largest saving for the full run):** one bring-up per block (docs/ONE_BRINGUP_DESIGN_20261105.md) needs
  Philip's decisions on RST close and arm order.
