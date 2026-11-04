# Defended runs on the SEL-751 and SEL-787, with runtime device profiles (plan, 4 Nov 2026)

Philip's direction: a script builds the profile of any device connected in the range and sends it to the MAU at
runtime, so the defence adapts to the device instead of being recompiled for it.

## Standing rule: nothing from memory (Philip, 2026-11-04)

"Do not manufacture or report anything from memory. Remember everything will be peer reviewed and reproduced."
- Every number, setting name, file:line, behaviour or method in a deliverable traces to a command run in the session
  (its output saved in the repo), a file read (cited path:line), or an external source actually opened.
- Memory notes, training knowledge and subagent summaries are leads, re-checked before use; never evidence.
- Anything unchecked is omitted or marked UNVERIFIED, with the check that would settle it.
- Every artifact records its command, its inputs (sha256) and its outputs. Figures and tables come from committed
  scripts on committed data, never typed in.

## What b12 already does at runtime, and what it does not

| Device-specific item | Where it lives in b12 | Runtime? |
|---|---|---|
| DNP3 message shapes: link header, function codes, CROB pair, READ ranges, response user sizes | `scripts/model/profile_rows.py` from `device_profile.json` fills N's and x's profile tables, keyed on message shape | yes |
| Relay IP and the TCP connection | control-plane connection rows from the config's `endpoints.outstation_ip` | yes |
| Relay port | `t_RELAY_PORT = 9w64` | compiled; both relays are behind dp64 |
| READ padding images | `prefix_mx_t` / `prefix_full_t`: `const default_action` with constant LEN, CRC delta, IP length and padding object | **no** |

Measured on 4 Nov, read-only (`results/hardware/native/read_workload_sizes_20261104_01/`):

| Native response | SEL-751 | SEL-787 |
|---|---|---|
| READ mixed | 91 | 91 |
| READ integrity | 134 | 140 (23 analog inputs against 21) |
| SELECT/OPERATE | 49 | 49 expected (the response echoes the request's CROB pair) |

So b12 covers the SEL-787's mixed READ and its SELECT/OPERATE, but not its integrity READ. Timing (T: release at ACK
commit + D) does not depend on the device.

## Plan

**1. Device profiler (new `scripts/devices/profile_devices.py`, test-first).**
- Discovery: RFC 5227 ARP probes over the relay-leg subnet from Vision's 25G leg.
- For each responder with TCP 20000 open, a read-only first contact:
  - link address (Request Link Status);
  - separate ACK or piggybacked (Case A or B);
  - class 0 object map;
  - native sizes of the campaign's mixed and integrity READs;
  - the SELECT/OPERATE response size, derived from the guarded CROB request rather than by sending a SELECT.
- Each padding plan comes from `lin/padding_planner.py` (Dr. Lin's procedure, padding value 0x00).
- Output: one `devices/<model>_<mac>.json` in `device_profile.json`'s schema, plus an identity block (IP, MAC, link
  address, natives, ACK case, image plan).
- A Case B device is profiled but marked not defendable by T.
- It lives in a new folder. A new `.py` in `scripts/hardware/` would change the installer file set and every golden
  that pins it.

**2. Profile rows for several devices.**
- `profile_rows.rows()` gains one profile per device. The tables key on message shape, so devices with the same
  shapes share rows and different shapes add rows.
- Connection rows are emitted per relay IP.
- The installer writes these rows to the MAU through bfrt at bring-up (`--device-profiles devices/*.json`). The
  campaign freeze binds the profile files.

**3. b13: runtime padding images (the only P4 change).**
- `prefix_mx_t` / `prefix_full_t` become tables keyed on the native shape (link LEN and READ class). Their action
  data carries the prefix LEN, the header CRC delta, the IP length, `len_delta` and the padding object.
- One action per zero-block count, selected by the row, because the number of padding blocks is structural.
- Target sizes are common to all devices per class: mixed 293, integrity 294. Then neither size nor CLRT names the
  device. The planner produces the prefix frame for each native: 202 for 91, 160 for 134, and for 140 whatever it
  finds.
- Gates, as for b12:
  - compile;
  - stage and PHV report (N stays at 10; x is pipe-1 egress);
  - `lin/overlay_audit.py`;
  - the 17-driver model gate, rerun in place (see the gate-admissibility memory);
  - model drivers for a 140-octet integrity fixture.
- Risk: x's action-data or PHV room. It is measured by the compile, not assumed.

**4. Hardware.**
- A smoke test per relay.
- Then the defended matrix: arms off, timing, size and combined; D = 5, 10, 15 and 20 ms; blocks alternating between
  the relays.
- SELECT/OPERATE on points {1, 3} on both relays. Philip: every point on both is safe.
- Observable:
  - on padded arms, every READ of a class has the same wire size on both relays (293 and 294) with the declared
    padding object;
  - on timing arms, CLRT is D on both relays.
- Falsifier: a padded size that differs between the relays, or a timing-arm CLRT that is not D.
- Analysis:
  - `device_fingerprint.py`, with the pre-deployment and retrained observers per arm;
  - `device_clustering.py` (Formby's GMM) per arm.
- Expected: the native result (balanced accuracy 0.73–0.91) falls to about 0.5 for the retrained observer on the
  timing arms. A retrained balanced-accuracy interval above 0.5 on a timing arm falsifies the defence.

**Interim option, without a new build.**
- Run the timing arm now on both relays with b12, after adding the SEL-787's 140-octet integrity shape to the profile
  rows.
- First prove on the model that b12 holds and releases a 140-octet integrity response correctly. Then rerun the
  model gate for the changed rows.
- This gives the CLRT fingerprinting result under defence before b13 exists. The size arm waits for b13.

## Decisions (Philip, 4 Nov 2026)

1. **Common per-class targets** across devices: mixed 293, integrity 294 for every device.
2. **Wait for b13.** There is no interim timing-only run. Build the profiler, the multi-device profile rows and b13,
   then run every arm (off, timing, size, combined) on both relays together.
3. **Discovery on the relay leg only:** 192.168.10.0/24 over Vision's 25G leg.

Build order: 1 (profiler) → 2 (rows and installer) → 3 (b13 and its gates) → 4 (hardware). Each step is test-first,
and each ends with its own verification before the next starts.

Decisions after step 2 (Philip, 4 Nov 2026, answering the T0b findings):
- **Normalize DF and the TCP timestamp in b13.** One DF value for every relay (IP checksum updated); TSval
  rewritten with a per-connection offset, undone on the master's TSecr echo. Without both, a single packet names the
  relay (`results/devices/README.md`). Tofino feasibility of the TSval offset is measured by compiling, not assumed.
- **Integrity image: equal size and equal frame split.** Validate a common split (e.g. 147 + 147 = 294) in software,
  with receiver acceptance qualified, before any P4. Original points stay and no fictitious points are added, so the
  object headers (g30v4 0-20 vs 0-22, padding ranges) remain a stated, measured difference.

## Status

- **Step 1, device profiler: done (4 Nov).** `scripts/devices/probe_agent.py` and `profile_devices.py`, 22 tests,
  cold-reviewed and fixed. The live run on the relay leg profiled both relays as defendable (`devices/README.md`).
- **Step 2, device-driven control plane and harness (docs/DEFENDED_TWO_RELAY_STEP2_PLAN.md): built (4 Nov).** T0,
  T0b, T1, T2a, T3, T4 and T6 are committed with tests; T2b, T5 and the device part of `matrix.prepare` wait for b13
  (step 3) by plan. The cold review's findings are fixed (46322f97b, 0aa046f98) and c72's in-place gate passed again
  (7626fa6ef). Step 2 is closed.
- **Step 4 (common framing), software part: done (55e65000c).** Both relays' integrity images reach 147 + 147 = 294
  with original objects byte-identical and one g30v4 padding object at reserved indices. dnp3_std, the experiment
  master's codec and the unchanged OpenDNP3 master accept them (`results/devices/README.md`). P4, TCP mapping,
  timing and hardware are not qualified. Next: step 5, b13 (runtime shapes, the split re-framing with data CRCs
  recomputed in x, DF and TSval normalization), planned with Philip before any P4 edit.
  - T0b found two per-packet differences outside the DNP3 payload (IP DF bit; TCP timestamp value), listed in
    `results/devices/README.md`. Whether b13 must rewrite them is Philip's scope decision.
