# b13 plan (step 5 of docs/DEFENDED_TWO_RELAY_PLAN.md) — draft for Philip's approval, 4 Nov 2026

Standing rule: nothing from memory. Every number below cites a file:line read on 4 Nov; items marked UNVERIFIED are
arithmetic or leads, each with the check that settles it. No P4 is edited before Philip approves this plan.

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
