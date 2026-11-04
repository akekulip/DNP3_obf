# Where c72's stages, tables and PHV go (compiled output, 3 Nov 2026)

Sources:
- `results/builds/c72/compile_local/out/p*/logs/table_summary.log` (compiler critical path and each table's
  [min, max] stage);
- `phv.json`, `metrics.json` and `context.json`;
- compact19 from `results/lin_runs/validation/gate_compact19_quick_01/`.

Dependency depth = 12 − the control's smallest stage slack.

## Stages: dependency depth versus placed stages

| Control | Tables | Dependency depth | Placed stages | Bloat |
|---|---|---|---|---|
| N (p0 ingress) | 40 | 8 | 10 | **2** (37 of 40 tables placed later than their minimum; `continuation_t`, `first_event` 2 stages late) |
| E (p0 egress) | 36 | 10 | 10 | 0 in c72. compact19: depth 9, placed 10, so **1** |
| T (p1 ingress) | 13 | 8 | 8 | 0 (chain of 7 dependent register accesses plus verdict) |
| x (p1 egress) | 8 | 3 | 4 | compiler checksum stage |

- E's chain in c72 is `conn` → `lifecycle_access` → three sequential native-CRC condition tables
  (`tbl_response_only1256_*`, `response_only.p4:1254-1256`) → `acct_t` → `img_end/start` →
  `fwd_prep/reverse_gap` → `classify` → `pad`/`finish` → `window`/checksum.
- T's chain is `lifetime_access` → `gen_access` → `child_seen0_access` → `ack_go_check` →
  `ack_completion_access` → `commit_at`/`commit_generation` → `response_completion_access` → verdict.
- Cutting E or T needs shorter dependency chains. Cutting N needs less resource crowding in p0's early stages.

## Tables

- About a third of tables are keyless with a single action: E 22 of 52, N 14 of 53, T 10 of 22. They come from
  actions called directly in `apply` and from compiler-made condition tables.
- Off-chain tables cost table IDs and crossbar, not stages. They do add to the crowding that pushes N two
  stages late.

## PHV (normal containers; Tofino-1 per pipe: 64×8b, 96×16b, 64×32b)

| Build | p0 8/16/32 | p1 8/16/32 |
|---|---|---|
| c72 | 39 / 71 / **64** | 14 / 39 / 27 |
| compact19 | 32 / 55 / **64** | 55 / 71 / 56 |

- N carries 1,045 metadata bits against 977 header bits. This includes eight 32-bit `compare_*` copies of header
  values (256 bits) made only to feed paired registers.
- T uses 32-bit fields for flag-sized values (`md.enabled`, `md.e_bad`, among others).
- compact19 moves PHV from p0 into p1, because it carries both the native and the prepared view to E.
- **Caution:** `phv.json` does not list register-operand or gateway reads. For example,
  `m.compare_real_tcp_ports` shows no reads but feeds `write_real_tcp_dst`. "Unread" fields cannot be taken from
  the compiler log; each removal needs a source review and the 17-driver gate.

## Coverage: what the 17-driver regression actually executes (c72, all 17 drivers)

Tool: `lin/coverage_audit.py`, which reads every "Table X is hit/miss" and "Execute Action" line in the
model logs. Evidence: `evidence/coverage_c72_17of17.json`.

- The compiler already drops write-only metadata. The `decoy_*` fields that `data_connection.configure` sets are
  never read, and they get no PHV. So dead fields cost nothing; live but unnecessary fields do.
- Almost every compiled table is exercised. Only four compiler condition tables (the native-CRC mismatch
  branches, `response_only.p4:1254-1256`, which fire only on corrupted input) never ran.
- 49 declared actions never executed across all 17 drivers. Most are fault and timeout paths: busy and retry
  exhaustion, `stop_blocking_tmo`, `quarantine_abort`, `window_clamp`. They are untested rather than dead.
- One is stale profile residue: `r_Egress.out_zero_img_61` and its `classify_fwd` row keyed on length −61
  (`0xffffffc3`, `response_only.p4:1097`). No current response is 61 B.

## Hardcoding

- 31 top-level constants.
- 179 literal parser `select` cases: N 98, E 46, T 22, x 13.
- 78 const-entries tables with about 2,058 rows: N 38 tables and 1,194 rows; E 26 and 700; T 11 and 89; x 2
  and 66.
- Response shapes appear as literals in many places:
  - IP lengths 97/101/143/186/193/210 in parser selects;
  - negative lengths −49/−91/−134/−61 in `classify_fwd`;
  - per-image actions `out_zero_img_60/61/141/158`;
  - per-shape prefix tables;
  - ports 9/48/64/68/180/182/196.
- Six const tables are precomputed DNP3 CRC lookups for one varying byte: `status_crc_t`, `in_ct_t`,
  `response_status_crc_t` and `response_crct_t` with 256 rows each, and `crc_ctl_tail2_t` and `set_tp_t` with 64
  each, about 1,150 rows in total. The same program computes CRC-16/DNP (poly 0x3D65) with hash units in 17
  other places.
- N's biggest table, `first_event`, has 401 rows and 16 key fields.
- Consequence: every new response shape adds parser states, table rows and actions across N, x and E (see the
  two-piece attempt), and a different outstation needs a recompile.

## Debloat progress

- **lean_01** (gated as SHA-256 76eb321e…, `gate_lean_01`; `p4/response_only_lean.p4` has since moved on and now equals b11, c87e5bc3…):
  - removes 64 unreferenced declarations in three rounds (`lin/lean/lean_0[1-3]_spec.json`): 22 tables,
    23 actions, 8 hash units, 3 constants and 18 metadata fields;
  - 2,256 → 2,206 lines;
  - **proven compile-equivalent to c72** by `lin/compiled_equivalence.py`: normalized assembly of both pipes and
    the BFRT schema are identical, after normalizing run_id, line-numbered compiler names and the
    run-dependent snapshot table order;
  - build: `results/builds/lean_01/`;
  - tools: `lin/dead_source.py` (finds candidates), `lin/remove_declarations.py` (removes them).

## Row-level coverage of const tables (`lin/row_coverage.py`, `evidence/row_coverage_c72.json`)

- Each logged lookup is replayed against the const entries in order. For 45 tables every lookup resolves: 1,794
  rows, 1,394 never matched.
- **`n_Ingress.first_event`: 71 of 401 rows ever match.** The 330 others are cross-products:
  - `first_close_qualified` has 133 unmatched rows over 30 work-phase values (`m.observed`) × seq-diff ×
    direction × flags, and each row only maps a phase to a close phase;
  - `first_syn` (51) and `first_synack` (25) enumerate 26 and 25 `server_diff` patterns.
  - Factoring this into a phase → close-phase lookup plus a small precomputed seq-diff code would cut its
    27-byte ternary key and most rows. That is what pushes N two stages past its dependency floor.
- The 256-row status CRC tables match only 2–3 rows each, but they are functions of a byte. Real IIN values vary,
  so coverage cannot prune them; replace them with hash units or keep them.
- The 64-row transport-sequence tables have every row matched, so they are needed.
- Tables with unresolved lookups (the compiler dropped some key fields, e.g. `m.stage` in `guard`) are not judged.

## Cut log (3–4 Nov; every number from `lin/resource_inventory.py` on the compiled build)

Proven compile-equivalent to c72 (`lin/compiled_equivalence.py`), and the full gate passes 17/17 (`gate_lean_01`):

| Build | Change | Lines |
|---|---|---|
| lean_01 | 64 unreferenced declarations | 2,256 → 2,206 |
| lean_02b | 9 uninstantiated parser/control blocks, plus the 50 `@pa_*` pragmas attached to the never-instantiated `r_IgParser`. Removing only the blocks made those pragmas live and changed p0, so they were inert before | → 2,116 |
| lean_03 | 21 unreachable parser states (`lin/parser_reach.py`) | → 2,094 |
| lean_04 | 9 never-valid, unreferenced header instances and 8 unused header types | → 2,083 |
| lean_05 | readable layout (`lin/p4fmt.py`); whitespace only, checked token by token | → 6,513 |

Behaviour-preserving cuts. Gate `gate_b2_01`: 17/17, passed (corrected 3 Nov); quick gate abandon 12/12, smoke 30/30, relay_sbo 1,069/1,069:

| Cut | Change | Measured effect |
|---|---|---|
| 4 | E CRC verdict moved before the lifecycle branch. Inputs depend only on headers; the only readers are `acct_t` and `classify_fwd` | E depth 10 → 9 |
| 11a | `first_event`: 8 constant-only actions become `first_event_code(code)` and `first_event_code_t0(code)`. Protected names (observation map or driver logs) kept | stage-9 VLIW 29 → 27; N back from 11 to 10 |
| 7 | four direct calls in E's fallback branch become one const table, `fallback_t` | stage-2 logical IDs 16 → 12 |
| pins | E pins moved to the shorter chain (`front_t`/`ina_img_t` @2; `classify_fwd`/`img_wend_t` @6, `classify_rev` @7, `window_t` @8) | **E 10 → 9 stages** |
| 12a | `epoch_diff` 32 → 8 bits. The register action returns a 0/1 equality; all 79 rows test `==0` | N ternary xbar −21 B, TCAM −3 |
| 12b | `owner_command`: 20 constant-only actions become `owner_phase(phase)` and `owner_next()` | stage-7 VLIW 23 → 12 |
| w0/w1 split | `hdr.first.w0`/`w1` become their DNP3 fields (`tp_ff, tp_seq, app_ff, app_seq, func, grp, b4..b7`). `profile` and `response_profile` now match whole fields exactly; CRC hash inputs keep the same bits in the same order | N TCAM 57 → 43, ternary xbar 250 → 180 |

**Gate failure b1 and its root cause.** b1 used exact keys with several bit-slices of one field
(`w0[31:30]`, `w0[23:20]`, `w0[15:0]`). bf-p4c writes their static entries under one field name
(`hdr.first.w0`, values 0x3/0xC/0x30C, no bit positions), so the row never matches. Every SELECT/OPERATE request
was dropped (gate_b1_01: 16 of 17 drivers fail; the READ-only `two_read_robust` passes). Fixed by splitting the
fields. Rule from now on: exact tables get whole fields only. Multi-slice keys are acceptable only in ternary
tables, as in c72's `read_response_profile`.

**Measured limits.**
- N stays at 10 stages; its dependency floor is 8.
- `crc_t` is pinned to stage 1 (minimum 0). That pushes `network` to 3 and the whole N chain two stages late.
- Pinning `crc_t` at 0 moves N up but pushes E back to 10, because p0 stages 0–2 are shared and full (logical IDs
  14–16/16).
- `owner_command`, `owner_t` and the tail cannot be pulled earlier until the front of the chain moves.
- p0's 32-bit PHV is 64/64 throughout.

### Later cuts (4 Nov)

| Candidate | Cut | Effect |
|---|---|---|
| b3 = b2 + | N `ack_native_t` removed. N never writes `hdr.tcp.ack`, so `diff_response` reads it directly | N logical 43 → 42; p0 16-bit PHV 67 → 65 |
| b3 = b2 + | T `ack_go_check` folded into `ack_completion_access`'s key. The commit row writes unconditionally and sets `ack_go = 1`; every other packet reads and sets `ack_go = 0`, as `try` and the old default did | **T 8 → 7 stages**; logical 13 → 12 |
| b4 = b3 + | 31 provably shadowed `first_event` rows (`lin/shadowed_rows.py`: an earlier row covers every bit) | 401 → 370 rows, provable by first match |
| b4 = b3 + | 2 `guard` rows keyed on `m.packet_kind` 8, 10 or 12, which no N parser state or action ever sets | 54 → 52 rows |

Not done, with the reasons:
- `ack_commit_gen_reg` removal: saves a register but no stage, pipe 1 isn't congested, and it needs Codex's six-file
  driver adaptation.
- Pinning N's chain earlier (`crc_t`@0, `network`/`retry_valid_t`@2, `owner_*`): measured; the compiler refuses
  ("could not place"), or E is pushed back to 10. p0 stages 0–2 are shared and full.

N's remaining lever: E's SELECT/OPERATE control path holds p0 stage 0 (4 logical IDs, 50 B of xbar of which
32 B ternary, 3 SRAM, 1 hash unit), stage 1 (1 logical ID plus the cb0/ctn verdict tables) and stage 7
(`ctl_pad_t`). Moving SBO preparation to x (pipe 1, which has room) is the structural way to free p0's early
stages for N. This is a design decision for Philip.

### SELECT/OPERATE preparation moved from E to x (b5 = b4 + this, 4 Nov; Philip: "move SBO prep into x, keep it lean")

**What moved.**
- x (pipe-1 egress, before T) now builds the 60-byte two-frame image (28 + 32 B) that c72's E built after T.
- Gating mirrors READ: the per-connection size enable (`p1_conn`), CRC residue `0x993a` on all three native
  blocks, and the exact c72 profile (two CROBs, points 1 and 3, pulse-on 200 ms; status and IIN free).
- E only recognises the prepared first frame (LEN 21) with one extra `read_profile` row and two `leff_t` rows
  (native length 49). The commit/replay rows are unchanged; T is unchanged (it treats responses as opaque
  Ethernet).

**What is lean about it.**
- x reuses READ's block-0 headers and `in_rb0`; the 18-byte SBO block 0 has the same layout.
- `set_tp_t` already yields the next transport byte.
- The new second-frame CRCs are two hashes. c72's 576 constant CRC rows are gone:
  - `status_crc_t`, 256 rows (its two columns were always equal, since CRC([0,s]) = CRC([s]));
  - `in_ct_t`, 256 rows;
  - `crc_ctl_tail2_t`, 64 rows.

**Checks.**
- `relay_sbo_templates.json`: 80/80 native → image pairs reproduce byte for byte, with CRCs computed over the
  P4 hash field lists. This checks the design, not the compiled program.
- Observation derivation passes; every protected action body is unchanged.
- Full gate: b5 failed (every packet dropped: the `drop_ctl`/`has_mss` overlay); b5a, with the fix, ran 17/17 (see FIX_LOG).

**Effect (`lin/resource_inventory.py`, b4 → b5).**

| | logical | SRAM | TCAM | exact xbar | ternary xbar |
|---|---|---|---|---|---|
| E | 37 → 31 | 57 → 52 | 37 → 30 | 133 → 113 B | 150 → 116 B |
| x (still 3 stages) | 9 → 15 | 8 → 11 | 3 → 10 | 53 → 92 B | 11 → 47 B |

- p0 PHV: 16-bit containers 65 → 31 and 8-bit containers 40 → 29. The 32-bit containers stay at 64/64.
- Source: 6,394 → 5,719 lines.
- Two compile errors were fixed on the way:
  - a gateway over four residues exceeded the "4 bytes + 12 bits" input limit, so the two tail residues became
    profile keys;
  - a keyless table may not carry three hash outputs, so there is now one hash per table, as elsewhere in x.

**One behaviour differs from c72, by construction.**
- Case: E's busy-account path (frontier hit, previous image unacknowledged, so `grant = 0` → `out_translate`).
- c72 forwarded the native 49 B SBO there. b5 forwards the prepared 60 B, which is what c72 already does for
  READ on that path.
- x cannot see E's account. Codex recorded the same limit as an expected failure in `lin/test_sbo_pre_t.py`.
- On that path E's account grows by Leff (49, or 91/134 for READ) while the wire carries the image (60/141/158).
  This is inferred from source and not exercised by any driver.

**N did not move (still 10).** 18 compile variants (`results/builds/lean_sbo_x_v1..v18`) traced why. None
of them is in b5.

N's front has three chained constraints, and fixing any one shifts the congestion to the next:
1. **In-sequence rule.** bf-p4c places no table of a sequence until every table of the preceding block in that
   sequence is placed. `network` and the deny gateways (`committed_t`, `tbl_deny`, `tbl_deny_0`) therefore wait
   for the whole `packet_kind` profile block.
2. **Data inputs.** `guard` reads `m.profile`, `m.crc1`, `m.tcrc`, `m.hcrc` and `m.bcrc`, written by that block
   and by `crc_t`. It sits in the else-branch of `tbl_deny_0`, and bf-p4c always places it one stage after that
   gateway.
3. **Crossbar capacity.** `profile` needs 35 B of exact crossbar (260-bit key). In b5, p0 stages 1 and 2 have
   106 and 117 of 128 B in use.

| Variant | Change | Result |
|---|---|---|
| v1–v10 | pins on `network`/`retry_valid_t`/`crc_t`, placement priority, reorder | `network` stays at 3 |
| v11/v13 | `m.tcp_sum = 0xffeb` set in `finish_shallow` instead of by `crc_t` row 11 (same packets: kind 11 ⇔ that parser state); `network` then reads parser fields only | `network` → 0; `guard` still 4 |
| v14/v15 | `guard`@3 | refused, "until stage 4" (after `tbl_deny_0` at 3) |
| v16/v17 | `profile`@0 | refused, "until stage 3" (behind `data_connection` and `crc_t`@1) |
| v18 | `crc_t`, `data_connection`, `profile`@0 | placed at 0; `tbl_deny_0` slides to 4, `guard` 4 |

Correction to an earlier claim: the final section of `table_dependency_graph.log` lists only the edges that set
each table's minimum stage, not every edge. Its "no edge" between `ports`/`network`/`retry_valid_t` and the
profile block therefore proves nothing. A reorder needs a source-level read/write check, and none is in b5.

N needs a structural change to its front, not pins. Two options:
- narrow the per-kind profile tables (runtime profile tables, Phase C), so `profile` fits stage 1 or 2;
- flatten the deny else-chain so `guard` is not one stage behind `tbl_deny_0`. That chain is
  `committed` → kind 13 → command-bearing FIN/RST → `guard`, all of which deny or skip.

### b5a–b8 (4 Nov): each step verified from source, compiled, overlay-audited

| Candidate | Change | Evidence | Effect |
|---|---|---|---|
| b5a = b5 + | `@pa_no_overlay` on E's `drop_ctl` | b5's gate dropped every packet: `m.has_mss` overlaid `drop_ctl` bit 0 (`docs/FIX_LOG.md`) | 0 intrinsic overlays (`lin/overlay_audit.py`) |
| b6 = b5a + | E: drop the never-extracted READ-tail headers `p03`…`c2`, the always-zero `rbad0/1/t` keys (every row held 0 or `_`) and the unused `in_rb0` | grep of extract/setValid/writes | E ternary xbar 116 → 113 B |
| b6 = b5a + | N: `m.tcp_sum = 0xffeb` set in `finish_shallow`; `crc_head_first_shallow` deleted | `packet_kind == 11` ⇔ `read_response_fb` → `finish_shallow`; no other `tcp_sum` write on that path | `network` no longer reads `crc_t` |
| b7 = b6 + | N: `response_status_crc_t` and `response_crct_t` (2 × 256 const rows) become CRC-residue hashes | all 512 old rows give residue `0x993a`; one CRC per status; `guard` reads `crc1`/`tcrc` only with `profile == 1`, and `response_profile` pins every `rtail` field but status | −512 rows, N SRAM 122 → 114. Cost: N exact xbar +15 B, in stages 1–2. Pinning the hashes at 0 is refused (they follow `data_connection` in sequence) |
| b7 = b6 + | T: delete `seen1_diff`/`seen2_diff` (written, never read) | grep | source only |
| b8 = b7 + | x: `rh`/`plu`/`plu2`/`cs2` control bytes split into real sub-fields (FIR/FIN + 6-bit sequence). `set_tp_t` (64 const rows) becomes one 6-bit add (it wraps mod 64), and both x profiles become exact-match | all 64 rows equal `01·seq` and `10·(seq+1 mod 64)` | −64 rows; x TCAM 10 → 0 and ternary xbar 47 → 0 B. Cost: x SRAM 11 → 25 and exact xbar 92 → 138 B, in pipe 1, which has room |

Source: 6,394 (lean_01) → 5,091 lines (b8). Const rows: 1,443 in b6 → 867 in b8 (67 const tables). Stages unchanged: N 10, E 9, T 7, x 3.

### Phase C1 (b9 = b8 + this): the device profile is written by the control plane

**Tables.** 7 tables lose their `const entries`:
- N: `profile`, `response_profile`, `read_request_full_profile`, `read_request_mx_profile`, `read_response_profile`;
- x: `read_profile`, `ctl_profile`.

Their 10 rows now come from `scripts/model/device_profile.json` through `scripts/model/profile_rows.py`.

**How the rows are built.** The JSON is semantic, not a table dump: the link header, the FIR/FIN bits, the
function codes, the CROB pair (index, code, count, on/off ms) and the READ objects. The builder serialises each
message's object bytes and slices them at the P4 header field widths. Link LEN and IP length come from the DNP3
block layout (10-byte header, 16-byte blocks, 2 CRC octets each).

**Installation.**
- The candidate layer `scripts/model/cp.py` appends N's rows to `n_read_rows` and x's rows to `p1_pad_rows`.
  Every installer calls those exactly once, so no driver file changed. That covers the 11 model drivers,
  `scripts/hardware/rows.py` and `bringup_composite.py`.
- Rows go only to tables the build declares without const entries. `profile_rows.runtime_tables` reads the build
  in this order: `LIN_PROFILE_SOURCE` (set by `bringup_composite.configure` from `--build-out`), then the build
  beside `PORT_MAP`. It refuses if it has neither. c72 and b8 therefore get no rows; b9 gets all 10.

**Checks.**
- `lin/test_profile_rows.py`: the 10 built rows equal b8's const rows (key order, values, actions).
- A mutation check (CROB 2 on-time 200 → 100 ms) makes the test fail.
- The BFRT key names of b9 match the builder's, including the sliced keys. The only extra is the ternary table's
  `$MATCH_PRIORITY`, which the row priority fills.
- `lin/verify_initialization_parity.py` accepts additions only on the tables in `LIN_PARITY_ADDED_TABLES`. The
  rest of the plan must equal c72's exactly. Synthetic cases cover an unlisted extra write, a listed table with
  no write, a reference that already writes the table, and a changed existing operation; all four fail as they
  should.

**Effect.** Resources are unchanged from b8 (same table sizes). The program no longer names the relay's CROB
points, timings or READ ranges.

### b10 = b9 + unreachable N rows removed (plan step 11)

- **`next_seq_t` `(9, _)` and `(11, _)`.** The parser sets kind 9 only for link LEN 0x14 (`read_request_full`) or
  0x12 (`read_request_mx`), and kind 11 only for LEN 0x4c or 0x73 (`read_response_fb`). Each of those has its own
  earlier row, so the catch-alls cannot match. One of them, `next_read_response`, still added 49 (a
  SELECT/OPERATE length) on the READ-response path, which marks it as leftover code.
- **`read_input_t` `(9, false, false, _)`.** A kind-9 packet always has exactly one of `rd_req_full`/`rd_req_mx`
  valid. Its action read `hdr.rd_req`, a header no parser state extracts. That header, its type and its two
  `@pa_mutually_exclusive` pragmas go too.
- **Corroboration.** In c72's 17-driver coverage (`evidence/row_coverage_c72.json`) all three rows have 0 matches
  in 20,698 lookups.
- **Kept on purpose.** `continuation_t`'s unmatched kind-12 and kind-17 rows are reachable: N writes event codes
  12 and 17, and `m.kind` takes the event code on later passes.
- **Effect.** −3 rows, −3 actions, −1 header; resources unchanged; 0 overlays.

### Phase C3a (b11 = b10 + this): E's provenance ports are a parser value set

**Why.** E's parser had master 9, outstation 64 and N's ACK lap 48 compiled in. The 2026-09-15 relay-port incident
("the cable, not the flag, decides") came from exactly this kind of constant.

**What changed.**
- `value_set<bit<9>>(4) provenance_ports` replaces those constants. BFRT exposes it as
  `p0.r_EgParser.provenance_ports`: key `f1`, ternary, 9 bits, size 4, no action.
- `cp.e_parser_rows(master, outstation, n_ack_return)` writes the three ports, deduplicated. Builds whose source
  has no `provenance_ports` (c72, b10) get none. It uses the same fail-closed build lookup as the profile rows
  (`profile_rows.build_text`).
- Installed by a two-line loop after the E-row loop in each of the 11 model drivers (the inserting script
  asserts one call per file and reuses each file's own variable names), and by `scripts/hardware/rows.py` for
  the hardware plan. `check_names.py` already accepts an operation without an action.
- Resources unchanged; 0 overlays.

**Not done (C3b), with the cost.**
- T still compiles in `t_FORWARD_PORT = 9` and `t_RELAY_PORT = 64` (6 actions).
- Making them runtime needs a one-row `set_ports` default-action table in T. Each installer would write it, as
  it writes `params`: 11 driver edits plus the hardware writer.
- `set_params` itself must not carry ports. Its values pass through `t_config.t_units`, which converts durations
  into T clock units.
- The remaining port constants (68, 48, 180, 182, 196) are the program's own recirculation and loopback design,
  not the device's cabling.

## Summary: c72 → b11 (measured: `lin/resource_inventory.py` on both builds; source metrics on the files)

| | c72 | b11 | |
|---|---|---|---|
| Stages N / E / T / x | 10 / 10 / 8 / 3 | 10 / **9** / **7** / 3 | p0 still 10 (N), p1 8 → 7 |
| N TCAM, ternary xbar, SRAM | 60, 271 B, 100 | 43, 180 B, 114 | SRAM: exact profile keys (b2) −8 (b7) |
| E logical, TCAM, exact/ternary xbar, SRAM | 36, 36, 133/147 B, 56 | 31, 30, 113/114 B, 52 | SBO preparation left E |
| x logical, TCAM, exact/ternary xbar, SRAM | 9, 3, 53/11 B, 8 | 15, 0, 138/0 B, 25 | x absorbed SBO preparation; exact profiles |
| p0 PHV 8/16/32-bit containers | 39 / 71 / 64 | 28 / 30 / 64 | 32-bit still full |
| p1 PHV 8/16/32-bit containers | 14 / 39 / 27 | 25 / 37 / 39 | |
| Tables / actions | 115 / 333 | 100 / 279 | |
| Const tables / const rows | 78 / 2,058 | 60 / 854 | the device profile and E's provenance ports are written by the control plane |
| `@pa_*` / `@stage` / priority pragmas | 99 | 37 | |
| Parser states | 147 | 123 | |
| Source lines | 2,256 dense; 6,512 formatted (lean_05) | 5,045 formatted | one statement per line |

**Verified equal behaviour.** b2, b3, b5a, b9: 17/17 drivers. b2, b5a, b9: 4,129 frames byte-identical to c72.
Initialization parity against c72 passes for b5a, b9 and b11 (b11's gate is pending).

**Differences by construction.**
- Busy-account SBO forwarding: prepared 60 B instead of native 49 B, the same as c72 already does for READ.
  No driver exercises it.
- The control plane now writes the profile and E's provenance ports. Their absence in a build is detected, and
  the installers refuse when they cannot tell which build they are writing to.

**Open.**
- N stays at 10. Its front (profile block → deny gateways → `guard`) is bound by bf-p4c's in-sequence rule and
  by exact crossbar in p0 stages 1–2. A structural change to N's admission path is needed (narrow the profile
  tables, or flatten the deny chain), and it is for Philip to decide.
- C3b: T's compiled master and relay ports.
- C2: E's length constants (49/60/91/134/141/158), which sit in the protected `out_*` actions.

## b12: boundary READ images (2026-11-03)

`lin/resource_inventory.py results/builds/lean_b11/out results/builds/lean_b12/out`:

| control | stages | depth | logical | SRAM | TCAM | SALU | xbar exact | xbar ternary |
|---|---|---|---|---|---|---|---|---|
| N | 10 = | 8 = | 42 = | 114 = | 43 = | 11 = | 309 = | 180 = |
| E | 9 = | 9 = | 31 = | 52 = | 30 = | 8 = | 113 = | 114 = |
| T | 7 = | 7 = | 12 = | 26 = | 33 = | 7 = | 32 = | 148 = |
| x | 3 = | 3 = | 15 = | 25 → 23 | 0 | 0 | 138 = | 0 |

- PHV containers, pipe 1 (8/16/32-bit): 25/37/39 → 23/47/36. Pipe 0 is unchanged.
- p1 egress deparser FDE: 118 of 192 (probe build `results/builds/probe_boundary_x_01`).
- All prefix zero fields sit in one 8-bit zero container.
- The images grow from 141/158 to 293/294 octets, and only x's header stack grows (`x_zb_h[9]` plus two partial
  blocks). No stage, table or SALU is added, and no hash is added, since the two pad-header hashes are reused.
- E's length constants (C2) are now generated by `lin/derive_boundary.py` from the planner manifests rather than
  edited by hand. They still sit in E's const entries.
