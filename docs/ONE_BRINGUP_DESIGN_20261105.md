# One bring-up per block: design (5 Nov 2026)

Design only. Nothing here was run on the switch, Vision, the relays or the model; no existing file was changed. The
b13 evaluation campaign `b13_two_relay_eval_20261105_01` was running while this was written. Every number below comes
from a file read (cited `path:line`) or a read-only command listed in Appendix A. Inferences are marked UNVERIFIED,
each with the check that settles it.

## 0. Summary

- **Four master ports at once do not fit b13.** Three N tables declare room for exactly one connection:
  `n_Ingress.connection` 4 rows (one connection uses 4), `data_connection` 2 (uses 2), `read_connection` 2 (uses 2).
  T's `enabled` is one global default-action parameter, and N's state registers each hold one cell. So the arms of a
  block can share a bring-up only as consecutive connections, with a control-plane change between them.
- **Runtime vs install-time.** T is selected at runtime in every unit today: the installer writes `enabled` from the
  config, and `set_enabled.py` then writes the arm's value. Padding is a control-plane setting, not compiled in, but
  today it is written only at install time: the E `fwd_conn` row's `enable`, plus the pipe-1 `p1_conn` row and three
  x profile rows on padded arms. No existing tool changes padding on a live install. The four retained manifests of
  block e001 differ in exactly three things: the master port in 11 connection rows, T `enabled`, and the padding
  rows (Section 2).
- **Recommended mode S: one install, one master tuple, four consecutive connections.** Between arms the master
  closes with RST, T is switched with the existing `set_enabled.py`, and padding is switched by a new
  `set_padding.py` modeled on it. Estimated block time is 205 to 236 s, against 394 s today (0.52 to 0.60). The 128
  blocks drop from about 14.2 h to 7.5 to 8.6 h.
- **A third of today's block time is out of reach while each block keeps its own deploy and production restore.**
  The fixed floor of one block is 164 s: deploy, one cold bring-up and install, final teardown and restore, and
  restore verification. That floor is 0.42 of today, even if the extra arms cost nothing. Getting to about 131 s
  means amortizing that floor over several blocks, which changes the guarded per-block contract.
- **Graceful close on one tuple saves nothing.** On the same tuple the next connection waits out the master's
  TIME-WAIT: 62.0 to 64.0 s measured in the c72 and b12 persistence blocks, against 0.03 s after an RST close. A
  cold unit cycle is 76.7 s. That is why mode S uses RST, which changes the approved workload's close and needs
  Philip's decision.
- **Fallback F: two bring-ups per block,** one for the unpadded pair and one for the padded pair, with T switched
  only by `set_enabled.py`. Its time is 269 to 290 s (0.68 to 0.74), but only with RST close. With graceful close it
  saves nothing. Repetitions r02 and r04 of the approved rotation put a padded arm between unpadded ones, so they
  need either a reordering or three bring-ups.
- **Decisions for Philip:** (1) whether RST close is acceptable for the evaluation arms; (2) whether to keep the
  approved cyclic arm rotation, which confounds first-order carry-over with arm identity, or move to a Williams
  order. Implementation waits for the running campaign to end, because it edits frozen files.

## 1. The per-unit sequence today

`Campaign.units()` makes one unit per arm in config order for `per_trial_cold`
(`scripts/hardware/campaign_base.py:700-705`). `execute()` pairs units with master ports in order
(`campaign_base.py:812`), and the port range is `traffic.master_port_range`, 60000-60003 in every b13 config
(Appendix A, A3). The b13 configs use `trial_mode: per_trial_cold` and `trials_per_arm: 1` (A3). The block runs
under `guarded_block.py`, which admits only the tools `campaign` and `persistence` (`scripts/hardware/guarded_block.py:66`)
and runs `restore_verify.py` after every block (`guarded_block.py:146`). The `campaign` tool is `CandidateCampaign`
(`scripts/hardware/campaign.py:37-281`).

`run_unit` (`campaign_base.py:974-1044`), step by step, and what each step depends on:

| Step | Location | Depends on the arm? |
|---|---|---|
| PCI vendor check, `make_conf.py` for the build | `campaign_base.py:1002-1003` | no (build only) |
| Cold swap: kill bf_switchd, wait up to 20 s, launch, wait for :50052, then `sleep 5` | `campaign_base.py:1005`; `scripts/hardware/switch_swap.sh:11-20` | no |
| Replay the pre-run `$PORT` table, then an unconditional `sleep 35` | `campaign_base.py:1006`; `scripts/hardware/restore_ports.py:51-52` | no |
| Installer dry run, then apply with `--pad-enable <arm padding>` and `--master-port <unit port>` | `campaign_base.py:1007-1011`, command `1291-1310` (padding `1300-1303`, T params from config `1297`) | **yes**: padding and port |
| Device install gate (fetch manifest; device rows exactly as planned; p1 profile rows only on a padded arm) | `campaign_base.py:1014`, `1194-1228`; `scripts/devices/servable.py:108-119` | **yes** (padded flag) |
| Select T: `set_enabled.py --enabled <arm T>` | `campaign_base.py:1015` | **yes**: T |
| Counter snapshot before, then the generation headroom check | `campaign_base.py:1016`; `campaign.py:276-281`, `257-274` | reserve depends on T (`campaign.py:217`) |
| Vision traffic and capture; `--relay-padding`/`--read-image` from the arm | `campaign_base.py:1019-1026`, `773-783` | **yes** (expected padding) |
| Counter snapshot after | `campaign_base.py:1029` | no |
| Teardown of every manifest write, then collect snapshots, Vision run directory, switch log and manifest | `campaign_base.py:1034`, `1071-1104` | no |
| Verdict: padding objects, images, counters | `campaign_base.py:1037-1042`, `1106-1192` (padded `1122`, images `1123`/`1142`, objects `1130`, counters `1168-1176`) | **yes** |

At the end of the block, `restore()` cold-swaps back to the production program, replays `$PORT` with the same 35 s
wait, reinstalls the relay slot, restores Vision and pings (`campaign_base.py:1316-1349`).

## 2. What is runtime and what is install-time

**T, runtime.** `p1.t_Ingress.params` is a keyless table of size 1 with default action `set_params(gap, budget,
enabled)` (`p4/response_only.p4:4065-4068`). The installer writes it with `--t-enabled` from `timing_params_ns`
(1 in every b13 config, A3; `campaign_base.py:1297`). `set_enabled.py` then rewrites only `enabled` on the live
install. It checks first that the hardware still holds the manifest's values, reads back after the write, and
updates the manifest atomically (`scripts/hardware/set_enabled.py:30-35`, `49-55`, `61-64`). Its docstring names
the intended use: "For alternating Timing OFF / Obfuscated blocks on one connection" (`set_enabled.py:8`). The
retained manifests show the result: `enabled` 0 on off and size_only, 1 on timing_only and combined (A4). The b13
model driver `model_rearm.py` already switches `enabled` between and within connections on one install
(`scripts/model/model_rearm.py:285-286`, `303-304`, `356-357`). T `enabled` is global, so two arms with different
T can never run at the same time.

**Padding, a control-plane setting written at install time today.** It is gated per connection in two places:

1. The E `fwd_conn` row's `enable` (`p4/response_only.p4:3114-3129`). The installer sets it from `--pad-enable`
   (`scripts/hardware/installer_base.py:60-62`, `196`; `scripts/hardware/rows.py:67-69`;
   `scripts/model/response_path_cp.py:73-79`). With 0, the mapper stays armed and translating, but nothing grows
   (`installer_base.py:61-62`).
2. The pipe-1 padder's per-connection enable `p1.x_Egress.p1_conn` (`p4/response_only.p4:4864-4876`; inputs
   `policy.p1_read_pad_conn_table = p1.x_Egress.p1_conn`, A5). `cp.p1_pad_rows` returns the `p1_conn` row plus
   `profile_rows.x_rows()` only when `pad_enable` is true (`scripts/model/cp.py:38-48`). `bringup_composite.py`
   adds those rows to the plan when the build has `p1_conn` (`scripts/hardware/bringup_composite.py:96-129`, `144`).

No existing tool changes either gate on a live install. `response_path_cp.Registry.set_enable` states the intended
mechanism ("Policy changes modify the conn entry's enable flag; they never delete it",
`scripts/model/response_path_cp.py:13-14`, `141-148`), but the hardware installer path does not use it.

**Connection keys, install-time.** Each unit installs rows for its own master port: N `connection` 4 rows
(`scripts/model/cp_base.py:69-90`), N `data_connection` 2 (`rows.py:61-66`), N `read_connection` 2
(`cp_base.py:93-102`), and E `conn` 3 (fwd at the master port, rev at the ACK lap, rev commit at the relay port;
`cp_base.py:105-120`, `cp.py:27-35`). E `odd_ip_t` is keyed on the host pair only (`cp_base.py:116-118`), so its
two rows are the same for every port.

**Measured difference between arms (A4).** The four retained bring-up manifests of e001 hold 46 writes (off,
timing_only) and 50 writes (size_only, combined). Against off:

- timing_only: the 11 port-keyed rows (60001 instead of 60000) and T `enabled` 1;
- size_only: the 11 port-keyed rows, `fwd_conn enable` 1, plus `p1_conn` and three x profile rows
  (`ctl_profile` 1, `read_profile` 2);
- combined: both.

Nothing else differs. Every other write (loopback, queues, pktgen, mirror, T gap/budget, N ports and profile rows,
E parser value set, `odd_ip_t`) is the same in all four.

So one binary does serve all four arms (all four use build `current`, A3). T is runtime by an existing tool.
Padding is runtime-capable, but today it is applied only by a fresh install.

## 3. Precedent: several connections in one bring-up

- **Persistence series, one tuple, three connections, one bring-up.** `CandidateSeriesCampaign` runs c1, c2 and c3
  on the same installed tuple (`scripts/hardware/persistence.py:250`, `269`), with `connections: 3` recorded
  (`persistence.py:169`). After c3 it gates the lifecycle: N, E and T epochs agree, N WorkRecord phase 4, the owner
  retired with code 512 after RST or 271 after FIN (`persistence.py:65-121`, `115`). It also gates the E mapper:
  growth must reflect the last connection only, and unacked must be 0 (`persistence.py:139-157`, `153`). Vision
  runs the three connections back to back on one port (`scripts/hardware/vision_run.py:266-290`).
  - Hardware results, all with `gate_ok` true (A6): c72 graceful (epochs 145/145/145, growth 762 = expected 762);
    c72 RST (143, 762 = 762); b12 graceful (145, 3642 = 3642); b12 RST (143, 3642 = 3642). Fresh mapping was
    recorded for c1, c2 and c3 each time. **There is no b13 run of this series.**
- **Reconnect scenario.** c1 runs on the installed port; c2 runs on port + `reconnect_port_offset` (1000) with no
  rows and must complete natively; c3 returns to the installed tuple (`vision_run.py:485-516`;
  `scripts/hardware/lab.json`, block `08_d20_reconnect`, A7).
- **What carries over between connections, and how it is handled.** N's state registers are single cells: `owner`,
  `epoch`, `client` and `server` are each `Register<...>(1,0)` (`p4/response_only.p4:816`, `1098`, `1209`, `1240`;
  every `p0.n_Ingress` register has size 1 in `bfrt.json`, A2). T's registers are single cells too, including
  `gen_alloc_reg` (`p4/response_only.p4:4118`). E keeps per-slot registers, 16 slots (`p4/response_only.p4:2881`,
  `3226`, `3300`, `3352`, `3378`), and the installer always uses slot 0 (`rows.py:69`). State is not reset between
  connections. The connection lifecycle re-arms it instead: OPEN and the live RESET each advance the shared
  allocator (`scripts/hardware/generation_headroom.py:80`), and old-epoch packets are dropped (the
  `model_rearm.py` cases from `model_rearm.py:270` on).
- **Generation headroom across connections.** The allocator ceiling is `MAX_GENERATION = 0xfffe`
  (`generation_headroom.py:11`). The reserve per connection is READs + 2 lifecycle + 16 margin when T is on, and
  2 + 16 when T is off (`generation_headroom.py:90-117`). In e001 each unit read `current = 0` and reserved 18 or
  83 (A8). Four arms in one bring-up use at most 4 x 67 + 16 = 284 generations, far below 65,534. The per-arm check
  reads the live allocator before each arm (`campaign.py:257-274`), so it stays valid when arms share a bring-up.
- **Stated boundary.** `rows.py:52-53`: "One reciprocal IP pair while N state is retained. The campaign
  cold-starts the program before a fresh binding; arbitrary live BFRT rebinding is unsupported." The installer
  enforces this fail-closed. It refuses any non-empty table it would write (`installer_base.py:357-359`), any T
  register not at its reset value (`installer_base.py:365-369`), and an existing manifest
  (`installer_base.py:429-432`). A second install into the same bring-up is therefore refused by design.

## 4. Capacity for four concurrent master ports

Declared sizes come from `results/builds/b13/compile_local/out/bfrt.json` (A2) and the P4 source. The physical
allocation comes from `p0/context.json` and `p1/context.json` (A9). `p4/response_only.p4` is b13 (sha256
`2fcc678c...`, the same as `results/builds/b13/response_only.p4` and the config's `source_sha256`, A1).

| Table | Rows per connection | Needed for 4 ports (padding on 2) | Declared size | Physical stage allocation | Fits? |
|---|---|---|---|---|---|
| `p0.n_Ingress.connection` | 4 (`cp_base.py:86-90`) | 16 | 4 (`response_only.p4:881-895`) | 4096 | **no** |
| `p0.n_Ingress.data_connection` | 2 (`rows.py:66`) | 8 | 2 (`response_only.p4:957-968`) | 4096 | **no** |
| `p0.n_Ingress.read_connection` | 2 (`cp_base.py:100-102`) | 8 | 2 (`response_only.p4:2177-2189`) | 4096 | **no** |
| `p0.r_Egress.conn` | 3 (`cp.py:27-35`) | 12 | 32 (`response_only.p4:3120-3129`) | 4096 | yes |
| `p0.r_Egress.odd_ip_t` | 2 per host pair, shared | 2 | 32 (`response_only.p4:3131-3134`) | 8192 | yes; one slot index for all ports |
| `p1.x_Egress.p1_conn` | 1 per padded connection | 2 | 16 (`response_only.p4:4868-4876`) | 4096 | yes |
| `p0.r_EgParser.provenance_ports` | 3 ports, shared | 3 | 4 (`response_only.p4:2942`) | n/a | yes |
| x `read_profile` / `ctl_profile` | shared per program | 2 / 1 | 3 / 1 (A2) | n/a | yes |
| `p1.t_Ingress.params` | global, no key | 1 value for all | 1 (`response_only.p4:4068`) | n/a | **arms with different T cannot be concurrent** |

So all four arms cannot be provisioned at once on b13 under its declared sizes. Each stage table is allocated 4096
or 8192 entries physically, but relying on undeclared capacity sits outside the compiled contract. **UNVERIFIED**
whether BF-RT on SDE 9.13.2 refuses a fifth `n_Ingress.connection` row. The check that settles it is a tofino-model
run that adds 16 rows to `p0.n_Ingress.connection` on the b13 program and reads the table usage back. Making the
capacity contractual needs a size-only source change (16 / 8 / 8), which means a new build, compile, model gate and
freeze. That is outside the current one-binary evaluation.

Running the arms one after another needs at most one connection's rows at a time. That fits.

## 5. Time model, measured on block e001

From the run log, the bf_switchd log of each unit, the manifests and the snapshots (A10):

| Segment | Seconds | What it contains |
|---|---|---|
| P: block START to the first composite bf_switchd log line | 27.0 | freeze check, Vision and switch deploy, toolkit snapshot, Vision setup, production stop/launch |
| switchd log start to the last manifest write (all four units) | 54.1 | boot to :50052 + 5 s, `$PORT` replay + 35 s sleep, installer dry run and apply |
| last manifest write to the before snapshot | 3.5 | device gate, `set_enabled`, snapshot |
| before to after snapshot (traffic window) | 8.3-8.8 | headroom check, Vision capture start, 65 READs, close, capture stop |
| C: switchd log start to the after snapshot | 66.2 (65.9-66.4) | |
| G: after snapshot to the next unit's switchd log start | 10.5 | teardown, collection, verdict, next stop/launch |
| E: last after snapshot to campaign finish | 62.0 | teardown, collection, verdict, production restore (incl. 35 s port wait) |
| V: campaign finish to END | 9.1 | restore verification |

Check: 27.0 + 4 x 66.2 + 3 x 10.5 + 62.0 + 9.1 = 394.4 s; the e001 wall time is 394.45 s. The cost sweep reports
a median wall of 394.0 s and pace of 400.5 s over 10 blocks (A11).

Per-arm increment in a shared bring-up, I. The lower bound is the measured manifest-to-after-snapshot time,
12.1 s. The upper bound adds the whole G window, 22.6 s, which also contains a teardown and a bf_switchd stop/launch
that a shared bring-up does not do. **UNVERIFIED** where I falls inside [12.1, 22.6]. The diagnostic block measures
it.

| Mode | Formula | Block wall (s) | Fraction of 394.4 |
|---|---|---|---|
| Today (4 cold units) | P + 4C + 3G + E + V | 394.4 | 1.00 |
| Floor: one bring-up, extra arms free | P + C + E + V | 164.3 | 0.42 |
| **S: one bring-up, RST close (1 s grace per arm)** | P + C + 3I + E + V + 4 | **204.6-236.1** | **0.52-0.60** |
| S with graceful close (TIME-WAIT 62-64 s per later arm) | add 3 x (62-64) | 386-424 | no saving |
| P (preinstalled ports, graceful), if capacity allowed | P + C + 3I + E + V | 200.6-232.1 | 0.51-0.59 |
| F: two bring-ups (r01, r03), RST | P + 2C + G + 2I + E + V + 4 | 269.2-290.2 | 0.68-0.74 |
| F with three bring-ups (r02, r04, no reordering), RST | P + 3C + 2G + I + E + V + 4 | 333.8-344.3 | 0.85-0.87 |
| F with graceful close | F + 2 x (62-64) | 389-414 | no saving |

The 1 s RST grace copies `close_grace_ms 1000` from the qualified persistence RST block (`lab.json` block
`07_d20_persistence_rst`, A7).

For the campaign, add the median controller gap (pace - wall = 6.5 s, A11). Mode S: 128 x (211.1 to 242.6) s =
7.5 to 8.6 h, against 128 x 400.5 s = 14.2 h today. The cost sweep's 14.25 h matches today's figure.

TIME-WAIT measurements behind the graceful rows (A12): the c2 and c3 source-port waits on the same tuple were
64.03 / 61.96 s (c72 graceful) and 64.03 / 63.00 s (b12 graceful); the reconnect c3 waits were 57.82 s (c72) and
56.81 s (b12). After RST they were 0.029 to 0.031 s, and on a new port 0.030 s. `wait_relay_port_free` polls
`ss -tan` once a second for up to 80 s and changes no TCP setting (`vision_run.py:235-246`).

An orthogonal saving that holds in any mode: each cold bring-up and the production restore sleep a fixed 35 s after
the `$PORT` replay (`restore_ports.py:51-52`; called with `--wait 35` at `campaign_base.py:1006`, `1341`). Polling
for link up would shorten it. **UNVERIFIED** how soon dp9 and dp64 come up after a cold start. Settle it by logging
the time to `$PORT_UP` in a polling variant on one bring-up.

## 6. Modes considered

| Mode | Per-arm switch change | Close | New code | Precedent | Verdict |
|---|---|---|---|---|---|
| **S** one install, one tuple | `set_enabled` (exists); `set_padding` at padding changes (new) | RST | `set_padding.py`, campaign mode | persistence RST, c72 and b12 (not b13) | **recommended** |
| S, graceful | same | FIN | same | persistence graceful | waits 62-64 s per arm: no saving |
| R distinct ports, live rebind | delete and re-add the 11 port rows, T, padding | FIN | rebind tool that replaces the installer's empty-table and T-reset guards | none; `rows.py:52-53` calls live rebinding unsupported | not recommended |
| P preinstall four ports | T only | FIN | multi-connection planner | none | blocked by declared sizes (Section 4) |
| M one connection, T switched mid-connection | T only | FIN | Vision pause/barrier inside `relay_master` (UNVERIFIED that none exists) | `set_enabled.py:8` intent; `model_rearm` on the model | arms share one connection; connection-start effects fall only on the first arm |
| **F** two bring-ups (padding pairs) | T only | RST | campaign mode only | persistence RST | **fallback** |

## 7. Recommended mode S: `trial_mode: one_bringup_per_block`

### 7.1 Sequence

1. Block setup as today: deploy, toolkit, Vision setup (`campaign_base.py:808-810`).
2. One cold bring-up: PCI check, conf, `switch_swap.sh`, `restore_ports.py`, then installer dry run and apply with
   the first arm's padding and the block's single master port (`campaign_base.py:1002-1011`, unchanged).
3. For each arm k in the config's order, which keeps the approved rotation:
   1. if k > 1: lifecycle snapshot of the previous connection, gated as in the persistence series (epochs N=E=T,
      WorkRecord phase 4, owner retired with RST code 512, E unacked 0, E growth equal to arm k-1's own scheduled
      READ growth, which is 0 on unpadded arms; `persistence.py:65-121`, `139-157`; SBO count 0 for b13 READ-only);
   2. if padding changes: `set_padding.py --padding <p>` (Section 7.2);
   3. copy the live manifest to `bringup_manifest_<label>.json`, then run the device install gate on that copy
      (`campaign_base.py:1214-1228`; `servable.installed_problems` expects p1 profile rows exactly on padded arms,
      `servable.py:108-119`);
   4. `set_enabled.py --enabled <T>` (`campaign_base.py:1015`, unchanged tool);
   5. before snapshot and headroom (`campaign_base.py:1016`; `campaign.py:276-281`);
   6. Vision run with `--close-mode rst --close-grace-ms 1000` (supported for plain runs:
      `vision_run.py:559`, `627`);
   7. after snapshot; collect this arm's evidence (snapshots, Vision run directory, manifest copy) without teardown;
      verdict with `close_mode='rst'` so `relay_check.close_checks` checks the close (`campaign_base.py:1146-1148`).
4. After the last arm: one teardown with the live manifest, then the collection of the switch log and install log
   (`campaign_base.py:1075-1104`), then `restore()` and the guarded restore verification, unchanged.

Every arm keeps its own directory `<root>/<fixture>/<arm>/<label>`, Vision run directory, before/after counter
snapshots, headroom record, lifecycle snapshot, manifest copy (sha256 in `trial.json`) and `trial.json`. The shared
switch log, install log and teardown log are stored once under the block, and every arm's trial record references
them by sha256, along with its position in the bring-up.

### 7.2 New tool `scripts/hardware/set_padding.py`

Modeled on `set_enabled.py`: manifest-driven, refuses without `DEFENSE4_HW_AUTHORIZED=1`, checks for drift before
writing, reads back after writing, replaces the manifest atomically (`set_enabled.py:30-64`).

- Rows come from the existing builders, with nothing re-derived. It imports `bringup_composite.py` unchanged and
  uses `device_rows`, `configure` and `p1_ops` (`bringup_composite.py:100-105`, `140-159`, `166-189`). The block's
  device file and integrity action are the same arguments the installer receives (`campaign_base.py:1306-1309`).
  The endpoints come from the manifest's own `fwd_conn` row.
- 0 to 1: add the three x profile rows and `p1_conn` (`Switch.write`, undo `delete`, `scripts/hardware/switch.py:135-137`),
  then `entry_mod` the `fwd_conn` row to `enable` 1. 1 to 0: `entry_mod` to 0 first, then delete `p1_conn` and the
  x rows.
- Teardown compatibility: teardown deletes P4 rows by key whatever their data (`bringup_teardown.py:117-123`) and
  undoes writes in reverse manifest order (`bringup_teardown.py:71-74`). Appended rows are therefore removed first,
  and an in-place `enable` edit needs no special undo.
- It runs only between connections, after the lifecycle gate in 7.1 step 3.1 has passed. With no traffic in flight
  the write order does not race. The installer's own order (p1 rows after E and before N,
  `bringup_composite.py:117-129`) exists for a different reason: no READ may be bound before the padder's enable.

### 7.3 Code locations, after the running campaign ends

`campaign_base.py`, `campaign.py`, `matrix.py`, `guarded_block.py` and the tests are inside the freeze closure:
every `.py/.sh/.json/.p4/.c/.txt` under `scripts/` and `p4/` (`scripts/hardware/freeze_gate.py:320-331`). Editing a
frozen file fails the per-block freeze check (`freeze_gate.py:243-248`). A new file does not, because the check
reads only frozen paths. The mode stays inside the existing `campaign` tool, so `guarded_block.py:66` needs no
change.

| Change | Where |
|---|---|
| New `trial_mode` value: same units as `per_trial_cold`, all on one port | `units()` `campaign_base.py:700-705`; `ports()` `712-714`; preflight's distinct-port rule `732-733` |
| Shared run loop instead of `zip(units, ports)` | `execute()` `campaign_base.py:811-817` |
| Split `run_unit` into bring-up, per-arm phase and final teardown; `collect_unit` gains a "no teardown" path | `campaign_base.py:974-1044`, `1071-1104` |
| One `bringups` entry listing its arms; per-arm manifest copy and position | `campaign_base.py:1013`, `986-989` |
| RST close arguments to Vision; `close_mode` to the verdict | `endpoint_control_args` `campaign_base.py:763-765`; `relay_verdict` `1106`, `1146-1148` |
| Per-arm lifecycle snapshot and gate (reuse `snapshot_lifecycle.py` and the persistence gates) | `persistence.py:65-157`; snapshot override `persistence.py:234-238` |
| Headroom: per-arm reserve unchanged (it reads the live allocator); preflight budget of 4 x 67 + 16 | `campaign.py:200-217`, `219-240` |
| New `set_padding.py` | new file |
| Configs: `trial_mode`, a single-port `master_port_range`, `close_mode`/`close_grace_ms` | `scripts/hardware/matrix.py` (`expand_two_relay_evaluation`; port range at `matrix.py:120`, `147`, `170`, `232`) |
| Tests | tests for units/ports, `set_padding` dry run against the four e001 manifests, teardown order, refusals |

The b13 model gate is not affected. The dependency closures of all b13 model runs contain only `build_ports.py`,
`t_config.py` and `sealed_profile.py` from `scripts/hardware` (A13). The new campaign needs a new freeze.

## 8. Validation

### 8.1 Offline and model (no hardware)

1. **Offline tests (pytest).** For each rotation, the planner's per-arm deltas applied to one install must give
   each arm exactly the row multiset of today's install for that arm, apart from the master port. The fixtures are
   the four retained e001 manifests, read-only. Also test: `set_padding` dry run yields 4 adds + 1 modify (0 to 1)
   and 1 modify + 4 deletes (1 to 0); teardown over an updated manifest deletes every row exactly once; the mode
   refuses a multi-device block (`campaign_base.py:528`) and a missing close mode.
2. **Model diagnostic driver** on b13's compiled program, both device profiles. It lives under `scripts/devices/`,
   following `model_b13_read.py` / `run_b13_diag.py` (`docs/B13_PLAN.md:75-80`), so the in-place gate's closure is
   untouched. One model launch: install once, then run the four arms on one tuple in each of the four rotation
   orders, closing each connection with RST and applying `set_params(enabled)` and the padding change between
   connections (as `model_rearm.py` does for T). Per connection, check: READ sizes 293/294 on padded arms and the
   natives on unpadded arms, padding objects, fresh E mapping, generator triggers equal to READs on T arms and 0 on
   T-off arms, lifecycle epochs advancing by one connection. Then compare each arm against a fresh model launch
   for that arm alone. Frames must be byte-equal after normalizing ISN and TSval.
   - Falsifier: any difference.
   - The same driver with graceful close covers the FIN lifecycle. TIME-WAIT is a Vision host effect the model
     does not have.

### 8.2 Hardware diagnostic (after Philip's go and after the running campaign)

- **Observable.** Per arm and READ class: response size and padding object; CLRT; request-to-ACK delay;
  first-request retransmissions; counter deltas (generator triggers and packets, loop octet gap); lifecycle and E
  growth after each connection; and I, the per-arm increment.
- **Mechanism.** In a shared bring-up every arm sees the same program and the same rows as in its own cold
  bring-up, apart from the master port. The state that persists between connections (N and T single cells, E slot
  0, the T allocator) is re-armed by the connection lifecycle, as in the persistence series.
- **Design.** SEL-751 (the relay with the RST same-tuple precedent), one D (20 ms is the persistence precedent's D;
  Philip chooses), r01 order, four guarded blocks in ABBA order: S1 separate (today's `per_trial_cold`, distinct
  ports, RST close), H1 shared, H2 shared, S2 separate. About 2 x 394 + 2 x 220 s = 20.5 min plus guard overhead.
  Comparisons:
  - H against S isolates shared against separate bring-up, with close mode equal;
  - S against the campaign's graceful b13 blocks at the same relay and D isolates the close mode. That uses
    existing data; no extra hardware.
  - SEL-787 has no same-tuple or RST precedent. Run one H block on it and compare with its graceful b13 blocks
    before using mode S on that relay.
- **Falsifiers, fixed and committed before contact:**
  1. any padded READ that is not 293/294 or carries another padding object, or any unpadded READ that is not native;
  2. any T-off arm with generator activity, or any T-on arm whose triggers differ from its READs (existing
     `evaluate_switch`, `scripts/checks/checks.py:111-195`);
  3. any lifecycle mismatch, or E growth different from the arm's own scheduled growth, or unacked not 0;
  4. a per-arm CLRT or request-to-ACK-delay median that differs between H and S by more than the spread of
     per-block medians for that relay, arm and D in the b13 campaign. Compute that threshold with a committed
     script on committed data before contact. Report a two-sample test and effect size with it;
  5. first-request retransmissions or start-frame losses at positions 2-4 that do not occur at position 1.
- **Inside the campaign itself:** the rotation puts each arm first, on a fresh bring-up, in one repetition of
  four. Comparing an arm's first-position blocks with its later positions is a carry-over check that needs no extra
  hardware.

## 9. Fallback F: two bring-ups per block

Each bring-up holds one padding pair. Both connections use one tuple, T is switched only by `set_enabled.py`, and
the master closes with RST. No padding tool is needed: a bring-up's padding is fixed by the existing installer. The
code changes are the units/run-loop part of 7.3 plus the close-mode arguments.

- Time: 269 to 290 s per block when the order groups padding (r01: off, timing_only | size_only, combined; r03:
  size_only, combined | off, timing_only).
- Repetitions r02 (timing_only, size_only, combined, off) and r04 (combined, off, timing_only, size_only) put a
  padded arm between unpadded ones (A3). They need either an approved reordering or three bring-ups (334 to 344 s).
  The average over the rotation without reordering is about 309 s.
- With graceful close the fallback saves nothing (Section 5).

## 10. Open risks

1. **Close mode.** RST replaces the approved graceful close for every arm. The close comes after the last READ, so
   the per-READ observables are not expected to move. The b13 model gate and the persistence series checked the
   close itself (`docs/B13_PLAN.md:80`; `persistence.py:115`). RST same-tuple results exist only for the SEL-751 on
   c72 and b12. Settled by 8.1 item 2 and 8.2.
2. **Relay-side carry-over.** In mode S the relay sees a new connection about 12 to 23 s after the previous one,
   instead of about 77 s. Any SEL session or timer state that depends on that spacing is unknown (UNVERIFIED).
   Settled by falsifiers 4 and 5.
3. **Order confound.** The approved rotation is cyclic, so each arm always follows the same predecessor (A3:
   timing_only after off, size_only after timing_only, combined after size_only, off after combined). In mode S a
   switch or relay carry-over would be inseparable from the arm effect. A Williams order balances first-order
   carry-over but changes the approved definition. Philip decides.
4. **Padding switched on a live b13 install** has run on neither the model nor hardware. 8.1 item 2 comes first.
5. **Connection start on a re-armed switch.** On c72, combined-arm starts lost a start frame in 5 of 32
   connections (`PLAN.md:52`), and 5 of 96 fresh connections retransmitted the first request; on c74 both were 0
   (`HANDOVER.md:118-119`). b13 derives
   from b12 (`docs/B13_PLAN.md:58`). Whether b13 carries the c74 fix was not checked here (UNVERIFIED). Starts
   at positions 2-4 begin from a retired N state instead of reset registers. Falsifier 5 covers this.
6. **One master port for the block.** The port is a key value only, so no effect is expected. The S-against-campaign
   comparison in 8.2 covers it.
7. **Failure semantics.** A failed arm stops the block, so the later arms do not run, and the evaluation stops at
   the first failed block anyway. Per-arm evidence of the completed arms stays separate. A failure inside
   `set_padding.py` leaves a manifest that teardown can undo (7.2).
8. **Analysis scripts that assume one bring-up per arm** (for example any reader of `record['bringups']`) were not
   inventoried (UNVERIFIED). Settle it by grepping `scripts/analysis` for `bringups` before the first shared block.
9. **The value of I** is bounded by measurement, not measured. The diagnostic records it.
10. **A third of today's time** needs the per-block floor (164 s) shared across blocks, for example consecutive
    same-device blocks under one guarded entry, with `gap` rewritten in the same `params` default as `enabled`.
    That changes the restore-after-every-block contract (`guarded_block.py:146`) and is not proposed here.

## Appendix A: read-only commands behind the numbers

All were run from the repository root on 5 Nov 2026. Their outputs were read in the session, not saved in the
repository: the hard constraint allowed one new file. Rerunning them reproduces the numbers.

- A1 `sha256sum p4/response_only.p4 p4/response_only_b13.p4 results/builds/b13/response_only.p4` gives `2fcc678c2caa1e6b...`
  for all three.
- A2 Python over `results/builds/b13/compile_local/out/bfrt.json`: every `MatchAction_Direct`/`ParserValueSet`
  table with `size` and keys, and every `Register` table with `size`.
- A3 Python over `results/hardware/campaigns/b13_two_relay_eval_20261105_01/configs/*.json`: `trial_mode`,
  `trials`, `arms` (order per repetition), `traffic.master_port_range`, `timing_params_ns`, `device`, `builds.current`.
- A4 Python diff of the four `bringup_manifest_*.json` under
  `results/hardware/blocks/b13_two_relay_eval_20261105_01_e001_d5_r01/physical_relay/*/*/`, normalizing
  kind/table/key/action/data.
- A5 `python3 -c "import json; print(json.load(open('results/builds/b13/response_only.inputs.json'))['policy'])"`
  (the `p1_read_pad_conn_table` key).
- A6 Python over `campaign_run.json` of `rc01_hw_c72_20261027_02_06_d20_persistence_graceful`, `..._07_d20_persistence_rst`,
  `lin_b12_qual_20261104_02_06_d20_persistence_graceful`, `..._07_d20_persistence_rst`: `ok`, `gate_ok`, lifecycle
  epochs, fresh mapping, growth.
- A7 Python over `scripts/hardware/lab.json` `blocks[]`: ids, tools, arguments, `master_port_range`, scenarios.
- A8 Python over the e001 `campaign_run.json`: `generation_headroom` and `bringups`.
- A9 Python over `results/builds/b13/compile_local/out/p0/context.json` and `p1/context.json`: `size` and
  `match_attributes.stage_tables[].size` of the connection-keyed tables.
- A10 Python over the e001 per-arm `switchd_*.log` (first and last line timestamps, UTC), `bringup_manifest_*.json`
  (`time`) and `snapshots/*_{before,after}.json` (`time`); `grep e001 results/hardware/control/run_block.log` for
  START/END.
- A11 Python over `results/analysis/two_device_design/cost_sweep_20261105/power_cost_sweep.json` `cost` (medians).
- A12 Python over `c1|c2|c3/result.json` of the persistence and reconnect blocks of c72 and b12: `source_port_wait`.
- A13 Python over `results/models/b13/model_*/dependency_closure.json`: files under `scripts/hardware/`.
