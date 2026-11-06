# Full READ + SBO run on both relays: what it costs and how to cut it (O4, docs/B13_PLAN.md) — 6 Nov

Review only; nothing here was run. Every number is from a file or command cited in place.

## 1. Measured hardware time per block

From `results/hardware/control/run_block.log` (median START->next START, which includes the controller's gap):

| campaign | workload per arm connection | blocks | median pace |
|---|---|---|---|
| rc01_hw_c72_eval_20261027_01 | 65 READ + 64 SBO cycles, SEL-751 | 64 | 404.1 s |
| b13_two_relay_eval_20261105_01 | 65 READ, both relays | 77 | 400.8 s |
| b13_two_relay_eval_cont_20261105_01 | 65 READ, both relays | 25 (so far) | 400.6 s |

So SBO adds about 3 s to a 400 s block. The time goes to the four cold bring-ups per block
(docs/ONE_BRINGUP_DESIGN_20261105.md), not to traffic. A two-relay READ + SBO evaluation with the same design
(128 blocks) is therefore about 128 x 404 s = 14.4 h today.

### 1b. Cost sweep on all 76 completed `_01` blocks (results/analysis/two_device_design/cost_sweep_20261106/)

`scripts/analysis/power_cost_sweep.py` (same arguments as the 5 Nov run, without --max-blocks): fixed cost per block
390.5 s (5 Nov, 10 blocks: 390.4 s), traffic 10.1 s, pace 400.8 s; c72's READ + SBO cross-check: fixed 386.6 s,
traffic 17.5 s. So about 97% of a block is bring-up and teardown, with or without SBO. Hours per design are in
`designs.csv` (for example 16 repetitions, 65 READs, four D values: 14.2 h; two D values: 7.1 h).

## 2. Levers, largest first

1. **One bring-up per block** (docs/ONE_BRINGUP_DESIGN_20261105.md:21-23): four arms as consecutive connections on
   one install; estimated 205-236 s per block, 128 blocks in 7.5-8.6 h instead of about 14.2 h. Needs RST close
   between arms (graceful close leaves 62.0-64.0 s of TIME-WAIT, line 29) and a new `set_padding.py`. Decisions:
   RST close for evaluation arms; keep the arm rotation or use a balanced (Williams) order.
2. **Repetitions from precision, not habit:** the cost sweep (`results/analysis/two_device_design/cost_sweep_20261105/`)
   found precision set by the number of pairs; to be rerun on the full b13 data (O3) before choosing R.
3. **READ and SBO in the same blocks** (as c72 did): SBO costs about 3 s per block, so a separate SBO campaign would
   pay the bring-ups twice.

## 3. What b13 lacks for SBO on both relays

- b13 compiles and gates with the SBO path (p0 SRAM 168 against 126 without it; docs/EFFICIENCY_REVIEW_20261106.md).
  Both relays' native SELECT/OPERATE responses are 49 octets (`devices/*.json` identity.natives.select_operate),
  so the 49 -> 60 construction is the same shape for both.
- The SEL-787 has never run SELECT/OPERATE: a native SBO smoke on points {1,3} comes first (step-2 plan failure mode
  #10), with Philip's go.
- The two-relay definitions set `run_sbo` false (`scripts/hardware/matrix.py` expand_two_relay_read/_evaluation); an
  SBO definition needs the device path for SBO (installer, campaign padding checks, checkers) tested on the SEL-787.
- The model gate's SBO drivers use the SEL-751 template; whether they cover the SEL-787's SBO bytes is to be checked.
- Known relay behaviour: in b12's loss blocks, when the SELECT response was dropped, the relay answered the OPERATE
  with TIMEOUT at 1018.0 ms (docs/HW_RESULTS_b12_20261104.md:45). That concerns loss blocks only.

## 4. Decisions for Philip

- RST close and arm order for the one-bring-up design.
- A native SBO smoke on the SEL-787 (points {1,3}).
- Repetitions R after O3's power rerun.
