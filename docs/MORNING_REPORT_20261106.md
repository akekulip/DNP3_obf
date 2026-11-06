# Morning report, 6 Nov 2026 (overnight plan O1-O6, docs/B13_PLAN.md)

## Finished

| step | result | where |
|---|---|---|
| O1 evaluation | 126 blocks (63 relay pairs), 32,760 READs, 0 row problems. CLRT defence holds on both relays: F5 not falsified (smallest family-wise p 0.396), F6 within 0.05 of chance (0.482 / 0.492), F4 control passes (off arm 0.69-0.85). F1 and F3 hold; F2 fails by DF, as expected | docs/HW_RESULTS_b13_eval_20261105.md |
| O2 split questions | answered from relay captures; see below | docs/SPLIT_ANSWERS_20261105.md |
| O3 classification and clustering | supervised observer on CLRT, ACK delay and request-to-response; Formby GMM per arm separates nothing, even undefended (retransmission outliers dominate the fit) | results/analysis/b13_eval/ |
| R1 code review | p0 has no free 32-bit PHV container; SBO's p0 cost is its identity compares; no cut found that is both behaviour-preserving and measurable | docs/CODE_REVIEW_20261106.md |
| R5 storage | master.json 90% smaller from the next campaign on, checker verdicts identical on a real trial | 5d7ab3c7a |
| Figures | split timeline per relay; CLRT distributions undefended vs timing at D = 20 ms | results/analysis/b13_eval/figures/ |
| Secondary strata | READ:mixed / READ:integrity: CLRT still defended; ACK delay names the relay at 0.80-0.84 in 4 of 16 cells | docs/HW_RESULTS_b13_eval_20261105.md |
| O4 cost | 390.5 s of every 400.8 s block is bring-up and teardown (76 blocks); SBO adds about 3 s | docs/FULL_RUN_RESOURCE_REVIEW_20261106.md |

## Dr. Lin's split questions, in one line each

1. Our padding above 292 octets: two link frames in **one** TCP packet (32,760 of 32,760 responses).
2. The relays' own large response (347 / 369 octets): **two** TCP packets, 292 + 55 and 292 + 77, one application
   fragment.
3. Gap between the relays' two packets: median 0.677 ms (SEL-751) and 0.528 ms (SEL-787); none in ours.
4. CLRT ends at the last piece (relay_check.py:585-586).
5. The master acknowledges each piece separately. Whether the relay waits for that ACK before piece 2 is not decided
   by this capture.
6. Each piece has its own sequence number; piece 2 = piece 1 + 292.

## Failed, skipped or corrected

- `_01` stopped at block 77 (switch lane 15/2, then Vision went down); the reviewed reconcile passed after the
  re-cabling and the namespace rebuild; the continuation ran 50/50. Pair D15 r10 is missing (63 of 64 pairs).
- Not built: b15. The cuts that would free p0 resources with SBO kept change how SBO responses are verified.
- Corrected during the night, each in its document: ignored pragmas are per pipe, not dead; phv.json omits
  stateful-ALU reads; relay_check reads the frames copies under run-time names (a first five-field R5 cut broke it;
  the test caught it).

## Added after the report: b15 (DF normalization)

b15 = b13 plus IPv4 DF set on every relay-to-master packet, for the F2 residual. It compiles with b13's stages and
32-bit PHV (one more PHV container, table and gateway). Its model gate could not run: the model's observation map
(scripts/model/action_observations.json) is pinned to b13's source, and re-pinning it would invalidate b13's passed
gate (decision 6). b13 stays the current build.

## Decisions waiting for you

1. **ACK-delay rule R** (docs/ACK_DELAY_DESIGN_20261105.md): the remaining leak. Per read class the ACK delay names
   the relay at 0.80-0.84 in 4 of 16 defended cells (family-wise p 0.006-0.019); rt_ms combined D20 p 0.0093.
2. **One bring-up per block** (docs/ONE_BRINGUP_DESIGN_20261105.md): RST close between arms, and the arm order; about
   halves a campaign.
3. **p0 headroom with SBO kept**: Option A (one hash for the SBO identity, probabilistic) or B (move the check to pipe
   1) (docs/CODE_REVIEW_20261106.md).
4. **Before any two-relay READ + SBO run**: a native SBO smoke on the SEL-787 (points {1,3}), which has never run SBO.
5. **Switch snapshot de-duplication**: changes the reviewed restoration path, so only with your approval.
6. **Gating b15 (DF)**: re-pin the model observation map to b15 and rerun b13's and b15's gates, or let a package
   carry its own pinned map (today only functional profiles can).

Nothing was pushed. Origin `main` is still `182e13625`.
