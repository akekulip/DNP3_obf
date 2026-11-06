# b13 two-relay evaluation: results (5 Nov 2026)

b13 (READ only; SEL-751 192.168.10.7 and SEL-787 192.168.10.8; per-device prefix images), c72's 64 evaluation
blocks as 64 time-matched relay pairs in A-B-B-A order, four arms (off, size_only, timing_only, combined), D 5/10/15/20
ms, 16 repetitions (train 1-8, test 9-16). Falsifiers stated before contact: docs/B13_PLAN.md (Evaluation section) and
results/analysis/two_device_design/DESIGN.json, with Philip's two changes (F1 size only; F2 expected to fail).

## Runs and accounting

- `b13_two_relay_eval_20261105_01`: started 07:06, stopped after block 77 (15:43). 76 blocks completed rc 0;
  e077 failed only its post-block restore check (switch lane 15/2 down, not on the experiment path; Vision then went
  down with no shutdown logged), so it is excluded; 51 blocks not run. A stopped campaign is terminal.
- `b13_two_relay_eval_cont_20261105_01`: the remaining pairs e079-e128 as defined (`b6124f8b4`), 16:23-21:58, 50/50
  blocks rc 0 with clean restores, after the reviewed reconcile of e077 passed.
- Pooled: 126 blocks = 63 pairs (pair D15 r10 missing), 32,760 READs, rows SHA-256 `9a12ccbe...`
  (`results/analysis/b13_eval/rows_pooled/`, rebuilt from scratch by `scripts/analysis/pool_rows.py` with the same
  hash). eval_rows problems: 0 in both campaigns.
- Per relay and arm: 4,095 READs over 63 blocks; no piggybacked ACK. Trials with a master retransmission (19 of 504):
  SEL-751 off 0, size_only 5, timing_only 1, combined 4; SEL-787 off 4, size_only 1, timing_only 2, combined 2.
- Block pace: median 400.8 s (`_01`) and 400.6 s (`_cont`).

## Falsifiers

| | claim | result | source |
|---|---|---|---|
| F1 | padded READs equal in size on both relays (293 / 294) | **not falsified**: 8 of 8 relay/arm/class cells at the target | `verdicts.json` F1 |
| F2 | no single packet names the relay (DF, TSval rate) | **falsified, as expected**: DF clear on the SEL-751, set on the SEL-787, on every arm; TSval rate about 1,000/s on both | `verdicts.json` F2 |
| F3 | timed-arm CLRT is D on both relays | **not falsified**: medians D + 0.002 to + 0.011 ms; the two relays' medians differ by at most 0.004 ms against off-arm spreads of 0.154-0.494 ms | `verdicts.json` F3 |
| F4 | positive control: the relays are identifiable undefended | **passes**: off arm, CLRT, K = 8: 0.852 [0.727, 0.953], 0.688 [0.633, 0.742], 0.688 [0.661, 0.714], 0.742 [0.672, 0.812] at D 5/10/15/20 | `fingerprint_clrt_ms` |
| F5 | PRIMARY: the retrained observer cannot name the relay from CLRT on timing arms | **not falsified**: 8 cells (READ only), balanced accuracy 0.461-0.539, smallest family-wise p 0.396 (10,000 within-pair permutations) | `perm_clrt_ms.json` |
| F6 | pooled CLRT score bounded near chance | **holds, within 0.05 of chance**: combined 0.482 [0.458, 0.502], timing_only 0.492 [0.462, 0.524] | `perm_clrt_ms.json` |

Late responses on timed arms (descriptive; no threshold was stated before the run): CLRT above D + 2 ms in 0.2-1.5% of
READs per relay, class, D and arm (`verdicts.json` F3 `late`).

## Residual features (measured with the same analysis)

| feature | pooled balanced accuracy | family-wise | reading |
|---|---|---|---|
| request to relay ACK (`ack_ms`) | combined 0.587 [0.546, 0.625], timing_only 0.585 [0.558, 0.613] | no cell below 0.05 (smallest 0.073) | the held ACK carries the relay's response time (docs/ACK_DELAY_DESIGN_20261105.md) |
| request to response (`rt_ms`) | combined 0.599 [0.562, 0.635], timing_only 0.558 [0.536, 0.583] | combined D20: 0.703, p 0.0093 | same mechanism; the fix proposed is rule R |
| integrity frame split | deterministic: 160 + 134 against 154 + 140 in every padded integrity response | - | stated residual of the claim scope |
| IP DF | deterministic (F2) | - | not normalized by b13 |

## Secondary strata: READ:mixed and READ:integrity (DESIGN.json analysis plan item 7)

`fingerprint_permutation.py --by-read-class` and `device_fingerprint.py --by-read-class` (16 cells per feature;
`results/analysis/b13_eval/by_read_class/`):
- **CLRT stays defended in both classes:** no cell family-wise significant (smallest p 0.858); pooled timing_only
  0.500 [0.464, 0.544] (integrity) and 0.500 [0.456, 0.540] (mixed), within 0.05 of chance; pooled combined integrity
  0.468 [0.435, 0.496] and mixed 0.524 [0.496, 0.556], neither wholly above 0.5 (F6's falsifier), half-widths
  0.031 and 0.030.
- **The ACK delay names the relay per class:** ack_ms is family-wise significant in 4 of 16 cells: combined D10 mixed
  0.812 (p 0.012), combined D20 integrity 0.797 (p 0.019) and mixed 0.844 (p 0.006), timing_only D15 mixed 0.804
  (p 0.015); pooled 0.605-0.722. The residual is real and class-specific; rule R is its fix.

## Clustering (Formby GMM on window mean and variance)

On no arm does the unsupervised GMM separate the relays, the off arm included: accuracy 0.500-0.552, ARI at most 0.009
for CLRT at K 8/32/64 (`clustering_clrt_ms_<arm>`); ack_ms and rt_ms likewise. The fits are degenerate: a few windows
holding a first-request retransmission (`ack_ms` / `rt_ms` up to about 220 ms against medians of 2-5 ms) take one of
the two components, the failure noted on the native data on 4 Nov. The supervised observer (F4-F6) is the test that
shows the defence for this pair.

## Figure

`results/analysis/b13_eval/figures/fig_clrt_ecdf.pdf` (`scripts/analysis/fig_b13_split_clrt.py`): each relay's CLRT
distribution over all READs at D = 20 ms (1,040 per relay), (a) off arm, x cut at 12 ms where the curves reach about
0.97; (b) timing_only, 18-23 ms, with about 1% of READs below 18 ms (the known spread about D, cause unverified).
Undefended the two curves differ; under timing they coincide.

## Evidence

Blocks and campaigns: `67789e18b` (`_01`), `c80a42f8f` (`_cont`, S2 captures). Analysis: `41745b1ec`
(`results/analysis/b13_eval/`). Tools: `9d7d5fc67` (eval_rows), `4dc5145c4` (verdicts, pooling, clustering --arm),
split answers in docs/SPLIT_ANSWERS_20261105.md.
