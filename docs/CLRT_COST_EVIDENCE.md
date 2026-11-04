# CLRT and measured cost evidence

## Scope and reproduction

The timing/cost tables below describe the **retained c72 SEL-751 measurements**. Fresh work here is offline arithmetic and archived-capture analysis. These numbers do not qualify the new P4 candidate, hardware timing precision, capacity, multi-device identification or unsupported response profiles.

The primary retained row file is `build/refine_40min/data/rows.csv`, SHA-256 `29b028228c69245e73c3472ec662ba53f77f144632920a8b8f9e9aeb69ba3c75`. Its verified summary is `build/clrt_clusters/data/evidence.json`, SHA-256 `7f407058b4010f5cb6a8b6ac95b324844c9065ba3cd06a771027cf4330620da3`.

Run `python evidence/analysis/reproduce_c72.py PRESENTATION_PROJECT_ROOT` from the isolated workspace. It writes `evidence/analysis/c72_timing_cost.json`. On the available retained inputs it reproduced all 24 mean/log-variance centres, 48 absolute latency percentiles, 36 paired latency estimates and their intervals, all 16 cadence estimates and intervals, and the payload byte costs. It also checked the arithmetic of 60 retained traffic ratios and the hashes of the seven original plotted PNGs. Full hardware-PCAP extraction of frame-byte numerators was not repeated in this lane.

## What is clustered

The observable is **CLRT**, not the names READ, SELECT and OPERATE. Those names select workload groups from one relay so we can examine how different native operations produce timing distributions and how the configured defense moves them. The existing operation classifiers do not establish device-identification accuracy.

In the retained row generator, CLRT is `(complete response timestamp − matched ACK timestamp)`, while absolute response time is `(complete response timestamp − first request timestamp)` (`scripts/analysis/eval_rows.py:79–87`). In the supported c72 workload a response occupies one TCP payload; a new two-piece response needs separate first-response and complete-response clocks.

The original mean–variance figure uses non-overlapping windows of eight exchanges within each block, arm and operation, ordered by exchange sequence. It discards an incomplete tail and never crosses a block. Both READ classes belong to the READ workload group. Each point has the window arithmetic mean on x and the log10 of its sample variance on y (variance floor `1e-6 ms²`). A reported x centre is the mean of these window means, not the previously quoted pooled median.

The two-standard-deviation ellipses describe the sample covariance of the window means and log variances. They are **not confidence regions**. Native and combined panels have independent axis ranges; equal visual widths do not mean equal numerical spread. The original x zoom omits a small number of extreme windows, so full-population centres and percentiles must remain available alongside the displayed plot.

## Window-mean CLRT centres

All values are milliseconds. “Protected” means the combined c72 configuration.

| D | Native READ | Native SELECT | Native OPERATE | Protected READ | Protected SELECT | Protected OPERATE |
|---:|---:|---:|---:|---:|---:|---:|
| 5 | 3.437790 | 2.731082 | 3.679686 | 5.047678 | 5.054648 | 5.006266 |
| 10 | 3.551932 | 2.766177 | 3.689100 | 10.051238 | 10.065787 | 9.952128 |
| 15 | 3.446665 | 2.617145 | 3.628525 | 15.043405 | 15.048178 | 15.006666 |
| 20 | 3.510835 | 2.753083 | 3.595570 | 20.057062 | 20.044849 | 20.011122 |

The protected centres follow the configured D. This is timing reshaping on the measured relay. It does not imply that every packet is at D or that the centre is within 19 μs of D. The earlier maximum 19 μs figure refers specifically to **pooled operation medians** across the combined sweep; means are more sensitive to the tails.

Preserve the original `S05_mean_variance_D20` figure as the main distribution view and `S05_mean_variance_D5`, `D10` and `D15` as the remaining sweep. Preserve `fig02_median_spread_vs_D` with its median-based label: its statistic is different from the table above. Original files are in `assets/revision/clrt_clusters/` with vector originals under `originals/`; hashes are in the fresh reproduction JSON. No curves, axes or styling were redrawn.

## Absolute complete-response latency

Pooled exchange percentiles of request-to-complete-response time, in milliseconds. These are not paired block differences.

| D | Native p50 | Native p95 | Native p99 | Combined p50 | Combined p95 | Combined p99 |
|---:|---:|---:|---:|---:|---:|---:|
| 5 | 6.0190 | 11.9610 | 18.0195 | 10.7725 | 16.7547 | 23.6554 |
| 10 | 6.0710 | 12.1883 | 18.2405 | 15.9585 | 21.6070 | 28.2803 |
| 15 | 5.9495 | 11.5297 | 18.0605 | 20.8425 | 27.6287 | 33.5058 |
| 20 | 6.0025 | 11.7644 | 17.5716 | 25.6615 | 31.3535 | 37.7421 |

Use the original `fig06_added_latency_vs_D` for the added-latency view. Its point estimate is the **mean of matched block percentile differences**, arm minus native within the same block. Its 95% intervals resample blocks with replacement (2,000 resamples, seed 20261027). Subtracting the pooled percentiles above gives a different estimator.

| D | Combined added p50 [95% CI], ms | Combined added p95 [95% CI], ms |
|---:|---:|---:|
| 5 | 4.739 [4.640, 4.838] | 5.227 [4.435, 5.961] |
| 10 | 9.932 [9.817, 10.036] | 9.560 [8.668, 10.331] |
| 15 | 14.902 [14.815, 14.998] | 15.913 [15.193, 16.661] |
| 20 | 19.639 [19.531, 19.736] | 19.548 [18.996, 20.043] |

Padding-only added p50 estimates were 0.078, 0.031, 0.111 and 0.037 ms at D=5, 10, 15 and 20 ms, respectively. Their 95% intervals were [0.002,0.170], [−0.094,0.159], [−0.006,0.228] and [−0.111,0.173] ms. These are measured estimates, not proof of zero overhead. Negative tail-percentile differences and intervals reflect the sampled paired comparison, not a claim that padding accelerates an individual response. Full p50/p95/p99 values and intervals for every arm are retained in the reproduction JSON.

## Achieved polling cadence

Use original `fig07_rate_vs_D`. Each value is the mean over per-connection rates, computed from the retained timestamps and completion span. It measures the sequential workload's polling cadence, including its gaps; it is not switch forwarding capacity and is not derived from a nominal pause alone.

| D | Native | Timing only | Size only | Combined | Combined 95% block CI |
|---:|---:|---:|---:|---:|---:|
| 5 | 62.488 | 47.353 | 62.158 | 47.700 | [47.533,47.877] |
| 10 | 62.029 | 38.270 | 61.190 | 38.037 | [37.797,38.250] |
| 15 | 62.358 | 32.179 | 61.401 | 31.955 | [31.761,32.129] |
| 20 | 62.695 | 27.853 | 62.172 | 27.817 | [27.703,27.932] |

Units are completed exchanges per second per connection. The original bootstrap definition above also applies to these mean rate intervals.

## Traffic cost and denominators

The concise c72 cost statement is **18.21% request-plus-response payload, approximately 6.40% captured frame bytes and approximately 5.18% estimated wire occupancy**. The quantities have different denominators.

| Metric | Native denominator | Combined overhead across D=5/10/15/20 |
|---|---|---|
| Request-plus-response TCP payload | Unique native request and response payload bytes, excluding retransmitted copies | 18.208643 / 18.208643 / 18.208643 / 18.208643% |
| Captured Ethernet frame bytes | Native captured frame bytes, including connection framing and retransmissions; excludes FCS | 6.400776 / 6.409681 / 6.399558 / 6.400776% |
| Estimated physical occupancy | Per frame: `max(captured frame without FCS,60)+4 FCS+8 preamble/SFD+12 IFG`, summed for the native capture | 5.179930 / 5.189156 / 5.178922 / 5.179930% |

Thus D=10's combined frame and wire values round to 6.41% and 5.19%; do not present the concise rounded headline as an identical value in every cell. Wire occupancy is an estimate from captured lengths. It is not directly measured utilization.

The original response-byte figure is `assets/evaluation/originals/fig03_response_size.png` (vector PDF alongside it), SHA-256 `c8b36108b4ecb3defc7d65dc52c7e9763605ef386fdae34b4bd5ef3f886877f8`. It shows the supported response images: READ 91→141 and 134→158 bytes; SELECT/OPERATE 49→60 bytes. It does not measure the new two-piece candidate.

## Archived large-response gap

Fresh command: `python3 lin/analyze_archived_gap.py`; unit checks: `python3 lin/analyze_archived_gap.py --self-test`.

Input: `evidence/archive/native_integrity_large.pcap`, SHA-256 `3c4940ca7126c7540f4e28ff81dbcbde913ba4da316e7a691cfe85c2e37aba2b`. This is the archived isolated **software-endpoint loopback** capture, not a physical SEL-751 capture. The file encodes nanosecond timestamps; this does not qualify clock accuracy.

The script matches 292-byte server payloads immediately followed on that connection by 85-byte server payloads with exact native TCP sequence continuity. It then searches the intervening reverse-direction records for an ACK covering the first payload's end. The fresh result is:

| Observation | Value |
|---|---:|
| Gap minimum / median / p95 / maximum | 0.031329 / 41.149376 / 45.001616 / 45.697885 ms |
| Gaps longer than 30 ms | 198 of 200 matched pairs |
| First-piece-covering ACK observed before second piece | All 200 matched pairs |
| ACK-to-second minimum / median / p95 / maximum | 8.225 / 30.6775 / 32.626 / 226.535 μs |
| DNP3 header/data CRCs valid for both pieces | All matched pairs |

Every pair, zero-based record index, raw TCP sequence/ACK and integer timestamp is saved in `evidence/analysis/archived_gap.json`. The packet ordering supports the statement that a first-piece ACK precedes the second piece. Attributing the gap to Nagle, delayed ACK or another endpoint mechanism remains a hypothesis until a controlled experiment distinguishes those causes.

The offline candidate must therefore report first-response CLRT, complete-response CLRT and inter-piece gaps separately. Keeping the existing shared threshold D does not promise that a response with a late second piece completes at D. Model retention/pass counts and compiler resources must remain separate from historical hardware timing and workload-rate measurements.
