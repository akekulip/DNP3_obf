# Native READ CLRT of the SEL-751 and SEL-787, and Formby et al.'s two analyses (4 Nov 2026)

Philip asked for native CLRT from both relays, and then a clustering done as Formby et al. (NDSS 2016) did it.

## Collection (read-only, testbed lock held, 15:17–15:22 EST)

- **What was sent:** class 0 READs only (g60v1, qualifier 06; link address 0, master 1) from 192.168.10.1, plus an
  application CONFIRM had any response set CON (none did). No SELECT/OPERATE.
- **Path:** Vision's NIC, then the Tofino production program, dp64, the relay-leg switch, and each relay.
- **Design:** 16 blocks per relay, alternating SEL-751 and SEL-787 so their time windows interleave. Each block is a
  fresh TCP connection with 128 READs, each sent 50 ms after the previous response.
- **Measurements:** from the segments captured at the NIC with kernel timestamps (`collect.py`, run through
  `run_locked.py`).
  - CLRT is the time from the relay's bare TCP ACK to its response.
  - `ack_ms` is request to ACK; `rt_ms` is request to response.
- **Result:** 2,048 exchanges per relay, all complete.
  - **Every exchange had a separate ACK** (0 piggybacked), with 0 TCP retransmissions, valid CRCs and FC 129.
  - IIN `80 00` on both relays (device restart).
  - Responses: SEL-751 134 octets, SEL-787 140 octets.
- **Rows:** `rows/` (via `scripts/analysis/native_clrt_rows.py`). The first 8 blocks of each relay are `train`; the
  last 8 are `test`.

| ms | SEL-751 median [p25, p75] | SEL-787 median [p25, p75] |
|---|---|---|
| CLRT | 2.685 [2.115, 4.709] | 2.255 [0.258, 2.964] |
| request → ACK | 2.664 [2.036, 3.795] | 2.628 [1.814, 3.761] |
| request → response | 5.628 [4.328, 8.074] | 4.597 [3.447, 6.339] |

Both CLRT distributions are multimodal (figure, panel b), and the two relays weight the modes differently:

| CLRT band | SEL-751 | SEL-787 |
|---|---|---|
| below 0.5 ms (response right after the ACK) | 15% | 28% |
| 2–5 ms | 61% | 57% |
| above 5 ms | 20% | 12% |

Tails reach 113 ms (SEL-751) and 51 ms (SEL-787).

## Formby et al.'s two analyses, on these rows

Formby et al. Sec. IV-A3 summarise each time slice of CLRT two ways and analyse each:
- a 200-bin histogram (Eq. 1), classified with a multinomial naive Bayes trained on the start of the capture and tested
  on what follows;
- its mean and variance, clustered without labels by a full-covariance Gaussian mixture model (GMM) and scored against
  the true classes.

Here a slice is K consecutive exchanges of one block.

| K | Naive Bayes, 200-bin signature: balanced accuracy [95% bootstrap] | GMM on (mean, variance): accuracy | precision (min) | recall (min) | ARI |
|---|---|---|---|---|---|
| 8 | 0.730 [0.684, 0.777] | 0.506 | 0.524 (0.503) | 0.506 (0.070) | 0.000 |
| 32 | 0.844 [0.781, 0.922] | 0.539 | 0.607 (0.522) | 0.539 (0.141) | 0.003 |
| 64 | 0.906 [0.812, 0.969] | 0.531 | 0.571 (0.518) | 0.531 (0.156) | −0.003 |
| 128 | — | 0.594 | 0.776 (0.552) | 0.594 (0.188) | 0.024 |

Chance is 0.5 on both. Sources: `analysis/device_fingerprint/device_fingerprint.json` and
`analysis/device_clustering/device_clustering.json`.

**What this shows.**
- **Supervised:** the two relays are told apart from native READ CLRT, increasingly so with more exchanges per
  decision, up to 0.91 at K = 64.
- **Unsupervised:** Formby's GMM on mean and variance does not separate them; it stays at chance.
  - The fitted centres show why. At K = 32, one component sits on the shared main cloud (2.9 ms, 6.1 ms²) and the
    other on the few windows that contain a long-tail CLRT (4.4 ms, 88 ms²). The GMM separates outlier windows from
    the rest, not relays.
  - Window means alone differ: at K = 32 the medians are 3.41 and 2.51 ms, with non-overlapping interquartile ranges.
    The heavy-tailed variance dominates the full-covariance fit.
  - Formby's substation devices had stable CLRTs of tens to hundreds of milliseconds, where two moments sufficed.
    These two relays differ mainly in the shape of a multimodal distribution, which the 200-bin histogram captures.

**Other timing observers on the same windows (step-2 T6, R12; 4 Nov 2026).** The same two analyses on the other two
times eval_rows records per exchange: `ack_ms` (request to the relay's ACK, which T does not defend) and `rt_ms`
(request to complete response). Same rows, K and seed; each JSON records its command.

| Feature | Naive Bayes BA, K = 8 | K = 32 | K = 64 | GMM accuracy, K = 8 / 32 / 64 / 128 |
|---|---|---|---|---|
| CLRT (`clrt_ms`, above) | 0.730 [0.684, 0.777] | 0.844 [0.781, 0.922] | 0.906 [0.812, 0.969] | 0.506 / 0.539 / 0.531 / 0.594 |
| Request to ACK (`ack_ms`) | 0.566 [0.520, 0.617] | 0.625 [0.484, 0.750] | 0.594 [0.406, 0.781] | 0.539 / 0.555 / 0.609 / 0.531 |
| Request to response (`rt_ms`) | 0.707 [0.672, 0.746] | 0.875 [0.781, 0.969] | 0.938 [0.844, 1.000] | 0.506 / 0.523 / 0.516 / 0.562 |

Sources: `analysis/device_fingerprint_{ack_ms,rt_ms}/device_fingerprint.json` and
`analysis/device_clustering_{ack_ms,rt_ms}/device_clustering.json`.
- The request-to-ACK time separates the relays only weakly: above chance at K = 8, with intervals that reach below
  0.5 at K = 32 and 64.
- The request-to-response time separates them as well as CLRT does; it contains CLRT. When T holds every response to
  ACK + D, the native `ack_ms` is what remains in `rt_ms`, so a defended run must report all three observers.

**Timestamp resolution.** The timestamps are Vision's kernel software receive times (SO_TIMESTAMPNS). The NIC
batches receive interrupts (adaptive coalescing, about 50 us; `scripts/hardware/restore_baseline/vision_rx_coalesce.json`),
so an ACK and a response that arrive within one batch get almost the same time.
- The near-zero mode is real: the response follows the ACK within one coalescing window.
- Its exact values below about 0.1 ms are quantized and are not a device property.
- The 200-bin signature's bins are wider than that (H / 199, about 0.15 ms or more), so the classifier is not
  resolving the quantization.

**What it does not show.**
- **Sample:** this is one 4-minute collection per relay, through the switch's production program, on a single READ
  type (class 0).
  - Formby polled event data, class 1/2/3.
  - Formby's other supervised method, a one-hidden-layer neural network on a random 75/25 split, was not run.
- **Defended arms:** none. Collecting them needs a switch build that serves relay 192.168.10.8 as well as .7.
- **PRT:** not measured. It needs OPERATE commands and unsolicited responses; see HANDOVER.

Figure: `analysis/figures/fig_device_clrt.{pdf,svg,png}` (`scripts/analysis/fig_device_clrt.py`, K = 32).
