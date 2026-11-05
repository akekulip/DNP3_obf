# Two-device defended campaign: power simulation and draft design (4 Nov 2026, offline)

Step-2 R13 asks for sample sizes from a simulation on the native data rather than a quoted number
(`docs/DEFENDED_TWO_RELAY_STEP2_PLAN.md:129-131`). This folder holds that simulation and a draft `DESIGN.json` for
the defended SEL-751 / SEL-787 campaign. Nothing here touched a lab host. The defended runs need b13, which does not
exist yet. **`DESIGN.json` is a draft for Philip, not an approved or registered design.**

## Files

- `power_two_device.json`: every simulated number. It also records the command, git HEAD, Python and numpy versions,
  the sha256 of the script and of each tool it calls, and the inputs with their sha256.
- `power_two_device.log`: the run's stdout and its time.
- `DESIGN.json`: the draft design. Each number taken from the simulation is a `{value, source}` pair.
- `check_design.log`: `--check-design` resolved all 45 cited values against `power_two_device.json` with no mismatch.
- Code: `scripts/analysis/power_two_device.py`; tests: `tests/analysis/test_power_two_device.py` (10 pass;
  `tests/analysis` 176 pass, 2 skipped).

Reproduce:

```bash
$RESEARCH_PYTHON scripts/analysis/power_two_device.py \
  --device SEL-751=results/hardware/native/clrt_two_relays_20261104_01/rows/rows_SEL-751.csv \
  --device SEL-787=results/hardware/native/clrt_two_relays_20261104_01/rows/rows_SEL-787.csv \
  --output results/analysis/two_device_design --null-replicates 2000 --workers 24 \
  --cost-campaign results/hardware/campaigns/rc01_hw_c72_eval_20261027_01
```

The inputs are the native rows (sha256 `75e63c82…` SEL-751 and `535a6df9…` SEL-787), with 16 blocks of 128 class-0
READs per relay. The seed is `eval_common.SEED` = 20261027, with 10,000 bootstrap resamples.

## Method

- **Unit.** `device_fingerprint` scores balanced accuracy per test repetition and pairs the devices by index
  (`device_fingerprint.py:86-94`). `eval_common.block_bootstrap` then resamples repetitions. So "n test blocks per
  device" means n time-matched block pairs. Train is always repetitions 1-8 (`eval_rows.py:21`).
- **Same code path.** Every score comes from `device_fingerprint.evaluate`, computed one test repetition at a time,
  and every interval comes from `eval_common.block_bootstrap`. As a check, the mean over the 8 per-repetition scores
  equals `device_fingerprint.run` exactly for all 9 feature × K cells (`consistency` in the JSON). For example,
  clrt_ms at K = 64 gives 0.906 [0.812, 0.969], which matches the native README.
- **Block size.** Native blocks are cut to their first m exchanges, with m in {128, 64, 32}. The defended per-arm
  connection carries 65 READ (33 mixed + 32 integrity), 64 SELECT and 64 OPERATE (c72,
  `results/analysis/evaluation/DESIGN.json:15`). So m = 64 stands in for READ, SELECT and OPERATE, and m = 32 for one
  READ class.
- **(a) Native.** For n in {2, 4, 6, 8}, the simulation scores every n-subset of the 8 test repetitions, with no
  random draw.
- **(b) Nulls.**
  - `null_swap`: the two devices' labels are swapped within each pair by a seeded fair coin, 2,000 replicates.
    This keeps the native relay difference as block heterogeneity, so it serves as an upper reference.
  - `null_single_relay`: both pseudo-devices come from one relay. All 256 within-pair assignments are scored, with
    4 train and 4 test pairs.
  - `binomial_floor`: the closed form for fair-coin windows, 1/(8w) per repetition, where w is the number of windows
    per block.
  - Projections beyond 8 test blocks assume the half-width shrinks as 1/sqrt(n).

## Results (clrt_ms unless named)

1. **Detecting the native separation (64-exchange strata).**
   - At K = 8, every 4-block subset's interval excludes 0.5 (70 of 70; worst lower bound 0.547). With 2 blocks,
     0.75 of the subsets do. With all 8 blocks the result is 0.719, lower bound 0.641.
   - K = 32 needs 2 blocks and K = 64 needs 6.
   - For one READ class (32 exchanges), K = 8 needs all 8 test blocks (lower bound 0.547). Only 0.607 of the 6-block
     subsets exclude chance.
2. **Interval under the null (64-exchange strata, K = 8, swap null).**
   - With 8 test blocks, the empirical half-width is 0.102 and the median bootstrap half-width is 0.090.
   - With K = 32 the empirical half-width is 0.203; with K = 64 it is 0.25.
   - The single-relay null at 4 test blocks gives 0.109 (SEL-751) and 0.141 (SEL-787).
3. **±0.05 is not reachable per (D, arm, stratum) cell with 8 test blocks.** Only 0.010 of null replicates fall
   inside [0.45, 0.55]. The projected requirement is 34 test blocks per device per cell (m = 64, K = 8) and 50 for
   one READ class; the binomial floor is 25. Pooling the 4 D values (32 pairs) projects to ±0.051, and 64 pairs to
   ±0.036.
4. **The bootstrap interval is too narrow with few blocks.** Under the swap null (m = 64, K = 8), it covers 0.5 in
   0.657 of replicates at 2 blocks and 0.918 at 8. It lies wholly above 0.5 in 0.1685 of replicates at 2 blocks and
   0.038 at 8 (nominal 0.025). For that reason the draft makes a within-pair permutation test the falsifier (F5),
   not the interval.
5. **ack_ms carries little native signal early in a block.** Cut to 64 exchanges, its K = 8 score is 0.484
   [0.391, 0.586]. With all 128 it is 0.566. The design therefore has little power to show an ack_ms leak.
6. **Native CLRT above D.** At D = 5, the fraction is 0.204 (SEL-751) against 0.122 (SEL-787). At D = 20 it is
   0.0044 against 0.0024. If b13 forwards a late response at its native time, these fractions name the relay
   (UNVERIFIED; see F3).
7. **Cost.** A c72 block takes a median 403.7 s. 128 blocks would take about 14.4 h and 192 blocks about 21.5 h.
   These figures are arithmetic on c72's pace; b13's pace is UNVERIFIED.

**Draft recommendation (`DESIGN.json`).**
- 16 repetitions per D per device: 8 train and 8 test, 128 blocks, in A-B-B-A order. Each device goes first in 8 of
  16 pairs per D.
- Primary analysis: the retrained observer, clrt_ms, K = 8, on strata READ (both classes), SELECT and OPERATE.
- Falsification is family-wise over 24 cells.
- A secondary claim, "within 0.05 of chance", only if pooled over D.

## Limits

- Native rows are class-0 READs only, 128 per connection back to back at a 50 ms pause. Defended rows interleave
  mixed and integrity READs with SELECT/OPERATE at a 25 ms read pause. Whether SELECT/OPERATE CLRT separates the
  relays natively is unknown.
- The native collection lasted about 4 minutes; the campaign would last about 14 h. Drift over hours is unmeasured,
  so the real null spread may be wider than simulated.
- Cutting blocks to their first m exchanges is a proxy for the strata.
- Detection power is estimated only at the native effect size, not for a smaller residual leak.
- Projections past 8 test blocks are extrapolations.
- New code the draft depends on, not written: a per-READ-class loader, the pooled-over-D aggregator, and the
  permutation test.
