# Request-to-ACK delay under b13: what T does with the relay's ACK, prior designs, and a fixed-A change (5 Nov 2026)

Design only. Nothing was compiled, modelled or run on hardware. No existing file was changed. A hardware campaign was
running from this checkout while this was written. Every number below comes from a file read at the cited line or
from `scripts/analysis/ack_delay_design_estimate.py` (new, read-only; command and input hashes at the end). Items
marked UNVERIFIED are inference, each with the check that settles it.

## Outcome

- **Why the ACK identifies the relay.** On a timed arm T holds the relay's own ACK until the relay's whole response
  has reached T. The ACK then leaves, and the response follows D later. The request-to-ACK time seen at Vision is
  therefore the relay's response time. Native request-to-response medians are 5.628 ms (SEL-751) and 4.597 ms
  (SEL-787), n = 2,048 each; the timed arms of `b13_two_relay_read_20261105_02` show request-to-ACK medians of
  4.99-6.23 ms (SEL-751) and 4.35-4.73 ms (SEL-787).
- **Recommended change (rule R).** T releases the relay's ACK at request + A, whether or not the response has
  arrived. A is one runtime parameter shared by both relays; this note proposes A = 10 ms. The response still
  leaves D after the ACK release, so "ACK plus D" keeps its meaning.
  - On-path observer, on time: request-to-ACK = A and CLRT = D, plus T's release noise. Neither value depends on
    the relay.
  - Late fractions from the native collection (2,048 READs per relay) at A = 10 ms:
    - the relay's ACK arrives after A in 1/2,048 SEL-751 exchanges and 0/2,048 SEL-787 exchanges;
    - any late exchange (late ACK, or response later than A + D): 36 / 12 / 9 / 5 of 2,048 on the SEL-751 and
      24 / 7 / 4 / 4 on the SEL-787 at D = 5 / 10 / 15 / 20 ms.
  - Most of the late exchanges are the first READ of a connection. With the first exchange of each connection set
    aside, the counts are 25 / 2 / 1 / 1 of 2,032 (SEL-751) and 20 / 3 / 1 / 1 (SEL-787).
- **P4 cost (estimated, not compiled).** T only, in pipe-1 ingress:
  - one new one-word register, one access table and one runtime parameter `ack_delay`;
  - three 32-bit metadata fields;
  - in `ack_completion_access` and `held_verdict`, the key `seen0_diff` is swapped for the new `ack_age_delta`.
  - N, E and x do not change. The parameter ABI and the timing-contract name change, and 52 files under
    `scripts/`, `tests/` and `lin/` name the current contract.
- **Alternatives.** Both are worse on the same data:
  - Rule N (forward the relay's ACK unheld, response D after it) leaves the native CLRT showing in 417 / 66 / 17 / 9
    (SEL-751) and 249 / 37 / 14 / 5 (SEL-787) of 2,048 exchanges at D = 5 / 10 / 15 / 20 ms. Formby's naive Bayes
    reaches 0.906 at K = 64 on native CLRT (native README).
  - Rule F (today's response-ready ACK held to at least A) is late on 201 (SEL-751) and 106 (SEL-787) exchanges at
    A = 10 ms. It needs A = 15-30 ms (by D) to match rule R at A = 10.
- **Prior art in this repo (section 2).**
  - The same request anchor has run on silicon before. The defense4 anchor fix (`9f7ad2c2d`, 18 Sept) took
    request-to-ACK from a 0.676 ms class spread to 0.006 ms, with 6 of 6,308 responses past their deadline. c52's
    case4 T had a `t0_reg` with a da floor.
  - The current contract replaced c52's request-anchored floor and readiness fallback ("No da floor",
    `c365994e3:plan.md:23`; "no exchange deadline or readiness fallback", `9d72b6747:plan.md:13`). c52's switch-gate
    failures were fresh-connection first responses at 38-98 ms against a 30 ms readiness bound.
  - Rule R brings back the request anchor without the fallback. It is a decision for Philip.

## 1. What T does with the relay's ACK today

Source: `p4/response_only.p4`. It is byte-identical to `p4/response_only_b13.p4` and `results/builds/b13/response_only.p4`
(sha256 2fcc678c…3524375 for all three, `sha256sum` this session, the same hash as
`results/analysis/stage_cut/current_build.json`). Control plane: `scripts/hardware/t_config.py`. The path
`scripts/model/t_config.py` given in the task brief does not exist. `scripts/model/cp.py` and `scripts/model/profile_rows.py` write N/E/x
profile rows only and do not touch timing.

1. **N classifies the relay's bare ACK and hands it to T.**
   - N's parser marks a payload-free ACK as `packet_kind` 3 (`state ack{m.packet_kind=8w3;...}`, line 503).
   - A relay-to-master packet has `direction` 2 (`reverse_flow`, line 880).
   - The guard turns kind 3 in direction 2 into kind 10 (`go_new(8w10)`, line 2720; retry `go_retry(8w10)`, 2695).
   - `first_event` sends kind 10 on to T in observed states 0x9, 0xc and 0xe (`first_event_code_t0(8w10)`, lines 1899,
     1901 and 1903). In states 0x5 and 0xa it forwards the ACK directly (`forward_original`, lines 1900 and 1902).
   - At work phase 3, `emit_tev(16w0x0a00)` (line 2529) sends the ACK to `n_READ_HANDOFF_PORT` = dev180 (lines 83,
     2366), which is T's `t_T_IN` (line 3871).
   - The `t0q` field that N carries is always written as 0 (lines 1542-1554). T never reads it.
2. **T holds the ACK.**
   - `tin_verdict` (table at line 4486): a kind-10 event with T enabled and the epoch current is dropped if this
     generation's ACK has already committed (`(t_KIND_ACK, _, 0, 0, ...) : drop_tin()`, line 4533). Otherwise it is
     held (`hold_ack()`, line 4534).
   - `hold_ack` (lines 4301-4307) keeps the relay's own packet and swaps the event header for a ladder header (role
     `t_ROLE_ACK_HELD`, generation and epoch). It then queues the ACK on `t_HELD_RETURN` = dev182 (line 3873) in
     qid 6.
   - On an untimed arm (`enabled` 0) the ACK passes straight to the master (`(_, 0, 0, ...) :
     passthrough_tev_forward()`, line 4531; `t_FORWARD_PORT` = dev9, line 3875).
3. **The hold is queue-resident.**
   - At request admission, `admit_request` (lines 4293-4299; row at 4532) sends the request to the relay and clones it
     to the generator port. The packet generator app 0 matches the clone tag (`PKTGEN_APPS`, t_config.py:14) and emits
     `2k` tokens (t_config.py:150, 169).
   - Even `packet_id` tokens seed ACK blockers (qid 7); odd ones seed response blockers (qid 5) (`token_verdict` rows,
     lines 4547 and 4549).
   - The queue ladder on dev182 is ACK_BLOCK qid 7, ACK_HOLD 6, RESP_BLOCK 5, RESP_HOLD 4 (t_config.py:12-13), and
     each queue's `max_priority` is set to its qid (t_config.py:140).
   - ACK blockers recirculate (`keep_blocking(t_HELD_RETURN,7)`, line 4584) until one of three things happens: this
     generation's ACK has committed (4581), the response has been admitted (`seen0_diff` == 0, 4582), or the budget is
     exhausted (4583).
4. **The release event is the response's arrival at T.**
   - The response reaches T at `t_T_IN` after N and x have prepared it. `child_seen0_access` writes the current
     generation into `child_seen0_reg` (`try_seen0`, row at line 4282; table at 4273).
   - On every held-ACK pass, `ack_completion_access` (lines 4198-4202) commits only on the single row
     `(0,t_HELD_RETURN,t_ROLE_ACK_HELD,0,0)`: epoch current, held-ACK role, ladder generation current (`lgen_diff` 0)
     and response admitted (`seen0_diff` 0).
   - On the commit pass, `held_verdict` releases the ACK (`release_ack_commit()`, line 4592; `release_ack` exports
     the packet to dev9, lines 4383-4386). Otherwise the ACK re-queues (`rewait_ack`, lines 4420-4421; row 4593).
   - The source states it outright: "this contract has no request-age t0 register" (line 4138) and "The current
     contract has no request-age/readiness fallback" (line 4369).
5. **The response follows D after the ACK commit.**
   - The commit pass writes `ack_commit_at_reg` = `md.now` and `ack_commit_gen_reg` = the generation
     (`mark_ack_commit_at`/`_gen`, rows at lines 4400 and 4415).
   - `held_offsets` computes `now - gap` (line 4362), and `commit_at_gap` returns `(now - gap) - a_commit` (lines
     4215-4216).
   - `response_completion_access` commits the held response once that delta's sign bit clears (line 4449). Response
     blockers stop on the same condition (line 4451).
   - `md.now` is `global_tstamp[39:8] & ~1` (line 4069): 256 ns units on a 512 ns grid (t_config.py:11). `gap` =
     ceil((D + 512 ns) / 256 ns) (t_config.py:31); the P4 default 19534 (line 4068) is D = 5 ms.

So the ACK is held until the response is admitted to T and released on the next held pass. The request-to-ACK time
is the relay's request-to-response time plus T's preparation and drain. The timed-arm request-to-ACK medians match
the native request-to-response medians to within 0.64 ms (section 3.1). That is a comparison of distributions
over different exchanges; the per-exchange overhead is not measured.

## 2. Prior fixed or predetermined ACK-delay designs in this repo

A history survey was delegated to a read-only subagent. Each item below was re-opened this session with `git show`
at the cited commit:path:line. The survey's other leads, not re-opened, are listed at the end as leads.

Anchors used below: (a) the request, t0 + A; (b) the relay's own ACK, t_ACK + D; (c) response readiness, today's
rule.

1. **Defense 3, fixed ACK hold, anchor (b)** (`c1747fd45`, `6c3bc5a4f`, `49d0b5dd2`, July 2026).
   - The relay's pure ACK is held for D after it arrives.
   - Physical SEL-751, D = 2 ms (`49d0b5dd2:research/case_a_defense3/evidence/physical/STAGE3_PASS_PHYSICAL_SMOKE.md:22`):
     "actual hold 2 001 415 ns vs D + K/rate = 2 001 583".
   - The relay ACK reached Vision at "+2.548 ms" from the READ, against "+0.480 ms" unarmed (same file, line 48).
   - Direction for this line (`6c3bc5a4f:meeting_direction.md:6-9`, 62): the READ-anchored dual release (`caa3ecc`)
     "is not the implementation requested by Dr. Lin in the latest meeting", and "Do not redesign Defense 3 into a
     READ-anchored two-deadline mechanism."
2. **READ-anchored dual release, anchor (a)** (design `65ac496ce`, July 2026).
   - `research/case_a_read_anchored_dual_release/design/CASE_A_READ_ANCHORED_DUAL_RELEASE.md:17-18`:
     "d_ACK = t_READ + A", "d_RESP = t_READ + R".
   - A late ACK "leaves immediately, and increments ACK_LATE_ESCAPE" (line 194).
   - This is rule R's on-time schedule. It was set aside by item 1's direction.
3. **BOR OPERATE lane, anchor (a)** (`a7d9602d2`, August 2026).
   - Physical result (`defense4/size/native_parity/evidence/hw_campaign_20260813T172014Z/h3_operate/h3_operate_result.md:8,10`):
     "ACK delay T_ack - T0 : median 20.59 ms (target A=20 ms)" and "echo - ACK : median 4.00 ms, min 3.97, max 4.07,
     std 0.018 ms".
4. **defense4 anchor fix: read lane re-anchored at the request** (`9f7ad2c2d`, 18 Sept 2026). This is the closest
   precedent for rule R.
   - The commit message gives the cause: "The read lane armed its deadlines at the relay's own acknowledgment, so the
     relay's acknowledgment latency stayed inside the interval the master sees." After the fix, a request writes
     "T0 + D_A and T0 + D_A + D_R itself".
   - Policy (`defense4/timing/anchor_fix/FINDINGS.md:17`): D_A 20 ms, D_R 4 ms. Measured over 24 blocks and
     18,914 exchanges:
     - request-to-ACK medians, timing off: READ 0.551 ms, SELECT 0.547 ms, OPERATE 0.561 ms;
     - request-to-ACK medians, request-anchored: 20.100 ms, 20.101 ms, 20.106 ms, a class spread of 0.006 ms
       (lines 24-29);
     - ACK release tail median 1.304 → 0.102 ms; "Releases later than D_A + 2 ms" 210 of 6,310 → 0 of 6,308
       (lines 101-103);
     - cost: responses past the deadline "Six exchanges in 6,308", 0.095% observed against 0.080% predicted from
       timing off; "the availability condition becomes t_R <= T_0 + D" (lines 106-117).
   - Limits:
     - That adversary classified transaction class, not the device. CLAUDE.md now rules that target out as the threat
       model, so only the mechanism numbers carry over.
     - The capture filter was `host 192.168.10.7` (`_bin/anchor_block.sh:71`). Whether the outstation was the
       relay in its current state is UNVERIFIED; its timing-off ACK median of 0.551 ms differs from the 2.664 ms
       native SEL-751 median of 4 Nov.
5. **case4 T through c52: request floor plus response gate plus readiness fallback, anchors (a) and (c)**.
   - Frozen c52 source:
     `e47df8e37:defense4/timing/case4_architecture/integration/core/response_only_rearm/stage_experiments/ctl_timing_01/evidence/m12p_c52_sdk9132/response_only.p4`.
     This is the same T architecture as b13, with `t0_reg` (line 1631), `set_params(bit<32> da, bit<32> readiness,
     bit<32> cap, bit<32> gap, bit<32> op_j, …` (1552) and `da_delta = now_m_da - t0_v` (2013).
   - The held ACK commits when da has passed and a response child has been seen (rows 2303-2305). It falls back
     (`release_ack_fallback`) once readiness has passed (2306).
   - Physical failure (`c365994e3:WORKING_NOTES.md:101-104`): "every switch-gate failure is the designed
     `release_*_fallback` when the relay's first response on a fresh connection arrives after the readiness bound
     (30 ms, configured from T's t0 …). Those responses took 38–98 ms".
   - One such exchange (`36a9101e0:…/c52_timing_diagnosis_20261025/DIAGNOSIS.md:46`): the master saw the ACK at
     32.949 ms, the response at 98.288 ms, and CLRT 65339 us.
6. **The current contract, anchor (c)** (approved 25 Oct 2026).
   - `c365994e3:plan.md:3`: "This replaces the r150 readiness proposal."
   - `plan.md:10-11`: "Hold the genuine relay ACK until its matching whole response is available, release ACK once,
     then release response D later."
   - `plan.md:23`: "No da floor,pb bypass,readiness-success or cap."
   - `plan.md:58`: "c52 combined had zero fallbacks and still failed100us." That 100 us criterion no longer exists
     (CLAUDE.md: "No CLRT precision criterion").
   - `9d72b6747:plan.md:13`: "Latest Philip correction: no exchange deadline or readiness fallback."
   - v3 (`6b0b5efa2`, 26 Oct) removed the OPERATE hold J. The resulting source is section 1.

Leads from the survey, not re-opened:
- Defense 4 Case-A MODE_D3/D4 (`9ba9133fa`, `9af4a9f35`): anchor (b), the dual deadline armed at the native ACK.
- The 26-27 Sept latency search over DA ∈ {5, 10, 15, 20} ms with `anchor_req=1`, recorded in a design file at
  `c365994e3`.
- The September "READ response-ready candidate" (`817355077`, `e8cc2d148`): DA from request arrival plus a
  matching-response gate, no hardware result.
- r150, a readiness/cap proposal (`pre_takeover_r150.patch`), never built.

**What this means for the recommendation.**
- Rule R is the item 2/4 schedule, an ACK anchored at the request, applied to b13's T without item 5's readiness
  fallback. It still has a response late case: a response not ready by A + D leaves on arrival.
- Rule R reverses two recorded decisions:
  - "No da floor" (`c365994e3:plan.md:23`). Rule R has a request-anchored ACK time. It is not a floor on readiness,
    but it is the same anchor.
  - The response-ready guarantee that a response is never late against D.
- It keeps "no exchange deadline or readiness fallback" (`9d72b6747:plan.md:13`) in the sense that nothing is ever
  expired, dropped or released early by a timer. The late response is the cost item 4 measured, not a fallback path.
- The failure that ended c52 (a fresh connection's first response at 38-98 ms) is rule R's main late case
  (section 3.2). Philip decides whether that trade is acceptable before any of this is built.

## 3. Options for b13

### 3.1 Data (untimed, as seen at Vision)

Request-to-ACK (`ack`), request-to-response (`rt`) and CLRT, in ms. Native collection
`results/hardware/native/clrt_two_relays_20261104_01/rows/`: class 0 READ, 16 connections of 128 READs per relay,
50 ms between response and next request (its README).

| | SEL-751 p50 / p95 / p99 / p99.9 / max | SEL-787 p50 / p95 / p99 / p99.9 / max |
|---|---|---|
| request → ACK | 2.664 / 5.893 / 7.242 / 9.012 / 11.389 | 2.628 / 5.981 / 7.765 / 9.305 / 9.949 |
| request → response | 5.628 / 11.465 / 17.968 / 75.413 / 115.691 | 4.597 / 10.116 / 15.907 / 33.032 / 54.123 |
| CLRT | 2.685 / 8.376 / 14.467 / 72.761 / 113.154 | 2.255 / 6.935 / 12.923 / 28.962 / 51.419 |
| first READ of a connection (n = 16): request → response p50 / max | 25.629 / 115.691 | 9.252 / 54.123 |

- Campaign `b13_two_relay_read_20261105_02`, untimed arms (block 02_d5_reference only, n = 65 per arm):
  - off: request → ACK max 6.769 (SEL-751) and 7.289 (SEL-787); request → response p50 5.628 and 5.131;
  - size_only: request → ACK max 5.755 and 6.748.
- Same campaign, timed arms (n = 65-67 each): request → ACK p50 of 4.990-6.229 (SEL-751) and 4.353-4.725 (SEL-787)
  over D = 5-20 ms and both timed arms. This matches native request → response, not native request → ACK.
- Binned total-variation distance between the relays (0.5 ms bins, native):
  - request → response: 0.207, against 0.060 / 0.057 between odd and even connections of the same relay;
  - request → ACK: 0.079, against 0.069 / 0.041.
  - The native README reports the same ordering under Formby's naive Bayes at K = 64: `rt_ms` 0.938, `ack_ms` 0.594
    [0.406, 0.781].

### 3.2 Rule R (recommended): ACK at request + A, response at ACK release + D

**Mechanism.** T records the request's admission time t0. A held ACK commits on the first held pass with
now ≥ t0 + A, whether or not the response has arrived. The response path is unchanged: it commits at
`a_commit + D` (section 1, step 5).

**Observer view.**
- On time: request → ACK = A, CLRT = D, request → response = A + D.
- Late ACK (the relay's ACK reaches T after t0 + A): the held ACK commits on its first pass, so request → ACK is
  the relay's own ACK delay (> A). The response follows D after that commit, so CLRT = D.
- Late response (not admitted by a_commit + D): request → ACK = A. The held response's first pass already
  satisfies the deadline, so it leaves on arrival and CLRT = rt − A > D. No response-path change is needed for
  this case (rows at lines 4449 and 4596).

**Late fractions, native collection (counts of 2,048; in brackets the first READ of each connection set aside, of
2,032).**

| A (ms) | ACK late, SEL-751 / SEL-787 | any late at D = 5 / 10 / 15 / 20, SEL-751 | any late at D = 5 / 10 / 15 / 20, SEL-787 |
|---|---|---|---|
| 8 | 10 / 17 | 78 / 30 / 19 / 15 | 56 / 31 / 22 / 21 |
| **10** | **1 / 0** | **36 / 12 / 9 / 5 [25 / 2 / 1 / 1]** | **24 / 7 / 4 / 4 [20 / 3 / 1 / 1]** |
| 12 | 0 / 0 | 24 / 9 / 7 / 4 [13 / 0 / 0 / 0] | 17 / 6 / 4 / 3 [13 / 2 / 1 / 1] |

- Counts are the JSON fractions × n (the script prints fractions).
- **First READ of a connection.** At A = 10 it is late in 11 / 10 / 8 / 4 of 16 connections on the SEL-751 and
  4 / 4 / 3 / 3 on the SEL-787 (D = 5 / 10 / 15 / 20). It is the main residual leak, see 3.6.
- Campaign off arms (n = 65, each including its connection's first READ): at A = 10, any late is 4/65 (SEL-751)
  and 2/65 (SEL-787) at D = 5, with no late ACK. On size_only it is 1/65 and 0/65.

**Choice of A = 10 ms.**
- It is the smallest value on the grid at which at most 1 of 2,048 relay ACKs per relay is late: native request →
  ACK p99.9 is 9.012 / 9.305 ms and the maximum 11.389 / 9.949 ms.
- A = 12 removes that one SEL-751 late ACK and saves a few late responses, but adds 2 ms to every exchange.
- A is a runtime parameter, so this is a bring-up choice, not a compile choice.

**Bound for one exchange.** All on-time exchanges show the same (A, D) value. If T's release noise does not depend
on the relay, the total-variation distance between the relays' single-exchange observations is at most the larger
late fraction. Balanced accuracy is then at most (1 + max late) / 2: 0.509 at D = 5 and 0.501 at D = 20 for A = 10.
- The noise assumption is UNVERIFIED. HW_RESULTS_b13 describes the CLRT spread as alike for the two relays: one
  trial per arm, a reading, not a test.
- For a window of K exchanges the bound loosens to 1 − (1 − max late)^K. The evaluation matrix has to measure the
  windowed accuracy; this note does not.

**Latency.** On time, request → response becomes A + D: 15-30 ms for D = 5-20.
- Today it is rt + D, with native rt median 5.628 / 4.597 ms. That is +4.4 / +5.4 ms at the median and less than
  today above the native rt p95 (11.465 / 10.116 ms).
- Holding an ACK for 10 ms is well inside what the current rule already does: timed-arm request → ACK reached
  102.089 ms (SEL-787 timing_only, D = 20), and HW_RESULTS_b13 reports 0 retransmitted segments for the campaign.

**P4 change (T, pipe-1 ingress; a sketch, not compiled):**

```p4
// params: set_params(bit<32> gap, bit<32> budget, bit<32> enabled, bit<32> ack_delay)  -- md.ack_delay
// held_offsets: md.now_m_gap = md.now - md.gap;  md.now_m_ack = md.now - md.ack_delay;
Register<bit<32>, bit<1>>(1, 0) req_t0_reg;
RegisterAction<bit<32>, bit<1>, bit<32>>(req_t0_reg) t0_write = {
    void apply(inout bit<32> value, out bit<32> out_value) { value = md.now; out_value = 0; } };
// (now - A) - t0 = now - (t0 + A): sign bit clear once the ACK deadline has passed (as commit_at_gap, line 4215)
RegisterAction<bit<32>, bit<1>, bit<32>>(req_t0_reg) t0_age = {
    void apply(inout bit<32> value, out bit<32> out_value) { out_value = md.now_m_ack - value; } };
action mark_request_t0() { t0_write.execute(0); }
action read_ack_age() { md.ack_age_delta = t0_age.execute(0); }
table request_t0_access {   // write rows mirror gen_access's bad_gen/live_admit_gen rows (lines 4169-4178)
    key = { ig_intr_md.ingress_port : ternary; md.event_kind : ternary; md.enabled : ternary;
            md.packet_epoch : ternary; md.epoch_delta : ternary; hdr.ladder.role : ternary; }
    actions = { mark_request_t0; read_ack_age; NoAction; }
    const entries = {
        (t_T_IN, _, _, 0, _, _) : NoAction();
        (t_T_IN, _, _, 32w0x7fffffff, _, _) : NoAction();
        (t_T_IN, _, _, 32w0x80000000 &&& 32w0x80000000, _, _) : NoAction();
        (t_T_IN, t_KIND_REQUEST, 0, _, _, _) : NoAction();
        (t_T_IN, t_KIND_REQUEST, _, _, 0, _) : mark_request_t0();
        (t_T_IN, t_KIND_OPERATE, 0, _, _, _) : NoAction();
        (t_T_IN, t_KIND_OPERATE, _, _, 0, _) : mark_request_t0();
        (t_HELD_RETURN, _, _, _, _, t_ROLE_ACK_HELD) : read_ack_age();
        (t_HELD_RETURN, _, _, _, _, t_ROLE_ACK_BLK) : read_ack_age();
    }
    default_action = NoAction(); size = 9;
}
// ack_completion_access (line 4199-4201): key md.seen0_diff -> md.ack_age_delta;
//   row (0,t_HELD_RETURN,t_ROLE_ACK_HELD,0, 32w0 &&& 32w0x80000000) : commit_ack_completion();
// held_verdict (line 4563, row 4582): key md.seen0_diff -> md.ack_age_delta;
//   row (0, t_ROLE_ACK_BLK, 0, _, _, _, _, _, 32w0 &&& 32w0x80000000) : stop_blocking();
// apply (line 4608-4613): request_t0_access.apply() after lifetime_access, before ack_completion_access.
```

| Resource | Today (b13) | Rule R adds | Basis |
|---|---|---|---|
| Pipe / control | T, pipe-1 ingress | nothing outside T | all changes are in `t_Ingress` |
| Registers / SALUs | ack_done, ack_commit_at, ack_commit_gen, resp_done, child_seen0, gen_alloc, cur_epoch, … | +1 register (1 × 32 b), +1 stateful ALU (2 actions) | sketch above |
| Tables | params, clock, lifetime_access, gen_access, child_seen0_access, ack_completion_access, commit_*_access, response_completion_access, 3 verdicts | +1 ternary table (9 rows, about 121 key bits) | sketch above |
| Keys | `seen0_diff` (32 b) in ack_completion_access and held_verdict | swapped for `ack_age_delta` (32 b): same width | lines 4199, 4563 |
| PHV | pipe 1 47.8% (docs/B13_PLAN.md:70) | +3 × 32-bit metadata (ack_delay, now_m_ack, ack_age_delta); ack_delay can be avoided by folding now − A into an action after `clock` | inference |
| Stages | pipe-1 ingress 7 of 12 (current_build.json) | dependency depth unchanged: request_t0_access needs the same inputs as gen_access (params, lifetime_access) and replaces child_seen0_access as the ACK gate's input | UNVERIFIED until compiled |
| N, E, x, pipe 0 | p0 10/9 stages; N uses all 12 ingress stages and 64/64 32-bit containers (docs/B13_PLAN.md:25) | none | — |

- `child_seen0_access` stays: `tin_verdict` still uses `seen0_diff` for duplicate requests (rows 4524 and 4527), and
  `apply` copies it into `dup_diff` (line 4628).
- The ACK blockers now stop at t0 + A instead of at response admission. The response blockers run until
  a_commit + D ≤ A + D, which is 30 ms at D = 20. Today they ran into the 100 ms range on late responses.
  The 240,000-lap budget (t_config.py:9) is left unchanged. The lap duration is not measured here (UNVERIFIED).

**Control plane (later, not done).**
- `scripts/hardware/t_config.py`: the contract name (line 7) and the parameter keys (8-9) gain `ack_delay`, converted
  like `gap` (line 31) and bounds-checked like it (83-91). `timing_contract_of_source` (44-52) checks the new name and
  ABI, and the P4 contract comment (line 3848) changes with them.
- Campaign configs carry `timing_params_ns.ack_delay`. `set_enabled.py` copies every other parameter from the manifest,
  so it needs no logic change.
- 52 files under `scripts/`, `tests/` and `lin/` name `response_ready_ack_d_no_j_v3` or `RESPONSE_READY_NO_J`
  (`grep -rln … | wc -l`). Most are historical lin variants and model drivers. Each one that drives b13 must be moved
  or refused by name.

**Verification before any hardware (each with its falsifier).**
1. Compile: 0 errors, pipe-1 ingress at most 12 stages, PHV reported.
2. Model drivers, one per case:
   - (a) relay ACK at 2 ms and response at 5 ms: ACK released at t0 + A, response at commit + D. Falsified if the ACK
     waits for the response.
   - (b) relay ACK after A: ACK released on its first held pass, response at commit + D.
   - (c) response after A + D: response released on its first held pass.
   - (d) the off arm is unchanged.
3. The in-place 17-driver model gate.
4. On hardware, Philip's go only. Observable: on the timed arms request → ACK sits at A for both relays and CLRT at D.
   Falsified if request → ACK keeps a per-relay median, or if the late fraction exceeds the table above by more than
   sampling error.

### 3.3 Rule F: today's response-ready ACK, held to at least request + A

The ACK leaves at max(t0 + A, response admitted), and the response D later. The response is never late against D,
which keeps the current contract's guarantee.
- Late case: the response is not admitted by A, and the ACK leaves at readiness as it does today, leaking rt.
- Late counts of 2,048 (SEL-751 / SEL-787): 201 / 106 at A = 10, 35 / 24 at A = 15, 11 / 7 at A = 20 and 4 / 4 at
  A = 30.
- Rule F reaches rule R's late counts at A = 10 only at A = 15 (D = 5: 35 / 24 against 36 / 24), A = 20 (D = 10:
  11 / 7 against 12 / 7) and A = 30 (D = 20: 4 / 4 against 5 / 4). On time, request → response is then 20 / 30 /
  50 ms, against rule R's 15 / 20 / 30 ms.
- P4 cost: rule R's, plus `seen0_diff` kept beside `ack_age_delta` in both tables (two more 32-bit keys).

### 3.4 Rule N: forward the relay's ACK unheld, response at relay ACK + D

This is the ACK-anchored "t_ACK + D" form of section 2.
- Observer: request → ACK is the native ACK delay. Its between-relay TV of 0.079 sits near the same-relay floor
  (0.041-0.069), and Formby's naive Bayes reaches BA 0.594 [0.406, 0.781] at K = 64. CLRT = D on time, and
  request → response = native ACK delay + D.
- Late case: the response arrives after ACK + D, so the observer sees the native CLRT. Counts of 2,048 (SEL-751 /
  SEL-787): 417 / 249 at D = 5, 66 / 37 at D = 10, 17 / 14 at D = 15 and 9 / 5 at D = 20.
- The late values are native CLRTs, the feature on which Formby's naive Bayes reaches 0.906 at K = 64 (native README).
- P4 cost, the smallest of the three:
  - `tin_verdict` row 4534 becomes a forward-and-commit action;
  - the three single-register access tables (`ack_completion_access`, `commit_at_access`,
    `commit_generation_access`) gain `t_T_IN` ACK rows and an `event_kind` key;
  - no new register or parameter. ACK blockers stop once the forwarded ACK has committed (row 4581).
- This trades a smaller P4 diff for a large late fraction at D = 5 and 10. Not recommended.

### 3.5 Rejected without data

- **The switch synthesizes the ACK at A.** It would acknowledge bytes the relay may never have received, and the
  master would then never retransmit a lost request.
- **The relay's bare ACK is dropped and the response's cumulative ACK serves.** The exchange turns into the
  piggybacked shape, outside the current Case A profile (CLAUDE.md, "Current endpoint/profile").

### 3.6 What this does not show

- **Release noise.** Rule R's request → ACK will carry T's release noise. The noise is expected to resemble the
  current CLRT spread (SD 0.9-1.1 ms, cause UNVERIFIED in HW_RESULTS_b13), because the same blocker-ladder mechanism
  releases the ACK. That is UNVERIFIED until hardware. A different program, the defense4 anchor fix, measured a
  request-anchored ACK release tail of median 0.102 ms (section 2, item 4). It shows that a precise release is
  possible, not what b13's T will do.
- **First READ of a connection.** It is the dominant late case under rule R: SEL-751 median 25.6 ms against SEL-787
  9.3 ms (n = 16 each). Whether the eval schedule's connection pattern makes this usable is the matrix's question.
- **Thresholds.** They use Vision's request and ACK timestamps and ignore the switch-internal offsets between
  Vision, N and T. These are a few N laps and a loopback, expected in microseconds; not measured (model timestamps
  would settle it).
- **Workloads.** The native sample is class 0 READ (integrity) only. Mixed-READ tails come only from the 65-exchange
  off and size_only arms.
- **No compile, no model run.** Stage, PHV and SALU figures are estimates.

## Reproduce

```bash
$RESEARCH_PYTHON scripts/analysis/ack_delay_design_estimate.py --json <out.json>
```

- Script sha256 88ed1e386bb4a6cb25540f5646191e8224709cc190e9a2d236cc993a48b5483f.
- Native inputs: `rows_SEL-751.csv` 75e63c821c3c18abf4f0a87a0531dff9a0374ac39d05cc5f5d895525d6788cb3 and
  `rows_SEL-787.csv` 535a6df97be74dca54765e4f197f3bc2fb171e3c2db6f485576730f0f3fe01d3.
- The JSON lists all 44 inputs with their sha256: the 2 CSVs, 10 campaign configs and 32 relay_wire.json files.
- The run for this note wrote its JSON to the session scratchpad, not to the repository.
