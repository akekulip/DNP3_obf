# DNP3 work plan

## Current evidence and open gates · 30 November 2026

The [current one-Tofino hardware result](results/matched_metadata_hardware_20261130/README.md) used source `7ac58866…` with incoming TCP-checksum validation, a 300 ms ACK/reply fallback, and protected atomic IPv4 ID zero. Both relays completed 10 native and 10 protected integrity READs with 10 SELECT/OPERATE pairs per mode; all full master/ingress PCAPs and exact SDK/compiler/restoration evidence are committed. This closes those bounded implementation checks for the tested workload. The current source is [metadata_candidate.p4](p4/matched_integrity/metadata_candidate.p4); `results/current.json` is the index.

The objective is device-model indistinguishability under a stated observation model, **not** a single target size. A size/timing-only evaluation needs independent TCP connections and sessions with identical request workloads, held-out testing, and confidence intervals. The current protected captures still differ in request→ACK (7.711 versus 2.782 ms median), command timing, TCP timestamp residues, relay addresses, and plaintext genuine values. The current ADD/SPLIT recipes still insert synthetic points, and independent OpenDNP3 replay exposes them to the application callback. Thus no production-master plug-and-play or full-device-privacy claim follows. [No-synthetic-point qualifier re-encoding](results/representation_master_20261130/README.md) passed 16 offline OpenDNP3 replays, but requires a new compiled P4 reserializer and a configured-master test. PRT still requires a measured feedback transition.

Next engineering gates, in order: (1) choose observer-visible features and collect independent connections for a device-model classification test; (2) compile and SDK-test a minimal live qualifier rewrite without new points, recording resource use before expanding ADD/SPLIT outcomes; (3) test a configured master for database, alarm, and historian side effects; (4) only then evaluate full receiver-safe size and timing behavior on the same one-Tofino bench. Do not characterize the present image as universal; its rewrite admission recognizes two captured integrity layouts. The 300 ms fallback also needs a master-response-timeout check outside the software SDK.

## Previous safety-image plan · 29 November

The preceding [single-Tofino hardware run](results/matched_safety_hardware_20261129/README.md) used the checksum-validated, hold-bounded `safety_candidate.p4`. Each relay completed ten native and ten protected integrity READs and ten SELECT/OPERATE pairs per mode. The paired full captures, SDK fault reports, exact source hash, and scope limits are in that result. The older `matched_add_split_20261129` result below is historical.

Philip's unchanged-endpoint requirement makes added-point compatibility a first-class check. The lab master accepted the synthetic points, but a production master may ignore, expose, log, or reject them. The [receiver compatibility and representation-only probe](docs/POINT_PADDING_COMPATIBILITY_20261129.md) records a no-synthetic-point alternative for one integrity READ; it is offline evidence only.

The [OpenDNP3 replay and observer audit](results/matched_master_replay_20261129/README.md) now show that the protected bytes are accepted by an independent master, while all added points reach its application callback. The same hardware captures show device-distinguishing plaintext values. The next privacy criterion must identify the observer's features and measure device classification on held-out sessions; a single equal frame length is not the goal. The hardware runner now rejects missing ADD/SPLIT coverage and a protected READ gap outside 5.0 ± 0.1 ms.

| Phase | Content | Status |
|---|---|---|
| B | Merge origin's `64833ca` into `main` without rewriting history | done; later safety-qualified result pushed to `main` |
| A | Correct the write-up: scope (sequence 0–4), request → ACK and command timing, TCP sizes, chance level of equal counts | done |
| C | Commit generators, base source, captures and receipts; independent PCAP audit with fail-closed tests | done |
| D | Data-plane fixes, model first | At this 29 Nov checkpoint, generation wrap, tail CRC check, every-sequence admission, matched object layouts, incoming TCP checksum validation, and bounded ACK/reply holds passed the SDK model. The exact safety image ran the normal workload on hardware. Fault injection was SDK-only. The 30 Nov image subsequently normalized protected IPv4 IDs; TCP timestamps and dead-code review remain open. |
| E | Hardware evaluation able to carry an indistinguishability claim | current fixed-profile hardware run complete; broader READ layouts, unchanged-master compatibility, PRT feedback, and an observer-defined device-identification evaluation remain open |

## Set aside 2026-11-04: c76, c72 with the READ padding points ONLINE

This 2 Nov plan was never committed. Commit cb41f8bfb moved the c76 work to the git-ignored `Archive/c76_wip/`;
the step statuses below are as of 2 Nov.

Philip opened c76 on 2026-11-02: every READ padding point octet becomes 0x01 (g1v2 flags ONLINE, state 0) instead of
0x00, so the padding no longer shows as Offline to a passive observer; the historical plan assumed the master would ignore points >= 1024. That assumption has not been established for an unchanged production master.
c72 stays the build until c76 is qualified. Other ways to spot the padding (unrequested indices >= 1024, 16-bit index
width, constant first object, separate prefix frame) are unchanged and were discussed with Philip before he chose this.

| Step | Content | Status |
|---|---|---|
| 1 | Derive c76 from c72 (pipe-1 egress only) and the online constants; tests first | done, `results/builds/c76/derive_c76.py` |
| 2 | Package, compile once (SDK 9.13.2), pin; resources against c72 | done; stages unchanged, p1 egress +4 PHV containers |
| 3 | 17-driver model gate on c76; compare with c72 | running |
| 4 | Re-run c72's gate in the new tree (the shared expectation code and vectors changed) | pending |
| 5 | Independent review | running |
| 6 | Hardware: `dnp3_codec.py` padding check (bound checker closure) and any SEL-751 run | needs Philip's go |

## Previous state: c75 stopped and c72 restored as the build (2026-10-30)

Philip stopped the c75 confirmation after three of its eight SEL-751 blocks and restored c72 as the build, keeping
history and results (`results/analysis/c75_confirmation/CLOSING_NOTE.md`). c75 is not hardware-qualified. The
SELECT/OPERATE wrap replay is blocked (closing note).

## Previous task (stopped 2026-10-30): c75, request retries only

Set by Philip's review of `c08c66fac`; plan `~/.claude/plans/we-were-on-tract-expressive-planet.md`. c75 was derived,
compiled once, pinned and model-gated; ACK behaviour was tested on c72, c74 and c75; three SEL-751 blocks ran before
the stop.

## Previous task (completed 2026-10-30): c72-derived connection-start fix (c74)

Set by Philip on 2026-10-29 after his review of `fb5ce81b1` (its plan file has since been rewritten for the c75
phase). c72 stays the reference at tag `c72-validation-final`.
c73 promotion, further cleanup and paper work are parked.

**Done when**, on the exact tested hardware image: the connection-start loss is shown fixed, transaction order is
correct, data and command responses are preserved, and timing and padding work.

## Steps

| Step | Content | Status |
|---|---|---|
| 0 | Record corrections (padding cost scope, select timeout, mirror timing, classifier scope, c73, push state) | done, `1433c5c31` |
| 1 | Strict workload (mixed READ → SELECT → OPERATE → integrity READ) with an order-checking gate; c72 baselines | done, `87b1184cb`, `3f4a0a248` |
| 2 | Reproduce the loss paths on the c72 model by genuine processing | done, `5979e3654` |
| 3 | Smallest fix (c74: const-entry rows only) with regressions | done; independent P4 review: no critical finding |
| 4 | Integrate c74 as canonical; `c74_diag_mirror`; focused SEL-751 confirmation | done, `bffcf6339`, `e540da881`; results in `results/analysis/c74_confirmation/SUMMARY.md` |
| 4b | Before/after padding pcaps | curated extraction stopped by a safety check; retained captures pointed to instead |
| 5 | Offline SELECT/OPERATE wrap replay | stopped by a safety check; handed to Philip |
| 6 | Shareable package: READMEs for the P4 and the master/run scripts, lab-specific settings listed | done, `367b5a842`, `96cdfa4f6` |

**c72 baselines** (`results/analysis/strict_cycle/SUMMARY_c72_baseline.md`): strict workload 8/8 trials pass with
the strict order; combined-arm connection starts lose a start frame inside the switch in 5 of 32 connections, as in
the off arm.

**SEL-751 confirmation of c74** (all eight blocks run; summary in `results/analysis/c74_confirmation/SUMMARY.md`):
- start frames lost: 0 of 64 mirror-observed starts (c72: 10 of 64);
- first-request retransmissions: 0 of 96 fresh connections (c72: 5 of 96);
- strict workload and E4b: all checks pass, as on c72;
- E3: 13/18 against c72's 16/18, which stays open;
- one off-arm duplicate ACK after a forwarded late handshake ACK (registered falsifier);
- one block's final restore failed, then repaired and reconciled.

Results are reported as "k of N", or "zero observed in N trials", never as an unconditional loss-free claim.

## Standing rule: nothing from memory (Philip, 2026-11-04)

"Do not manufacture or report anything from memory. Remember everything will be peer reviewed and reproduced."
- Every number, setting name, file:line, behaviour or method in a deliverable traces to a command run in the session
  (its output saved in the repo), a file read (cited path:line), or an external source actually opened.
- Memory notes, training knowledge and subagent summaries are leads, re-checked before use; never evidence.
- Anything unchecked is omitted or marked UNVERIFIED, with the check that would settle it.
- Every artifact records its command, its inputs (sha256) and its outputs. Figures and tables come from committed
  scripts on committed data, never typed in.

## Boundaries

- Four arms use one binary with runtime T and padding settings; timing parameters stay gap/budget/enabled. Keep the
  response-ready ACK and D; no J and no CLRT precision criterion. CLRT is reported by class.
- Guarded points stay {1, 3}. Stop writes on unsafe ownership or restoration; no rerun-until-pass.
- Every hardware run states its observable, mechanism, falsifier and trial count before it runs.
- The diagnostic mirror is used for packet presence and content only; its timing equivalence was not established.
- Receiver captures do not prove switch emission boundaries, departure timing or protection against physical-event
  fingerprinting.
- Work on `main`, commit locally as akekulip, explicit staging paths, push only on Philip's word, no history rewrite.
