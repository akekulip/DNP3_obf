# Matched ADD/SPLIT hardware qualification

November 29, 2026. Corrected the same day after an independent review of the code, the captures and the claims.

The source is `p4/matched_integrity/response_only.p4` (SHA-256 `f3a16d8aea86d5dcea456f9936fdd31f2584387a2ee4b7bf590d0688a3b7e278`). It ran on a Tofino-1 between the DNP3 master and one relay at a time: the SEL-751A at 192.168.10.7, then the SEL-787 at 192.168.10.8. Each arm used one TCP connection. The native arm interleaved five integrity READs with five SELECT/OPERATE pairs; its READ requests were a median 2,012.6 ms (SEL-751A) and 2,011.3 ms (SEL-787) apart. The protected arm sent the five READs first, a median 35.1 ms and 34.7 ms apart, at DNP3 application sequences 0–4, and the ten commands after them at sequences 5–14. The switch rewrote READ replies and held each one after the relay's TCP ACK by a runtime gap configured as 5,000,000 ns (written as 19534 timer ticks, `evidence/management/*/install.json`). Command replies kept their native bytes and were not held.

The capture measurements below come from [summary.json](summary.json), which records the SHA-256 of each input. The script `scripts/matched_integrity/audit_pcaps.py` writes that file from the committed captures, ASIC readbacks and compiler logs in [evidence/](evidence). It decodes the raw bytes itself and does not depend on the bench verifier. Figures taken from other records (the install receipts, the SDK reports, the earlier run's readbacks) name their file where they appear. Line numbers refer to `p4/matched_integrity/response_only.p4`.

## Sizes

| Relay | NOMAD off | ADD | SPLIT |
| --- | --- | --- | --- |
| SEL-751A | 134 B, 5 of 5 | 167 B, 3 of 5 | 154 B + 20 B link frames in one 174 B TCP segment, 2 of 5 |
| SEL-787 | 140 B, 5 of 5 | 167 B, 3 of 5 | 154 B + 20 B link frames in one 174 B TCP segment, 2 of 5 |

On the wire an observer sees 167 B or 174 B of TCP payload, as IP lengths 219 B and 226 B. Native replies are 134 B and 140 B, as IP lengths 186 B and 192 B. On the SEL-751A, ADD costs 33 B (24.6%) and SPLIT 40 B (29.9%). On the SEL-787, ADD costs 27 B (19.3%) and SPLIT 34 B (24.3%).

The decision cache read back from the ASIC held values 2, 2, 3, 3, 2 for sequences 0–4 on both relays. Value 2 selects ADD and 3 selects SPLIT. Each value matched the captured frames. The program was reloaded before each relay (`evidence/management/*/run.log`), yet both relays drew the same order. Fair independent draws give the same order of five with probability 1/32. An earlier image (`26a6682f…`) run the same day drew 2, 2, 2, 3, 3 on the SEL-751A and 3, 2, 3, 2, 2 on the SEL-787 (`evidence/earlier_run_26a6682f/`), so that image did not repeat this order. Whether the sealed image's generator restarts from the same state after a reload has not been tested.

Five replies per relay cannot show that the two relays look alike. Two independent five-draw samples with a one-half ADD probability give equal ADD counts with probability 0.246, so equal counts are expected by chance about one time in four. Showing that the two ADD rates differ by less than 0.10 needs 429 independent draws per relay (two one-sided tests, α = 0.05, power 0.8, true rate 0.5).

## Timing

All values are medians, with the range in brackets, in milliseconds, measured at the master. The protected READs ran about 35 ms apart and the native READs about 2 s apart, so the arms are not paced alike.

| Interval | SEL-751A off | SEL-751A on | SEL-787 off | SEL-787 on |
| --- | --- | --- | --- | --- |
| READ request → TCP ACK | 0.450 (0.399–1.405) | 3.382 (2.430–5.531) | 0.482 (0.384–4.445) | 2.823 (1.940–22.553) |
| READ ACK → first reply | 2.934 (1.897–39.301) | 5.001 (4.999–5.042) | 1.542 (1.377–13.540) | 5.001 (4.957–5.003) |
| READ request → complete reply | 3.379 (2.347–40.706) | 8.424 (7.431–10.541) | 1.947 (1.843–14.836) | 7.825 (6.905–27.554) |
| OPERATE ACK → reply | 2.978 (2.864–7.085) | 4.406 (3.531–4.492) | 2.404 (2.322–2.452) | 2.303 (1.400–2.523) |

The 5.001 ms value is set by the switch. The switch holds the relay's ACK until the relay's reply reaches it, then sends the reply one configured gap after the ACK. The relay's own processing time therefore appears in the request → ACK interval. With protection on, that interval differs between the relays, while with protection off it is about 0.45 ms on both. Command replies are not held, but their timing still changed: on the SEL-751A the median OPERATE ACK → reply rose from 2.978 ms to 4.406 ms. In the protected captures the OPERATE ACK → reply ranges of the two relays do not overlap. Formby et al. measure device timing on exactly this interval: from the TCP ACK to the application response.

## Commands

On each relay and in each mode, all ten SELECT and OPERATE requests got a reply on the same connection. Requests were 45 B and replies 49 B, for G12V1 points 1 and 3, and every status byte was 0. The captures contain no retransmitted payload segment, and every DNP3 link frame passed its header and block CRC checks.

## What the build covers

The rewrite tables are const entries in the P4. `matched_admit` (lines 4683–4699) and `matched_slots` (lines 5005–5020) match only:
- source 192.168.10.7 with a 115 B link length and a 186 B IP length, or 192.168.10.8 with 119 B and 192 B;
- in `matched_admit`, the native link-header CRC; in `matched_slots`, the TCP option bytes NOP, NOP, timestamp;
- a reply application control byte of 0xC0–0xC4, which is application sequence 0–4.

A reply that misses these tables is forwarded without the rewrite (parser state `response_recipe`, line 4067). This applies to sequences 5–15, to a reply that carries events and so has another length, and to any other relay. The protected arm was ordered so that all five READs fell inside sequences 0–4. In the native arm, which interleaved the commands, the replies at sequences 0 and 3 match an admission row and those at sequences 6, 9 and 12 match none (`matches_admission_row` in summary.json).

The `remember` register action (lines 4994–4999) keeps the first random draw for each slot. The ADD/SPLIT choice for a given sequence number therefore stays fixed until the program is reloaded. It is not drawn again for each reply.

## Differences that remain between the relays in the protected captures

- **The READ objects themselves:** the reply sizes match, but the object headers do not. The genuine G30V4 range is 0–20 on the SEL-751A and 0–22 on the SEL-787 in every protected reply, including after SPLIT reassembly. The padding also differs: two or three points per group on the SEL-751A and one on the SEL-787 (`read_object_layouts` in summary.json). Any observer that parses DNP3 objects can therefore tell the relays apart.
- **Timing:** the request → ACK interval and the command ACK → reply interval (see Timing).
- **TCP timestamp option:** the relay's TSval is 14 mod 30 on the SEL-751A and 0 mod 30 on the SEL-787. The value also carries across connections.
- **IP ID:** the SEL-751A's SYN-ACK takes IP ID 271 and its first data segment 273, from one counter. The SEL-787's take 39071 and 46442.

The rewrite also adds two marks of its own on both relays. Every protected reply carries padding objects at index 1024 and above, which no native reply has. After a SPLIT, the next reply reuses the continuation frame's DNP3 transport sequence number (SEL-751A 12 and 13, then 13; SEL-787 28 and 29, then 29).

## Known defects found in the code review, not exercised on hardware

- **Admission stops after about 65.5k requests:** `gen_admit` and `gen_bump` stop counting at 0xffff and are never reset (lines 4195–4209). REQUEST and OPERATE are then dropped (lines 4595–4596). That is about 65,500 admitted requests per install.
- **A corrupted final block is re-signed:** the READ path marks the incoming TCP checksum as checked without summing it (line 1071). The last block CRC and the TCP checksum are recomputed, not updated, so a corrupted final block reaches the master with valid ones.
- **Held ACKs and replies have no timeout:** blocker packets count down a lap budget and stop on `stop_blocking_tmo` (lines 4659 and 4664). A held ACK or reply only waits again or is flushed when stale (lines 4667–4674). Reply release also needs a standalone ACK.

One further point was exercised on hardware but not judged. All ten protected replies carried padding points at index 1024 and above: binary points (G1V2, G10V2) with flag 0x01 (ONLINE) and state 0, and analog points (G30V4, which has no flag) with value 0. These points do not exist on the relays, and how a production master or historian handles them has not been tested.

## Build and resources

- **SDE 9.13.2:** ingress/egress stages are 10/12 in pipe 0 and 12/5 in pipe 1. Pipe 0 egress and pipe 1 ingress use all 12 stages.
- **Mean per-stage use** (SRAM / map RAM / TCAM): 15.31% / 5.90% / 23.26% in pipe 0 and 5.94% / 2.78% / 10.07% in pipe 1. These are the compiler's own averages in `evidence/build/compile/*/mau.resources.log`.
- **SDK checks:** before installation, the sealed package passed 240 of 240 SDK model checks per relay profile (`evidence/management/timing_evidence_sel751.json` and `timing_evidence_sel787.json`). They cover this one scripted session: five READs, then five SELECT/OPERATE pairs.

## Reproduce

```sh
python -I scripts/matched_integrity/regenerate.py      # rebuilds f3a16d8a... from calibrated_reference.p4
python -I scripts/matched_integrity/audit_pcaps.py --output results/matched_add_split_20261129/summary.json
python -m pytest tests/analysis/test_matched_integrity.py
```

These use Python 3.10 or later, with scapy for the audit. The audit checks pairing strictly (one TCP connection, continuous byte streams, the standalone ACK acknowledging exactly the request, no master data inside a reply), ADD as exactly one frame and SPLIT as exactly two, and that every protected reply carries exactly the native genuine point indices. Point values cannot be compared across separate captures; this evidence does not show that each genuine value was preserved.

`evidence/runner/` holds the bench scripts exactly as they ran, and `evidence/bench_pcap_audit.json` holds their audit. They import harness modules that this repository does not carry, and they are kept as a record of what ran. Some as-run records (compiler manifests, prepare, stage and restore receipts, run logs) contain the lab hosts' home-directory paths. They are kept unchanged because other records pin their hashes.
