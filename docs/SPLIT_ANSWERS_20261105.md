# Dr. Lin's split questions: answers from the relays (5 Nov 2026)

Questions, tests and falsifiers were written before the runs (docs/B13_PLAN.md, "Split questions for Monday").
Evidence rule (Philip): real relays and hardware captures only. Every number below comes from
`scripts/analysis/split_answers.py` on the captures named here; the tests in `tests/analysis/test_split_answers.py`
pin them.

## Evidence

| run | what | captures | analysis |
|---|---|---|---|
| S1 | our padded responses, the whole b13 evaluation (both relays, four arms) | each trial's `in.pcap`/`out.pcap` under `results/hardware/blocks/b13_two_relay_eval_20261105_01_*` and `..._cont_20261105_01_*` | `results/analysis/split_answers/S1_eval_20261105_01.json`, `S1_eval_cont_20261105_01.json` |
| S2 | each relay's own large READ response, native (no defence), 20 per relay, plus 20 normal integrity READs and the probe's one class 0 READ | `results/hardware/split/s2_20261105_01/{sel751,sel787}/{in,out}.pcap` (SHA-256 in `record.json`: SEL-751 in `e21ce89d...`, out `7d006f76...`; SEL-787 in `de1df8a7...`, out `1819c24a...`) | `results/analysis/split_answers/S2_{sel751,sel787}_20261105_01.json` |

S2's request: one READ of g1v2, g10v2, g30v4, g30v1 and g30v2, all points (`scripts/devices/split_probe.py`). From
each relay's object map it needs 287 / 307 application octets, more than one link frame carries (249), so two link
frames were predicted: 292 + 55 and 292 + 77. That is what both relays sent.

## Answers

**1. When our padding takes a response above 292 octets, is it split?** Yes, into two DNP3 link frames, and both stay
in one TCP packet. Mixed READ 293 = 202 + 91 on both relays; integrity READ 294 = 160 + 134 (SEL-751) and
154 + 140 (SEL-787). All 32,760 READ responses of the evaluation were one TCP packet (S1). The two frames are one
application fragment: transport FIR on the first frame, FIN on the second, application FIR and FIN. Example: e001
combined trial (SEL-751) `in.pcap` (SHA-256 `2a123fae...`) packets 3 (293 octets) and 5 (294); e002 combined
(SEL-787, `1cbe5143...`) packets 3 and 5.

**2. Will a relay split its own response when it is above 292 octets?** Yes. Both relays answered the large READ
(SEL-751 347 octets, SEL-787 369) as two link frames, 292 + 55 and 292 + 77, each frame in its own TCP packet, in
20 of 20 responses each. It is one application fragment (function 0x81, FIR and FIN, no CON) carried by two
transport segments (FIR on the first frame, FIN on the second). IIN 80 00 on every large response: no "object unknown",
so both relays support g30v1 and g30v2. The 21 control READs (20 integrity and one class 0, both answered with 134 / 140 octets) stayed one packet.

**3. Is there a delay between the pieces?**
- Our padded response: none. Both frames are in one packet.
- The relays' own split: yes. Gap between the two TCP packets, min / median / max: SEL-751 0.622 / 0.677 / 1.715 ms;
  SEL-787 0.479 / 0.528 / 1.629 ms (20 responses each; kernel receive times on Vision, which the NIC's interrupt
  moderation quantizes at about 50 us).

**4. Which piece determines the timing used for CLRT?** The last one. Our checker measures CLRT from the relay's
first ACK of the request to the **complete** response (`scripts/checks/relay_check.py:585-586`). On the relays'
split responses that is the second packet: CLRT to the first piece, median 3.751 ms (SEL-751) / 2.771 ms (SEL-787);
to the last piece (the CLRT), 4.437 / 3.322 ms.

**5. When a response travels as more than one TCP packet, is each acknowledged, and with what consequence?** Each was
acknowledged separately: the master sent a pure ACK of piece 1 before piece 2 arrived (20 of 20 per relay, 32-41 us
after piece 1) and another pure ACK after piece 2 (20 of 20). Consequences:
- the completion, and so the CLRT, comes one inter-piece gap after the first piece;
- that gap differs between the relays (medians 0.677 against 0.528 ms), so natively it is one more device feature;
- what this capture cannot tell: whether the relay waits for the master's ACK before sending piece 2. The ACK always
  arrived long before piece 2 (piece 2 came 0.44-1.68 ms after it), so both readings fit.
- b13 serves only single-packet responses, so a response the relay itself splits is outside what b13 was built and
  tested for.

**6. Does each piece carry the same TCP sequence number?** No. Each TCP packet has its own sequence number: piece 2's
equals piece 1's plus 292 in every split response (example SEL-751 S2 `in.pcap` packets 7 and 8: 1801433207 and
1801433499). Consecutive responses advance the same way (S1 example: 2044264048, then 2044264341 = + 293).

## Figure

`results/analysis/b13_eval/figures/fig_split_timeline.pdf` (`scripts/analysis/fig_b13_split_clrt.py`): per relay, the
large response with the median inter-piece gap, in ms after the READ: request, the relay's ACK, piece 1 (292), the
master's ACK, piece 2 (55 / 77).

## What it means

- Our padding already does what a two-frame response needs, but inside one packet, so the timing defence releases the
  whole message at once and no inter-piece gap is exposed. The two relays' padded responses look alike in size and
  packet count; the integrity frame split still differs by relay (the stated residual).
- A relay's own response above one frame arrives as two packets with a sub-millisecond, relay-specific gap. A padded
  response of more than one frame in one packet is therefore not what these relays send natively for large
  responses. Under the device-identification threat model this does not name the relay (both relays' padded responses
  share it), but it would matter for a claim of looking native.
- Extending the defence to responses the relay itself splits (larger databases, event responses) needs what Dr. Lin
  described: pad every piece, release the last piece at D (with D larger than the gap), keep the pieces in order and
  the TCP mapping intact. Not implemented; b13 does not admit such responses.
