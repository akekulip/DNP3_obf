# Delay between the two packets of a multi-packet response (Dr. Lin, meeting transcript)

## Question

When one DNP3 response leaves the outstation as two TCP packets, is there a delay between them, and does the second
packet wait for the master?

## Measurement

Script `lin/analyze_archived_gap.py` (self-test: `--self-test`, 5 tests OK). Re-run on this host on 2026-11-03,
output `evidence/analysis/archived_gap_02.json`; every field equals the earlier `archived_gap.json`.

Input: `evidence/archive/native_integrity_large.pcap` (SHA-256 `3c4940ca…aba2b`, 1,006 TCP records). The input is
the archived opendnp3 software outstation on loopback, not the SEL-751. Its 377-octet integrity response leaves as
a 292-octet packet (one maximal link frame) followed by an 85-octet packet.

| Observation (200 matched pairs) | Value |
|---|---|
| Gap between the two packets, min / median / p95 / max | 0.031 / 41.15 / 45.00 / 45.70 ms |
| Gaps longer than 30 ms | 198 of 200 |
| Master ACK covering packet 1 seen before packet 2 | 200 of 200 |
| Packet 2 after that ACK, min / median / p95 / max | 8.2 / 30.7 / 32.6 / 226.5 µs |
| Link header and data CRCs valid in both packets | all pairs |

So the delay exists and is large: about 41 ms in 198 of 200 responses. The outstation sends packet 2 about 31 µs after
the master's ACK of packet 1 arrives. That fits a sender that holds the short second write until its first write is
acknowledged (Nagle) while the master delays its ACK (about 40 ms). The capture shows the ordering only. Nagle and
delayed ACK as the cause remain a hypothesis until a controlled run toggles TCP_NODELAY or the master's ACK policy.

## What it means for the switch

- **The SEL-751 READs we pad are one packet.** Its integrity response is 134 octets and its mixed response 91
  octets, each in one TCP segment (relay captures of 2026-10-24, `tests/fixtures/vectors/two_read_templates_relay.json`).
- **The boundary images add no second packet.** b12 pads 91 to 293 octets (link frames 202 + 91) and 134 to 294
  octets (160 + 134). x writes both link frames into the one TCP segment it received
  (`evidence/boundary_01/decode_check.json`). The master gets the whole response at once, so padding cannot create
  the 41 ms gap.
- **A native two-packet response would leak through its gap.** If an admitted response arrived as two packets, the
  41 ms gap would mark it as a large response even with both packets padded. The completion time the master sees
  would be packet 2's departure. A design for that case would pad each packet and apply the timing release to the
  last one, with D larger than the gap. The two-piece READ is out of scope for this run (Philip, 2026-11-03), and
  this design is not implemented.
