# Dr. Lin's unit pattern, the Securitas paper, and what they mean for b13 (4 Nov 2026)

Sources:
- the meeting transcript Philip pasted on 4 Nov;
- the whiteboard photo `Image (8).jpg`;
- Securitas: Xie et al., "Defending against Traffic Analysis Attacks with Flexible In-Network Obfuscation", USENIX
  NSDI 2026 (the PDF in the repo root, read with `pdftotext`);
- the measurements listed at the end.

Where a statement is my interpretation and not a quotation or a measurement, it says so.

## What Securitas does (quoted from the paper)

- **Threat model (§2.1):** the attacker sits on an encrypted tunnel and observes side-channel information: "the
  captured sequence of packet sizes, directions, and time intervals". It cannot see content.
- **Mechanism (§3):** "Our main obfuscation operations (§4) are fragmenting real packets and inserting fake packets
  with small-TTLs. The former is recovered by the reassembly on the real server, and the latter is discarded by
  Internet nodes between the proxy server and the real server."
- **Strategy (§5.1):** one integer a_i per packet: "splitting p_i into two pieces of a_i and p_i.size − a_i bytes or
  inserting a packet of a_i bytes after p_i". After training, "each a_i ∈ a* now represents a deterministic
  operation".
- **Data plane (§3):** "we unify the fragmentation and insertion by the same packet cloning manner". It runs on
  Tofino, FPGA, eBPF and BMv2.
- **Result (abstract):** "reduces attack accuracy by up to 95.89%, while consuming 42.69× less bandwidth than prior
  defenses".

## What Dr. Lin asked for (from the transcript and the board)

- **Units, then repacking.** "First transformed the packet into different types of unit", with a "traffic unit" (the
  ACK) and a "control unit". "We are actually reshuffling ... doing obfuscation based on the units. Not based on each
  single bit ... inside." The units are recombined "based on the protocol specification", so "the newly created
  packet has a different size distribution. But it's still part of the protocol specification", and no separate
  de-obfuscation step is needed.
  - Board: (P1, P2 … Pn) → (u1¹ u1² u1³ … u2¹ … un¹ … unᵐ) → [P1′ P2′ … Pn′] → output. The labels read "traffic
    unit – ACK" and "control unit – det/ctrl".
  - The numbers beside them (circled 40/150, 225/175, and Q1/Q2 with 100/100 boxes) are not fully legible in the
    photo and are not interpreted here.
- **Then timing:** "then we're doing some latency or timing obfuscation on this one."
- **Objective patterns:** "using the deterministic pattern or using some ... random [pattern] or just try to use one
  device's pattern to follow the other device's pattern."
- **Size before timing:** "it makes sense to obfuscate the size first even before the timing". b12 already sizes
  before T (`lin/read_padding_next_step.md:9`, `docs/EFFICIENCY_AUDIT.md:172`).
- **Multi-packet responses:**
  - A response larger than one link frame travels as several packets that "correspond to the same messages".
  - Every packet is padded ("easier ... to just ... add a pad into it").
  - "It is the last package ... coming out of the switch, that determines fingerprinting timing."
- **Evaluation:** each strategy on its own first, then combined.

## Mapping to DNP3 (interpretation, to confirm with Dr. Lin)

| Securitas | DNP3 counterpart |
|---|---|
| Packets | TCP segments carrying DNP3 link frames |
| Units | Link frames, transport segments and object blocks of one application fragment, plus the relay's TCP ACK |
| Fragmentation, undone by the receiver's reassembly | Re-framing a response into more or differently sized link frames or TCP segments. The master's DNP3 transport and TCP reassembly undo it |
| Insertion of fake packets, discarded before the receiver | Padding objects at reserved indices from 1024, value 0x00. The master's point map ignores them |

Under Securitas's threat model, the features to equalize are packet sizes, directions and timing, not DNP3 content.
Formby's adversary uses CLRT/PRT (`CLAUDE.md`).

## What the measurements say about the two relays

`results/devices/canonical_target_sweep_20261104.json` and the planner runs on 4 Nov:

| Class | Natives | Can one pattern serve both relays? |
|---|---|---|
| Mixed READ | 91 = 91, identical objects | Already identical; no size change is needed to hide the device |
| Integrity READ | 134 against 140 (21 against 23 analog points) | Re-framing gives an identical frame split at 232 common sizes. The object headers never match, because each relay's real analog range stays visible |

**Mimicry,** SEL-751 → SEL-787's 140-octet pattern:
- With padding at reserved indices, it is unreachable: prefix "framing gap: no link frame is exactly 6 octets
  long"; canonical "no exact construction".
- By arithmetic, two extra g30v4 points (indices 21–22) give exactly 140. The user data goes from 110 to 114
  octets, and 10 + 114 + 2×8 = 140.
- But the planner refuses synthetic points next to real ones: "native points conflict with the declared
  reserved-index contract".
- So an exact mimic means changing the planner's contract, and making synthetic points look real.

## Open question for Philip and Dr. Lin

Should b13 equalize the integrity READ's size pattern with reserved-index padding and re-framing, keeping each relay's
real point count visible in the plaintext content? That matches Securitas's side-channel model. Or should it make the
SEL-751's content mimic the SEL-787's (synthetic points 21–22 inside its real range), which changes what the master
reads?
