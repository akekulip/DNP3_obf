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
| Insertion of fake packets, discarded before the receiver | Additional declared padding points at reserved indices from 1024 (value 0x00); the original measurements are preserved. **Whether a master ignores reserved-index points is UNVERIFIED.** Reserved indices do not guarantee it, so receiver acceptance must be qualified on each master |

Under Securitas's threat model, the features to equalize are packet sizes, directions and timing, not DNP3 content.
Formby's adversary uses CLRT/PRT (`CLAUDE.md`).

## What the measurements say about the two relays

`results/devices/canonical_target_sweep_20261104.json` and the planner runs on 4 Nov:

| Class | Natives | Can one pattern serve both relays? |
|---|---|---|
| Mixed READ | 91 = 91, identical object layout | Native sizes and object layouts match. That alone does **not** establish that the devices cannot be told apart: values, timing and other features can still differ |
| Integrity READ | 134 against 140 (21 against 23 analog points) | The planner's canonical serializer gives an identical frame split at 232 common sizes; the object headers never match, because each relay's real analog range stays visible. That serializer fills frames to the maximum, so its failure to reach exactly 293/294 is a property of that rule, **not** a protocol-wide impossibility |

**Mimicry,** SEL-751 → SEL-787's 140-octet pattern:
- With padding at reserved indices, it is unreachable: prefix "framing gap: no link frame is exactly 6 octets
  long"; canonical "no exact construction".
- By arithmetic, two extra g30v4 points (indices 21–22) give exactly 140. The user data goes from 110 to 114
  octets, and 10 + 114 + 2×8 = 140.
- But the planner refuses synthetic points next to real ones: "native points conflict with the declared
  reserved-index contract".
- So an exact mimic means changing the planner's contract, and making synthetic points look real.

## Direction (Philip, 4 Nov, after reading these notes)

Proceed with protocol-aware padding and repacking before timing. Original measurements are preserved, and synthetic
points stay in the approved reserved ranges.
- **Explanation, from Dr. Lin's board:** packets → protocol units → strategy-guided reconstruction → new packets →
  timing control. This relates to Securitas §5.1's strategy and transformation abstraction.
- **Policies:** deterministic, random and device-pattern mimicry are all possible. Implement the agreed
  deterministic common pattern first.
- **No fictitious analog points:** points 21–22 are not added to reproduce another relay's real point map.

Order:
1. Correct these notes. Done: the receiver behaviour at reserved indices is UNVERIFIED; matching mixed-READ layouts
   do not establish indistinguishability; the canonical result is a property of the serializer.
2. Complete the device-profile plumbing: registry, master and checkers, configuration binding, explicit capability
   checks, and per-device analysis inputs.
3. Dr. Lin's construction procedure:
   - inventory existing objects;
   - calculate the required encoded growth, including framing and CRCs;
   - search existing object types first, and add another approved type only when necessary;
   - serialize and validate independently;
   - keep the common targets and the original measurements.
4. Validate common framing before P4. Reproduce the 147 + 147 = 294 integrity construction for both relays
   independently, and qualify receiver acceptance. (Its software evidence was not found in this repository on 4 Nov;
   location asked of Philip.)
5. Implement and qualify b13.
   - Padding, framing, lengths and CRCs are finished before T.
   - ACK + D keeps its meaning, and all four configurations stay.
   - Compile, verify the initialization and readback plans, and run model and receiver regressions for both device
     profiles.
6. Keep multi-packet completion an explicit, separate gate.
   - Two link frames in one TCP payload do not qualify a response that spans several TCP pieces.
   - Preserve ordering and stream mapping.
   - Measure first-response timing, completion timing and the gaps between pieces, without restarting D.
