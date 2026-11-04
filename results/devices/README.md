# Device design inputs for b13 (step-2 plan, T0b)

## Canonical-framing target sweep (`canonical_target_sweep_20261104.json`, 4 Nov 2026)

Philip's decision 1 asks that padded responses be identical across relays in size **and framing**. This sweep asks
whether Dr. Lin's planner (`lin/padding_planner.py`, sha256 recorded in the JSON) can achieve that.
- **Method:** `plan_padding(native, target, placement='canonical')`, which re-frames the whole fragment, for every
  target from 141 to 420 (integrity) and 92 to 420 (mixed). Script: `scripts/devices/canonical_sweep.py` (the JSON
  records its command and every input sha256). The first version came from an inline script; the committed script
  reproduces its records exactly from the current device files.
- **Inputs:** both relays' profiled natives (`devices/schweitzer_*.json`, sha256 in the JSON).
- **Comparison:** each valid output's frame split (link LEN − 5 per frame) and object headers, between the relays.

| Class | Targets valid on both relays | Identical frame split | Identical frame split and object headers |
|---|---|---|---|
| mixed | 275 | 275 | 275 |
| integrity | 232 | 232 | **0** |

- Under the planner's canonical serializer, neither relay reaches exactly 293 (mixed) or 294 (integrity). That
  serializer fills frames to the maximum, so this is a property of that rule, not a protocol-wide impossibility
  (Philip, 4 Nov). The prefix
  construction that b12 uses does reach them, but keeps each relay's own frame: integrity frames 132+110 against
  128+114.
- **Why integrity never matches:** the planner keeps each relay's real analog range (g30v4 0–20 on the SEL-751,
  0–22 on the SEL-787) and pads with a separate object at reserved indices from 1024. The padding range then
  differs to make up the size (at target 292: 1024–1156 against 1024–1152).
- **What equal headers would need:** the SEL-751's response claiming analog points 21–22 inside its normal index
  range. Philip decided against this on 4 Nov: no fictitious points that reproduce another relay's real point map.

## Observer view of today's images (`observer_view_20261104.json` / `.md`, 4 Nov 2026)

`scripts/devices/observer_view.py` puts, per relay, every feature a passive observer can read from the device files
(`devices/schweitzer_*.json`, built from `devices/observations_20261104T174111.json`), with a `differs` flag:
native and padded wire octets, link-frame sizes and object headers per READ class (the padded image is the device
file's own prefix plan, rebuilt and checked against it), plus the TCP/IP header fields from `tcp_profile`. Command
and input sha256 are in the JSON's `provenance`.

| Feature | SEL-751 (.7) | SEL-787 (.8) | Hidden by today's padding? |
|---|---|---|---|
| Mixed READ: size, frames, object headers | 293; 202+91; same objects | same | yes, identical |
| Integrity READ size | 294 | 294 | yes |
| Integrity READ link frames (wire octets) | 160 + 134 | 154 + 140 | **no** |
| Integrity READ padding object (g30v4) | 1024–1085 | 1024–1083 | **no** |
| Integrity READ analog range (g30v4) | 0–20 | 0–22 | **no** (Philip: no fictitious points) |
| SYN-ACK options, window, TTL, data header octets | same | same | not needed |
| IP DF bit, every segment | clear | set | **no** |
| TCP timestamp value | ~2.27 x 10^9 | ~1.98 x 10^7 | **no** |

The last two are outside the DNP3 payload, so no padding or timing policy changes them; hiding them would need the
switch to rewrite DF and the TCP timestamps on every segment (and the master's echoes back). That is a scope
decision for Philip before b13 is designed, not something assumed here.

## Common integrity frame split, 147 + 147 = 294 (step 4, 4 Nov 2026)

Philip's decision: the integrity image equalizes size and frame split; original points stay, no fictitious points.
`lin/padding_planner.py` gains `placement='split'` with a declared frame-size list: the switch's object order
(application header, one padding object at reserved indices, then the native objects byte for byte) serialized
into exactly those link frames. Dr. Lin's search order is unchanged (existing object types first).

| Relay | Native | Application octets | Split | Padding object (existing type) | Relay points / padding points |
|---|---|---|---|---|---|
| SEL-751 | 134 | 109 -> 240 | 147 + 147 | g30v4 qualifier 0x01, 1024-1085 | 69 / 62 |
| SEL-787 | 140 | 113 -> 240 | 147 + 147 | g30v4 qualifier 0x01, 1024-1083 | 71 / 60 |

Three independent receivers accept both images:
- the planner's own checker, `scripts/model/dnp3_std.py` (`lin/test_padding_planner.py` CommonSplitTest);
- the experiment master's codec, `scripts/hardware/active_harness/dnp3_codec.py`, against each device's READ
  contract and the declared padding (`tests/devices/test_split_master_acceptance.py`). Its rule that padding must
  lead the fragment is why the split keeps the switch's order; the same bytes with trailing padding are refused;
- the unchanged OpenDNP3 master (pinned build, private loopback namespace), `lin/split_receiver_gate.py`, evidence
  in `split_receiver_20261104/`: one successful integrity READ per case, link frames exactly 147 + 147, every
  relay point delivered with its value, exactly the declared padding points (value 0). The gate keeps its own
  session's application header, link addresses and transport sequence. `lin/test_split_receiver_gate.py` shows
  each check fails on tampered evidence.

What stays different: the object headers (analog range 0-20 vs 0-22, padding range 1024-1085 vs 1024-1083), as
decided. Not yet qualified: P4 (re-framing moves native bytes across frame boundaries, so x must recompute the data
CRCs), TCP mapping, timing, and hardware.
