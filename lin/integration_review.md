# Full two-piece READ and pre-T SBO: integration review

This is a source review, not a passing compiler or model result. Line references below identify canonical `p4/response_only.p4` unless another file is named. The canonical N/x/E still implement one response child; `p4/response_only_two_piece.p4` is a focused T extension, not an end-to-end implementation. No P4 was edited for this review.

## Decisions that should precede integration

1. Keep an aggregate E mapping descriptor for the fixed split response, with an explicit first-piece breakpoint. Rolling the existing cache from the first piece to the second loses first-piece replay and partial-ACK interpretation.
2. Record the fact that E committed the first expansion. T releasing a first piece and N identifying it do not prove that E granted its expansion. The second expansion must depend on the E commitment.
3. Give the response a persistent request identity. N's per-work generation and T's current generation are not interchangeable identities.
4. Treat SBO's compact private carrier as a separate implementation contract to qualify. A failed full-copy parser is not proof that every carrier is impossible.

## Existing constraints, directly visible in source

| Area | Existing behavior and consequence |
|---|---|
| N ownership | `publish_read_rsp` returns the owner to phase 5 after one response (`:361`). New split-response states must retain ownership across both children. |
| N generation | `counter/allocate` allocates per work packet (`:223-224`, `:520`); `snapshot` carries that work generation (`:371`). The owner uses high 16 bits for phase and low 16 bits for lifetime identity (`:341-363`), not a request counter. |
| N lengths | Response next-sequence logic recognizes 91/134-byte READs and otherwise 49 (`:311-317`). It cannot advance 292 and 85 correctly without new explicit cases. |
| N application identity | `read_response_input` extracts an application-sequence nibble from the response's first block (`:469-478`). The 85-byte continuation has no application header; applying that decoder to it invents an identity from data bytes. |
| x admission | x admits response kind 11, stage 0, and native IP lengths 143/186 (`:2136-2148`). Current READ profiles require a complete transport fragment (`:2185-2190`). Split children need explicit new profiles. |
| E account | `acct_try` grants only when `acct.hi == 0`; otherwise it accounts the native length (`:1014-1019`). Child 1 normally arrives while child 0 remains unacknowledged, so the existing action cannot grant its additional 8 bytes. |
| E fallback | The first `classify_fwd` row selects native translation when frontier matches but grant is zero (`:1109`). Pre-T SBO cannot replace this with a drop or unconditional prepared output and still claim legacy equivalence. |
| E cache | `img_start` and `img_end` are overwritten on each grant (`:1040`, `:1061`); there is one cached interval. `img_wend` tracks its wire endpoint (`:1112-1135`). |
| E reverse mapping | All in-image partial ACKs are withheld to `img_start` (`:1176-1179`). The profile discriminator is only `m.s_end[7:0]` (`:1183`); a 377-byte span must not alias an unrelated 121-byte span. |
| E placement | Forward classification and wire endpoint are explicitly stage 7, reverse classification stage 8, window update stage 9 (`:1102`, `:1124`, `:1180`, `:1215`). New dependencies have no assumed spare stage. |

## Minimal public contract for the fixed READ profile

The following is a proposed contract, not a resource-fit claim. Keep N's existing return count and N → x → T → E path.

### N: persistent ownership and packet classification

At request admission, retain the request identity, connection epoch, native response start S, approved split profile, application sequence, and expected transport sequence. The request identity must survive later N work-packet allocations. Maintain child-seen state through both-child admission, and retain the ownership/replay disposition until a genuine completion/lifecycle event permits retirement. Parsing both children is not proof that either departed E. A request duplicate must recover the same identity.

Classify child 0 by native interval `[S,S+292)` plus the complete first-frame/profile checks; classify child 1 by `[S+292,S+377)`, expected transport sequence/FIR/FIN, and the pending profile. A length of 85 alone is insufficient. Tail-first arrival must retain an associated child without claiming first-piece readiness. The native start must come from saved request/stream state, not from subtracting 292 from an arbitrary tail sequence.

Use explicit transitions for first-only, last-only, and both-seen states. Do not execute the existing `publish_read_rsp` for the first child. Preserve a replay descriptor after both children have arrived; checking only the mutable `server` frontier rejects a retransmitted first child after the tail. Define the retirement trigger explicitly, for example a qualified genuine cumulative ACK covering the mapped aggregate, with the normalized native endpoint checked against S+377. No existing N-to-T handoff conveys final E commitment back to N, so a bare both-seen flag must not be called completion.

The three existing object-pair banks at `:413`, `:421`, and `:428` are used by the mutually exclusive pending SBO lane. They are candidates for READ-specific descriptor reuse, with explicit per-profile actions, rather than automatically adding new state banks. Their current control-path semantics must remain intact. The exact packing and actions still require a source patch and compilation; they are not proven free storage.

Carry a response-specific immutable request tag and child identifier to T. Preserve genuine wire-ACK provenance on request/ACK normalization: E reads `prov.wgen` as the wire ACK (`:856`, `:916`). Do not globally repurpose that field. A kind-specific use of the otherwise zeroed timing/provenance field is possible only after tracing the request's E-normalization return; no new field may silently change its meaning midway.

### x: complete the fixed construction

Keep the manifest `lin/fixtures/split409_manifest_00.json` as the byte oracle:

| Child | Native TCP interval | Prepared wire interval | Expansion |
|---|---|---|---:|
| 0 | `[S,S+292)` | `[W,W+316)` | 24 |
| 1 | `[S+292,S+377)` | `[W+316,W+409)` | 8 |

Child 0 can reuse the existing 24-byte-prefix transform's structure (`:2202-2210`), but not its complete-fragment flags. Emit prefix FIR=1/FIN=0, original first frame FIR=0/FIN=0, and tail FIR=0/FIN=1, with consecutive transport sequence numbers. Preserve the one original application header in the prefix and preserve every original object byte within its original TCP child, as the manifest requires.

For child 1, parse its bounded 85 bytes sufficiently to rebuild the final CRC block and append the existing-type G1V2 object after the final original object. The initial counter value continuing across the two frames is legal input and must remain intact. Opaque unparsed payload cannot have a new object emitted after it merely by adding a header to the deparser. Native first/tail IP lengths are 344/137 for IHL=5 and 32-byte TCP headers; prepared lengths are 368/145.

All DNP3 object, transport, length, framing and CRC work finishes here. The manifest's `valid` status records software structural checks, not P4, receiver or hardware qualification. Its explicit `p4_qualification` and `receiver_acceptance` fields say `not tested` in the reviewed file.

### T: bind children to the admitted request

Keep its existing bounded internal generation for ladders/tokens. Bind the public request tag to that generation once, then compare both arriving children to the binding. Do not relabel a delayed old response with whichever generation happens to be current. The focused private stages 128/129 are useful child tags but do not establish public ownership.

Use child 0 readiness for the genuine ACK. Both children use the same ACK-commit timestamp plus D. Child 1 additionally requires child 0 release; it must not allocate another D. Disabled timing must still preserve the child identity needed for size-only E mapping. Off and timing-only must preserve native byte images. Reject stale same-epoch tags as well as stale epochs.

### E: retain one aggregate descriptor and two replay cuts

Retain `img_start=S` across both commitments. After child 0, set native end S+292 and wire end W+316. After child 1, set native end S+377 and wire end W+409, without replacing start with S+292. Account 316 then 93 wire bytes exactly once; duplicates account zero additional bytes.

After both commitments, exact whole-child replay rows map child 0 to `img_wend-409` and child 1 to `img_wend-93`. Before child 1 commits, first-child replay maps to `img_wend-316`. Profile plus native interval plus immutable transaction provenance must distinguish these cases. Keep the aggregate descriptor until its ACK/replay lifetime expires safely; do not open a new padded image while old replay intervals remain ambiguous.

At minimum, a conservative inverse has two native delivery cuts. Relative to W, ACKs before 316 can remain at S, ACKs from 316 through 408 can map to S+292, and ACKs at/after 409 map to S+377 plus the post-image offset. This withholds partial progress *within* each original child, as the existing mapper does for its single image, while allowing genuine acknowledgment of child 0. Whether a more exact byte inverse is necessary is decided by the required constrained-window/software-TCP tests, not by model injection alone. Translate the advertised window's right edge with the same inverse, including scale/rounding; changing ACK alone is insufficient.

Do not withhold all ACKs until W+409. A sender that waits for an ACK of its first 292 bytes before transmitting the final 85 bytes would then stall. This is a logical TCP-progress test; it does not establish why the archived capture has a gap.

## E's unresolved stateful ordering dependency

An authoritative child-0-committed state is required. In the current program, account grant occurs before image-cache updates (`:1256-1261`), and cache update actions are selected using that grant. Reading the old cache first to decide child-1 eligibility, then writing the same cache after grant, is not a free second register access or a free extra stage. A separate early-read/late-write phase bank has the same access-order problem.

The smallest concrete implementation probe is to keep the split phase in the **same authoritative acct register action** that grants and accounts the expansion. That allows one atomic action to grant child 0 and remember the phase, then grant child 1 once despite outstanding child-0 bytes. It must retain full stream-account semantics and a replay-safe terminal state.

One proposed packing uses some high bits of `acct.hi` for phase and the remaining bits for U=W-A. This is **not an accepted layout**: first prove the modular bound on U for every account update, genuine/invalid ACK, native frontier, reset and window path. A nominal TCP window of at most 65535×128 does not by itself prove that bound; accepted ACK-ahead/wrap cases or accumulated native traffic could invalidate it. Do not truncate to 24 bits, change supported windows, or silently restrict traffic to make this packing work. Then compile the actual SALU operations, including phase preservation during reverse updates. If the proof or placement fails, report the failure and design a wider/reorganized descriptor explicitly.

This account/phase dependency is the earliest unimplemented E integration gate. Adding only forward replay table rows does not solve it.

## SBO's remaining contract

The reviewed focused SBO move prepares a 60-byte response before T; the parent reported its full-copy parser reached 169 bytes against the 160-byte limit. This is reported compiler evidence, not a compile run performed in this review. It rejects that particular parse layout, not every pre-T design.

Preserving native 49-byte output on E nongrant and prepared 60-byte output on E grant requires both alternatives to remain available until E. Connection enablement cannot replace the mutable account grant. A compact private carrier with both alternatives precomputed is a viable contract to investigate: E selects one prebuilt view without post-T DNP3 CRC/framing calculation, and commits only at the existing final release. Its parser depth, implicit payload behavior, TCP checksum contribution, replay selection and all four configuration byte images require fresh qualification. Do not describe this as an ordinary single prepared wire image entering T; describe the bounded alternatives and the final selection accurately.

## Bounded next implementation assignments and evidence gates

1. **N descriptor/profile patch:** persistent request tag, first/tail interval matching, owner transitions, duplicate/reconnect tests; compile before integration. No x/E edits in this slice.
2. **E account/aggregate patch:** resolve the atomic phase/account dependency first; then aggregate cache, both replays, reverse ACK/window breakpoint and partial-release tombstone. Compile each dependency change against p0 E=10; do not assume the bit packing works.
3. **x fixed-profile patch:** first 292→316 and tail 85→93 with exact manifest comparison, independent full-fragment decode and original-byte mapping. Compile against x egress=4 and parser limits.
4. **Integrated gate:** public N ingress through x/T/E, not private T injection alone; both arrival orders, late tail, lost ACK, child retransmissions after partial release, same-epoch stale response, reset/reconnect, native/output sequence wrap and zero/constrained window. Prove no second D and test all D=5/10/15/20 settings in all four configurations.

The stage ceilings remain p0 I/E=10/10 and p1 I/E=8/4. No result in this review proves receiver acceptance, compiler fit, model passage, testbed performance or hardware qualification.
