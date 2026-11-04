# E-only split checkpoint: failed account-domain gate

The owned source is `p4/response_only_split_e.p4`. N, x and T remain canonical in this file. This is an unqualified implementation probe, not an end-to-end candidate and not safe to deploy. Frozen source SHA-256: `ea17304752352a69ff6a546ad8a8bd73b87447aef939b3d1284b7bda21dc3981`; canonical SHA-256: `97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`.

## Contract agreed with the N/x/T implementers

- Prepared response: `reserved=0x4c53`, `kind=0xe3`, `stage=128/129` for native children 0/1, `t0q` (called `aux` in E) = immutable N request tag; epoch retained. The response `wgen` may contain T's internal generation.
- Prepared payload lengths are 316/93; E treats DNP3 bytes as opaque. Native intervals used by its mapper are 292/85. TCP headers have the admitted 32-byte timestamp form and IHL=5.
- Initial ACK normalization enters E with the ordinary unmarked `kind=0xe0`. It does not update `acct`. A full cached native span of 292/377 produces an `e1` proof, `reserved=0x4c53`, `stage=130/131`, `aux=actual cached img_start`. The genuine wire ACK remains in `wgen`.
- N validates that proof's native start and epoch against its current request descriptor. It carries the validated proof through its existing work returns using dedicated event codes, then emits qualified account update `kind=0xe4`, `stage=132`, `reserved=0x4c53`, `aux=current request tag`, `wgen=genuine wire ACK`. N retires only on proof131 plus normalized native ACK S+377 and valid current ownership; both-seen is insufficient.
- Unmarked ACKs retain canonical full-width 32-bit account handling. No global 24-bit U limit is introduced.

## Implemented hypothesis

The same account bank receives extra register actions. First-child commit requires `hi==0`, adds316 at final E release and stores `FIRST+316`. Tail commit recognizes a first-committed encoding and adds93 once. ACK updates preserve the first phase at U=0 so a sender may acknowledge child0 before supplying child1; a qualified aggregate ACK clears the both-committed phase. Out-of-range split ACK deltas do not mutate the account.

The native cache retains S as its start and grows its end292→377; the wire end grows316→409. Replay rows cover first-child replay before/after the tail and tail replay after aggregate commitment. Reverse mapping matches full spans, not only their low eight bits. It exposes W+316→S+292 rather than withholding the first ACK until W+409. Within each native child it uses a conservative whole-child inverse, with the existing scaled-window rounding. Constrained/zero-window behavior still needs genuine endpoint qualification; source monotonicity alone does not prove TCP progress.

First-child nongrant drops the prepared response and leaves the account/cache unchanged. Canonical `front_step` has already advanced the native frontier292, so a retransmitted first packet is no longer a frontier attempt and is dropped unless it matches an actual cached replay. It cannot silently retry the expansion. This requires lifetime quarantine and genuine reconnect after failure; the E-only probe does not implement N's deadline/quarantine lane.

## Concrete failed invariant

Packing the phase into `acct.hi` is not unambiguous across the complete canonical state domain:

1. Start with an allowed full-width legacy `hi=0x51a00064`.
2. A new prepared first child attempts admission. `hi!=0`, so it does not commit; it is dropped.
3. A prepared tail nevertheless reaches E after T releases the first child. T release does not prove that E committed it.
4. The tail action mistakes the unchanged legacy value for `FIRST+100` and grants93, corrupting the stream account.

The N response marker cannot resolve this collision: it establishes request ownership, not E's earlier grant. ACK proof fixes the ACK-domain ambiguity but does not fix tail admission before a genuine ACK returns. Do not assert that all legacy U values fit below a chosen tag. Do not suppress the counterexample or weaken the two-piece acceptance gate.

The minimum missing repair is a noncolliding persistent first-commit discriminator available inside the atomic tail account action. Reading the image cache before granting and writing it afterward recreates the register access/placement dependency identified in `lin/integration_review.md`. A broader state layout or a proved tighter legacy invariant would require an explicit design and fresh compiler/model evidence. The current probe intentionally preserves the failed hypothesis for diagnosis.

## Evidence and limits

Run `python lin/test_split_e.py`. Source checks establish that N/x/T are unchanged, marker contracts are explicit, no new register bank or early409-byte reservation was added, and both replay cuts exist. Python contract cases exercise release accounting, wrap arithmetic, phase retention, legacy full-width updates and the ACK breakpoint. These are software/source checks, not execution of the P4 on the SDE model.

The `test_NO_tail_grant_after_first_nongrant_with_full_width_legacy_account` case must fail on this probe. That failure is a required recorded gate, not an expected-pass test and not a production behavior claim. Compiler placement, SALU lowering, packet checksums, model behavior, receiver acceptance and the full regression suite remain unqualified. Stage ceilings remain10/10 and8/4. No hardware was accessed.

The local command produced 10 tests, 9 passing and 1 failing, exit status1. The failure was exactly the legacy-domain collision above. It is not an all-pass checkpoint.
