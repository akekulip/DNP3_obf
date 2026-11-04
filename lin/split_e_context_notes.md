# Separate E context probe

This checkpoint is `p4/response_only_split_e_context.p4`, frozen SHA-256 `014cc01a13a023a5321b044b8afc14e6756b256a7149673c37951ccc1055ea3b`. It preserves the failed tag-packing source separately and changes only E relative to canonical c72. No hardware, source checkout, runtime package or other agent's P4 variant was changed.

## Implemented design

The canonical 64-bit `acct` remains full width. Split-first reads U without mutating it. A separate64-bit `split_ctx={full N request tag, phase}` follows that read and atomically selects first commitment, tail commitment, failure or replay validity. A first nongrant records FAILED; arbitrary legacy U values cannot alias FIRST. A matching tail changes FIRST→BOTH once. Image caches then commit native292/85 and wire316/93 at their actual E releases; there is no early409-byte account reservation.

Partial split ACKs with N-qualified stage132 leave the canonical account frozen and use the aggregate reverse map. A complete ACK with N-qualified stage133 synchronizes canonical account to `{genuine wire ACK,0}` and retires the context. RETIRED retains exact aggregate replay rows until a new request replaces its context. Genuine new SYNACK resets the context with the canonical lifetime initialization. On a first failure the prestepped native frontier makes retry fail closed; no new application request is allowed until genuine reconnect. Safe ACK/teardown and zero-window behavior still need integrated qualification.

The marker contract retains prepared children128/129, magic0x4c53, immutable requesttag in E `aux`/T `t0q`, and genuine wireACK in `wgen` for qualified ACK updates. E normalization supplies proof130/131 with actual cached native start and full292/377 span, as documented in the earlier probe. These source changes do not implement N/x/T producers.

## Remaining synchronization ordering gate

The bank order is `acct read → context grant → image commit` for split-first. The proposed complete path currently uses that same order: canonical account synchronization happens before the context checks the current tag/phase. A stale or repeated private complete packet can therefore mutate the legacy account before being rejected by context. Rejecting it afterward cannot undo the write.

A correct complete path requires current context authorization before canonical account synchronization. That creates the reverse dependency `context → acct`, opposing the first path's `acct → context`, with one access to each bank. This is an actual unresolved stateful ordering gate, not a solved atomicity claim. A producer-side N check alone does not prove how delayed or duplicated private complete work is rejected at E.

The counterexample assumes an old qualified private complete packet can arrive after a later transaction; that reachability has not been established on the P4 model. Native ACK duplicates do not automatically imply private work duplication. If N serialization plus an exactly-once internal-hop invariant excludes the packet, that invariant needs an explicit proof and integrated tests, and the E contract must state that trust boundary. The software test does not manufacture an observation that the packet occurred.

Root and the N agent also identified a no-extra-traversal retirement handshake worth investigating: substitute the existing N kind37 phase2→phase3 return hop with E synchronization and return. Its proposed existing28-byte carrier is `{epoch,work generation,expected owner,event,requesttag,genuine wireACK,normalized epoch}`; incoming E8/code37/magic4c53 and outgoing phase3/code37/reserved0 on the existing port48 loop. Only the returned N phase3 may free the owner; final native ACK then forwards normally. E7 must not be used for this private event because canonical E7 is SYNACK lifecycle processing. This handshake is not implemented in this frozen probe, and it does not by itself remove the account/context authorization cycle.

## Verification scope

`python lin/test_split_e_context.py` checks isolation, full-width account preservation, the separate context, first/tail release accounting, cross-tag rejection, genuine reconnect and the stale-complete invariant. It is a Python contract model plus source assertions, not P4 execution. The stale-complete invariant must remain an actual failing gate until the ordering is repaired or an exact applicable private-delivery invariant is proved and tested. Do not label the checkpoint qualified or all-pass.

The command produced9 tests:8 passed and the stale-completion invariant failed, with Python exit status1. The resulting counterexample rolls the legacy wire frontier1818 back to1409 before the wrong-tag context rejection.

Compilation, SALU lowering, <=10 E stages, parser depth, all legacy wire images, receiver acceptance and genuine TCP progress remain unqualified. The new context bank needs explicit initialization and generated configuration coverage before integration. Pooled hardware measurements remain c72 measurements.
