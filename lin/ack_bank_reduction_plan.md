# ACK association bank reduction plan

## Goal and boundaries

Remove an existing T stateful bank only if the retained c72 ACK-to-response
contract remains equivalent. The candidate is a new T-only file derived from
canonical c72 (`97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`).
Do not edit N/E/x, canonical c72, the runtime package, concurrent work or the
frozen split-T checkpoint. No hardware, deployment or live controls.

The split-T checkpoint `502fc3...` compiled, but failed its stage gate at
p1 ingress 10 stages versus the allowed 8. Removing the redundant ACK
association bank is one possible way to shorten a real stateful dependency.
It is not a claim that this reduction alone makes split-T fit; a separate
request-tag/generation consolidation still needs its own audit.

## Decision to prove before editing

`ack_done_reg` and `ack_commit_gen_reg` both store the current T generation
for the first eligible held ACK. Their initial values differ: 0 and
0xffffffff. The proposed replacement uses the already-read `ack_diff == 0`
as the association witness, with an explicit `cur_gen != 0` guard.

The important interleaving is a response that reads newly written ACK
completion while the ACK packet has not yet reached the timestamp stage.
The proof requires one physical ACK-completion bank, one physical timestamp
bank, and fixed packet order through those shared stages. For the same two
packets, the ACK cannot precede the response at the first bank and follow it
at the second. This ordering must remain visible in the compiled placement;
source ordering alone is insufficient evidence of physical bank identity.

Do not proceed if a legal same-pipeline schedule exposes a stale timestamp,
generation reuse, or a changed zero-generation result. Record any such
counterexample instead of forcing removal.

## Work and verification sequence

1. Write regression tests before creating the candidate. Check initial
   generation zero, no ACK, ACK first, response first, duplicate/ineligible
   ACKs, generation changes, bounded generation exhaustion, timestamp wrap,
   and finite overlapping packet schedules. Compare the old two-bank
   predicate with the proposed one-bank predicate. These are abstract
   ordering tests, not model or hardware evidence.
2. If sound under the stated ordering, create `response_only_ack_compact.p4`
   from c72. Delete `ack_commit_gen_reg`, its two register actions, wrapper
   actions, table and apply call. Remove its metadata result. Keep the
   existing ACK-completion and timestamp actions unchanged. Add the zero
   generation guard to the response-completion table and use `ack_diff`.
3. Check the diff is confined to T, existing register declarations and wire
   formats remain unchanged, and exactly the intended bank/table are gone.
   Record source/driver hashes and compile with SDE 9.13.2. Inspect actual
   stages, PHV and stateful placement; reject overflow or stage increases.
4. Run a focused compiled-model diagnostic with genuine private T events:
   zero generation, no ACK, ACK-first/response-first, duplicates, late/stale
   retained ACKs, OPEN/RESET/sealed lifetimes, exhaustion, and all four D
   settings. Inspect actual output, actions, timestamps and bank readback.
   No abstract proof substitutes for these results.
5. Run the existing 17-driver gate against both c72 and candidate in matched
   offline workspaces. Some current checks explicitly name the removed
   bank. Adapt those validation-only checks explicitly; do not fake an
   obsolete BFRT bank, alias its initial sentinel or discard assertions.
   Keep failed runs and report unresolved baseline failures separately.

Completion requires fresh compiler/resource and model evidence. Report
source deletion separately from measured physical resource reduction.
