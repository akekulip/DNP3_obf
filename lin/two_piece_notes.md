# Two-piece READ checkpoint

This candidate is an offline **T-only checkpoint**. It is not the completed two-piece READ implementation. The public N ingress and both E/x controls remain byte-for-byte c72. No public input is newly admitted as a split READ, and no hardware has been used.

## Contract implemented in this checkpoint

The private response-event stage has three admitted values:

| Stage | Meaning |
|---|---|
| 0 | Existing complete one-child response |
| 128 | Prepared first child of the fixed two-child response |
| 129 | Prepared final child of that response |

Only held-response ladder role 15 admits stages 128/129. ACKs and blockers keep child 0. Other child IDs still reject. These values are private framing identifiers; TCP child identities are not inferred from public packet length in this checkpoint.

ACK readiness still reads admitted child 0 state, so a prepared final child alone cannot release the ACK. Both children use the existing genuine ACK-commit timestamp and the same configured D threshold. The first child releases without waiting for the second; the final child releases only after the first has committed its T release phase. The final child does not write or restart the ACK timestamp.

The T release exports the epoch, low 16-bit generation and explicit child stage for a future E prepared-response contract. Fresh first-child retransmissions can pass after the first release even while the final child is pending; completed first/final retransmissions also retain their identity. These paths do not restart D or write the completion bank. Existing stage 0 exports are unchanged.

## Resource feedback and consolidation

The first checkpoint compiled under SDE 9.13.2 with source SHA-256 `f516764e50febb7dbe0c23273123f96f513b7c7996c8ded09ba9b04d112acc46`. Its ingress/egress stages were p0 10/10 and p1 9/4. **This fails the no-stage-increase gate.** Its new predecessor bank introduced an additional dependency after the ACK timestamp/generation read.

The second checkpoint removes that bank and combines predecessor and completion phases in the existing 32-bit `resp_done_reg`. It retains the original bank width and initial value 0, and legacy completed values remain the unmodified raw generation. Generation allocation is capped at `0xffff`, so bit 16 can represent an incomplete split response without aliasing a generation:

- `state == generation`: complete;
- `state == generation | 0x10000`: first child released, final child pending;
- any other value: no release phase committed for this generation.

The first-child SALU returns the old state difference and atomically writes the pending value, unless already complete. The final-child SALU commits completion only when the old state equals the current pending value. The final-child verdict releases only for old difference `0x10000`. Duplicate held images cannot commit T completion twice through these decisions. Expansion accounting remains an unimplemented E responsibility.

This removes the separate predecessor-read dependency. The ACK commit read is followed by one completion-bank operation and the verdict. The coordinator compiled the second checkpoint, SHA-256 `4dfb77e5779bc93384e3ef91c6562b36aad2258abc3935063b317c9e2741013d`, with SDE 9.13.2 and reported p0 10/10 and p1 8/4. That checkpoint meets the stage budget. Its pending-first retransmission path was subsequently corrected; the final source needs a fresh compilation and model execution. Resource fit is not inferred from static tests.

The additional `child_seen1_reg` is 32-bit with initial `0xffffffff`, matching the existing child 0 sentinel. Any initialization generator that explicitly inventories all T banks must include it. The old `child_released0_reg` from the failed first checkpoint must not be initialized for the consolidated candidate.

## Verification available

`lin/test_two_piece_contract.py` has 13 passing tests. It inspects source decision tables, checks the legacy stage 0 completion truth table, tests shared threshold, predecessor, duplicate and retransmission branches, and verifies the disjoint phase encoding. These are **static tests**, not compiled model or protocol proof.

`scripts/model/driver_two_piece.py` is a separate private T diagnostic. It injects prepared events directly into T inside the SDK launcher's private namespace. It tests D = 5/10/15/20 ms with first-before-second and second-before-first arrivals, requires observed ACK/first/second release order, checks pending/completed bank state, retains actual T-clock/action records and tests held duplicates plus fresh retransmissions before and after completion. It writes `two_piece_T_diagnostic.json` and fails on missing evidence. It has not been run by this child agent.

The diagnostic deliberately does not use the one-child profile or claim the 17-driver gate has gained two-child coverage. Launch it only against a verified compilation, bind its source/compiler hashes separately, and keep its result distinct from full end-to-end qualification.

## Required work not implemented

1. **N transaction ownership.** N's current `publish_read_rsp` returns its owner to phase 5 after a single response. The first 292-byte piece must keep the READ transaction outstanding until its 85-byte continuation is admitted and released. A second-piece admission based only on link LEN 70/transport FIN would repeat c20's unsafe gap. Ownership needs current epoch/connection, native TCP intervals and expected transport sequence.
2. **Persistent N/T association.** T currently assigns an arriving response to its current generation and ignores the event's work-generation field. A delayed piece or replay from an older request cannot be permitted to alias a newer generation. The shared prepared-response contract must carry and verify the original transaction identity.
3. **x preparation.** Existing x admits whole-response IP lengths 143/186. The fixed large first frame needs prefix 24 plus transport FIR/FIN/sequence updates. The 85-byte second frame needs bounded complete parse/re-emission before the trailing G1V2 object can be appended after the original object bytes. Its counter continuation across complete link frames is valid and must remain accepted.
4. **E mappings/replay.** E still owns one retained image interval. It does not yet implement the first 292→316 and final 85→93 intervals, their +24/+8 cumulative expansion, partial/cumulative ACK translation, or two replay images. No expansion should be committed early in x.
5. **Failure lifecycle.** The 3,000 ms deadline, partial-release tombstone, safe ACK/teardown progress and mandatory genuine reconnect are not added here. Native bypass after partial expansion is prohibited.
6. **End-to-end tests.** Receiver acceptance, arbitrary cuts inside link frames being unsupported, TCP windows/retransmission, reset/reconnect/wrap and preservation of the byte-exact legacy images still require independent candidate evidence. T-only packet injection cannot substitute for real software TCP endpoints.

Completion requires all of those gates. A successful T compilation or private diagnostic must not be described as completed two-piece READ support.
