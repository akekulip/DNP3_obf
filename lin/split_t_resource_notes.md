# T generation/request-identity resource experiment

Current acceptance status: **failed SDE 9.13.2 compilation**. The frozen
`dfa2d933...` source described below did not reach resource fitting. Its 21
passing source/abstract tests do not make it a compiler-valid candidate.

## Surgical plan, recorded before implementation

Derive a separate candidate from frozen `response_only_split_t_bound.p4`, SHA-256
`502fc3fb45b24ceac73b9cb5e6af4bb8ebe8437d26fcde6113011cbf54bf5f4a`.
That source compiles but uses ten pipe-1 ingress stages, exceeding the eight-stage
gate. The root reports its eleven-case diagnostic now passes; that is no stage
qualification and no N/E/x qualification.

The added dependency is lifetime classification -> generation allocation ->
request-tag bank -> binding check -> child readiness -> ACK/response completion.
Generation and request tag describe the same current transaction. Combine those
two 32-bit cells into one 64-bit cell, accessed once at `gen_access`, and prepare
the tag operand in an independent earlier table. Keep all N/E/x source, parsers,
private formats, child/ACK/response banks, epoch rules and timing rules unchanged.
Do not combine the separately compiled ACK-bank removal in this first experiment.

First write and run regressions for the separate-bank reference, including
disabled timing at generation zero, stale/high-bit-distinct full N tags,
duplicates, invalid epochs, OPEN/RESET and bounded generation exhaustion. Then
implement at most four actions on the paired bank:

1. Read generation and optionally compare the full 32-bit request tag.
2. Bump the generation with its existing saturation rule and clear the tag.
3. Admit an enabled request, selecting its tag and clearing it on exhaustion.
4. Change only the tag for a disabled request/OPERATE; never advance generation.

The successful result of the first action carries the generation in bits 15:0.
A mismatch returns literal `0x10000`; bit 16 is a distinct failure indicator.
A subsequent binding action removes that flag and adds it to `e_bad`. Thus the
rejected packet's decoded generation becomes zero; its error remains nonzero.
Generation zero alone cannot be used as a mismatch sentinel:
an off/size-only tagged request may legitimately store a tag before the first
generation allocation. The N request tag itself remains 32 bits in the bank,
input and wire formats. The generation remains a 32-bit bank field, bounded by
the existing nonwrapping 0..65535 lifecycle.

Validation must compare the old and new sequential state transition functions
and overlapping fixed-order packet schedules, then compile the exact candidate
with SDE 9.13.2. The root owns fresh compiled model runs and resource inspection.
Report a failed SALU allocation or stage gate as a failure. Source tests do not
prove compiler placement, physical stage savings or live TCP correctness.

## Ordering assumption to verify

Equivalence assumes packets accessing T's one generation cell and one tag cell
retain the same order at both stages of the fixed ingress pipeline, and no
control-plane writes occur while traffic is active. The atomic pair removes
the interval between those two accesses rather than adding a new state commit.
The separate-bank reference has no legal same-packet tag-to-generation feedback:
allocation/reset depends on epoch, event kind and timing enable; a tag mismatch
only rejects downstream state and forwarding. Compiler/model evidence remains
required for the target implementation. Corrupted control-plane seeds above
65535 are outside the frozen lifecycle and cannot be silently normalized into
advertised support.

## Evidence status

Ten separate-bank reference regressions passed before creating the P4 candidate.
After the change, all eighteen local tests passed in 4.301 seconds using:

```
python -m unittest lin.test_split_t_resource -v
```

The additional checks compare 21,870 event/state combinations and 13,986 fixed
packet-order schedules at three tag-stage offsets. These are bounded abstract
state/order checks, not executions of compiled SALU instructions. They also
verify the frozen reference hash, unchanged N/E/x and T parsers, exactly four
paired-bank actions, the full-width request tag, one generation access, and
unchanged lifecycle/child/ACK/response/verdict table contents.

The new candidate keeps the bank name `gen_alloc_reg` but changes its BFRT data
schema from one 32-bit scalar to a pair of 32-bit members `generation` and
`request_tag`. The separate `request_tag_reg` disappears. Model initialization
and snapshots must address the two actual member fields explicitly after
inspecting generated BFRT; treating a missing old bank as a fabricated pass is
invalid. A pair update during a quiescent initialization must supply both fields.
Existing scalar `.f1` initialization/readback is not compatible automatically.

The new `request_binding_inputs` table selects the operand without depending on
the generation or epoch result, so the compiler can place it early. The paired
bank then reads/checks or updates both members atomically. A post-bank action
extracts the bounded generation and propagates only the comparison-failure flag
to `e_bad`. For already-invalid epochs the numeric nonzero error encoding can
differ; rejection, bank state and downstream eligibility remain equivalent.

No ACK bank is removed in this experiment. The root reports the separate ACK
candidate compiled at unchanged 8 pipe-1 ingress stages, with measured SRAM
36 -> 33, MapRAM 14 -> 12, MeterALU 7 -> 6 and logical table IDs 36 -> 35.
Those figures belong to that separate exact candidate, not this paired bank.

At the first source freeze, this candidate had not been compiled or executed in
the model. Subsequent failed compiles are recorded below; the current repaired
freeze still requires a fresh compile. No stage saving, physical bank allocation,
N/E/x qualification, capacity or hardware timing claim is made. Frozen T-bound
502 remains a ten-stage diagnostic with passing model checks; its failed
eight-stage acceptance gate remains visible.

## First compile failure and focused repair

The root's first compile of SHA `31587b92...` failed with exit 3 before resource
fitting: both the new masked `bind_request_tag` action and the obsolete wrapper
were present. The eighteen local tests had missed this source-level error.
Added a per-control unique-action-name and removed-symbol regression; it failed
on the duplicate (79 action declarations, 78 unique names in T) before repair.
Removed only the obsolete wrapper. All nineteen tests then passed in 4.121
seconds. The failed compilation remains part of the evidence; no SALU or stage
gate was reached on that source. The corrected source requires a fresh compile.

## Second compile failure and literal-output repair

The root reports that the next exact source,
`43d9355bb334757cdd4eb2b69589ef759d365bb1827b2102769b7b04b885b849`,
failed SDE 9.13.2 compilation `lin_split_t_resource_02` with exit 3. The failing
line 1641 computed `out_value = value.generation | 32w0x10000` in the read-only
64-bit paired-bank action. The compiler rejected the output-only OR because
that operation must also be written to the bank. The earlier abstract tests
did not establish compiler legality. That failed build is retained; it supplies
no passing SALU placement or stage evidence.

Before repair, added a focused source regression requiring a stored-word copy
or literal output with no paired-bank write. It failed on the old OR expression.
The surgical P4 repair changes that expression to `out_value = 32w0x10000` and
clarifies the rejected-output contract in a comment. It introduces no bank,
RegisterAction, traversal, parser change or policy-table change. Returning a
stored word or literal follows existing source shapes, but only the next actual
compiler run can establish legality for this paired action.

Successful packets retain the complete bounded generation, including generation
zero with timing disabled. The stored/input request tag remains a full 32-bit
quantity; tests distinguish tags differing at bits 16 and 31. On mismatch only,
the decoded packet generation is zero instead of the current live generation.
The paired bank remains unchanged and `e_bad` is nonzero. A new source-table
regression checks both READ children, ACK, duplicate request and retained split
pieces, with timing enabled and disabled: child banks do not write, completion
is read-only, ACK-go cannot enable, timestamp/association banks do not write,
response completion does not commit, and the relevant verdict drops the packet.

The transition and overlap comparisons still require identical bank state and
rejection decisions. They compare generation metadata exactly for successful
packets. They deliberately do not equate the numerical generation metadata of
already-rejected packets; the new downstream guard checks establish why that
internal difference is unobservable. This is an explicit representation change,
not a passing claim for identical rejected metadata.

All 21 focused source/abstract tests passed in 4.237 seconds with:

```
python -B -m unittest lin.test_split_t_resource -v
```

The tests retain the 21,870 transition combinations and 13,986 ordered schedules.
They are not executions of the compiler or model. The current P4 freeze is:
`dfa2d933d4f7b3c14f489028391886e65e4a556c5c9fca0ed5c5eb08867a45b0`.
Canonical c72 and the separate-bank T-bound `502fc3fb...` reference retain their
original hashes. Root owns the next exact-source compile, BFRT schema inspection,
model execution and resource comparison. No new compile or eight-stage pass is
claimed for this freeze.

## Third compile failure: one output cannot select memory or predicate

The root reports actual SDE 9.13.2 build `lin_split_t_resource_03`, for the
unchanged `dfa2d933d4f7b3c14f489028391886e65e4a556c5c9fca0ed5c5eb08867a45b0`
source, failed with exit 3. The diagnostics identify two independent problems:

1. The unconditional stored-generation assignment and the conditional literal
   assignment are not mutually exclusive SALU assignments.
2. The output sources `mem_lo` and `predicate` are incompatible for this paired
   action. Changing the first problem to an explicit `if/else` would leave this
   second problem unresolved.

This supersedes the previous pending-compile status. The literal repair failed;
there is no passing stage, SALU allocation or model result for this source. The
separate-bank `502fc3fb...` diagnostic remains at ten ingress stages, over the
eight-stage cap. Neither failure changes that cap.

The official current upstream compiler implementation explains the limitation:
[`setup_output()`](https://github.com/p4lang/p4c/blob/main/backends/tofino/bf-p4c/mau/stateful_alu.cpp)
rejects different sources for one output slot; `outputAluHi()` does not provide
the output-only ALU path for a dual-word register. This current upstream code is
supporting design evidence, not a substitute for the installed 9.13.2 compiler.
The installed `tofino1_base.p4` declares generic `RegisterAction<T,I,U>` output
and predicate methods. That declaration alone does not establish that a struct
can combine generation bits and comparison-predicate bits in one Tofino-1
result. Root owns a separate minimal capability probe before this candidate is
changed again.

An alternative to investigate if the struct probe fails is a fixed bijective
generation representation with a permanently set validity bit. The bank would
store `0x10000 | g` for every valid logical generation `g`, including zero;
the read-only action would conditionally output that same stored word, or zero
when identity mismatches. The request tag would remain 32 bits and a mismatch
would not write either bank member. This requires a new explicit initializer,
adjusted saturation comparisons and checked post-bank decoding. It is only a
design option at this point, not implemented, compiler-legal or stage-qualified
evidence. Any such representation change must be tested and recorded before
the source is frozen again.

## Separate experiments: validity bias compiles; struct output does not

The fixed validity-bit design was subsequently implemented in a separate
`response_only_split_t_biased.p4` experiment; this failed `dfa2d933...` source
and its tests remain unchanged. Root reports actual SDE 9.13.2 build
`lin_split_t_biased_01`, exact biased source SHA
`d7437e24aaa9573b6ac3f16b5d53c698ba8772f7fc8ee467c8b50d998f6a1236`,
compiled with exit 0. Final stage counts were p0 ingress/egress 10/10 and p1
ingress/egress 10/4. The biased design therefore failed the unchanged eight
T-ingress-stage resource gate and achieved no stage reduction.

Root also ran the separate minimal generation/predicate return-struct probe
(source SHA prefix `267f`). Actual SDE 9.13.2 compilation failed with exit 3:
`Incompatible outputs in RegisterAction: mem_lo[15:0] and predicate`. The
stored-generation field and conditional `rv.bad = 1` could not be returned
together by this probe. This is direct compiler evidence for this exact
attempt, not a broader claim that every possible struct return is forbidden.

The biased experiment's own notes record the new ABI and an unimplemented
internal-encoding hypothesis. Neither result repairs or qualifies the frozen
failed pair reported here. No hardware or passing eight-stage result is claimed.

## Read-only alternative: pair request identity with epoch

Examined pairing the full N request tag with `cur_epoch_reg` instead of the
generation bank. A four-action implementation preserving the current contract
has not been established; do not treat this as a feasible or compiled design.

All four current epoch actions are live in the frozen T source:

| Action | Current consumer and required behavior |
|---|---|
| `epoch_open` | `lifetime_access` OPEN row; two signed/unsigned freshness comparisons accept a strictly newer bounded epoch from either live or sealed state. |
| `epoch_read` | Default token/blocker/clone/foreign paths; `read_epoch()` supplies the current epoch and zero delta to `gen_access` validity checks. |
| `epoch_match` | T-input and held-response/ACK rows; matching current epoch must gate later generation access. |
| `epoch_close` | RESET row; closes the matching live epoch, distinguishes a duplicate sealed reset and leaves stale state unchanged. |

These are `response_only_split_t_biased.p4:1581` through `:1632`; the unchanged
generation-policy dispatch at `:1697` consumes the results. The proposed
alternative would retain the reference's scalar generation bank. The default read's
exact full epoch is not exported on those default paths: its current downstream
role is validity checking. A separately proved live/sealed status encoding
might suffice. This observation does not by itself merge the read action with
another operation.

A new epoch-qualified tagged-REQUEST store would be a fifth action if simply
added to the bank. OPEN and RESET have different acceptance predicates;
precomputing their replacement epoch does not eliminate the required predicate
selection. No compiler-legal four-action merger was demonstrated. The paired
bank also cannot automatically retain `epoch_match`/`epoch_close`'s output-only
XOR shape: the existing 64-bit output-arithmetic failures require a fresh
status-output design, including duplicate-RESET status.

There is a further ordering issue. The separate tag table's tagged-REQUEST
store/clear decision consumes the resulting scalar generation. When that
generation is exhausted, even a tagged REQUEST clears its identity instead of
storing the input tag. Disabled timing at legitimate generation zero still
stores the full identity. An epoch/tag update in the earlier epoch stage cannot
know the later generation result without a new dependency or a separately
proved exhaustion/rejection design. Neither can be silently omitted.

This hypothesis remains unimplemented and unqualified. It supplies no bank,
MAU or stage saving claim and does not replace the independently compiled
ACK-bank reduction lane.

Root closed this exploration after the read-only review. The notes are frozen;
neither the carry-biased rewrite nor another T experiment is implemented here.

## Final read-only question: substitute the full N tag for T generation

Conclusion: direct substitution is incompatible with the frozen contract. No
P4 change or compiler experiment was performed. The following are source-level
counterexamples and dependencies, not observed packet measurements.

The two values have different definitions. In frozen
`response_only_split_t_bound.p4:1633`, T's generation is a saturating ordinal
with three register actions: peek, bounded bump and bounded admission. The
dispatch at `:1677` advances it on enabled REQUEST/OPERATE and accepted
OPEN/RESET, leaves it unchanged on disabled REQUEST/OPERATE, and preserves it
on retries/rejected epochs. N's counter at `:223` allocates full 32-bit work
identities up to `0x7ffffffe`; its only action is allocation, with no reset
that synchronizes it to T's independent ordinal. N's guard allocates identities
for multiple packet/work kinds, not just T transaction admission.

Concrete conflicts in the current accepted T source are:

1. **Disabled timing and logical zero.** At `:1688`, a valid tagged REQUEST
   with timing disabled leaves T generation unchanged. At `:1773`, it still
   stores its complete nonzero N tag. Thus the state `(g=0, tag=A)` is required
   for off/size-only operation. More generally `(g=20, tag=A)` and
   `(g=21, tag=A)` retain different future exhaustion behavior. Storing only A
   discards which ordinal was retained; the source supplies no function from
   the N identity to that ordinal.
2. **False exhaustion.** `tin_verdict` at `:2098` and `:2099` drops REQUEST and
   OPERATE when the T generation is `0xffff`. N identity `0x0000ffff` is legal
   in the N counter's domain. Substituting it for a small T ordinal therefore
   rejects a request that the ordinal contract admits. Conversely, ignoring
   that equality for the split profile abandons the existing cumulative
   saturation rule unless the missing ordinal is kept elsewhere.
3. **Pending/completed collapse.** `pending_generation()` at `:1800` marks the
   first released piece with bit 16. With legal N tag `0x00010000` as the live
   generation, `tag | 0x10000 == tag`; the pending state equals completion.
   Existing split commit/release comparisons cannot distinguish the two.
4. **Mixed legacy/split traffic and lifecycle.** Rows `:1774` through `:1777`
   clear the tag on an ordinary REQUEST, OPERATE and accepted OPEN/RESET,
   while the generation dispatch advances or retains its bounded ordinal.
   A single word cannot both become the cleared tag and retain that ordinal.
   Keeping the full tag instead changes stale-tag rejection; resetting an
   ordinal on connection changes abandons the current nonwrapping lifetime
   rule. No independent tag/counter reset is introduced here.

Full-width identity and epoch checks are also separate from the compact timing
label. `request_tag_match` and `request_tag_duplicate` at `:1755` and `:1758`
compare all 32 bits. Ladders and clone tags at `:1418`, `:1881`, `:1892` and
`:1905` retain only 16 generation bits. N tags such as `0x00000001` and
`0x00010001` have identical low halves and are both legal. The full retained TEV
protects split responses, but compact legacy held ACK/response formats do not
retain that full tag. Replacing the bounded nonwrapping timing label by tag low
bits would therefore require a new stale-packet proof and additional format or
state changes, rather than preserving the accepted mixed-profile contract.

The four-RegisterAction limit does not solve these semantic conflicts. Operand
preparation may consolidate compare actions, but cannot recover a discarded
ordinal or make the two independent clear/advance rules identical. Keeping the
ordinal in another bank would reintroduce independent state/access; packing it
beside the full tag returns to a wider-pair design already explored here. No
stage or register saving is established by the direct-tag hypothesis.
