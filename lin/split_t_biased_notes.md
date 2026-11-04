# T generation validity encoding experiment

Current acceptance status: **compiled, but failed the eight-stage resource
gate**. Root reports actual SDE 9.13.2 build `lin_split_t_biased_01` compiled
the frozen `d7437e24...` source with exit 0, with final p0 ingress/egress 10/10
and p1 ingress/egress 10/4. No T ingress stage reduction was achieved.

## Plan recorded before implementation

Preserve the failed paired-bank source, tests and report. Create a separate
candidate from `response_only_split_t_resource.p4`, exact SHA-256
`dfa2d933d4f7b3c14f489028391886e65e4a556c5c9fca0ed5c5eb08867a45b0`.

Keep the full 32-bit request tag and the four paired-bank RegisterActions.
Represent each logical generation `g` in 0..65535 as `0x10000 | g` in the
generation member. This is a fixed bijection; a comparison failure never writes
an error value to the bank. Initialize the pair to `{0x10000, 0}`. The read-only
action conditionally outputs the stored generation, or zero on mismatch. Decode
zero as rejection and otherwise recover the low 16 generation bits in the
existing post-bank dependency position. Preserve all other state, parsers,
N/E/x code, timing and admission policies. Keep the eight-ingress-stage cap.

Write regressions first for the initializer, every logical generation, normal
and exhausted cap transitions, disabled timing at generation zero, full-width
tags, read-only mismatch, policy parity and fixed-order overlap schedules.
Source and abstract-state tests cannot establish that the conditional memory
output is legal on SDE 9.13.2 or that the compiler retains the eight-stage cap.
Freeze the exact source for the root's fresh compiler run; reject rather than
hide a compiler or stage failure.

The BFRT ABI changes from a scalar generation and separate tag bank to one
paired register. Initialization/readback must inspect and address both actual
generated members. The generation member uses the encoded value, including
`0x10000` for logical zero; a generic zero clear is not a valid initializer.
Do not fabricate successful initialization or silently accept the old scalar
`.f1` path. No compiler, model, resource or hardware result is claimed here.

## Implementation and source freeze

Created `response_only_split_t_biased.p4` as a separate copy of the failed
`dfa2d933...` source. Before the P4 edit, three focused initializer, read-output
and cap/decode source-contract tests failed on that copy. The edit changes only
the paired-generation initializer, read-only output choice, encoded saturation
constants, post-bank decoding action/table and its existing apply position.

The read-only action uses mutually exclusive branches: identity mismatch outputs
zero; otherwise it outputs `value.generation`. It never writes either member.
Unlike the failed literal design, zero is the only literal output. Whether this
is accepted as a predicated memory output by the installed compiler remains an
open gate until the root's fresh build runs.

The generation ABI is now:

| Logical generation | Stored generation member |
|---|---|
| 0, including off/size-only startup | `0x10000` |
| 1 | `0x10001` |
| 65534 | `0x1fffe` |
| 65535, exhausted | `0x1ffff` |

The tag member remains the complete 32-bit N identity. A read mismatch outputs
zero only to packet metadata; it leaves both bank members unchanged. A new
`request_binding_decode` table occupies the former post-bank binding position.
Its zero entry preserves any existing epoch rejection, ORs a nonzero identity
error and leaves decoded generation zero. Its default masks to the low 16 bits.
All downstream policies consume logical generations in their existing format.
The table does not add a source-level traversal or another register access.
Actual stage placement still requires the compiler.

The abstract comparisons require identical bank state after decoding and the
same rejection decisions as the separate-bank reference. Accepted packets also
retain exactly the same generation metadata. Rejected identity mismatches use
zero metadata generation, so the suite separately checks downstream read-only,
no-release/drop decisions rather than claiming identical rejected metadata.

Initial verification: all 13 new source/abstract tests passed in 12.110 seconds
with `python -B -m unittest lin.test_split_t_biased -v`. They cover all 65,536
logical generations against three full-width tags, 21,870 transition cases,
13,986 fixed-order bank schedules at offsets 1/2/7, disabled startup at logical
zero, exhausted generation, malformed encoded seeds, unchanged N/E/x and T
parsers, four actions/one access, unchanged policy tables and read-only mismatch.
These are local mathematical and source checks, not compiled packet tests.
After adding explicit parity for `split_held_verdict` and narrowing failed-source
diagnostics to relevant excerpts, the complete 13-test suite passed again in
12.153 seconds. The P4 freeze did not change.

Frozen P4 SHA-256:
`d7437e24aaa9573b6ac3f16b5d53c698ba8772f7fc8ee467c8b50d998f6a1236`.
The canonical c72 SHA `97812585...`, separate-bank reference SHA `502fc3fb...`
and failed paired source SHA `dfa2d933...` remain unchanged. The root owns the
fresh SDE 9.13.2 compile, actual BFRT member/initializer inspection, model
execution and resource comparison. The eight-stage cap remains unchanged;
neither source structure nor passing abstract tests establish a stage saving.

## Actual compiler result and remaining stage dependency

Root's actual `lin_split_t_biased_01` result supersedes the pending-compile
status above: the memory-or-zero output is compiler-legal for this exact
candidate, but the final ten T ingress stages fail the unchanged cap of eight.
This establishes compilation only. It does not qualify the paired BFRT ABI,
packet behavior or receiver progress. Root is retaining the final contexts,
table summaries, manifests and logs in the evidence snapshot.

Root separately compiled a minimal return-struct probe (source SHA prefix
`267f`). SDE 9.13.2 rejected it with exit 3: `Incompatible outputs in
RegisterAction: mem_lo[15:0] and predicate`, for its stored-generation output
and `rv.bad = 1` output. Thus this actual two-member generation/predicate probe
does not solve the paired-output problem. The generic `U` declaration in the
architecture include was insufficient evidence of that capability.

Source-level dependency analysis, pending final placement inspection:

- `gen_access` supplies both the stored-generation output and epoch rejection.
- `request_binding_decode` consumes the output as a match key and rewrites both
  `cur_gen` and `e_bad`. Every child-admission table then consumes `e_bad`;
  child SALUs consume the decoded generation. This is a real serial dependency.
- Removing one bank does not remove that identity-validation dependency.
  The paired read can compute the tag match, but the present output encoding
  still requires interpreting zero before any guarded state update.

Carrying the biased generation internally and normalizing only at protocol
boundaries is an unimplemented hypothesis. It could remove the generation-mask
dependency if downstream banks compare/store encoded generations directly.
It does not by itself remove the identity-rejection dependency: zero must
still prevent child admission, ACK commitment and response release. Moving
that guard into existing tables would change their keys/policies and requires
new proof and compilation; it is not a proven stage saving.

There are additional representation hazards that such a design must address:

- `pending_generation()` currently marks a split response using bit 16. The
  biased valid-generation representation already sets bit 16, so retaining that
  operation would collapse pending and complete states. A distinct pending
  encoding and its full comparison proof would be required.
- The initial values and comparisons of ACK-done, response-done, commit and
  child-seen banks encode logical-generation semantics. They cannot all keep
  their current physical values automatically if the internal domain changes.
- Sixteen-bit ladder/token generations use only the low bits, while TEV replay
  writes a full 32-bit generation. Full-width protocol outputs must normalize
  to the existing contract, including retransmissions and stale-epoch paths.
- Saturated-generation verdict matches currently use the raw logical cap.
  Their keys must use the new domain consistently, without re-enabling the
  exhausted generation or rejecting legitimate logical zero.

No source change is made for this hypothesis. Final placement evidence is
required before attributing the two excess stages to the decoder alone.

## Downloaded compiler evidence inspected

Independently inspected `results/builds/lin_split_t_biased_01/manifest.json`,
`compile.log`, both final contexts, and p1's table/dependency summaries. Source,
compile-log and context hashes match the manifest. Compiler is p4c 9.13.2
(`1baf055`); compile exit is 0. The compile log ends with 0 errors and 95
warnings. This is a compile pass with warnings and a resource-gate failure.

| Final T placement | Separate-bank `lin_split_t_bound_03` | Biased pair |
|---|---:|---:|
| Lifetime access | 0 | 0 |
| Binding input preparation | absent | 1 |
| Generation access | 1 | 2 |
| Request-tag bank | 2 | absent |
| Binding/decoding | 3 | 3 |
| Child banks | 4 | 4 |
| ACK-go | 5 | 5 |
| ACK completion | 6 | 6 |
| Commit timestamp/generation | 7 | 7 |
| Response completion | 8 | 8 |
| Verdicts | 9 | 9 |

The dependency summary shows generation-output to decoding and decoding to
child/ACK/response dependencies explicitly. Input preparation has minimum stage
0 but is actually placed at stage 1; the reason for that placement is not
established by this audit. The reported dependency critical path decreased from
10 to 9, while actual ingress allocation stayed at 10. The decoder alone cannot
be named as the sole cause of the two-stage cap excess.

Actual BFRT fields for the pair are
`t_Ingress.gen_alloc_reg.generation` and
`t_Ingress.gen_alloc_reg.request_tag`, both mandatory 32-bit members of
`p1.t_Ingress.gen_alloc_reg`. This confirms the schema names, not successful
initialization or model operation. Encoded generation `0x10000` and tag zero
remain required startup values.

Also inspected the return-struct probe manifest/source/log at
`results/builds/lin_pair_return_probe_01/`. Its full source SHA-256 is
`267f0b7142522cc74bdcd9f866c7386f8a516ea96d45931fe15698014530f544`;
its recorded and actual compile-log SHA match. Exit 3 and the incompatible
`mem_lo[15:0]`/`predicate` diagnostic are confirmed directly in that log.

## Internal encoding guard audit: hypothesis rejected for this experiment

Read-only closure analysis identified two additional SALU comparisons, four
retained-table edits and deletion of the decoder as a conservative candidate
shape, before any compiler proof:

- Guard `child_try0` and `child_try1` writes with nonzero encoded generation.
- Add nonzero-generation eligibility to `ack_go_check`; existing ACK completion
  and commit tables would then remain downstream of that eligibility.
- Add the validity condition to the writer rows of
  `response_completion_access`, rather than relying only on an invariant about
  nonzero stored commit generations.
- Add highest-priority zero-generation rejection to `tin_verdict` and
  `split_held_verdict`, including timing-off inputs. An invalid tagged ACK must
  be rejected before it can enter an ACK-held format that does not retain its
  full tag. Invalid held split input must drop rather than recirculate.

That is four retained tables (`ack_go_check`, `response_completion_access`,
`tin_verdict`, `split_held_verdict`) plus removing `request_binding_decode`.
`held_verdict` and `token_verdict` need no new validity key under the reachable
valid-bank invariant: zero binding results arise only on qualified T-input
events or retained split responses, while held ACK/legacy responses and tokens
read a valid generation. Their release flags still need closure tests.

Further changes would move the split pending marker from bit 16, change all
three exact pending-difference rows, encode ACK/response-done startup values,
change exhausted-generation matches, and normalize the full-width TEV replay
output. The root rejected this broader representation rewrite for the bounded
resource experiment. No such P4 or test change was made; the compiled frozen
source remains the ten-stage candidate.
