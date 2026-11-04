# T contract for the functional size-before-timing join

This is a read-only integration review. No P4, test, compiler, model, physical
testbed or runtime-package changes are made by this lane. The current direction
is to establish functional behavior before reducing stages. The old eight-stage
T baseline is therefore not used to reject this bounded ten-stage T component;
the integrated program must still compile within the SDK's physical limits.

## Source and retained evidence

Use the T portion of `p4/response_only_split_t_bound.p4`, SHA-256
`502fc3fb45b24ceac73b9cb5e6af4bb8ebe8437d26fcde6113011cbf54bf5f4a`.
Its N/E/x portions are standalone canonical shells, not integrated split
implementations. Copying the whole file would discard other lanes' work.

The actual `lin_split_t_bound_03` manifest records p4c9.13.2 exit0 and stages
p0 I/E10/10, p1 I/E10/4. It retains its original `primitive_compiled` and
`full_target=false` status. Changing the current stage objective does not turn
that historical component build into a qualified full implementation.

Retained model diagnostic02 records `passed=true`,11 cases and497 true
assertions. It uses this exact source and a bound compiler configuration:

| Artifact | SHA-256 |
|---|---|
| `results/builds/lin_split_t_bound_03/manifest.json` | `eb399ebdb6549194ca9ea36bcd3846b5d675c4e7e194e8b454637324a4c606f6` |
| `results/models/lin_T_binding_diagnostic_02/model_config_binding.json` | `4563c2c2b6641bd4fbbcd2bb0d6d8a7c5a2c510ff43f610f85be77031fb8e6a1` |
| `results/models/lin_T_binding_diagnostic_02/split_t_bound_diagnostic.json` | `3079f0a92b4c820f6b856b734754c78c1c364d7e86d9cc28d0056b70e97891d7` |

Those cases cover both child orders at D5/10/15/20ms, timing-off tag binding,
generation exhaustion and OPEN/RESET/sealed-epoch guards. The report explicitly
limits itself to T actions/state, with no N/x/E or TCP qualification. It marks
prepared master delivery and upstream request admission unqualified. No fresh
model execution was performed in this review.

## Exact blocks to reuse

All line numbers below refer to the pinned source above.

| Block | Lines | Join responsibility |
|---|---|---|
| T ports/kinds and scoped split constants | 1362–1414 | Preserve private ports and disjoint roles |
| Full TEV, ladder, T metadata | 1417–1461 | Retain32-bit N tag separately from T generation |
| `t_IngressParser` | 1463–1561 | Scoped request/ACK/prepared/held admission before state writes |
| Parameters/clock/lifetime/generation | 1571–1695 | Existing D units, epoch seal and bounded generation |
| ACK completion and commit clock | 1702–1744 | One genuine ACK commitment per generation |
| Request-tag bank and binding | 1748–1785 | Full-width transaction binding before child readiness |
| Response completion and child-seen banks | 1788–1870 | Pending-first/completed-final state and duplicate admission |
| Request/ACK/split-response actions | 1876–1915 | Existing queues and retained full TEV |
| Blockers/gap/go/commit access | 1920–2015 | Existing queue control and shared H threshold |
| Response access, export and verdicts | 2028–2174 | Child ordering, replay and stale rejection |
| Ordered T apply and deparser | 2175–2242 | Keep one access per bank per pass and clone format |

The remaining empty-egress shell is not the integrated x implementation.
Existing compact SBO T parsing is also not present in this standalone bound
file. Its held role15/child128 must stay distinct from split role16/child128;
merging both paths requires preserving their original format checks, not
interpreting every child128 as split READ.

## Producer/consumer contract

TEV is16 bytes, network byte order:
`epoch32 | wgen32 | t0q32 | kind8 | stage8 | reserved16`.

| Event entering T on dev180 | kind | stage | reserved | wgen | t0q |
|---|---:|---:|---:|---|---|
| Fresh admitted full READ | 9 | 128 | 0 | Nonzero immutable N request tag | Existing timing value |
| Duplicate admitted full READ | 16 | 128 | 0 | Same N request tag | Existing timing value |
| Matching genuine request ACK | 10 | 128 | 0 | Existing provenance | Same N request tag |
| Fully reconstructed child0 | 11 | 128 | 0x4c53 | Existing provenance | Same N request tag |
| Fully reconstructed child1 | 11 | 129 | 0x4c53 | Existing provenance | Same N request tag |

N must publish kind9 only after fresh ownership/epoch/work validation and genuine
E request normalization. T trusts kind9 as admission: it allocates a generation
and stores the tag. It cannot repair a stale E6 incorrectly relabeled as a new
request upstream. Duplicate kind16 compares the stored tag without rebinding
or allocating another generation.

ACK origin, TCP interval/flags and request identity must be qualified by N/E.
T sees an opaque payload and cannot prove a private kind10 represents a genuine
matching wire ACK. Nonzero identifiers alone are insufficient qualification.

x receives the separate compact stages34/35 (`0x22/0x23`), not these prepared
stages128/129. It must finish native reconstruction or padding, checksums and
CRCs, then publish the prepared T stage. The existing raw N stages32/33 must
not silently be treated as x's compact carrier. Epoch and immutable request tag
survive this transformation unchanged.

The parser's `opaque_ethernet` state extracts/re-emits14 bytes without checking
EtherType. The rest is opaque. T therefore preserves a correctly supplied
compact payload rather than reconstructing its headers. It does not validate
the producer's DNP3 lengths, objects, checksums or native-to-output mapping.

### Retention and release

Split retention adds the8-byte ladder before the full16-byte TEV:
`role=16 | child=128/129 | generation16 | budget32=epoch`.
The full TEV remains valid behind the ladder so every return can compare its
N tag. Held input is dev182. Parser checks child, matching TEV kind/stage, then
magic in serial states. Invalid scoped records leave `bound_ok=0`; apply drops
them before register work.

Released or freshly replayed split output goes toward E on dev9 as:

`kind=e3, stage=128/129, reserved=4c53, epoch unchanged, t0q=N tag`.

`wgen` becomes the bounded T generation. It is no longer the N work identity;
generation0 is possible with timing disabled. E must bind epoch/tag/profile
using its own context and must not mistake this field for the native interval.

The held genuine ACK uses ordinary role14/child0, strips its TEV while held,
then exports ordinary e3/stage0/reserved0 with wgen/t0q0. Its initial tag check
has already passed; retained epoch, T generation and child0 readiness protect
its release. E must continue the ordinary ACK translation path for that output.

## State order and one shared threshold

The apply sequence is:

`params/clock → epoch → T generation → request tag → bind → child seen →
ACK readiness/completion → ACK commit time/generation → response completion →
terminal verdict`.

Do not move child writes before identity binding or split accesses to a bank
into unrelated call sites. Current compilation uses one global response
completion access point for both fresh reads and retained commits.

The genuine held ACK can commit only with current epoch/generation and prepared
child0 seen. Its first commit stores `a_commit` and the current T generation;
later duplicate ACKs do not overwrite the anchor. The response gap is evaluated
as `now - D - a_commit`, with the current-generation commit association checked
separately. Thus both pieces use `H = a_commit + D`.

- Child0 may release once it is prepared and H has passed, without child1.
- Its completion word becomes `generation | 0x10000`: pending, not complete.
- Child1 may release after H only when that pending word proves child0's
  preceding T release; it then commits the raw generation as complete.
- Child1 arriving first waits. A late child1 uses the same anchor and does not
  start another D. Replays of already released children bypass another hold/D.

T completion denotes its own release state, not E commitment or receiver
delivery. E still owns final stream expansion/translation and replay decisions.
No proxy TCP ACK or application CONFIRM is generated here.

## Four static configurations

| Configuration | x output TCP pieces | T `enabled` | Stream expansion required at E |
|---|---|---:|---|
| Off | 292/85 native | 0 | 0/0 |
| Timing only | 292/85 native | 1 | 0/0 |
| Size only | 316/93 prepared | 0 | 24/8 |
| Combined | 316/93 prepared | 1 | 24/8 |

All arms retain scoped identity and two-child mapping. T's size-independent
payload handling does not establish that N/x/E actually implement all four.
With timing off, request generation is read rather than allocated, the tag is
still stored/matched, child-seen writes are disabled and split responses pass
as e3 without a hold. Scoped native output still requires matching E support.

These are independently initialized configurations. Current held verdicts do
not promise that toggling `enabled` off in the middle of a retained transaction
flushes its queues or changes its original threshold safely.

Initialization must preserve the compiler's exact bank layout: epoch,
generation, request tag, ACK completion, response completion and ACK timestamp
start0; both child-seen banks and ACK-commit-generation start0xffffffff.
The latter must not be cleared to0, which would falsely associate generation0
with a genuine commit. Keep existing port, artifact and configuration checks.

## Missing functional gates

1. **N admission and validated compaction.** Reject stale/reordered E6 before
   kind9. Validate the complete pinned profile and all native checksums/CRCs,
   preserve its original bytes and produce the exact x34/35 carrier.
2. **E mapping/retirement.** Admit scoped released e3, map both native intervals
   and prepared lengths in all arms, retain replay/partial/cumulative ACK and
   window behavior, and synchronize genuine aggregate completion before N
   retires its descriptor. T cannot replace this work.
3. **3,000ms client deadline and safe pending ownership.** The existing master
   enforces the deadline as detailed below. No transaction-start/deadline
   register or request-age expiry policy exists in this T component. Blocker
   `budget` is a lap count; held data `budget` is epoch. A missing final piece
   can leave T pending until genuine close/reset/new state. N/E must preserve
   any expanded mapping after partial release, reject further application
   exchanges while that ownership is pending, and allow genuine ACK/teardown
   progress until reconnect. Master timeout alone does not establish those
   dataplane guarantees. This review proposes no autonomous T timer and makes
   no switch-timer qualification claim.
4. **Bounded lifetime limits.** T generations saturate at0xffff; new admission
   then drops. OPEN/RESET advance rather than clear this bank. Do not advertise
   unbounded generation rollover or recovery solely from reconnect; preserve
   and test the existing bounded-generation limitation.
5. **Full-path evidence.** Compile the actual integrated source, run public
   packet model cases in all arms, and exercise isolated software TCP endpoints
   for loss, delay, retransmission and constrained windows. The retained497
   assertions do not provide that evidence. Physical traffic remains excluded.

### Where the existing deadline is enforced

In the retained research master, `scripts/hardware/relay_master.py:32–34`
defaults `budget_ms=3000`; line57 passes it to guarded SBO and lines83–85 pass
it to each READ transaction. A failed READ stops the workload at90–91. The
`with Session(...)` block then exits rather than starting another exchange.

`scripts/hardware/active_harness/session.py:203–214` computes
`deadline = time.monotonic() + budget_ms/1000` once, before the send, and bounds
the send by remaining time. Lines229–240 give each receive only the remaining
budget; a TCP child does not reset it. Lines223–227 distinguish valid but late
completion as `DEADLINE_EXCEEDED`, rather than success. `Session.__exit__` and
`close` at136–153 close the genuine socket. This is inspected client behavior,
not a new test run and not proof of switch cleanup or physical endpoint action.

The intended failure fixture should allow the existing master to time out,
observe rejection of subsequent application work while N/E still own the
partial response, then exercise genuine teardown/reconnect. It must verify
retained stream translation during late ACK/teardown and fresh epoch rejection
of old children. It must not manufacture proxy ACKs, require the second child
to reset the client's deadline, or silently restore native bypass.

### Required integrated checks using this unchanged T policy

- Both arrival orders, ACK-first/response-first, duplicates before/after first
  release, stale N tags, old epochs and old held T generations.
- All four static arms with exact292/85 or316/93 output and zero or24/8
  expansion. Repeat D5/10/15/20ms for timing-enabled arms.
- First release after the matching genuine ACK+D; late final release without
  another D; complete timing reflects the actual late child. Log T eligibility
  separately from final E/master observations.
- Partial/cumulative ACKs, retransmission, wrap and constrained/zero windows
  using isolated software TCP endpoints, with no packet-injection-only claim
  of genuine progress.
- Missing child/client timeout followed by attempted new application work,
  delayed ACK, teardown and reconnect; no lost mapping or false completion.
- Existing complete full READ134 and ordinary stage0 READ/SBO paths, plus the
  compact SBO format's distinct held role if that candidate is included.
- Initialization readback, source/artifact binding and every original baseline
  driver on the integrated program. Retain failures without weakening their
  expectations to match the candidate.

No new timing policy or stage optimization is proposed here. The usable T
component is pinned and its join contracts are explicit; the missing gates
remain work for the integrated functional candidate.
