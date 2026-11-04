# Immediate priority: sizing before timing

## Current authority: functionality before stage cuts

The user's latest instruction is to get the implementation working first and
focus on stage cuts afterward. The original no-stage-increase criterion is
superseded for this phase. c72's 10/10 and 8/4 allocations remain comparisons;
they are not physical hardware limits. The actual SDK resource report exposes
12 stages. Preserve real compiler/PHV/resource failures and report increases,
but do not reject an otherwise compilable design merely for using more stages
than c72. Keep all validation offline and preserve the four configurations.

The READ-only `results/builds/lin_read_padding_focus_01/` compiles in SDE
9.13.2 at 10/10 and 8/5. The 26 stateful allocations are unchanged from x17.
This is a successful compiler checkpoint with one more x stage than c72;
packet/model, initialization and integrated TCP-progress gates remain open.
Stop further baseline-matching allocation probes and proceed to functional
integration and validation.

## Padding procedure

The required order is protocol-aware padding followed by timing control. SBO
means SELECT-before-OPERATE; it names a transaction sequence, not the sizing
operation. The earlier focus on moving SBO reconstruction was only one
compatibility subtask and must not substitute for Dr. Lin's padding procedure.

The immediate READ-padding work follows the approved procedure:

1. Inventory the response's existing group/variation objects and legal insertion
   boundaries across the application fragment.
2. Calculate the required encoded increase, including object headers, point data,
   transport/link framing and CRC overhead.
3. Search permitted existing types first, extending a range only when valid or
   appending a separate object of an existing type.
4. Use another approved type only when no existing-type construction reaches
   the target exactly.
5. Serialize and validate the padded response, preserving original objects and
   the single application header; finish framing, lengths and CRCs before T.
6. Apply the existing timing policy to the prepared response. For two pieces,
   prepare each before its timing admission and use the shared ACK+D threshold;
   do not require both pieces before releasing the first or restart D for the
   second.

The bounded planner and software receiver evidence already cover portions of
this sequence. They do not establish integrated P4 support. The approved
two-piece READ construction remains part of the task, with resource and model
gates still open. The next work is READ padding qualification, with padding-only
checks before combined timing checks. No new timing policy is required.

The SBO-specific model adapter and runner are paused and unqualified. Preserve
their current files and failed/unfinished checks; do not run them as evidence
for the READ-padding objective.

## Paused SBO compatibility subtask

Preserve c72's supported READ images, four configurations, ACK-to-release meaning
of D, and final E commitment/replay/accounting. Prepare the existing SBO 49-to-60
byte representation in x before T, including framing, lengths and CRCs. E must
still choose the prebuilt native or prepared view from its actual stream-state
decision. Connection enablement alone cannot grant expansion.

No additional traversal, stage-cap relaxation, switch deployment or physical
traffic is part of this work. The reference checkout and other delivery paths
are outside the edit scope.

## Starting evidence

Compact14 source SHA-256:
`acb7a821691fbcb53bad2845d8b375e91f0f0708cdb40aa450ef082b261a191f`.
Its actual SDE 9.13.2 build succeeds but uses p0 ingress/egress 10/11 and
p1 ingress/egress 8/6. It fails the E=10 and x=4 stage ceilings.

A fresh source-bound regression run is retained in
`evidence/sbo_focus_baseline_01/`: 29 successful checks and two explicitly
expected failures of earlier rejected designs. This is not target execution or
an all-pass implementation acceptance gate.

## Bounded first experiment

Actual x placement finishes useful construction tables at stage 2, followed by
compiler-generated IPv4, TCP and compact-IPv4 checksum condition encoders at
stages 3, 4 and 5. The compact IPv4 header is newly created, never extracted, and
is valid exactly when the compact DNP3 representation is created. Its checksum
is not consumed by another checksum calculation.

Test moving only its full checksum recomputation outside the compact-header
guard. The header's existing validity still controls emission. This targets
the old/new checksum merge and PHV dependency without changing any protocol
bytes, state, CRC calculation or checksum tuple. Keep the prior source snapshot
and compile into a new evidence directory. A stage saving remains unproved until
fresh actual compiler output is read.

After that result, assess the separate E alias-retirement dependency using its
actual consumers. Keep the classifier and state access order intact. Do not
choose the physical view from the accounting grant alone.

## Actual x results

Both focused SDE 9.13.2 builds exit 0; their immutable source, manifests, logs
and compiler artifacts are retained locally and on Gambit.

| Build | Source SHA-256 | p0 ingress/egress | p1 ingress/egress |
|---|---|---|---|
| compact15, unconditional compact IPv4 checksum | `c5748844db50406a4bc1d087c060731fe6715983f304146529a17fd27370dfab` | 10/11 | 8/5 |
| compact16, separate generated checksum-selector fields | `3bd34f64d5bfead090152355e60f3cad0ad043ec685fab9922c5af399d6641d0` | 10/11 | 8/4 |

The second build adds a targeted `pa_no_pack` constraint for the generated
IPv4/TCP checksum-selection flags. Its actual PHV report places all six flags
in separate containers, and the x checksum encoders fit stage 3. This is a
measured compiler placement improvement from six x stages to four. E remains
at eleven stages and the complete candidate still fails its resource gate.

These are the historical compact15/16 results. A later compact18 build is
described below; the earlier failed resource gates remain failures.

`results/builds/lin_sbo_compact_15/manifest.json` SHA-256:
`0e1d80f35298bc687d8cc5b40f3a231106e3444a9fa5cfb199510561e0b905be`.
`results/builds/lin_sbo_compact_16/manifest.json` SHA-256:
`61b2babad8aefcb75547ec716b915339f7a43d8c21847fd47046a4cefea5ce65`.

The exact checksum tuple is unchanged. The prebuilt native fallback and final
E decision are unchanged by these x-only experiments. The source-bound checks
for compact15 still have 29 successes and the same two historical diagnostic
expected failures. No new actual candidate model run is claimed here.

## Retained compact18 compiler checkpoint

The compact18 source SHA-256 is
`4cf216e0518d97f3edf26f5abe4d06a26df0b39482409f2e4a1b4159ecbeb5cf`.
The actual SDE 9.13.2 build at `results/builds/lin_sbo_compact_18/` exits 0 and
its artifact verification succeeds. Its retained manifest reports p0
ingress/egress 10/10 and p1 ingress/egress 8/4. This is a compiler checkpoint
for that SBO compatibility prototype, not qualification of the READ planner,
two-piece padding, combined behavior or receiver/TCP progress.

The current SBO adapter extension is unfinished and has not been applied to a
validation workspace. An earlier version's 16 focused tests do not qualify the
current version. No fresh compact18 model pass or initialization parity is
claimed. This work is preserved while READ-padding qualification takes priority.

## Acceptance

Require unchanged legacy wire bytes and four-arm behavior, receiver-valid
two-piece construction, actual regression/model execution, genuine TCP progress
and initialization parity. Use the real target resource budget and record the
cost against c72. Source tests and compilation alone do not establish those
behavioral gates. Retain failed probes and unsupported cases; do not weaken the
profile or falsify results to obtain a pass.
