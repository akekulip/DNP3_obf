# ACK-bank reduction: proof and verification state

## Source change

Candidate `p4/response_only_ack_compact.p4`, SHA-256
`8118721fb5c23ebfc73a7bb5430e62805f2854e47b7b814236a3eca151c732d8`,
derives from exact c72. Only T changes. N/E/x, parsers, wire formats and
existing state initialization values are unchanged.

The candidate removes `ack_commit_gen_reg`, its two register actions, two
wrapper actions, `commit_generation_access` and 32-bit `md.commit_diff`.
Response eligibility uses the existing `md.ack_diff == 0` and explicitly
rejects generation zero. The ACK-completion, timestamp, lifecycle and
generation-access tables remain identical to c72.

Source counts in T change from seven to six register declarations, 17 to 15
register actions, 65 to 63 ordinary actions and 13 to 12 tables. Whole-source
readable lines change from 2256 to 2235. These are source counts; physical
allocation requires compiler artifacts.

## Why the association can be shared

Let A be the first eligible held ACK of a positive generation G. At the
single ACK-completion bank, A reads the old association and writes G. Its
old nonzero difference selects the existing timestamp write later in the
same ingress pass. A duplicate reads zero, so it does not rewrite time.

Consider a response R that reads ACK completion as G. The write making
that value visible came from an earlier packet at this shared bank. With
fixed packet order through the same ingress pipeline, R reaches the
single timestamp bank after that ACK's write. R therefore cannot use
new ACK completion with an old timestamp. If R passes the completion
bank before A, its captured difference is nonzero and it waits, even if
the timestamp changes before R reaches the later bank.

A later generation invalidates the comparison without clearing time.
OPEN/RESET and epoch/generation/readiness eligibility stay unchanged.
Duplicate and ineligible ACKs do not move the anchor. Timestamp wrap and
the signed D comparison also stay unchanged.

The important preconditions are one physical access site per bank, the
compiled ACK-completion stage before the timestamp stage, ordered packet
progress through those shared stages, and T's saturating/nonwrapping
generation lifecycle. Source tests verify the single call sites and
unchanged bank actions; actual compiler placement still needs inspection.

Generation zero needs special treatment because `ack_done_reg` starts at
zero, whereas the removed association started at 0xffffffff. The candidate
explicitly prevents held-response/blocker eligibility at zero. Forcing
generation back to zero after positive live operation is a real
counterexample to equivalence; the regression preserves it to document
the invariant. T never performs that rollback. Initialization/reset of
registers while traffic is active is not an authorized operating mode.

## Verification performed and remaining

Before creating the candidate, 11 regression tests passed, including
11,715 overlapping fixed-pipeline schedules, zero/no ACK, ACK-first,
response-first, duplicate/ineligible ACKs, generation changes and clock
wrap. After editing, 20 tests passed, including exact T-only scope,
register/table deletion, unchanged actions and validation-adapter checks.
These are source/abstract regressions, not model execution.

The coordinating agent reports a fresh SDE 9.13.2 compile with exit 0 and
stages p0 ingress/egress 10/10, p1 ingress/egress 8/4. There is **no stage
saving**. Physical bank/SALU/PHV allocation must be confirmed from the
actual compiler artifacts before reporting a measured resource reduction.

`scripts/model/driver_ack_compact.py` runs focused compiled-model cases
with actual private T events, output captures, ingress actions and BFRT
readback. `--reference` runs the same cases on unchanged c72 and reads
its real association bank. The candidate requires the removed bank to
be absent from BFRT. The driver checks zero and positive generations
without ACK, both arrival orders at D=5/10/15/20 ms, duplicate/stale ACKs,
timing off, OPEN/RESET/sealed-lifetime guards and generation exhaustion.
Its compiler/model binding must match the exact selected source hash.
Fresh focused-model and 17-driver results remain pending at this checkpoint.

## Explicit validation-copy adaptation

The original gate names the removed bank. Generate a reviewable patch with:

```
python3 scripts/model/driver_ack_compact.py --write-gate-patch /path/to/new/ack_compact_validation.patch
```

This writes a unified diff and `.patch.json` containing original/adapted
hashes. It changes no canonical scripts and imports no BFRT code. Apply
the patch only to a separate candidate validation copy; leave the matched
c72 reference unchanged.

Six files are adapted: five existing model driver/summary files and the
readback initialization list. Obsolete inventories/readbacks are removed.
`model_response_ready` now observes the surviving **actual** `ack_done_reg`
for the timestamp association and retains its independent exactly-once ACK
transition checks. Tests show missing or wrong real ACK observations still
fail those checks. No BFRT alias, sentinel substitution or invented bank
value is introduced. The patch generator fails if the expected consumers
have changed and records all changes for review.

The private T model diagnostic does not qualify N admission, x padding,
E stream commitment, receiver acceptance, real TCP progress or hardware
timing. All compiler/model failures must remain visible. The split-T
checkpoint remains a separate 10-stage failed-gate artifact; this source
does not establish that it now fits eight stages.
