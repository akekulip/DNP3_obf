# Additional public-port split READ gate

Status: implemented and locally tested; **integrated SDK execution is unrun**.
Run only after the integrated N/x/T/E core compiles and its package/build checks pass.
This is a separate runner. The existing functional, kernel and legacy 17 drivers,
shared configuration/packet helpers, P4, runtime package and presentation are unchanged.

## Scope and reuse

`model_split_scenarios.py` pins and reuses `model_functional_read.py` (fixtures,
independent checker and `SizeRows`), `model_kernel_read.py` (`configure_model` and
complete IP/TCP decoder), and `functional_model_support.py` (build, namespace and
configuration identity guards). Configuration performs only the frozen constructor
initialization/readback and ordinary table/T setup. There is no owner/work/register
seeding, diagnostic private-carrier injection, proxy ACK, application CONFIRM,
new timing algorithm, or D override.

Inputs use public ports **9 and 64**, TCP **54321/20000**, and the existing SEL
handshake packet fixture. Internal prepared packets are observed only in the real
model log at T ingress port 180. The unchanged helper's loop reflectors and mirror
configuration are model infrastructure, not physical port configuration.

The matrix is four arms (`off`, `size`, `timing`, `combined`), D = 5/10/15/20 ms,
and padding point policies 0/1. Each invocation selects one matrix cell and one or
more cases; omitting `--case` selects all eight. Repeated case options are deduplicated
and run in the fixed order, with TCP wrap first to avoid a serially stale near-wrap SYN.

## Cases and required observations

| Case | Required evidence |
|---|---|
| `wrap` | Fresh near-wrap client/server TCP ISNs, transport sequence 63→0 (prepared 63→0→1), both delivered child images and translated final ACK. |
| `response-first` | Both child images prepared at T before the matching genuine server-direction ACK; ordered public release, one ACK commitment, one shared threshold. |
| `tail-first` | Tail prepared before first, withheld until predecessor readiness, then both released in child order. Rejection or absent tail preparation is a failed/unexercised gate. |
| `retry-busy` | Three byte-identical waiting-request retries forwarded exactly, a different pending READ blocked, a public two-child response burst, an actual N `busy_retry*` action and actual T duplicate-request branch. No observed contention means **unexercised**, not PASS. |
| `reset-before-release` | Pending READ reset, observed N close action, genuine three-packet reconnect, both old children and old client/server ACKs rejected during a fresh READ, successful fresh completion. |
| `reset-after-partial` | First child released and its ACK mapped, new exchange blocked while tail absent, valid expanded-stream reset/reconnect, stale old inputs rejected, successful fresh completion. |
| `partial-ack` | ACK one byte before each child endpoint; conservative native ACK mapping, first retransmission after partial release, both completed-child replays, expansion accounted once. |
| `missing-tail` | First child delivered/ACK translated; next exchange blocked; genuine reset and reconnect recover without reverting the expanded stream to native bypass. |

For timed arms, the verifier requires real `release_ack_commit` and
`release_split_response` actions and actual model T timestamps. It decodes the exact
16-byte prepared TEV, 8-byte held ladder and retained 16-byte split TEV boundaries.
Both prepared children share a nonzero N tag and epoch and match the genuine ACK's
native TCP intervals. That actual public ACK must appear unchanged at its scoped
T hold entry and held ACK commitment. The held ACK supplies **T's generation**;
prepared TEV `wgen` belongs to N and is not presumed equal. Each release must retain
its matching prepared child TEV and complete available Ethernet/IP/TCP/payload
prefix, plus the held ACK's epoch and T generation. A matching payload substring
inside an unrelated packet does not qualify.

Both releases must satisfy the same ACK+D threshold. The first matching eligible
held-tail return after predecessor release must release, excluding a second per-child
D. Foreign-identity returns do not supply timing evidence. Host collection time is
never latency evidence.
Timing-disabled arms explicitly mark the threshold check inapplicable and still
require complete native/prepared bytes and correct stream mapping.

Partial ACK assertions check complete IP/TCP checksums and every decoded TCP field
except E's conservatively widened advertised window, which is recorded. Window
correctness remains a separate kernel gate; it is not inferred from this raw fixture.

Every sent packet must have a distinct actual public-ingress log record, including
duplicate copies. Comparison uses the model launcher's maximum 256-byte log prefix;
the full bytes remain in the raw capture. Full received bytes are flushed to
`split_scenarios_packets.jsonl` **before** checksum or expected-byte assertions.
There is no expected-image substitution for an observed output.
After each genuine reset, the runner observes N's close action, waits for 50 ms of
model-log quiet under the existing case deadline, and requires no remaining public
outputs. Packets collected during that final wait are retained and rejected rather
than discarded at the next case boundary.

The per-case collection bound defaults to 45 seconds, configurable only within
(0,60]. It never changes D or the protocol deadline. A failed or unexercised case
stops the run and leaves remaining cases explicitly unrun. Case log byte offsets,
actual action names, timestamp proofs, raw capture SHA, and all configuration/build/
oracle identities are retained in `split_scenarios_results.json`.

## Local verification and execution

The original local run passed 29 tests but missed two evidence defects found during
review. First, unrelated releases with epoch 999, T generation 99 and N tag 777
could borrow the expected payload substring. Second, a well-formed extra output
captured while waiting for N's close action was left unconsumed. New regression
tests reproduced both failures before the fixes. The earlier 29-pass result remains
historical evidence and does not establish those missing guards.

The revised suite checks every held identity field independently, actual ACK capsule
and native-interval binding, matching versus foreign tail rewaits, insufficient log
prefixes, corruption beyond the former 32-byte payload substring, size-disabled
images and the terminal extra-output case. The independent fixtures deliberately
use different N `wgen` and held T generation values. Full observed output expectations,
public ingress attribution and the existing one-threshold checks remain in place.

Fresh combined run: **36 tests passed in 0.350 s** (20 scenario tests plus 16 unchanged
`test_model_functional_read` tests). These are local verifier tests, not SDK execution.
Python 3.8 grammar and all 32 local arm/D/policy CLI cells are checked separately;
every fixture report explicitly states `executed_model: false`.

From the isolated source root:

```text
python3 -B -m unittest lin.test_model_split_scenarios -v
python3 -B lin/model_split_scenarios.py --check-fixtures --padding-octet 0
python3 -B lin/model_split_scenarios.py --check-fixtures --padding-octet 1
python3 -B lin/model_split_scenarios.py --build ABSOLUTE_PACKAGE --output NEW_PREFLIGHT --preflight-only
```

After root verifies the compiled core, use the existing private namespace launcher
with that package's **complete required port list**, absolute paths, and a fresh output:

```text
scripts/model/launch_model.sh -p ABSOLUTE_COMPILED_OUT -o NEW_MODEL_OUTPUT -P "REQUIRED_PORTS" -d ABSOLUTE_SOURCE/lin/model_split_scenarios.py -- --build ABSOLUTE_PACKAGE --output NEW_MODEL_OUTPUT --arm combined --delay-ms 5 --padding-octet 0 --case response-first
```

Use the same command for each selected arm/D/policy/case cell. Namespace/environment,
source/artifact identity and constructor readbacks must pass before SDK configuration
or packet sockets. Nothing in a local test or preflight report counts as model execution.

## Remaining limits

No candidate public integrated case has been executed by this implementation lane.
The runner may expose real candidate defects or an unexercised natural-contention
phase; those outcomes must remain failures, with the raw evidence preserved.
The 3000 ms master deadline, partial-response quarantine, genuine kernel retransmission/
zero-window progress, receiver acceptance and hardware behavior are not qualified
by this runner. Existing component and historical c72 results retain their own scope.
The wrap case exercises TCP and transport sequence wrap, not application sequence
15→0. `reset-before-release` currently resets a pending request before injecting a
prepared response or ACK; reset of already retained children before release remains
an explicit coverage gap. Neither gap is claimed as passing.
