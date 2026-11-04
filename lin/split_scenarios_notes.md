# Additional public-port split READ gate

Status: implemented and locally tested; **integrated SDK execution is unrun**.
Run only after the integrated N/x/T/E core compiles and its package/build checks pass.
This is a separate runner. The existing functional, kernel and legacy 17 drivers,
shared configuration/packet helpers, P4, runtime package and presentation retain
their existing traffic/configuration behavior. The focused functional driver's
timing verifier is now the shared strict implementation described below; the kernel
driver changes only its frozen functional-source hash.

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
more cases; omitting `--case` selects all ten. Repeated case options are deduplicated
and run in the fixed order, with TCP wrap first to avoid a serially stale near-wrap SYN.
The new `reset-retained` case requires a timing-enabled arm: selecting it with
`off` or `size` explicitly returns **unexercised**. Select the other cases explicitly
when running those two arms; a timing-disabled passthrough cannot qualify retention.

## Cases and required observations

| Case | Required evidence |
|---|---|
| `wrap` | Fresh near-wrap client/server TCP ISNs, transport sequence 63→0 (prepared 63→0→1), both delivered child images and translated final ACK. |
| `application-wrap` | Two complete READ exchanges on one TCP connection, independently decoded request/response application sequence 15 then 0, both child images and mapped ACKs for each exchange. Timed arms require separate strict shared-D proofs, one connection epoch and distinct transaction tags/T generations. |
| `response-first` | Both child images prepared at T before the matching genuine server-direction ACK; ordered public release, one ACK commitment, one shared threshold. |
| `tail-first` | Tail prepared before first, withheld until predecessor readiness, then both released in child order. Rejection or absent tail preparation is a failed/unexercised gate. |
| `retry-busy` | Three byte-identical waiting-request retries forwarded exactly, a different pending READ blocked, a public two-child response burst, an actual N `busy_retry*` action and actual T duplicate-request branch. No observed contention means **unexercised**, not PASS. |
| `reset-before-release` | Pending READ reset, observed N close action, genuine three-packet reconnect, both old children and old client/server ACKs rejected during a fresh READ, successful fresh completion. |
| `reset-retained` | Before any genuine server ACK, both actual prepared/admitted T children and matching held rewait capsules observed. No first release or ACK commitment. A genuine public RST must produce the matching T `close_epoch`/`live_reset_gen` handoff and flush both old held children. Empty terminal output, genuine reconnect, stale-input rejection and successful fresh completion remain mandatory. Timed arms only. |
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

The reviewed scenario freeze passed **36 tests in 0.350 s** (20 scenario tests plus
the prior 16 focused tests). Independent review also rejected 439 single-byte
mutations across the held-release prefixes. These results concern the two repaired
proof/teardown defects and do not qualify SDK execution.

The same payload-substring defect was then reproduced in the old focused driver's
`timing_proof`: its new foreign-identity regression failed before the repair. The
strict implementation now lives in `model_functional_read.py`; the scenario's
`prepared_rows` and `shared_threshold` are thin delegates after frozen-import
verification. Genuine ACK IP/TCP checksums are checked there with standard-library
arithmetic, avoiding a kernel-helper import cycle. Its old proof output fields
(`configured_gap_units`, `first_to_completion_ns`, `scope` and release port/actions)
remain available alongside the additional identity evidence.

Static log records lack LiveIngress ordinals, so the focused proof assigns missing
ones from their actual list order without changing the input records. An incomplete
live hex dump remains unready; absence of either complete prepared prefix cannot
produce a passing proof.

Current source pins explicitly migrate the focused helper from `17501d07…` to
`7cea6b90…`, and the kernel helper from `1d535e27…` to `381ba7b4…`. Replacing only
the kernel's new functional hash with its prior hash reproduces the exact original
kernel SHA-256; no kernel behavior changed. Historical evidence and its old pins
were not rewritten.

At timing-verifier promotion, the combined run passed **61 tests in 2.496 s** (20 focused, 20 scenario
and 21 kernel tests). All five affected Python modules parse under Python 3.8.
All 32 scenario arm/D/policy CLI cells and both focused padding-policy fixture
checks pass locally; scenario reports state `executed_model: false`.

## Explicit application-wrap and retained-reset extension

The earlier TCP/transport wrap case did not explicitly qualify application sequence
wrap. The frozen fixtures are randomized samples, so a sample ID is not an application
sequence. Independent decoding shows sample **0** has application sequence **15** and
sample **7** has sequence **0**, in both native and prepared images. The new case uses
those original bytes without rewriting fixtures or their CRCs. It completes the first
exchange, advances client/native/output TCP intervals, and sends the second request
on the same connection. Each exchange independently checks complete delivered bytes,
request/response sequence agreement, exactly-once expansion and mapped ACKs. Each timed
exchange gets its own genuine ACK/shared-D proof through the unchanged `7cea6b90...`
focused verifier. The connection epoch must stay the same while transaction tag and T
generation change. TCP and transport wrap remain separately tested by `wrap`.

The earlier `reset-before-release` case resets only a pending READ; it remains intact.
`reset-retained` instead submits both original response children through public port 64
without sending their genuine server ACK. Its bounded live wait requires both complete
prepared TEV prefixes at T port 180, each actual `admit_split_response` action, and both
matching held/re-wait returns at port 182. Exact ladder role/child, nonzero common T
generation, connection epoch, retained N TEV/tag, native TCP intervals, complete available
headers and payload prefixes are checked. N `wgen` is not equated with T generation.
An incomplete log dump, missing child/admission/re-wait, observed genuine server ACK,
ACK commitment or first release cannot satisfy this phase. Public captures must still
be empty before the reset; no register or private carrier is seeded.

After the public master RST, the new proof requires its exact public record and scoped
T reset record for that old epoch, executing both `close_epoch` and `live_reset_gen`
after the retention observation. Both matching old held capsules must then show
`drop_old_epoch` or `flush_response_stale`. A later response release fails. The existing
bounded model-idle/empty-terminal check remains active. Only then does the case perform
a genuine reconnect, reject old response children and client/server ACKs, and complete
the fresh transaction. It does not claim a 3000 ms missing-tail quarantine test, a reset
of an ACK already held at T, real kernel TCP progress or hardware qualification.

The required observables are exported in fixture/preflight/result reports. They are
requirements, not a coverage result: a missing observable remains failed/unexercised.
The new case is intentionally unexercised in timing-disabled arms. No extra traversal,
timing algorithm, altered D, proxy ACK, application CONFIRM, P4 or shared-helper change
is part of this source extension.

### Local extension freeze

| File | SHA-256 |
|---|---|
| `lin/model_split_scenarios.py` | `0f5c95e7649f02c30b0435710f224caed45a8d854514d5597528a29ced9780ee` |
| `lin/test_model_split_scenarios.py` | `d7f9f7ece947f65a01cfb148306863fdaa333b7a3b2f27b051a0184200194b67` |

The new evidence/flow tests failed before implementation because the new helpers and
case paths were absent. After implementation, the focused/scenario/kernel unit suites
passed **71 tests in 2.345 s** (20 focused, 30 scenario, 21 kernel). New checks cover the
original 15→0 fixtures under both point policies and native/prepared images, actual
sequence mismatch rejection, two-exchange interval/growth progression across all four
arms, explicit timing-disabled noncoverage, retention before reconnect/ACK, absent and
foreign/incomplete child capsules, admission and native-interval binding, early release
or ACK, exact public/T reset identity, both old-child flushes and release after reset.
The mocked build-preflight unit test checks report requirements and proves SDK setup
is not called; it does not establish a usable compiled artifact.

All **32** arm/D/point-policy fixture CLI cells passed locally with ten selected cases,
decoded application progression `[15,0]`, explicit expected observables and
`executed_model=false`. Both owned Python files pass Python 3.8 grammar parsing.
These are verifier/fixture results, not ten executed SDK scenarios per cell. Actual
compiled-artifact preflight and SDK execution await a fitting integrated candidate;
no such run was performed for this freeze. Existing retained evidence is unchanged.

From the isolated source root:

```text
python3 -B -m unittest lin.test_model_functional_read lin.test_model_split_scenarios lin.test_model_kernel_read -v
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
The original `wrap` case covers TCP and transport sequence wrap, and the original
`reset-before-release` case resets a pending request. The additional `application-wrap`
and `reset-retained` cases now require the previously missing application 15→0 and
already-retained-child reset observables. Their source/fixture tests pass locally;
their actual integrated model coverage remains unqualified until those cases run.
