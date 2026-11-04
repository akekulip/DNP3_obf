# Actual captured bytes as receiver input

Both current 112-case SDK policies pass. The receiver runner forwards actual
captured x-component bytes; its default software construction is unchanged.
The admitted link-source-0 fixture uses an isolated endpoint with only its two
link-address settings changed. Its OpenDNP3 library, point/IIN validation and
acceptance logic are unchanged. Actual captured point-0 output now passes that
receiver. Integrated N/x/T/E behavior and hardware remain outside this result.

## Input and validation

`load_capture` selects one `-pad1` pair and its corresponding captured `-pad0`
pair from a passed `lin-x-padding-diagnostic-v1` report. Both children must be
present and successful, with observed ingress and an idle model log. It checks:

- Current reviewed full/probe source, driver and fixture hashes; the driver's
  pinned archive/fixture checks run before any endpoint is started.
- The exact compiler-manifest hash and its source snapshots/artifacts, compile
  constants, copied model binding and derived configuration hash.
- Raw-capture-file hash and complete-capture records matching the report's
  actual input/output bytes and observation offsets.
- Fixture input bytes, scoped prepared TEV markers, Ethernet/IP/TCP checksums,
  every DNP3 CRC and complete-fragment reconstruction.

Only `actual_frames_hex` supplies output bytes. The report's `expected_hex`
field is never used to supply an observation; a regression sets every such
field to null and still loads the same actual payloads. The disabled captures
are also checked against the declared native fixture. No expected prepared
payload is substituted for a missing capture.

The independent checker requires native chunks `[292,85]`, prepared chunks
`[316,93]`, frames `[24,292,93]` and application lengths 313/332. It compares the
single original application header and every original application/point byte.
Only the declared G1V2 prefix and final object, at indices 1024..1028, may be
added. The returned provenance includes source/build/driver/fixture/report/raw
and individual observed-frame hashes, plus the receiver/checker hashes and
explicit component-only scope.

`CapturedTransform` sends those exact payload chunks. Before sending each
child, it requires the live outstation frame to equal the captured native
frame byte-for-byte. It does not repair application sequence numbers, IIN,
values, CRCs or framing to make a capture match. Child 0 remains streaming;
failure on child 1 is an error after partial release, with the existing proxy
cancellation behavior. Capture mode permits exactly one READ, preventing the
same transaction bytes from being reused for a later transaction. Both 00/01
point-flag policies are represented in validation; actual receiver results
remain separately required for each policy.

## Commands

Offline input validation, without starting endpoints or a namespace, using a
fresh report produced by the current driver:

```bash
python3 lin/software_receiver_gate.py capture-preflight \
  --capture-report /absolute/path/to/read_padding_diagnostic.json \
  --capture-build results/builds/lin_read_padding_functional_15 \
  --capture-pair receiver0-pad1
```

The result is `captured-bytes-validated`, with `receiver_execution:false`.

For a capture produced from the matching live software fixture, the leader can
run the unchanged binary through the existing private-loopback gate:

```bash
python3 lin/software_receiver_gate.py run --binary /absolute/path/to/FullReadGate \
  --output /absolute/path/to/new-evidence --reads 1 \
  --capture-report /absolute/path/to/read_padding_diagnostic.json \
  --capture-build /absolute/path/to/immutable-build --capture-pair endpoint-pad1
```

The parent/child network-namespace checks still run before any endpoint. Both
TCP legs terminate in the software proxy; P4 TCP mapping, ACK+D, timing
precision, physical traffic and integrated N/x/T/E behavior are not proved.
Successful delivery must continue to report the additional master-visible
indices. No ignored-point or transparency claim is introduced.

## Current actual evidence and limitation

Snapshot39 `lin_read_padding_functional_15_01` is a retained SDK point-octet-0 run
with 108 passed cases. Its report SHA-256 is
`99954ae0287df89a6dd8ce30d4291e8e38ffa3beb0a13b4edbda3ba8e27c3704`;
raw capture `1fdf7e0548ebfdd8762d9e038c15cae876285cf44f4c2db6fbdbfac20223eff0`;
compiler manifest `52445ab0cbf00d9c0dcbec2c4a03150f7f951e47869100e3548c06cf1a8fc8bd`.
At checkpoint70, offline loading of its archive0 pair passed and independently
preserved 89 original points. Those are actual component bytes. Its driver was
`01c29a551e09b28598d101109696f48be4f699ed554384561b340c63c35d142b`.
The current optional-fixture driver intentionally rejects that historical
report as a current-driver input; this does not change its historical result.

That archive uses randomized original measurements and application state. For
example, its application header is `cf81c69a`, and native binary index0 is not
the fixed software endpoint's encoded `0x81`. `FullReadGate.cpp` records
arbitrary received indices, but its outstation database and live transaction
headers differ from this archive. The current archive pair therefore cannot
produce an honest pass by replacing a live outstation response. A live-native
mismatch is deliberately rejected before transmission.

## Optional genuine software-endpoint cases

The next increment adds one pinned fixture,
`lin/fixtures/receiver_02_native.json`, SHA-256
`8239983d8573dd8ba8fcecab4a0d2b2b3369040b72e8f0f79d2515388a15a984`.
It contains the first actual native pair from `evidence/receiver_02`, with
source hashes for both proxy logs, the successful receiver verification and
the run manifest. Both logs must agree on the same native 292/85 response;
their fragment records must match their actual logged piece bytes. The
unchanged endpoint source hash is also checked against that original run.
The first response begins with transport 40 and application header `c0819000`,
matching the fixed live software endpoint.

The driver uses the existing independent `padding_planner.construct_split`
encoder for expected output under both flag policies. The point 0 encoding
must equal the retained accepted software prepared bytes. These generated
bytes are expectations only; actual output still comes exclusively from the
SDK raw capture. `--receiver-fixture` appends exactly four cases,
`receiver0-pad0/1-child0/1`, after the unchanged 108. Reports include the fixture
hash and original source-log/run provenance. The capture loader validates
that optional provenance before accepting the new pair.

```bash
python3 lin/model_read_padding.py --functional --point-octet 0 \
  --receiver-fixture lin/fixtures/receiver_02_native.json --preflight
```

Without the option, both original 108-case sets retain their pinned serialized
digests. With it, preflight reports 112 cases and `model_execution:false` for
each flag policy. The full X source remains 234ad715 and the probe dbf461c7;
the existing policy artifacts 15/16 can be reused. The current driver SHA-256
is `e04c68108e08f1fb602151787bfe2084317105d3cbe1bd2d4eaa86f92e4cf798`.
Fresh SDK 112-case observations and receiver execution are pending. Positive
capture-loader tests must bind to those fresh reports once available, rather
than relabel the older 108-case report with the new driver identity.

## Verification

At checkpoint70, thirteen new tests plus the existing receiver/catalogue tests
passed: 33 tests in
2.324 seconds. They include source/build/driver/fixture/raw-capture tampering,
modified compiled artifacts, CRC-valid original-byte changes, live-native
mismatches, captured-only output, no expected-byte substitution, and a
preflight that starts no processes. The new tests failed before the loader was
implemented.

For the optional-fixture increment, 55 core x/diagnostic tests pass in 8.768
seconds, including four new fixture/default-conservation tests. Another 21
tests cover the unchanged default receiver/catalogue paths and intentional
historical-driver rejection. Current positive capture validation is waiting
for the leader's fresh source-bound report. Changed Python files parse under
Python 3.8 grammar. No missing SDK result is represented by fabricated observed
bytes or an all-pass capture-gate claim.

```bash
python3 -m unittest discover -s lin -p 'test_*receiver*.py' -v
```

This lane ran only local unit/preflight checks. It did not start Linux
endpoints, an SDK model, a compiler, SSH, hardware or commits.

## Genuine fixture SDK rejection (retained, not receiver success)

The leader's actual `lin_read_padding_functional_15_02` attempt stopped at
preflight: a relative `--receiver-fixture` path resolved from the model output
directory. Fresh launches must pass its absolute source-tree path. No packet
result is claimed for that attempt.

With the absolute path, actual `lin_read_padding_functional_15_03` passed the
original 108 cases and rejected case 109, `receiver0-pad0-child0`, without any
output frame. The report SHA-256 is
`8fdefe7ec098b643550c9c90e5fd6b6daa8fa7a41acbb8efba036d6a07267622`;
raw capture `b02ffa32096a188b221f30eb20bd569ed223487937345b6669e031842291efc4`.
Its current driver is e04c6810 and its X source remains 234ad715. The sent
359-byte private carrier was observed at ingress; expected output was 374
bytes. No actual output was substituted or repaired.

The actual case trace records `m.in_rb0 = 0x993a`, then a
`split_first_profile` miss with `hdr.dl.src = 0x0a00`. All other profile key
fields match the archived row. The genuine software endpoint's first link
header is `0564ff4401000a005aeb`; the archived fixture uses
`0564ff44010000002b9f`. The row admits only the archived link source 0.
The compact tail also reconstructs a fixed source-0 link header, so merely
adding source 10 to the first-child row would be incomplete and unsafe. Both
children need the same admitted link profile. The P4 source-0 bound is retained;
no new carrier marker or source-10 profile is added. The four genuine fixture
cases remain in the matrix. A separately configured source-0 software endpoint
now supplies matching genuine native input, without rewriting captured packets.

## Matching genuine source-0 input (current optional fixture)

The leader's actual isolated source-0 endpoint run passed four native/prepared
READs using binary 7136bc6d and configured source d3ca01. The only C++ changes
are the two link-address settings; all point/IIN/acceptance logic is preserved.
New `lin/fixtures/receiver_source0_01_native.json` has SHA-256
`ae59acb093d96a10cf7d34d9e8e9eb5f6710885d7d16e1b5344e64a1c456c680`.
It pins actual first-scan 292/85 native and accepted 316/93 prepared chunks,
both proxy logs, run/verification and source/binary/build manifest provenance.
Its configured build manifest SHA-256 is
`2a9d49a2a6c96631d1520c0672acbde895dfead22a233381cc552a3fc6944a53`.
The old source-10 fixture and failed SDK15_03 report remain unchanged.

The optional loader audits actual configured source/header/object/binary/log
files and verifies that the independent point-0 encoding equals actual accepted
software bytes. Both flag policies append exactly four cases to unchanged
default108 matrices. This is genuine software input and expected SDK output,
not a P4 output observation. Current driver SHA-256 is
`73868cec8c582f50a23336a0d15f5cf2d39f159551fe338e9f1c47d804e1086f`.

Actual SDK launches must pass the fixture's absolute source-tree path. The
existing compiled X/probes234ad/dbf461 can be reused because P4 was not changed.
Capture-loader positive tests will be rebound only after fresh all-pass actual
SDK reports exist. No expected bytes are substituted for observations, and no
failed case is omitted. The 57 core and29 selected receiver tests pass locally;
Python3.8 grammar passes. The SDK and captured-output receiver gates remain
pending root execution.

## Current actual SDK and captured receiver results

Snapshot48 contains both all-pass reports with the current driver 73868 and
genuine source-0 fixture ae59:

- Point 0: `results/models/lin_read_padding_functional_15_04`, all 112 pass;
  report SHA-256 `0badadf62ff932152da4ecc1b364d15430dc8e67738fb1b38b2583620a454468`,
  raw capture `2b41d85b6a381b4aa75ccd4e92e97c8608812c0641d1c5876664569ec39a8e42`.
- Point 1: `results/models/lin_read_padding_functional_16_02`, all 112 pass;
  report SHA-256 `34733a647580725bceea8afab6b96677b7249a0198f044f97a0d5719de88e2ff`,
  raw capture `67e8ee44cb5560258ae57162d555c4b39652f1e7e9b9b2d29e3238817fff51e6`.

Both retain unchanged P4 source 234ad/probe dbf461 and all original 108 cases,
plus the four genuine source-0 native/prepared child cases. The leader's actual
model logs contain no error lines. These are x-only construction results before
T; N ownership, E mapping, ACK+D scheduling and TCP-progress gates remain separate.

`evidence/captured_receiver_source0_point0_01` passes one native/prepared READ
using actual SDK receiver0 payload chunks with no reconstruction. Its
verification SHA-256 is
`08a94196f2e9c625a7670b0857f31b9186694e653872742dbf24fe03d114860a`;
run manifest `f875305882f9a6311610cfece7407ea3f728e50b46d7831955cb99d4c399fa19`.
Snapshot49 also contains the passing point-1 run at
`evidence/captured_receiver_source0_point1_01`. Its verification SHA-256 is
`d36904637199ee712c525f7b1fc0eb194e2a5090339564b2b1244fd84c1ea87a`;
run manifest `0667ea29ea1e9933fdd76191ef9e7eeceb49f5fc5dfd95541eda7b73804877ff`.
It uses the actual SDK16_02 receiver0 chunks. The binary 7136/configured source
d3ca and original library b7fe are bound in both runs. Original points/flags
are preserved and indices 1024-1028 are visible to the master with the selected
point policy. This does not establish ignored-point transparency.

Positive capture tests now bind to actual current SDK15_04, and additionally
check the genuine pair for both SDK policies. A further regression compares
actual receiver proxy chunks for both point policies directly with actual SDK
frames, then recomputes receiver evidence verification. It uses no expected
byte as output. The full capture-input module passes all 24 tests in 2.659
seconds; Python 3.8 grammar also passes. The old
SDK15_01 driver-binding rejection and unsupported source-10 SDK15_03 failure
remain explicit negative evidence. The stale positive test failed before
rebinding; no bindings or observations were fabricated.

This establishes component padding and unchanged OpenDNP3 receiver acceptance
for both point policies. It does not prove integrated N/x/T/E behavior, P4 TCP
mapping, ACK+D scheduling, constrained-window progress or hardware behavior.
Gate, driver, fixture, P4 and helper are frozen. This test lane ran only local
checks and inspected retained evidence, without starting compilers, models,
endpoints, SSH, hardware or commits.

## Native-first48 / compact-tail35 capture input

Snapshot54 adds actual `lin_read_padding_functional_19_01`: point 0 passes all
398 SDK cases using source
`3ee226fb469b915203c7c8b1c70245b9acb12c98ca26a76331ea042769766bd2`, probe
`17d429b3ddd9511c585c814585ad0d09b8ce516bedb886cc2d5f7787b8071fb2`, and
the same genuine source-0 receiver fixture ae59. Its raw-capture SHA-256 is
`51834460669652ab3e32bc212aa33a1d4f7d806e023c69eccdb0146fe588a339`;
compiler manifest SHA-256 is
`6ac0b675dad649f81e8f28ac0b412e999daaf7665024eb0ede03c968dd50947d`.
These are retained actual model observations, not regenerated expected output.

The receiver checker now has one explicit additional ABI branch. A report
declaring any adapter metadata must bind all three reviewed fields: carrier
`native-first48-compact-tail35-v1`, adapter
`720ac490049542333cabd2953c6135e0c45ac706386d5341a58fbf2594fe4b41`, and
reference driver 73868. The adapter file itself must match its pinned hash.
Its private instance of the original driver supplies the exact 398-case matrix
and source/probe preflight. Existing compiler, source snapshots, artifact,
model-config, raw-capture, fixture, header/provenance and independent complete
fragment checks remain required. The three adapter fields are included in the
returned capture provenance. Reports without adapter metadata continue through
the earlier 234ad path, including its historical negative cases.

Five new tests were written first: the valid new report failed the old
source binding before implementation. All 29 capture-input tests now pass
locally in 5.435 seconds, including the unchanged 24 earlier tests. They check
actual archive and genuine receiver chunks, missing/altered ABI fields,
changed adapter file identity, altered source/driver/fixture/compiler bindings,
and independence from report `expected_hex`. Observed chunks are read only
from actual raw frames; they are neither normalized nor replaced. The unchanged
independent decoder verifies original bytes/points, 377-to-409 geometry and CRCs.

Actual point-1 results and receiver execution for this new ABI are pending in
this checkpoint. The earlier successful receiver runs remain historical
234ad results. This extension itself runs no SDK model, endpoint, namespace,
compiler, SSH, physical port or relay operation, and makes no integrated timing
or TCP-progress claim.
