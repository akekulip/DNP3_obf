# Catalogue receiver gate: isolated software fixture

This gate tests whether the unchanged retained OpenDNP3 master accepts the
planner's additional static points across its initial nine-type catalogue.
The recorded isolated Linux execution passes all three cases. Independent
local replay of the retained verifier and a separate raw-capture/byte check
confirm qualifier `01` acceptance for the nine types and the tested flag
policies. Eight construction/adapter tests also pass; those tests are separate
from the endpoint observations.

The gate sends integrity READs only, to software endpoints on private loopback.
No SELECT/OPERATE, physical relay traffic, switch deployment or new P4 support
is involved. Accepted additional points are visible to the master; acceptance
does not establish that they are ignored or semantically transparent.

## Reuse and exact scope

The fixture reuses `software_receiver_gate.run_case` and `serve` for the endpoint
launch, stream framing, bounded socket I/O, readiness, cancellation and cleanup.
A process-local, scoped transform-class hook adapts that existing proxy to
buffer one complete native application fragment and then emit a constructed
response. The original class is restored even if a case fails. No existing
source file, endpoint binary, library, master callback or acceptance behavior
is edited. Buffering here is a software-planner qualification technique; it is
not an implementation or proof of the P4 streaming/progress contract.

Three cases run in one private namespace: native, combined catalogue with
explicit flags `00`, and combined catalogue with explicit flags `01`. Each case has
its own endpoint processes, one integrity READ, two kernel TCP connections,
raw capture, proxy log and unchanged-master JSON record. One response per flag
policy exercises every catalogue type together, avoiding a new networking or
proxy implementation and a separate run per type.

`characterize_fragment_series.retained_identity` checks the pinned original
build manifest, binary, shared library and endpoint source hashes before and
after execution. Its namespace guard requires a different network namespace
from the parent, only `lo`, and only loopback addresses/routes. The new gate
requires a parent namespace identity, refuses non-Linux execution and inherited
dynamic-loader overrides, and never falls back to host networking. The source
hashes of the recorded project helpers are checked before/after the run.

## Constructions, reservations and flags

The native large response has 313 application octets and 89 original points.
For each combined response, the gate calls `plan_padding` nine times. Each call
permits only one group/variation, a single synthetic point, one added header,
qualifier `01` and a distinct reserved index. This is a forced receiver-coverage
construction, not a claim that the planner selected an optimal mixed-type
policy for a workload. Every returned construction manifest is retained.

| Object type | Receiver key | Reserved index | Point bytes | Explicit flag byte |
|---|---|---:|---:|---|
|G1V2|`bi:1024`|1024|1|00 or 01|
|G10V2|`bos:1025`|1025|1|00 or 01|
|G20V1|`ctr:1026`|1026|5|00 or 01|
|G20V2|`ctr:1027`|1027|3|00 or 01|
|G30V1|`ai:1028`|1028|5|00 or 01|
|G30V2|`ai:1029`|1029|3|00 or 01|
|G30V3|`ai:1030`|1030|4|Not encoded|
|G30V4|`ai:1031`|1031|2|Not encoded|
|G30V5|`ai:1032`|1032|5|00 or 01|

Distinct indices avoid conflating a semantic point across multiple variations
and avoid the original master's map overwriting one observation with another.
This does not resolve the separate question of how repeated semantic indices
across variations should be admitted by a general padding policy.

All synthetic values are zero. Flagged types carry exactly the requested `00/01`
octet, including zero binary state. G30V3/V4 have no flag octet: their zero
values are validated, and the master's observed flag values are reported
without presenting them as transmitted flags. The two flag runs therefore
cover 16 distinct type/explicit-flag constructions: seven flagged types twice
and two unflagged types once, with the unflagged encodings repeated in the
second combined response.

Qualifier `00` has one-octet indices and cannot represent any of the prescribed
reserved indices 1024–4095. Each planner call also records an exact-target
qualifier `00` attempt as `unreachable`. No such response is sent, and no receiver
qualification is claimed for qualifier `00`. This is an encoding/reservation
constraint, not evidence that a receiver rejects legal qualifier `00` objects
with lower indices. The test does not change the reserved-index contract to
make those cases pass.

The captured complete application response is the original 313 octets followed
by nine seven-octet object headers and 29 point-data octets: 405 application
octets. Canonical transport framing gives two frames `[292,187]`, 479 aggregate
TCP-payload octets: `405 application + 2 transport + 20 link-header/header-CRC
+ 52 data-block-CRC = 479`. One application header and every original object
octet are preserved. Both prepared captures match this byte accounting. These
frame lengths are DNP3 link-frame lengths, not TCP segment sizes.

## Execution commands and evidence

Run from `/home/philip/Projects/DNP3`. The output directory must
not exist; use a new suffix for another execution.

```bash
python3 -m unittest discover -s lin -p 'test_catalog_receiver_gate.py' -v
env -u LD_LIBRARY_PATH -u LD_PRELOAD python3 -B lin/catalog_receiver_gate.py run --output results/lin_runs/validation/catalog_receiver_01
```

No rebuild, dependency installation or download is needed. The default manifest
is `evidence/archive/full_read_endpoint/retained_build_manifest.json`; the
original master/outstation binary is
`/tmp/claude-1002/full_read_build_01/build/full_read_gate`. Its recorded SHA-256
is `34d0ebbec5eaf6b2c6700b1312fea801f3ad7c6cfa5e12f39d528a4b6f3fe87f`, and the
shared-library SHA-256 is
`b7fe21bdbe57896da3b658cd18ca8a7d6fd57d43bb19953efb0c0ba3ea5380bd`.
The pinned OpenDNP3 commit is `4648fcb898456d1cb70b5baecc38cc256c859c2e`.

The outstation binds `127.0.0.1:20000`, the proxy binds `127.0.0.1:20001`, and the
unchanged master connects only to the latter. `dumpcap` captures both ports
on `lo`. Exact endpoint/capture arguments are saved in each case's
`verification.json`; the outer `run.json` records `unshare -rn`, return code,
and source hashes. Each case retains `capture_ns.pcap`, `dumpcap.log`,
`endpoint/{master.log,outstation.log,proxy.jsonl,stop}` and verification or
failure evidence. Endpoint deadlines and the outer process-group deadline
are bounded.

Verification independently reconstructs TCP streams on both proxy legs from
capture sequence intervals, checks link/data CRCs, transport reassembly and
the matching application sequence. It compares both captured requests,
captured native/output responses and the proxy's actual serialized images.
It requires the native 89 source-defined points, unchanged native application
bytes, precisely the nine declared additions, zero synthetic values, exact
transmitted flags, no IIN2 errors, one completed master callback and one task
SUCCESS. The master must record every original and additional point. An
omitted or rejected added point is a failed gate.

The native case supplies a fresh IIN comparison. A prepared case introducing
additional IIN outcomes fails. The gate reports the receiver's flag values for
unflagged variations without inventing a wire flag or modifying the master
to force a preferred result. Captured timestamp encoding is recorded; no
timing precision or performance result is inferred from this test.

## Recorded run and independent verification

The retained run is `evidence/catalog_receiver_01/`. The outer `run.json`
records exit code 0, `hardware: false`, `unshare -rn`, and identical source
hashes before and after execution. All nine recorded source/helper hashes
also match the files in this local snapshot. The retained binary/library
identity checks are true before and after the Linux execution; the local
replay does not claim to rehash those remote executable files.

`namespace.json` records parent `net:[4026531840]` and child
`net:[4026532619]`, with only `lo` and loopback addresses/routes. Every case's
capture contains 22 packets; each capture log reports 22 received and zero
dropped. The full captures contain both proxy legs and directions.

| Case | Native application | Master-facing application | Master-facing DNP3 frames | Receiver result |
|---|---:|---:|---|---|
|`native`|313 B|313 B|292 B + 85 B|Original points; SUCCESS|
|`catalogue00`|313 B|405 B|292 B + 187 B|Original points plus all nine additions; SUCCESS|
|`catalogue01`|313 B|405 B|292 B + 187 B|Original points plus all nine additions; SUCCESS|

All cases have one completed master callback, one integrity READ and IIN
`9000`, matching the fresh native control. The captured request bytes match
across the proxy, with application bytes
`c0013c02063c03063c04063c0106`. No command operation is sent.

Independent replay calls `verify_case` on each raw capture/master/proxy record
and compares every reproduced field against the retained verdict. A separate
in-memory parser reconstructs the TCP byte streams by sequence interval,
checks each link/data CRC using the DNP3 CRC polynomial, strips the transport
headers, and checks the appended bytes against an explicit nine-type vector.
It does not use the planner to generate its expected suffix. Both response
transport headers are `40,81`: FIR on the first frame, FIN on the second,
sequence 0 then 1. The single application header and the original 313-byte
application prefix match exactly.

The suffix is exactly nine seven-byte qualifier-`01` headers at indices
1024–1032 followed by their declared point widths, totalling 92 bytes.
For the seven flagged types the captured flag byte and the master's recorded
flag both equal `00` or `01` as requested. G30V3/V4 contain only zero values,
without a flag octet; the unchanged master reports flag 1 for both in both
runs. All added values are zero. The original 89 point values and flags are
unchanged; each prepared master record contains precisely the nine additional
keys listed above. The added indices are visible, not ignored.

The verifier can be replayed without starting an endpoint or accessing the
original executable, from the source directory containing the evidence:

```bash
python3 -B - <<'PY'
import json
import sys
from pathlib import Path
sys.path.insert(0, 'lin')
import catalog_receiver_gate as gate
root = Path('evidence/catalog_receiver_01')
for name, flag in [('native', None), ('catalogue00', 0), ('catalogue01', 1)]:
    actual = gate.verify_case(root / name, flag)
    saved = json.loads((root / name / 'verification.json').read_text())
    assert actual['status'] == 'PASS'
    assert all(actual[k] == saved[k] for k in actual)
    print(name, actual['status'])
PY
```

The following hashes identify the observed evidence, rather than constructed
expected results. Paths are relative to `evidence/catalog_receiver_01/`.

| Artifact | SHA-256 |
|---|---|
|`run.json`|`52b8c14f8fadcb0e7ffdac8ba9cc96960aefe41c0b2e7e873fa39d3ec5d118cc`|
|`verification.json`|`05dce1cf0394a8781d8ebc2b1976334276fb9e591f3079ba67a8256f4bbf1879`|
|`namespace.json`|`25e2c4298aa3bd9394afba88c2a59956ce0eeca21a496002e980b939a21ff1cd`|
|`native/capture_ns.pcap`|`debf6fdf2f4347013bcb536779c7d40817a2d382034542e2267484ccd8c195e0`|
|`native/endpoint/master.log`|`5cefda116d2131fd0051a11785f330b43c8dd626cf3e60199ab49f3105f25578`|
|`native/verification.json`|`ec8e2dc3d220b40c64ca0fa86b818a0b06a80f970d0cc9643b3aab560169b629`|
|`catalogue00/capture_ns.pcap`|`8d5076e12072199f3ce597f5e6066ddcbb5b4e9d6d6ecaa3bff38835225772ba`|
|`catalogue00/endpoint/master.log`|`fbfd2926f6cb758667c85de86e9cc96544f6a170e25cd60565a537fdcf061b7a`|
|`catalogue00/verification.json`|`c09bb497a86c024a57b7eb4dcf95f8ad5823e29ec53af3861e06968645b25d6d`|
|`catalogue01/capture_ns.pcap`|`b8cfd7c86281b6d2b98358fcd4ceac7469a5b2d40b6081cbd5c61bf76bbf3e12`|
|`catalogue01/endpoint/master.log`|`2d7e5069fbdf047de1ef12b0a6d511cd0e498b41bf2babb61464ee8b64829312`|
|`catalogue01/verification.json`|`3e50a708a75bdfc1f0611e27dcf8f952c83f8b2f5745182f03ba655090605f50`|

## Frozen source identities and local checks

| File | SHA-256 |
|---|---|
|`lin/catalog_receiver_gate.py`|`1430551ce88d1d95314d7f099b7519436683c247416b9b2817ca88a1d571d267`|
|`lin/test_catalog_receiver_gate.py`|`3f7de3cb7b46e9e729eebbd44428647916ebbc9ae2a307e2001edbdd4726c702`|
|`lin/padding_planner.py`|`ead62712d95074e9873fd26fe5e8874312f9c34f2fdaf9f65fe6a558999b1931`|
|`lin/software_receiver_gate.py`|`9973a61bde12c575ef5132499c15047fb5e927a964ca414e88d5e6cc73aa88e4`|
|`lin/characterize_fragment_series.py`|`f5210f63fde55b0691175cb0a170f35077520875fc5bb029d8c2d75a767facdb`|
|`lin/fragment_series_fixture/analyzer.py`|`b7ab7fc7deb32060962fac696649b91bbf7476ae9df91945e61fa31f43d72162`|
|`scripts/model/dnp3_std.py`|`31d3e1cc9ae68de346fa814d78bad896eefdc73cedb89a0ef6ecf56916f5c67a`|
|`evidence/archive/full_read_01/fullread.py`|`834f03882237f843464e8912d3c36796a813ae77b5fb1fd0b1f4763614c9432b`|

Eight local tests pass. They check exact constructor output against an explicit
nine-type byte vector for both flag policies, the 405/479 byte arithmetic and
frame lengths, unique receiver keys, no-flag variants, whole-fragment buffering,
native wire preservation, restoration of the existing transform class after
failure, invalid flag policy and namespace/platform refusal. CLI help runs,
and both new Python files parse under the Python 3.8 grammar. The eight tests
were rerun successfully during the independent evidence review. Actual
unchanged-master acceptance, observed flags and capture values are qualified
only to the recorded cases above.

## Remaining boundaries

This passing run establishes only this unchanged OpenDNP3 receiver's behavior
for one fixed native response and reserved-index contract. It does not qualify
other masters, show that synthetic points are ignored, settle same-index
cross-variation semantics, qualify qualifier `00` at those indices, or advertise
the software catalogue as P4 support. The proxy uses two independent kernel
TCP connections and buffers a complete fragment; it proves no P4 sequence/ACK
translation, ACK+D scheduling, zero-window progress, retransmission recovery,
or hardware behavior. Compiler and model gates remain separate.
