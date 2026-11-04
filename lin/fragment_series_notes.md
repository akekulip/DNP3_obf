# Confirmation-dependent application-fragment series: offline fixture

The separate software outstation produced a three-application-fragment response;
the unchanged master sent two matching genuine application CONFIRMs and received
all original points. The isolated build/run and capture checks passed. This is
one software characterization run. It adds no P4 support and sends no physical
testbed traffic. Synthetic parser tests are reported separately below.

## Retained evidence and the missing case

The archived `native_integrity_large.pcap` contains one application fragment
carried in two complete DNP3 link frames, with TCP payloads `[292, 85]`. That
capture is not evidence of a wait for an application CONFIRM. The retained
endpoint source uses its default transmit-fragment size. That older archive did
not supply a genuine confirmation-requesting application-fragment series; the
separate fixture below fills that characterization gap.

The original endpoint build manifest pins OpenDNP3 commit
`4648fcb898456d1cb70b5baecc38cc256c859c2e`, master binary SHA-256
`34d0ebbec5eaf6b2c6700b1312fea801f3ad7c6cfa5e12f39d528a4b6f3fe87f`, and
shared-library SHA-256
`b7fe21bdbe57896da3b658cd18ca8a7d6fd57d43bb19953efb0c0ba3ea5380bd`.
The original source SHA-256 is
`352310bfbcb54831b36119b84369dcd836f122d1afcd938cfb6b4021a710c5f1`.
`evidence/archive/full_read_endpoint/retained_build_verification.json` records
the parent's fresh original-binary/library/source checks. Each fixture build
and run repeats its own identity checks; the retained verification alone is
not sufficient to pass a new run.

## Surgical outstation change

`lin/characterize_fragment_series.py build` creates a new source copy and
executable in a new validation directory. It makes exactly two insertions:

1. Reject roles other than `outstation` before constructing the manager.
2. Set `config.outstation.params.maxTxFragSize = 128`.

The fixed large database, point values, flags, object types, original master,
request construction and receiver callbacks remain unchanged. The fixture
does not synthesize TCP ACKs or application CONFIRMs. The separate executable
links the original verified shared library. Before compilation, every retained
project include file is compared byte-for-byte with `git archive` of the pinned
commit. Compiler arguments and all source, header, library and binary hashes
are saved in `build.json`. No library rebuild, dependency download or installation
is needed.

The pinned `OutstationParams.h` declares `maxTxFragSize` but states no minimum
in that header. The separate run successfully produced application fragments of
125, 124 and 77 octets, each below the configured 128-octet maximum. This confirms
this particular software configuration, not a universal minimum fragment size.

## Unchanged-master invocation

The original `RecordingSOEHandler` completes one callback for each application
fragment. Its main loop can proceed after the first callback. To avoid ending
the process at that point, the unchanged binary is invoked for one integrity
READ with a 1000 ms post-read pause:

```text
full_read_gate master 127.0.0.1 20000 STOP_FILE 1 integrity 1000
```

The pause is an invocation setting. It changes no protocol acceptance or master
code. It is not evidence of completion: the gate separately requires a captured
final application FIN, original-master task SUCCESS, and all 89 expected points
with their unchanged values and flags. An incomplete series fails rather than
being treated as complete because the process returned zero.

## Isolation and exact commands

The following commands reproduce the recorded build/run paths from
`/home/philip/Projects/DNP3`. The directories now contain the first
execution and must not be overwritten. Choose a new directory suffix for a
subsequent execution; the runner rejects an existing output directory.

```bash
python3 -m unittest discover -s lin/fragment_series_fixture -p 'test_*.py' -v
python3 lin/characterize_fragment_series.py build --work results/lin_runs/validation/fragment_series_build_01
python3 lin/characterize_fragment_series.py run --build-manifest results/lin_runs/validation/fragment_series_build_01/build.json --output results/lin_runs/validation/fragment_series_run_01
```

The runner starts `unshare -rn` and verifies that its network namespace differs
from its parent's, contains only `lo`, and has only loopback addresses/routes.
It fails closed if those checks fail. Both endpoint arguments are fixed to
`127.0.0.1:20000`. It refuses inherited dynamic-loader overrides and never falls
back to the host network. `dumpcap` records both directions on `lo` to a classic
PCAP. Process deadlines and cleanup are bounded; an outer timeout kills the
separate process group. No proxy is involved.

The new outstation uses `large`, a 15 s lifetime and a stop file. The original
master issues one integrity READ and waits as described above. Preserve
`build.json`, `build.log`, `namespace.json`, `outer_run.json`, `run.json`,
`capture_ns.pcap`, `dumpcap.log`, endpoint logs and `analysis.json`, including
failures. A timestamp format of nanoseconds denotes file resolution, not clock
accuracy.

For an independent capture re-analysis:

```bash
python3 lin/characterize_fragment_series.py analyze --capture results/lin_runs/validation/fragment_series_run_01/capture_ns.pcap --master-log results/lin_runs/validation/fragment_series_run_01/master.log --output results/lin_runs/validation/fragment_series_run_01/analysis_repeat.json
```

## What is checked and reported

The analyzer reconstructs directional TCP byte streams using native sequence
intervals, checks exact retransmission overlaps, verifies every DNP3 link/data
CRC, reassembles transport segments and records application FIR/FIN/CON/UNS and
sequence fields. A TCP ACK and a link-layer ACK cannot stand in for an
application CONFIRM. Each nonfinal response must request confirmation, and a
matching original-master CONFIRM must be completely captured before the next
response fragment begins. CONFIRM matching uses the application sequence and
UNS bit, the required two-octet application header, and FIR/FIN.

The gate decodes the expected 89 points independently from captured response
object bytes and compares their values and flags to both the retained fixture
source and the unchanged master's JSON. It rejects duplicate delivered points,
unconfigured object types, failed master tasks and nonzero response IIN2 bits.
It requires one complete captured READ series and validates original identities
before and after execution.

The report retains each captured TCP time/sequence/ACK/payload, link-frame
construction, application-fragment size/control field, matching CONFIRM and gap.
It reports request-to-first/completion times and first/completion CLRT measured
from the first genuine server TCP ACK covering the request. If that ACK is
piggybacked with the response, the report marks it; a resulting zero CLRT is
not concealed. Per-boundary gaps include fragment-completion to next-fragment
start, fragment-completion to matching CONFIRM start, and CONFIRM-completion to
next-fragment start.

Capture order supports an ordering statement. It does not, by itself, establish
the cause of a delay, prove how long an internal stack waited, or quantify
hardware timing precision. This is one isolated software response, not a CLRT
distribution, a benchmark, device identification or P4 qualification.

The bounded analyzer accepts in-order TCP data with identical retransmission
overlaps; it can join TCP cuts inside a link frame. It rejects gapped or
out-of-order byte delivery rather than silently guessing. Its accepted decoded
object catalogue is the unchanged fixed database: G1V2, G10V2, G20V1 and G30V1.
It does not implement response padding or an application-confirmation proxy.

## Local validation before endpoint execution

Seventeen local unit tests pass: ten synthetic capture/parser tests and seven
source/isolation guard tests. They cover a complete synthetic four-fragment
series with 89 points, missing/wrong CONFIRMs, link-ACK exclusion, TCP cuts,
identical/conflicting retransmissions, sequence wrap, missing final FIN,
duplicate points, exactly two source insertions, source-anchor failure and
namespace/network refusal checks. All four Python files parse under the
Python 3.8 grammar, and CLI help runs. These results establish fixture mechanics
only. The separate endpoint results follow.

## Recorded software execution and independent verification

The retained evidence is under
`evidence/fragment_series/fragment_series_build_01/` and
`evidence/fragment_series/fragment_series_run_01/` in the local mirror. The build
used `/usr/bin/c++` 9.4.0 with the original `-O3 -DNDEBUG` flags, original pinned
include tree and original shared library. `build.log` retains the two exact
compiler/linker argument arrays. The generated outstation source matches the
retained original after exactly the two insertions described above.

`run.json` records master, outstation and dumpcap exit codes 0 and successful
binary/library/source identity checks both before and after execution. The
recorded host namespace was `net:[4026531840]`; the private one was
`net:[4026532619]`, with only `lo` and loopback addresses/routes. `dumpcap.log`
reports 15 captured packets and zero interface/capture drops. The retained
1728-byte PCAP has nanosecond timestamp encoding, with no truncated records.

The unchanged master's exact invocation was:

```text
/tmp/claude-1002/full_read_build_01/build/full_read_gate master 127.0.0.1 20000 results/lin_runs/validation/fragment_series_run_01/stop 1 integrity 1000
```

It recorded three completed fragment callbacks and one `SUCCESS` task. The
callback point sets comprise 16 binary inputs, 42 analog inputs, 8 counters and 23
binary output statuses. All 89 values and flags match both the captured objects
and the retained fixture source. Response IIN was `90 00` in each fragment,
with no IIN2 bits set and no unconfigured master object types.

The capture contains one 27-byte integrity READ, one genuine empty server TCP
ACK covering it, three response fragments and two genuine original-master
CONFIRMs. Each response fragment occupies one complete link frame in one TCP
segment in this run. The following capture record indices are zero-based.

| Record | Direction and message | App control / sequence | Application bytes | Link/TCP-payload bytes | Time from genuine request ACK |
|---|---|---|---:|---:|---:|
| 3 | Master READ | `c0` / 0 | 14 | 27 | −12.153 µs |
| 4 | Outstation TCP ACK | No DNP3 payload | 0 | 0 | 0 µs |
| 5 | Response fragment 0 | `a0`: FIR, CON / 0 | 125 | 152 | 220.824 µs |
| 7 | Master CONFIRM | `c0` / 0; function 0 | 2 | 15 | 398.879 µs |
| 8 | Response fragment 1 | `21`: CON / 1 | 124 | 151 | 513.063 µs |
| 9 | Master CONFIRM | `c1` / 1; function 0 | 2 | 15 | 566.995 µs |
| 10 | Response fragment 2 | `42`: FIN / 2 | 77 | 98 | 607.601 µs |

The READ native TCP interval was `[4218661064,4218661091)` and record 4
acknowledged 4218661091 with no payload. Server response intervals were
`[72024643,72024795)`, `[72024795,72024946)` and `[72024946,72025044)`.
Both CONFIRMs have a two-octet application header, function 0, FIR/FIN set,
UNS clear and the preceding response's sequence. Each is captured after its
matching fragment and before the following fragment. The final fragment does
not request confirmation. There are no retransmitted overlap bytes.

First-response CLRT was 220824 ns (220.824 µs); complete-response CLRT was 607601 ns
(607.601 µs), both measured from the genuine request-covering ACK. Request-start
to first/completion times were 232977 ns and 619754 ns. Inter-fragment gaps were
292239 ns and 94538 ns. At the first boundary, the matching CONFIRM began 178055 ns
after the preceding fragment and the next fragment began 114184 ns after that
CONFIRM completed. The second boundary's corresponding intervals were 53932 ns
and 40606 ns. These are observations from one execution, not estimates of a
population centre or spread.

The response carries 326 application octets and 401 aggregate response TCP
payload octets. Relative to the older single 313-octet application fragment,
the three-fragment serialization has two extra four-octet application headers
and a repeated five-octet analog object header. No synthetic points or padding
were added. This 401-byte serialization is a different protocol construction
from the historical 377→401 prefix-padding diagnostic; equal totals do not make
their wire images equivalent. It is also outside the candidate's one-application-
fragment/two-existing-TCP-piece profile.

An independent local rerun of `analyzer.analyze` against the pulled raw PCAP,
master log and original source matched every base field and gate in retained
`analysis.json`; the run-specific 128-octet bound also passed. A separate direct
`struct` decode of the raw PCAP/TCP records checked the exact ACK coverage,
three response control octets/sizes, both CONFIRM headers/sequences, contiguous
server byte intervals, raw timestamp differences and CRC-valid frames.
The pulled variant-source and build-manifest hashes match their recorded
identities. Original master/library hashes are supported by the remote run's
before/after checks; those binaries were not pulled for a second local hash.

For a non-writing analyzer rerun from the local mirror:

```bash
python3 - <<'PY'
import json, pathlib, sys
sys.path.insert(0, 'lin/fragment_series_fixture')
from analyzer import analyze
p = pathlib.Path('evidence/fragment_series/fragment_series_run_01')
s = pathlib.Path('evidence/archive/full_read_endpoint/endpoint/FullReadGate.cpp')
fresh = analyze(p / 'capture_ns.pcap', p / 'master.log', s)
retained = json.loads((p / 'analysis.json').read_text())
assert all(fresh[k] == retained[k] for k in fresh if k != 'checks')
assert all(retained['checks'][k] == v for k, v in fresh['checks'].items())
assert all(fresh['checks'].values())
assert all(f['application_octets'] <= 128 for f in fresh['response_series']['fragments'])
print('PASS: retained analysis independently reproduced from captured input')
PY
```

## Source and artifact identities

All values below are SHA-256. The full pinned-header map and original binary/
library identities are retained in `fragment_series_build_01/build.json`.

| Source or retained artifact | SHA-256 |
|---|---|
|`lin/characterize_fragment_series.py`|`f5210f63fde55b0691175cb0a170f35077520875fc5bb029d8c2d75a767facdb`|
|`lin/fragment_series_fixture/analyzer.py`|`b7ab7fc7deb32060962fac696649b91bbf7476ae9df91945e61fa31f43d72162`|
|`scripts/checks/wire_check.py`|`1c479b2c0d8eb12ee6bb1c9bc51982f2f63f2e8bd0b12314d3d1d88ae2caec40`|
|`scripts/model/dnp3_std.py`|`31d3e1cc9ae68de346fa814d78bad896eefdc73cedb89a0ef6ecf56916f5c67a`|
|Variant `FullReadFragmentOutstation.cpp`|`fb668733826a2d6cd888554beda8474b73567fadf347ddf151ea906b247a5331`|
|Variant binary, recorded remote hash|`eae8fed731fc0c08a8de9d9b35a62529e1510596a682805fa2f1944bd909e9b8`|
|`fragment_series_build_01/build.json`|`4803f1d9b612ce62ca1f13a69f9c4ddf1f2d80e836a585a46a0081a5bcc32f7a`|
|`fragment_series_run_01/capture_ns.pcap`|`1092622d7399522c82537b542a0cb7d6ee8de47c79bcb03ba6ca4d40cfe16815`|
|`fragment_series_run_01/master.log`|`05a91c0da4fe822de33046950350de182913854d1680694116267e4e6d4d61ff`|
|`fragment_series_run_01/analysis.json`|`bd2281b3e4d1f99514c6f287b4f5ac0f3ddbb986b4d2ae0b5c178eff89a7e37e`|
|`fragment_series_run_01/run.json`|`7af9177e6fc4ceb3afbb2e6e941876d2964106bdfbef4451ac5e12303535baae`|
|`fragment_series_run_01/outer_run.json`|`ce0c6bd16756201872b8b921608d9f41ba37c4442d936e9d8a08ef06e44e7606`|
|`fragment_series_run_01/namespace.json`|`25e2c4298aa3bd9394afba88c2a59956ce0eeca21a496002e980b939a21ff1cd`|
|`fragment_series_run_01/dumpcap.log`|`a20a4aeeed27624a9fa79f14c4620af0ab572e9b4281d56539b5b95ac8a37ab3`|

## Limits and consequence for the plan

The original master generated the observed CONFIRMs and accepted the complete
response. No proxy supplied protocol progress. The trace does not establish
that every inter-fragment delay was caused by confirmation waiting: this run
did not withhold CONFIRMs, and it does not measure late/missing-CONFIRM behavior.
The timestamps are software loopback observations, not a comparison with the
archived 41 ms inter-frame gap or a measure of switch/relay timing precision.

This closes the offline characterization case while leaving P4 support for
confirmation-dependent application-fragment series outside scope. The plan's
one-fragment, up-to-two-existing-TCP-piece implementation must remain labelled
with that boundary. Any later generalization must preserve genuine application
confirmation progress rather than holding an entire confirmation-dependent
series before releasing its first fragment. It needs separate failure/retry,
deadline, reconstruction, compiler and model qualification.
