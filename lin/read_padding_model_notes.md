# Pre-T READ-padding SDK diagnostic

## Claim and boundary

This diagnostic tests actual x construction for the pinned `[292,85]` READ,
with native `[292,85]` or prepared `[316,93]` output captured before T. It does
not test N admission/ownership, T scheduling, E stream translation, real TCP
progress, hardware timing or capacity. Stage reduction is deferred; production
checkpoint `05aca90c…` compiles with five x stages and remains frozen.

`p4/probes/read_padding_diagnostic.p4` contains the exact x section extracted
from `p4/response_only_split_x_padding_focus.p4`, SHA-256
`05aca90ca890b2a2b2f546c89010230cd86eec84c0fbd1933b8e7ed36175dd41`.
Its only other processing is a two-pipeline stub: p0 ingress preserves the
private packet and routes dev9 to dev180; p0 egress is empty. Unsolicited p1
ingress is dropped. The genuine x parser/control/deparser runs at p1 egress.
Dev180 is captured without loopback or a reflector, so T never sees this output.

Probe SHA-256:
`85c1d242168fefdbee67ee3b51cb8da5727a3435c8a2f82e996f14251f5a27b0`.
This isolated program has a different surrounding placement context. Its
resource report must not replace the full candidate's resource evidence.

## Inputs and expected images

The driver verifies both archived-fixture hashes and the native archive hash.
It injects explicit TEV 16 B + compact network 51 B + first 292 B/tail 64 B carriers.
TEV kind 11, magic 0x4c53, raw stages 34/35 become prepared 128/129; epoch, generation
and immutable request tag must remain byte-identical. The input TCP checksum
is calculated over the virtual full standard TCP header/options, including
omitted fixed fields and timestamp marker, with the physical compact payload.
Virtual IP lengths are 344/116, not the original tail's 137.

For each compiled point-flag policy, 108 cases cover all 16 archived samples,
sizing enabled/disabled, transport sequences 0/62/63, native TCP sequence wrap,
zero epoch/generation, wrong lengths/flags, first-block CRC/profile errors,
bad tail transport, truncation and obsolete raw markers. Unknown magic has an
explicit opaque-unprepared disposition; it is not claimed as authenticated or
accepted protocol output. Omitted fields, full native CRC validation and
transaction ownership remain obligations of the absent qualified N producer.

Expected DNP3 images come from pinned manifests, independently checked using
`scripts/model/dnp3_std.py`. Transport-wrap variants change only transport
sequence bytes and dependent CRCs. The driver checks complete output bytes,
IPv4/TCP lengths/checksums, every DNP3 CRC, one reassembled application fragment
and preservation of the original measurements. No original data is moved
between the two children. TCP sequence coordinates remain native at x; E
translation is outside this diagnostic.

## Running the checks

Offline preflight imports no BFRT and reports `model_execution:false`:

```bash
python3 lin/model_read_padding.py --point-octet 0 --preflight
python3 lin/model_read_padding.py --point-octet 1 --preflight
python3 -m unittest lin.test_model_read_padding lin.test_read_padding_focus lin.test_split_x -v
```

Compile the probe separately with SDE 9.13.2: default policy 00 and
`-DLIN_SPLIT_PADDING_ONLINE=1` for policy 01. Keep master port 54321 and relay 20000.
The driver checks the compile command, source hash, compile-manifest hash and
derived model-config hash before importing BFRT or opening a raw socket.

The leader runs each verified compiler output through the existing launcher:

```bash
env -u PORT_MAP -u MODEL_NO_PORTMAP -u MODEL_INT_PORT_LOOP -u MODEL_EXTRA \
  MODEL_SDE=/home/philip/bf-sde-9.13.2 \
  bash scripts/model/launch_model.sh -p RESULTS_FOR_POLICY00/out \
  -o results/models/NEW_READ_PADDING_00 -P "9 180" \
  -d lin/model_read_padding.py -- --sdk-run --point-octet 0
```

Use the policy 01 output, a different new result directory and `--point-octet 1`
for the second run. `run_model.py` and its 17-driver coverage remain untouched.
The launcher supplies isolated network/user/PID namespaces. The driver requires
only loopback and the four namespace veth interfaces, the exact two ports and
localhost BFRT. Interface names come from `socket.if_nameindex()` in the current
network namespace, rather than a possibly host-mounted `/sys/class/net` view.
No physical interface is opened or configured.

## Evidence and current status

`read_padding_raw_frames.jsonl` contains actual AF_PACKET capture results,
flushed immediately after capture and again after log quiescence, before
assertions. The driver never constructs an observed frame. The final
`read_padding_diagnostic.json` binds each input/expected image to actual frames,
SDK-log offsets, compiled source/config identity and pass/failure status.
Drop checks require observed ingress plus model-log quiescence and no egress
frame during the retained capture window; no wall-clock precision is inferred.
Unexpected output or a failed assertion remains a failed run with raw evidence.

Ten diagnostic unit tests and the unchanged 24 source/fixture tests pass (34 total,
8.975 seconds). Both offline preflights report 108 cases and no model execution.
Unit tests validate declared inputs/oracles; they do not manufacture SDK results.
No SDK model, compiler, SSH or hardware operation was run by this lane.

The leader reports successful actual SDE builds for both flag policies. The
retained model run `model00_02` stopped at the interface guard before BFRT with
driver SHA-256 `6dd7f1581685aa2c9a9cb16860e9bcea6ac14b7d657c8a6971a53b60424597f2`.
That guard read `/sys/class/net`, which can retain a host-mounted view when only
the network namespace changes. The replacement keeps the exact interface set,
ports, program identity, localhost BFRT and override restrictions. Unit checks
verify acceptance of the exact namespace interface inventory without sysfs,
rejection of missing/extra interfaces and each forbidden environment override,
and propagation of interface-enumeration failure. No P4 source changed.
Functional model qualification remains pending the leader's guarded rerun;
the retained failed launch is not a passing construction result.
