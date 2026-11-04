# Egress packet-length measurement probe

This probe records `eg_intr_md.pkt_length` after a known two-byte ingress
insertion. It does not enforce an admission rule. Complete and truncated input
frames are deliberately forwarded, with every supplied byte preserved. A
successful measurement is not protocol, TCP, timing, N-control or hardware
qualification.

## Why a separate measurement is needed

The frozen shared-CRC diagnostic (`split_crc_shared_lookahead.p4`, SHA-256
`c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043`)
retains a failed actual SDK run: cases 1–380 passed; case 381, a 291-byte
truncation, emitted two diagnostic bytes followed by the exact 291 supplied
bytes instead of dropping. Six cases remained unrun. Its ingress log contains
the 291 supplied bytes plus four zero SDK FCS bytes. The parser consumed a
zero FCS byte as part of the missing native tail; a parser-error check alone
did not establish the original frame length. That result remains a failure.

The follow-up ingress `packet_in.length()` probe was rejected by SDE 9.13.2:
the compiler could not resolve its extraction source. The parent reported
exit 3 in 1.649 seconds. That does not provide a usable ingress-length API or
a runtime measurement.

The parent has reported a fresh compile of this egress measurement source:
exit 0 in 2.011 seconds, one ingress and one egress stage, no state. Four
warnings concern the unused metadata argument. The actual compile artifacts
must still be bound by the SDK driver's verification; this note does not
substitute for that evidence.

## Exact measurement construction

Ingress emits the known prefix `4c50` ahead of the opaque input and forwards
once to port 9 with egress enabled. Egress extracts that prefix and emits the
16-bit intrinsic observation ahead of it. No native input fields, protocol
CRC, TCP state or ownership register are read or modified.

The captured output must be exactly:

`observation[2 B] | 4c50[2 B] | unchanged supplied input`

The driver interprets only the observation's two-byte network-order encoding.
It records any value from 0 to 65535; it does not assert an offset between the
observation and the supplied length. In particular, whether the intrinsic
includes the ingress growth, original FCS or another target convention is
the question being measured. No future length-guard constant is selected by
this probe.

Four inputs use the independently decoded, pinned first READ-frame fixture:

| Input | Ingress port | Supplied bytes | Native bytes |
|---|---:|---:|---:|
| Complete public frame | 64 | 292 | 292 |
| Public frame missing its last byte | 64 | 291 | 291 |
| Phase-0 byte plus complete private frame | 48 | 293 | 292 |
| Phase-0 byte plus truncated private frame | 48 | 292 | 291 |

The phase byte is opaque for this measurement. The native 292-byte fixture
SHA-256 is `f33c3c6f9a4b41232f23bf9bd7cf212d15fdf8c0d1e98ef07af41d80c19d1c61`.
This four-input probe does not repeat or replace the shared-CRC 387-case gate.

## Boundaries and retained evidence

The driver pins the probe source and the reviewed shared diagnostic helper
`model_crc_shared_probe.py` at SHA-256
`f965578f82197cc92a8c9211d9920bfac0fe7ea96d076f26c3a61725712847b7`.
That helper pins the fixture decoder, standard decoder, model interface,
log reader, compiler helper and launcher. Before importing the SDK interface
or sending input, the driver requires:

- Verified original successful SDE 9.13.2 compiler artifacts for this exact
  source and one pipeline.
- The exact compiler-derived model configuration, private namespace distinct
  from the recorded parent, six veth interfaces plus loopback, ports 9/48/64,
  localhost BFRT and exact SDK process executables, arguments and namespace.
- No port map override, internal port loop, reflector, external-network or
  hardware authorization. The only accepted passive log override is the
  literal `MODEL_EXTRA='--pkt-log-len 4096'`.
- A new exclusive output directory, frozen driver hash, one actual model log
  without pre-driver ingress, and one matching ingress record per input.

Actual ingress records must preserve the complete supplied input, with only
the reviewed four-zero FCS log suffix permitted for these long inputs. The
driver requires one output on port 9 and none on ports 48/64, no extra
traversals, the exact known prefix and all original supplied bytes. It saves
raw initial and completed capture JSONL, actual ingress records, log offsets,
raw model-log and capture hashes, supplied lengths, output lengths, intrinsic
values and their differences from supplied lengths. Failures remain in the
exclusive report; no existing report is overwritten.

The final status can be `measurements-recorded`, with
`measurement_complete: true`. It never sets an admission/protocol-qualified
flag or a generic `passed` result.

## Execution and current verification

Local source/oracle verification:

```text
python -B -m unittest lin.test_egress_packet_length
python -B lin/model_egress_packet_length.py --preflight
```

Six tests pass. They cover the exact four inputs, opaque native preservation,
output multiplicity and mutations, non-assumed intrinsic values, rejection
of incompatible mocked compiler identities, and Python 3.8 parsing. These
tests do not execute an SDK target. Offline preflight exits successfully and
reports `model_execution: false`, `measurement_complete: false` and both
qualification flags false.

The parent owns the actual compiler package and isolated SDK launch. The
reviewed launch shape is:

```bash
probe_parent_netns=$(readlink /proc/self/ns/net)
env -u PORT_MAP -u MODEL_INT_PORT_LOOP -u MODEL_NO_PORTMAP -u DEFENSE4_HW_AUTHORIZED \
  MODEL_EXTRA='--pkt-log-len 4096' \
  scripts/model/launch_model.sh \
    -p PACKAGE_ROOT/compile_local/out -o NEW_EVIDENCE_DIR \
    -P '9 48 64' -d lin/model_egress_packet_length.py -- \
    --sdk-run --build PACKAGE_ROOT --parent-netns "$probe_parent_netns" \
    --driver-sha256 FROZEN_DRIVER_SHA256
```

Actual measurements remain pending. Any production guard needs a separate
source change and fresh negative gate. A guard placed after ownership-state
mutation would also require its own authority-ordering analysis; this
stateless probe makes no claim about that integration.
