# Zero/four-byte ingress-growth measurement

This standalone control probe measures whether the egress intrinsic length
changes with ingress header growth. It forwards complete and deliberately
truncated input without admission decisions, state or protocol processing.
It does not qualify a length guard, N, TCP, timing or hardware.

## Retained two-byte observation

The earlier frozen source `egress_packet_length.p4` (`098aced2…`) prepended
two known bytes in ingress and two observation bytes in egress. Its actual
SDK report is `results/models/lin_egress_packet_length_01_01/egress_packet_length.json`,
SHA-256 `7be65a3ec03190053d91306826bc01d0d3b94d3f276c327c372c8680aca6c1dc`.
The raw log SHA-256 is
`2d12be98ffad70fc03bbb7ef5fce77e6d652c3fc3d4c9cb32311ea5015caf435`.
Both hashes were independently checked after retrieval.

| Supplied bytes | Ingress log | Real TM packet | Egress intrinsic | Captured output |
|---:|---:|---:|---:|---:|
| 292 | 296 | 298 | 296 | 296 |
| 291 | 295 | 297 | 295 | 295 |
| 293 | 297 | 299 | 297 | 297 |
| 292 | 296 | 298 | 296 | 296 |

For the first input, the TM dump explicitly contains `4c50`, the exact 292
supplied bytes and four zero FCS bytes. The egress-parser input is 325 bytes:
27 bytes of intrinsic metadata plus that 298-byte TM packet. The intrinsic
already contains `0128` (296) before egress control. The final transmit log
has 300 bytes and capture has 296 bytes. The other cases follow the same
accounting.

Thus, for this measured +2-byte construction, the intrinsic equals the
original ingress-log length and is two less than the actual TM packet.
Equality with captured output length is incidental: the combined two
insertions also total four bytes. The installed TNA header says only
"Packet length, in bytes". The measurement does not establish a general
length-update rule or a hardware FCS contract.

## New control construction

The new source is `p4/probes/egress_packet_length_growth.p4`, SHA-256
`92aa9832f05cbe58e9528d8b2baa7cfec6eec602c636b0c6f0832313aa5964fb`.
On port 64 ingress emits no prefix. On port 48 it emits the four known bytes
`4c504734`. Egress extracts only intrinsic metadata, then prepends the actual
16-bit intrinsic observation. The prepared packet remains opaque payload.

| Case | Port | Supplied bytes | Ingress growth | Required capture layout |
|---|---:|---:|---:|---|
| Public native frame | 64 | 292 | 0 | observation + exact input |
| Public truncation | 64 | 291 | 0 | observation + exact input |
| Private phase-0 native frame | 48 | 293 | 4 | observation + `4c504734` + exact input |
| Private phase-0 truncation | 48 | 292 | 4 | observation + `4c504734` + exact input |

These are the same four supplied inputs as the preceding experiment. The
private phase byte remains part of the supplied input, so every comparison
records and subtracts the exact supplied length. The driver records
`observed_minus_sent_bytes` and `observed_minus_prepared_bytes`; it does not
assert either offset or whether the observation changes with growth. Every
16-bit observation is recordable. It still rejects missing, duplicate,
unexpected-port or byte-changing output.

## Reused strict execution

The adapter privately loads `model_egress_packet_length.py` at its frozen
SHA-256 `178bcf0db608c9838941befa2a961c58c361b9515ff3ad18428401513cba242d`.
It installs only source, preflight, case, output and identity callbacks in
that private instance. The historical module, its source, completed reports
and shared helpers are unchanged. The adapter checks its own externally
supplied driver hash; the frozen verifier retains its original identity
check. Both driver identities are recorded.

The existing compiler-artifact, exact derived configuration, actual SDK
process, real private namespace, localhost BFRT, ports 9/48/64, full ingress
attribution, no extra traversal and byte-preservation checks remain in force.
The only allowed passive log override remains the literal
`MODEL_EXTRA='--pkt-log-len 4096'`. No port-map override, loop, reflector,
external network or hardware path is introduced.

A new exclusive output directory uses the existing verifier's filenames
`egress_packet_length.json` and `egress_packet_length_raw.jsonl`, with schema
`egress-length-growth-measurement-v1`. Actual captures, complete input/log
records and offsets, source/compiler/runtime/helper hashes and failures are
retained. `measurements-recorded` means only that measurements and strict
byte-preservation assertions completed. Qualification flags remain false.

```text
python -B -m unittest lin.test_egress_packet_length_growth
python -B lin/model_egress_packet_length_growth.py --preflight
```

Six local tests pass, including source growth selection, unchanged four
inputs, unrestricted intrinsic values, capture mutations, private-adapter
identity/isolation and Python 3.8 parsing. Offline preflight exits 0 and
reports no model execution. The parent reports an actual SDE 9.13.2 compile
of this source with exit 0 in 2.107 seconds, one ingress and one egress stage.
The new compiler artifacts have not yet been retrieved for this note's
independent inspection; the runtime verifier still requires their original
evidence. Actual SDK measurements remain pending. Use the same isolated
launcher pattern as the preceding probe, selecting this source's verified
compiler package and `lin/model_egress_packet_length_growth.py`, with
`--sdk-run --build PACKAGE_ROOT --parent-netns ORIGINAL_PARENT_NETNS
--driver-sha256 FROZEN_GROWTH_DRIVER_SHA256`.

No admission repair or expected-data relaxation is included. The previous
shared-CRC failure at case 381 remains a failure until a separate repair
passes its unchanged negative cases.
