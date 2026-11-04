# Genuine kernel TCP gate through the model

Status: nominal harness extended with bounded fault cases; **this driver has not executed namespace, BFRT, SDK/model, compiler, or hardware operations in this lane**. The compiled integrated public-port candidate remains a prerequisite. Local tests qualify the harness logic only. A separate completed Linux handshake probe is described below; it did not execute P4.

## Scope and public path

`lin/model_kernel_read.py` uses one real end-to-end TCP connection from a kernel client at `192.168.10.1:54321` to a kernel server at `192.168.10.7:20000`. It has no TCP-terminating proxy, generated ACK, application CONFIRM, internal-event injection, action alias, or transaction-state seeding. The applications send only the fixed archived READ requests and native responses.

Before BFRT access, the harness reuses the frozen functional gate's package, compiler-artifact, actual private-model-configuration, current-netns interface, physical 12-stage, and single-register-bank checks. It reuses literal constructor reset/readback, `PacketGate.configure`, existing control-plane row builders, and original loop reflectors. Its explicit T-parameter subclass selects the reviewed three-field D-only ABI; it does not call the legacy one-child resolver or modify a shared helper.

After the existing launcher has created an isolated model namespace, the harness creates two subordinate network namespaces with `unshare -n`. It moves only endpoint peers `veth19` and `veth129` into them. Model sides `veth18` and `veth128` remain with the model. Each endpoint must initially see only `lo`, then only `lo` and its declared peer. The model and endpoint namespaces must differ from the recorded host namespace, and the two endpoint namespaces must differ from one another. Interface discovery uses `socket.if_nameindex()`, because the sysfs mount can still show host interfaces after network unshare.

The interfaces use the existing endpoint MAC addresses, MTU 1500, static neighbors and private IPv4 addresses. Existing `ip`, `unshare`, and `ethtool` tools are required; packet-delay/loss cases additionally require existing `tc` support. Nothing is installed. Actual offload readback must show TX checksum, TSO, GSO and GRO off. Unsupported optional offload requests are retained, while an unverified required feature fails the gate. `MODEL_EXTRA`, `MODEL_NO_PORTMAP` and `MODEL_INT_PORT_LOOP` are rejected.

## Required evidence from an actual run

For fixture samples 0 and 7, on the same connection:

1. Capture the genuine SYN/SYN-ACK/third ACK across both public ports.
2. Send the native 292-byte first piece. The server polls actual Linux `TCP_INFO`, requiring `tcpi_bytes_acked` to advance by 292 and `tcpi_unacked` to become zero before sending the 85-byte tail.
3. Require the client kernel to deliver the exact 316- and 93-byte images in size-enabled configurations; require native 292 and 85 bytes in size-disabled configurations. Independently decode the captured/received construction with the retained checker, preserving original object bytes and values.
4. Require observed ACK translation from output first-child end to native first-child end, and output aggregate end to native aggregate end. In the size-enabled case these are 316→292 and 409→377, relative to each response's TCP starting sequence. Observe first delivery and its genuine mapped ACK before the tail enters the model.
5. Complete the second READ, both genuine FINs, the translated server FIN and final genuine/mapped ACK. Each kernel must reach TCP_CLOSE or TCP_TIME_WAIT within the fixed close budget. Keep endpoint namespaces alive until both reports and final packet captures have been collected.

The endpoint client is a small kernel-TCP fixture with independent DNP3 validation. It is **not an unchanged production DNP3 master**. The earlier unchanged-master receiver evidence remains separate. Synthetic reserved indices are accepted application points, not evidence of transparency.

The fixed transaction budget is 3000 ms, measured with each endpoint's monotonic clock, with no timeout override. Client timing records start after its request `sendall` and distinguish complete first-piece delivery from complete-response delivery. Passive raw captures at both model-side veths retain full frames, direction, kernel CLOCK_REALTIME nanoseconds and TCP sequence/ACK fields. JSON retains nanoseconds; companion classic PCAP files encode microseconds for existing readers. These timestamps are host/model-run observations, not hardware CLRT precision or model-clock threshold proof. The separate public functional gate must verify the shared ACK+D threshold from actual T actions and model clock.

## Concrete handshake prerequisite

Read-only source inspection found that both canonical c72 (`p4/response_only.p4`, SHA-256 `97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`) and the inspected N functional checkpoint (`p4/response_only_split_n_functional.p4`, SHA-256 `2c453f2d6f2e36d470301a53f2b9db85b568f029c4e0af8011ce4c0308eba256`) admit the timestamp-profile server SYN-ACK only at TCP offset 11: **44 TCP bytes / 64 IPv4 bytes**. The required option sequence is MSS1460, `01030300`, `01010402`, `0101080a`, and timestamp values. The master SYN requires 40 TCP bytes, MSS1460 and window scale 7. Data/ACK packets require the 12-byte `0101080a` timestamp capsule.

The archived software-endpoint capture `evidence/archive/native_integrity_large.pcap`, SHA-256 `3c4940ca7126c7540f4e28ff81dbcbde913ba4da316e7a691cfe85c2e37aba2b`, contains one server SYN-ACK at record 1: **40 TCP bytes / 60 IPv4 bytes**, options `0204ffd70402080ae6e1267ce6e1267c01030307`. This is an observed loopback kernel packet, with MSS65495 and WS7. The veth fixture uses MTU1500 and requests a small server receive buffer to request WS0, but this does not manufacture the relay's different option order or 44-byte header.

The separate private-veth probe has now completed one genuine Linux TCP exchange, including P/Q bytes and orderly FIN/ACK closure, without P4. `evidence/linux_handshake_probe_01/client.json` (SHA-256 `856da60a5eb5bd547c434b90abe594445bdd37ae1e706b2615906352f82d8302`) and `server.json` (SHA-256 `9194b503ca06dbf877b620739e09dd7b3bcdbea81137c64f5c0275bde0fc2d81`) report `passed=true`, `hardware=false`, `p4_executed=false`. Independent retained-capture checks are documented in `lin/linux_handshake_probe_notes.md`. The observed client uses TCP40/MSS1460/WS7 and the observed server TCP40/MSS1460/WS0, with different option order from the relay44 profile. The client default receive buffer was131072; the server's request32768 read back65536. These observations establish the isolated endpoint shapes in that execution, not candidate compatibility or progress.

Connection setup with the currently recognized relay-only source remains incompatible. The harness retains actual SYN/SYN-ACK options and requires exact MSS, WS, option order, fixed fields and timestamp echo. Source extraction records both N and E states and currently permits only the reviewed relay44 selector. Changing a header selector to40 alone is rejected. A correct Linux40 source path must be independently reviewed in both N and E, compiled, and incorporated into the candidate's package/source identities before this source recognizer is deliberately extended. There is no packet rewrite or automatic length-only exception.

Reproduce source inspection, without SDK or network operations:

```text
python3 -B lin/model_kernel_read.py --inspect-source p4/response_only.p4
python3 -B lin/model_kernel_read.py --inspect-source p4/response_only_split_n_functional.p4
```

Reproduce the archived SYN-ACK extraction from the source root:

```python
import hashlib, json, pathlib, sys
sys.path.insert(0, 'lin')
import analyze_archived_gap as a
p = pathlib.Path('evidence/archive/native_integrity_large.pcap')
packets, _ = a.wire.parse(p)
rows = []
for item in packets:
    if item['sport'] == 20000 and item['flags'] == 18:
        offset = 14 + (item['frame'][14] & 15) * 4
        length = (item['frame'][offset + 12] >> 4) * 4
        rows.append(dict(record=item['index'], tcp_header_octets=length,
                         ip_octets=item['ip_len'],
                         options_hex=item['frame'][offset + 20:offset + length].hex()))
print(json.dumps(dict(capture_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                      all_server_synack_records=rows), indent=2))
```

## Frozen invocation and local verification

First use a packaged build layout already verified by the parent: `BUILD/response_only.p4`, inputs/profile and `BUILD/compile_local/out`. The source root contains this driver and the byte-identical frozen functional imports. Record the host namespace **before** the private launcher starts.

```text
python3 -B lin/model_kernel_read.py --build BUILD --output NEW_PREFLIGHT --preflight-only
LIN_PARENT_NETNS=$(readlink /proc/self/ns/net)
export LIN_PARENT_NETNS PORT_MAP=BUILD/response_only.inputs.json
unset DEFENSE4_HW_AUTHORIZED MODEL_EXTRA MODEL_NO_PORTMAP MODEL_INT_PORT_LOOP
scripts/model/launch_model.sh -p BUILD/compile_local/out -o NEW_MODEL_OUTPUT -P "9 48 64 68 180 182 196" -d SOURCE/lin/model_kernel_read.py -- --build BUILD --output NEW_MODEL_OUTPUT --arm size --delay-ms 5
```

Use absolute Linux paths for BUILD, SOURCE and outputs. A different generated port map requires its exact full port list; this bounded endpoint fixture itself requires relay device port64 and master TCP54321. Use a new output directory per run. `--arm` supports off, size, timing and combined; D accepts5/10/15/20, and `--padding-octet` accepts0/1. `--case nominal` is the default. Other cases use the same invocation with one case from the table below. These options are implemented, **not a completed configuration or fault sweep**.

## Bounded genuine TCP fault cases

| `--case` | Application/network action | Additional required evidence |
|---|---|---|
| `nominal` | Original two-READ path, no qdisc installation or receive-window change | All original byte, ACK, sequence, completion and close checks |
| `ack-delay` | Client-only empty TCP32 ACKs traverse a100ms netem queue | Actual netem packet count; first-output-to-first-genuine-ACK gap at least90ms for both READs; complete ordered progress |
| `ack-loss` | Client-only empty TCP32 ACKs are dropped until500ms after the application receives the first piece | Actual drop count, server `TCP_INFO.total_retrans` increase, repeated native first interval and prepared replay on the public ports, then completion |
| `data-loss` | Server-only native292/TCP32 packet is dropped for50ms after its application send | Actual drop count and kernel retransmission count before the native first interval is acknowledged; then exact response completion |
| `constrained-window` | After the unchanged WS7 handshake, request a4096-byte receive buffer and1152-byte clamp | Actual socket readback plus a genuine positive scaled window within the clamp and the corresponding translated server-facing ACK/window |
| `zero-window` | After the unchanged WS7 handshake, request a256-byte receive buffer and1152-byte clamp; pause the first response read500ms | Genuine zero-window advertisement, correctly mapped ACK/zero window, later genuine positive-window reopening through the candidate, and complete progress |

No case constructs ACKs, application CONFIRMs or TCP packets. The kernel creates all protocol traffic. Loss cases count genuine kernel retransmissions rather than presuming that a timer expired. Original response/ACK assertions remain mandatory; a drop counter cannot substitute for successful byte delivery and stream mapping. Holds, observations and the final orderly close retain the fixed3000ms budgets. The separate model-clock public driver remains responsible for ACK+D threshold correctness.

Fault qdiscs are installed only after the subordinate endpoint namespace/interface/driver guard. They refuse an existing qdisc other than `noqueue`. Filters match IPv4 IHL5, TCP32, the exact direction/ports and IP total length52 for empty ACKs or344 for the native292-byte piece. ACK filters additionally require flags0x10. The implementation records commands/readback, refuses to remove a changed qdisc identity, drains delayed queues before ordinary removal, and fails an ineffective requested impairment. Failure cleanup remains confined to the owned qdisc on the declared private veth. The namespace is subsequently released by the existing launcher lifecycle.

The window cases are **diagnostics with a strict effect gate, not demonstrated zero-window tests**. A409-byte protected response may not exhaust a genuine Linux receive window, and post-connect buffer/clamp settings do not prove that an existing advertised window shrinks. If the expected advertisement does not occur, the case fails with an explicit no-effect result. Reliable zero-window stress remains pending a separately reviewable receive-fill workload or another genuinely negotiated supported endpoint profile. Window mapping in this bounded harness currently recognizes full first-child and complete-response ACK ends; partial-child ACK/window qualification remains pending. Linux documents minimum window-clamp behavior in [tcp(7)](https://man7.org/linux/man-pages/man7/tcp.7.html); filter and impairment syntax follow [tc-u32(8)](https://man7.org/linux/man-pages/man8/tc-u32.8.html) and [tc-netem(8)](https://man7.org/linux/man-pages/man8/tc-netem.8.html). These targeted holds are functional tests, not throughput, timer-precision or congestion-performance measurements.

Fresh local command: `python -X utf8 -B -m unittest lin.test_model_kernel_read lin.test_model_functional_read -v`: **34/34 passed** (18 kernel harness checks, 16 unchanged functional checks). Checks cover namespace rejection, fixed deadline expiration, TCP_INFO ABI/ACK/retransmission predicates, offload readback, source TCP-shape extraction, exact handshake options/echo, checksum/truncation rejection, both ACK translations/order, qdisc ownership/readback/drain, no-effect rejection, replay counters, observed window mapping/reopening, and Python3.8 syntax. All captures, counters and sockets in these unit tests are synthetic/mocked test inputs; they are not candidate outputs or an actual fault execution.

Freeze SHA-256:

| File | SHA-256 |
|---|---|
| `lin/model_kernel_read.py` | `d59acbbf541305e87699ada0067ba72fba09370221cd4c6ec09ef1c56477688c` |
| `lin/test_model_kernel_read.py` | `9e69cc6e60ab799a7c787f450595d8445037154d24c526c34446d31865aeae30` |
| frozen `lin/model_functional_read.py` | `17501d075678602ab80e5ea9bac3a8602a35317807f570ccbdd56d9341962e0d` |
| frozen `lin/functional_model_support.py` | `3b5a0addac1302c154d7b390d3be727341d6bd8323205284e25ce8d9a2d3cc90` |
| unchanged `lin/test_model_functional_read.py` | `be2ebb5423a7243fb31f1bd4334637676faacc954a60da4bc56b9f7d14b73a79` |

## Remaining gates

The frozen Linux handshake probe imports the original kernel helper SHA-256 `2991fe040bdd42ebe94f641d5e24071eb5a404d49ef0f0ccd08a394a67cb1963`, retained in `checkpoint48.tar.gz`. That probe remains frozen; running it against this edited kernel helper intentionally fails its source identity check. Its prior evidence is not silently rebound to new helper code.

The actual kernel path through the model, its source-compatible Linux40 handshake, private model namespace setup, tool/capability/offload/TCP_INFO/timestamp availability, all fault effects and all arm/D/padding combinations remain pending. The complete public functional path and its compiled/source/initialization gate must pass first. The new fault code has not been run against Linux/model traffic. Reliable actual zero-window stress, partial-child ACKs, partial-response failure/quarantine, and reconnect remain open gates. The existing17-driver legacy gate remains mandatory. No candidate deployment or fresh hardware qualification is claimed.

## Linux40 source qualification checkpoint

The current harness recognizes the proposed Linux40 path only when all 24
reviewed N parser states and 20 reviewed E parser states match their normalized
body digests. The checks include the existing client40 and relay44 paths,
IPv4 shape/fragment guards, TCP flags/reserved/urgent fields, MSS1460, timestamp
consumption and window-scale words. A partial extension or a header-size
selector change alone is rejected. Comments and whitespace do not alter this
source comparison. The original c72 source still reports relay44 only.

The helper pin now names the independently reviewed exact-integer readback
repair, SHA-256 `8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72`.
Socket behavior, endpoint setup, packet decoding, fault execution and the
3,000 ms budget are unchanged. The historical handshake probe keeps its old
identity bindings.

Current harness SHA-256:
`1d535e279fa7a67758a58ec26e03285b22335cf06492a7a298860fa9defe859c`.
Current test SHA-256:
`1d023552c87eff7363e96bc6a8b40c29b47eb016a63b88562c03d38bf9075710`.
The combined kernel/functional source suites pass 37 tests on Windows and
Linux Python 3.8. Evidence is retained in `evidence/kernel_linux_source_01/`
and `evidence/kernel_linux_source_02/`. The initial test-first failures and
the corrected test mutation's failed run remain visible in the first folder.

This checkpoint qualifies source recognition for a proposed parser extension.
It does not establish that the extension is in the integrated P4 source, that
it compiles, or that a genuine connection progresses through the switch model.
