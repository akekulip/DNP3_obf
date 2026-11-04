# Bounded Linux SYN-ACK compatibility review

This is a read-only source and retained-capture review. No candidate, driver, shared validator, switch configuration, model, compiler or network namespace was changed or executed. The recommended profile has not passed the target or genuine-kernel gate.

## Pinned inputs

SHA-256 values are over the exact local file bytes. N and E are separately owned checkpoints; neither file should be mistaken for the final integrated candidate.

| Input | SHA-256 |
|---|---|
| `p4/response_only.p4` (c72) | `97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e` |
| `p4/response_only_split_n_functional.p4` | `2c453f2d6f2e36d470301a53f2b9db85b568f029c4e0af8011ce4c0308eba256` |
| `p4/response_only_split_e_functional.p4` | `776c95250427b8a1a69657760bc1a5d5c1d763568a4428d1e0b431da68f2fe58` |
| `evidence/archive/native_integrity_large.pcap` | `3c4940ca7126c7540f4e28ff81dbcbde913ba4da316e7a691cfe85c2e37aba2b` |
| Frozen `lin/model_kernel_read.py` | `2991fe040bdd42ebe94f641d5e24071eb5a404d49ef0f0ccd08a394a67cb1963` |

The E file changed during this review from an earlier checkpoint. All E anchors and recommendations below refer to the hash in this table.

## Actual evidence and its limit

The archived capture has one server SYN-ACK, parser record index 1, from TCP port 20000 on `127.0.0.1`. Its IPv4 total length is 60 B and TCP header length is 40 B. Its complete TCP options are:

```text
0204ffd7 0402080a e6e1267c e6e1267c 01030307
MSS65495 SACK+TS   TSval    TSecr    NOP+WS7
```

The same archive's only client SYN is record0, source port56857, TCP40/IPv4total60, with options `0204ffd70402080ae6e1267c0000000001030307`. This shows the existing client's SACK/timestamp ordering, zero echo and WS7, but MSS65495 belongs to this loopback observation. It is not the pending source-port54321 veth experiment.

This establishes an observed Linux loopback option ordering. It does not establish the option bytes or scaling of the pending veth endpoints. In particular, it is not an MSS1460/WS0 observation. The frozen harness sets veth MTU1500 (`model_kernel_read.py:181`) and requests server `SO_RCVBUF=32768` (`:213`); the resulting handshake still requires capture and validation. The unchanged client also has to negotiate the already-supported WS7 profile.

The harness does not set the client's receive buffer. It checks `tcp_timestamps`, `tcp_sack` and `tcp_window_scaling` are1 (`:187–190`), but does not record `tcp_rmem`, `net.core.rmem_default`, the client's effective `SO_RCVBUF`, or `tcp_ecn`. No values for these were found in the inspected retained endpoint namespace/run evidence. Therefore this review cannot assert that Linux40 server support alone suffices. A subsequent private endpoint run must retain those actual namespace/socket settings and both complete SYN option strings, and verify the client's MSS1460/WS7/flags02 layout against the existing client chain. Record a failure if the actual negotiation differs; do not alter captured packets or accept arbitrary window scales. The wire handshake is the admission evidence; buffer defaults alone do not prove its layout.

Reproduction, from the source root, using the existing parser (no packets sent):

```python
from pathlib import Path
import hashlib, json, sys
sys.path.insert(0, "lin")
import analyze_archived_gap as archived
p = Path("evidence/archive/native_integrity_large.pcap")
packets, _ = archived.wire.parse(p)
rows = []
for packet in packets:
    if packet["sport"] == 20000 and packet["flags"] == 18:
        start = 14 + (packet["frame"][14] & 15) * 4
        size = (packet["frame"][start + 12] >> 4) * 4
        rows.append(dict(record=packet["index"], tcp_header_octets=size,
                         ip_octets=packet["ip_len"],
                         options_hex=packet["frame"][start + 20:start + size].hex()))
print(json.dumps(dict(capture_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                      all_server_synack_records=rows), indent=2))
```

## Minimum candidate change: distinct N and E parser paths

Keep the existing SEL751 44 B SYN-ACK and master 40 B SYN checks exactly as they are. Add a separate bounded server profile with TCP40, IPv4 total60, MSS1460, SACK+timestamp option word `0402080a`, and final NOP+WS0 word `01030300`. Preserve the timestamp value and echo octets; do not reuse the master's zero-echo requirement for a SYN-ACK. Do not accept arbitrary MSS values, window scaling, option permutations, offsets or flags to make the Linux gate run.

### N admission

In the pinned N source:

- `n_IgParser.ip` (`:223`) already routes exact IPv4/version4/IHL5/protocol6/total60 to `read_ip_flags`.
- `read_ip_flags` (`:247`) already requires fragment offset0 and flags0 or DF2.
- `read_tcp` (`:248`) extracts/subtracts the TCP header and accepts only `(offset10,reserved0,urgent0,flags2)` into `ts_syn`.
- The client chain (`ts_syn`, `:289`; profile states `:228–235`, `:299`) requires MSS1460, `0402080a`, echoed timestamp0 and final `01030307`. Preserve these checks.
- The existing server chain starts with IPv4 total64, then `ts_synack_tcp` (`:291`) requires `(offset11,flags18)`. `ts_synack_mss`, `ts_synack_profile`, `ts_synack_sack`, `ts_synack_ts` and `ts_synack_values` require MSS1460 and the original words `01030300 01010402 0101080a`, then extract two timestamp words. Preserve the entire chain.

Add only an exact `(offset10,reserved0,urgent0,flags18)` case in `read_tcp`, routing to a distinct Linux server chain. That chain can reuse existing `mss`, `hs0`, `hs1`, `hs2` and `oa` header storage: extract/subtract MSS, require 2/4/1460; extract/subtract `hs0=0402080a`; extract/subtract `hs1=TSval` and `hs2=TSecr`; extract/subtract `oa=01030300`; set `m.packet_kind=2`, deposit `m.tcp_sum=tc.get()`, and reach the existing `finish_handshake`. Exact instruction placement is for the N owner to implement and compile. Do not double-subtract the already-extracted TCP header.

The present deparser (`n_IgDeparser`, `:826`) emits `mss,tso,hs0,hs1,hs2,oa,ob` in that order according to header validity. A Linux chain using only `mss,hs0,hs1,hs2,oa` can preserve all 20 option octets without a new header. Parser PHV/resource feasibility remains uncompiled.

No new native-control admission row is indicated:

- On the native pass, `m.kind` is initially 0 (`n_IgParser.start`, `:127`). The existing `network` table (`:348`) checks parsed1, IPv4 checksum good, TCP residual `ffeb`, TTL1–255, reserved0 and urgent0. The kind0 row is the native row; do not confuse `m.kind` with `m.packet_kind` or claim a new kind2 network row is required for initial admission.
- `guard` (`:767`) already has `(stage0,packet_kind2,kind0,direction2,shape_valid1,...) -> go_new(2)`. The connection direction and ingress provenance checks remain required.
- Existing `first_event` (`:578`) SYN-ACK rows require the previously observed connection state and client ACK difference0. Existing continuation ownership/epoch tests culminate in `terminal_synack` (`:739`), which emits phase231 (`e7`). Keep these rows and register updates unchanged.
- `syn_shapes` is declared, but the reviewed N source has no `syn_shapes.apply()` call. Updating that unused table would not repair this admission path.

### E recognition is also required

In the pinned E source, `r_EgParser.tcp` (`:815`) dispatches solely by offset: 8 to the ordinary timestamp path, 10 to `syn_ts`, 11 to `synack_ts`. The 40 B `syn_ts` chain (`:837–841`) is the client profile: it requires timestamp echo0 and final WS7. A genuine Linux server SYN-ACK with nonzero echo and WS0 cannot satisfy it.

Add a narrow offset10 dispatch that distinguishes the exact server SYN-ACK from the existing client SYN path. The new Linux path should require total60, flags18, reserved0, urgent0, MSS2/4/1460, `tso.a=0402080a`, and `oa.v=01030300`. Reuse `mss+tso+oa` (4+12+4 B); leave `ob` invalid. `tso.b` and `tso.c` preserve TSval/TSecr. Keep the existing offset11 chain (`:842–846`) and the existing offset10 client checks unchanged.

`shape_t` (`:901`) already produces `r_SH_SYNACK_OK` when IP is supported, SYN/ACK flags match, MSS kind/length match and `tcp_odd=0`. No permissive shape override is needed. Malformed Linux40 input must remain outside that outcome.

This is also a state-consistency requirement: `lifecycle_access` (`:1038`) calls `first_epoch` on genuine `e7` provenance independently of shape, and `mode_t` (`:1089`) handles `e7`. Therefore an N-only change can advance lifecycle state while E still fails to recognize the SYN-ACK shape. Correct E parsing is required before the existing `front_t` (`:1153`), accounting, start/end and window arming rows can follow their SYNACK_OK path. Do not change these semantic guards to compensate for an unsupported parser layout.

`r_EgDeparser` emits `mss,tso,oa,ob` (`:1674` in this checkpoint); the Linux validity layout preserves the original 20 B options without inserting/removing bytes. Original checksums and sequence/ACK values must remain byte-exact on both public handshake outputs.

## Configuration and validator implications

The existing `cp_base.py` helpers key N direction by IPs, TCP ports and ingress provenance (`:69–90`), and E direction by the four-tuple plus egress port (`:105–120`). None selects a SYN-ACK option layout. Keep these helpers and all register initialization unchanged for this parser extension. The kernel fixture must continue to use actual master54321/server20000 consistently with the compiled split macro and all rows.

Preserve `read_policy_expect.py:152–153` and its SEL751 profile report (`:193–195`): it intentionally builds TCP40 client SYN, TCP44 relay SYN-ACK, master WS7 and relay WS0. Add distinct candidate vectors rather than globally changing that builder or relabeling its reports. The existing reverse-window oracle uses scale128 (`:104–107`); accepting an arbitrary Linux WS profile would exceed this bounded compatibility change.

The frozen kernel gate is a separate pending compatibility step: `source_tcp_requirements()` (`model_kernel_read.py:130–139`) derives allowed server header lengths only from the existing `ts_synack_tcp` selector, currently `[44]`. `capture_evidence()` (`:380–386`) will correctly reject observed Linux40 until that guard can recognize the new explicit IP60/flags18/MSS1460/WS0 parser path in a verified frozen candidate. A future narrow update must retain the old selector checks and bind the additional declaration to that actual path; accepting 40 unconditionally or editing packet evidence would weaken the gate. No such driver change was made in this review.

## Concrete vectors and required checks

These are proposed vectors, not executed P4 test results. Use client TSval `55667788`; server TSval `11223344` and TSecr `55667788`. Generate complete IPv4/TCP frames with correct lengths/checksums and the configured four-tuple and ingress provenance.

| Vector | Complete TCP options (hex) | Header / IPv4 total | Required result |
|---|---|---|---|
| Existing client SYN | `020405b40402080a556677880000000001030307` | 40 / 60 B, flags02 | Existing client path and original admission unchanged |
| Client SYN with WS0 | `020405b40402080a556677880000000001030300` | 40 / 60 B, flags02 | Outside the existing master profile; Linux server extension must not admit it |
| Existing SEL751 SYN-ACK | `020405b401030300010104020101080a1122334455667788` | 44 / 64 B, flags12 | Existing server path, SYNACK_OK and byte-exact forwarding unchanged |
| Bounded Linux SYN-ACK | `020405b40402080a112233445566778801030300` | 40 / 60 B, flags12 | New server path, same genuine state/owner guards, SYNACK_OK, byte-exact forwarding |
| Linux with WS7 | `020405b40402080a112233445566778801030307` | 40 / 60 B, flags12 | Unsupported by the proposed server profile; no SYNACK_OK/state-arm bypass |
| Linux wrong MSS | `020405b30402080a112233445566778801030300` | 40 / 60 B, flags12 | Unsupported; no admitted handshake |
| Linux reordered/malformed options | Mutate prefix `0402080a` or trailer `01030300` by one octet | 40 / 60 B | Unsupported; do not select client or SEL fallback |

Also test: corrupted IPv4/TCP checksums; IHL6; nonzero fragment offset/MF; reserved/urgent nonzero; extra TCP flags; offset/IPv4-length mismatch; truncation; wrong port/ingress; wrong SYN-ACK ACK number; stale/absent SYN owner; duplicate SYN-ACK; valid timestamp words containing zero or wrap values. Do not invent a new P4 timestamp-echo equality guarantee: preserve its octets and let the unchanged genuine TCP endpoint validate its protocol semantics.

Required order after the owners implement and freeze both parser paths:

1. Check exact new source delta and legacy state/checksum behavior; run focused positive and negative parser/control tests. Source-only tests are not a target pass.
2. Compile the integrated candidate under SDE9.13.2; check actual physical12-stage feasibility, PHV and unchanged register inventory. Report resource changes honestly.
3. Run actual public-port SEL751 SYN/SYN-ACK/ACK and Linux40 SYN/SYN-ACK/ACK vectors with genuine state readback and full output bytes. Include a wrong ACK/owner negative; parser acceptance alone does not prove connection establishment.
4. Run the unchanged legacy regressions, including the 17-driver gate, with exact source/configuration binding.
5. Apply only the reviewed source-bound kernel-validator extension, then run the private two-endpoint genuine-kernel gate. Retain actual SYN/ACK option bytes on both public ports and all source/artifact identities. If MSS, WS, options or client SYN differ, record the failure instead of broadening the profile on assumption.

This review establishes a source-level incompatibility and a minimal repair proposal. It establishes neither an executed handshake through the candidate nor genuine TCP progress, receiver acceptance, timing precision or hardware qualification.
