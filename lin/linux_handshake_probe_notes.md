# Private Linux handshake probe — actual run independently checked

The probe characterizes the actual Linux client40/server40 option negotiation over a private MTU1500 veth pair. It does not execute the P4 candidate, load an SDK, connect to BFRT, generate DNP3 traffic or establish receiver/model/hardware qualification.

## Frozen files and verification

| File | SHA-256 |
|---|---|
| `lin/linux_handshake_probe.py` | `599b4a41c77e718abad2720fe37d4fe4644320a28f04ee3414f873c542bc01fe` |
| `lin/test_linux_handshake_probe.py` | `dee30474b2fa930bfba4abd8eb2b85fe467a4cea7d1c2c7f86dd130c089caf13` |

The unchanged kernel helper and its two imports are verified against literal hashes before use. Only its passive capture, checksum decoder, subprocess/setup helpers, deadlines and Linux TCP_INFO reader are called. Its model/BFRT entrypoints are not called. The probe's child also verifies the parent-retained probe hash.

Local command, from `source/lin`:

```text
C:/Users/Philip/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe -X utf8 -B -m unittest -v test_linux_handshake_probe
```

Nine tests passed. They cover private namespace/interface guards, one-UID root mapping, exact profile comparisons, malformed options, sequence wrap, missing/wrong/reordered handshake and close evidence, and checksum corruption. Synthetic unit frames are explicitly test inputs. The initial local tests used Python3.12; the separate actual Linux probe below ran under Python3.8.10.

## Exact isolated invocation for Gambit

Run from the isolated source root, with a new output directory. Capture the original IDs before unsharing:

```bash
probe_parent_netns=$(readlink /proc/self/ns/net)
probe_parent_userns=$(readlink /proc/self/ns/user)
unshare -Urn -- python3 -B lin/linux_handshake_probe.py \
  --parent-netns "$probe_parent_netns" \
  --parent-userns "$probe_parent_userns" \
  --source p4/response_only_split_n_functional.p4 \
  --output evidence/linux_handshake_probe_01
```

The leader executed the probe on Gambit and supplied the retained evidence below. This lane performed only local read-only verification of those results, with no repeated network run. The `--source` file was read and hashed for its literal server header declaration; it was not compiled, installed or run. Its exact parser selectors and unchanged source hash are retained in `server.json`.

## Guarded topology and genuine traffic

The outer process refuses to configure interfaces unless it is in a distinct user and network namespace relative to both supplied originals, has the single-UID root mapping produced by `unshare -Ur`, and sees exactly `lo` through `socket.if_nameindex()`. It creates only `veth128` and `veth18` there. The client child uses a further `unshare --net`, retaining the outer private user namespace; its separate lo-only state is verified before `veth18` moves to its PID. This avoids a same-namespace local-route shortcut. No `/sys/class/net` host-mount assumption is used.

Both endpoints use the existing MAC/IP pair, MTU1500, static neighbor entries and offload disable/readback. Parent/server is `192.168.10.7:20000`; child/client is `192.168.10.1:54321`. All later interface guards allow only the respective declared veth and lo. The namespaces/veths disappear on process exit; no existing host interface is changed.

The client receive buffer remains the kernel default. The server requests `SO_RCVBUF=32768` before listen. The probe retains initial socket buffers, server listen readback and connected socket buffers; it does not assume that a socket's requested size equals its readback. It reads timestamps/SACK/window-scaling enablement (all must already equal1), `tcp_rmem`, `net.core.rmem_default` and `tcp_ecn` in each private endpoint. An unavailable supplemental sysctl is retained as the actual read error rather than replaced by a presumed default.

Linux produces the SYN, SYN-ACK, third ACK, one-byte P/Q exchange, both FINs and final ACK. The client actively closes; the server closes after observing EOF. The fixed3000ms network budget covers establishment, exchange, graceful close and capture proof. Linux TCP_INFO must reach TIME_WAIT or CLOSE; no ACK or options are constructed by the executable probe. The test's packet builder is not imported by it.

## Retained result and interpretation

- `spec.json`: original/private namespace IDs, probe/helper hashes and invocation inputs.
- `client.json` / `server.json`: commands, namespace/socket/sysctl evidence, actual TCP_INFO, packet sequence/ACK proof, success or full exception.
- `client_capture.json` / `server_capture.json`: complete passive AF_PACKET frame bytes and kernel CLOCK_REALTIME nanoseconds.
- `client.pcap` / `server.pcap`: corresponding Ethernet captures; classic PCAP stores microseconds while the JSON retains kernel nanoseconds.
- `client.stderr`: child runtime failures.

Both captures start before CONNECT. Complete IPv4/TCP checksums, allowed four-tuple, SYN/ACK sequence relationships, P/Q sequence numbers, both FINs and final ACK are checked. Packet ordering is checked. Every outgoing TCP frame must appear byte-exact on the other endpoint's incoming leg. A reset or missing proof fails the genuine exchange.

`server.json.profiles` records literal options, MSS, WS, flags, header sizes, timestamp value/echo and each comparison against the existing client40/proposed Linux server40 profile. `candidate_declared_server_header_match` is separately compared with the actual source's declared server header sizes; it does not claim full source admission. A genuine exchange can pass while the candidate's legacy44 declaration mismatches. Profile mismatch is evidence to review, not permission to broaden P4 admission or edit packets.

## Actual run01 evidence

`evidence/linux_handshake_probe_01` was independently read after the leader retrieved Snapshot29. The executable/helper hashes match the frozen table and imports above. Both endpoint reports set `passed=true`, `hardware=false`, `p4_executed=false`; both final TCP_INFO states are CLOSE7. The inspected source hash is `d083b725515176e7de7c700458b6be645e190c5d56a9b9be39e91952f57a6f64`, with `unchanged=true`; that hash also matched the local source during this recheck. Its extracted server selector remains44 B.

| Retained evidence | SHA-256 |
|---|---|
| `server.json` | `9194b503ca06dbf877b620739e09dd7b3bcdbea81137c64f5c0275bde0fc2d81` |
| `client.json` | `856da60a5eb5bd547c434b90abe594445bdd37ae1e706b2615906352f82d8302` |
| `spec.json` | `a5903b629235f7646fa444be9ece901232a55783bda8fb0231b93aac22cdc67b` |
| `client.pcap` | `98b62f66f666cf460f0fa9ee77e9ae4411f79a7afc2ec622407c7d8f57a9d4b6` |
| `server.pcap` | `09d84e581ee3c45df30fd685a90216b45692aa70c42f9959aadf78a40fbeafe0` |
| `client_capture.json` | `142e8a3ebf5005eb87287074a15167eccdd7142aa7c6048de362936aec20c65f` |
| `server_capture.json` | `a0ffbeb8a2f1218f148504e7686542d453943e595374aba02bf08ac4c6798a7d` |

Each capture contains10 TCP frames. A separate stdlib PCAP read verified every Ethernet frame and microsecond timestamp against its raw JSON record. Independent IPv4/TCP one's-complement checksum calculation passed all frames. The byte multisets match across the veth: six client outgoing frames equal the server incoming frames, and four server outgoing frames equal the client incoming frames. Re-running `flow_proof()` on both raw captures exactly reproduces both retained flow objects.

The observed wire profiles are:

| Field | Client SYN | Server SYN-ACK |
|---|---|---|
| Flags / TCP header / IPv4 header | 02 / 40 B / 20 B | 12 / 40 B / 20 B |
| MSS / WS | 1460 / 7 | 1460 / 0 |
| Complete options | `020405b40402080a385181c70000000001030307` | `020405b40402080a790904e0385181c701030300` |
| Initial sequence | 971490085 | 1605160586 |
| Comparison | Existing client40 matches | Proposed Linux server40 matches |

The SYN-ACK acknowledges971490086; the third ACK uses client sequence971490086 and acknowledges1605160587. P and Q occupy one byte each. Client FIN sequence971490087 is acknowledged by server FIN at sequence1605160588 with ACK971490088. Final client ACK is sequence971490088/ACK1605160589. Manual field arithmetic and packet ordering agree with both retained proofs. Every post-handshake TCP header is32 B with the timestamp option. No reset is present. Both full profile comparisons reproduce exactly from the captured option bytes.

Both private endpoints read timestamps/SACK/window scaling1, `tcp_rmem=4096 131072 6291456`, and `tcp_ecn=2`. The client initial and connected SO_RCVBUF is131072 B. The server request32768 B reads back65536 B at listen and after accept. `net.core.rmem_default` is genuinely unavailable in these namespaces (ENOENT); no default value is inferred for it. Link readbacks show MTU1500, and static neighbor readbacks show the declared MACs with PERMANENT state. RX/TX checksum, TCP segmentation, GSO, GRO and LRO readbacks are alloff. The setter's "Cannot change large-receive-offload" message is retained; LRO is already fixedoff in both readbacks.

Namespace evidence shows original network/user `net:[4026531840]`/`user:[4026531837]`, private parent network`net:[4026532619]`, private child network`net:[4026532686]`, shared private user`user:[4026532618]`, and map`0 1002 1`. Both initial interface lists contain onlylo. These retained snapshots pass the same pure namespace guards locally.

The actual source comparison is deliberately negative: `candidate_declared_server_header_match=false`, because observed40 differs from declared44. The private Linux exchange passes; this is not a P4 admission or progress pass. This is one software execution with these exact settings, not a guarantee for other Linux/socket configurations.

For a read-only reproduction of the retained flow/profile comparisons, from `source`:

```python
import json, sys
from pathlib import Path
sys.path.insert(0, "lin")
import linux_handshake_probe as probe
import model_kernel_read as kernel
root = Path("evidence/linux_handshake_probe_01")
server = json.loads((root / "server.json").read_text())
for role in ("client", "server"):
    report = json.loads((root / (role + ".json")).read_text())
    rows = json.loads((root / (role + "_capture.json")).read_text())
    assert probe.flow_proof(rows, kernel) == report["flow"]
for role, field in (("client", "syn"), ("server", "synack")):
    assert probe.profile_details(server["flow"][field]["tcp"], role) == server["profiles"][role]
assert not server["candidate_declared_server_header_match"]
```

This result establishes the observed Linux input profiles and genuine TCP progress over the private veth. It does not establish DNP3 padding, genuine TCP progress through P4, delayed/lost-ACK behavior, retransmission/zero-window support, CLRT precision or hardware timing/capacity. N/E compatibility changes, an actual compiled-candidate handshake and the full kernel/P4 gate remain separate pending work.
