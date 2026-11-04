# Private Linux receive-window characterization

This is a harness prerequisite probe. It runs genuine software TCP over the private veth topology already used by `linux_handshake_probe.py`. It does not execute P4, the SDK/model, BFRT, a proxy, or hardware. The original freeze had only fixture, unit and syntax validation. Four subsequent Linux runs completed their exchanges but failed the requested window-effect prerequisite; their retained results and the new opt-in hypothesis are recorded below.

## Design and exact relationship to the current kernel driver

The current `model_kernel_read.py` constrains the client only **after** a genuine handshake. Its zero-window case requests `SO_RCVBUF=256` and `TCP_WINDOW_CLAMP=1152`, then pauses application reads for 500 ms. Its constrained-window case instead requests `SO_RCVBUF=4096` with the same clamp and does not pause reads. By default this probe calls that exact existing `constrain_window()` function. The optional initial-buffer variant below changes only the private client's initial `tcp_rmem` vector and avoids the client `SO_RCVBUF` user lock. Neither mode replaces the WS7 SYN or adds filler traffic.

The software server requests `SO_RCVBUF=32768` before listen, matching the existing WS0 server setup. The capture validator requires the observed exact client40/WS7 and Linux-server40/WS0 option profiles, real SYNACK acknowledgement/timestamp echo, complete request/response bytes, orderly close and valid IPv4/TCP checksums. All window byte counts use the **observed and validated** client scale7; SYN windows are excluded from scaled data-window interpretation.

The server sends either the original fixed pieces `[292,85]` or the prebuilt fixed prepared pieces `[316,93]`. These are sample 0 of the existing independently checked DNP3 fixtures. All 16 fixture samples are validated by the reused loader before selecting sample 0. The server waits for genuine kernel `TCP_INFO.bytes_acked` and `unacked` progress on the first piece before sending the tail, as the current kernel driver does. Sending the prepared fixture from a software server tests receiver-side window feasibility; it is not a test that P4 produced that image.

The concern is not settled by the response's small payload length. Socket-buffer readback and queued payload bytes describe different quantities; Linux may account additional receive memory. The probe records actual settings and behavior rather than assuming either that 409 B must fit or that a request of 256 B guarantees a zero window. `FIONREAD` reports queued payload bytes, **not** SKB memory or spare receive-memory capacity. No SKB charge is inferred by subtracting it from `SO_RCVBUF`.

## Isolation and evidence

The probe reuses the existing handshake `snapshot`, `guard`, `setup`, exact option decoder and exclusive JSON writer. The outer process must already be in a distinct one-UID user/network namespace created by `unshare -Urn`; its original network/user IDs are mandatory. It must see only lo before creating the private `veth128`/`veth18` pair. The client runs in another network namespace within that private user namespace. Exact interface guards, MTU 1500, permanent neighbors and offload disable/readback are reused. Only declared private veths are configured.

It also reuses the current kernel helper's passive AF_PACKET capture, kernel nanosecond timestamps, complete packet/checksum decoder, PCAP writer, deadlines, exact receive, ACK-wait and TCP_INFO functions. It never calls either reused script's `main`, the SDK model setup, source-admission qualifier or BFRT code. The historical pins inside `linux_handshake_probe.main` are not bypassed or edited: that entrypoint is not used. This probe has its own explicit current whole-file pins and checks them before use and after exchange. The child verifies the parent-retained probe hash and helper inventory as well.

Captures begin before CONNECT in both endpoints. Every outgoing TCP frame must appear byte-exact, with matching multiplicity, on the other endpoint's incoming capture. Both legs are retained as complete JSON and PCAP. A bad checksum, reset, changed stream, unsupported handshake, missing close proof, missing capture leg or exception prevents a successful characterization.

Client reports contain actual initial/connected buffer readbacks, post-constraint readback, complete raw TCP_INFO, FIONREAD payload counts, approximately 5 ms observations while reads pause, before/after-read observations and final close state. Server reports retain each genuine send boundary and ACK-wait TCP_INFO observations. The fixed 3000 ms budget applies to establishment and the socket exchange/close; passive capture finishing and parent/child evidence collection are separate from that network transaction.

`server.json.window_evidence` records:

- Every eligible post-data client ACK's literal window, negotiated scaled byte count, ACK value and response-relative ACK offset.
- An actual positive window no larger than the read-back clamp, an actual zero window, and an actual subsequent positive window. The configured clamp alone satisfies none of these observations.
- Whether zero was observed during the recorded client read pause. Real software CLOCK_REALTIME capture timestamps are compared with the client's actual pause timestamps; this is not model-clock or hardware CLRT evidence.
- Whether reopening occurred on a data-phase ACK. FIN windows and the final post-FIN ACK cannot stand in for reopening that permits further response progress.
- Actual response TCP segment intervals, with duplicates/retransmissions allowed but bytes checked independently. If Linux splits a written piece differently, `write_boundaries_preserved=false` and the candidate fixed-profile prerequisite is reported as blocked.
- Whether the selected constrained/zero ACK and the subsequent reopened ACK use a supported child-end identity. The current kernel gate's `validate_case.native_ack` maps only the first-child and aggregate response ends. An observed zero at response offset 0, or a selected/reopened window ACK inside a child, remains an actual observation but is a separate prerequisite blocker. The probe does not silently substitute a later convenient ACK.

The script distinguishes `exchange_completed`/`characterization_completed` from `required_effect_observed`. Exit 0 requires a completed, byte-verified exchange, the requested actual window effect, the fixed piece boundaries and usable selected/reopened child-end ACK identities. Exit 2 retains a completed characterization with a window-effect, piece-boundary or ACK-identity prerequisite blocker. Exit 1 is a guard, exchange, close or evidence failure. A missing zero or reopening is retained as a negative finding; it does not authorize weakening the existing kernel/P4 gate.

## Invocation for the owner on Linux

Use an unused output directory and capture the original IDs before unsharing:

```bash
window_probe_parent_netns=$(readlink /proc/self/ns/net)
window_probe_parent_userns=$(readlink /proc/self/ns/user)
unshare -Urn -- python3 -B lin/linux_window_probe.py \
  --parent-netns "$window_probe_parent_netns" \
  --parent-userns "$window_probe_parent_userns" \
  --image prepared --case zero-window \
  --output evidence/linux_window_prepared_zero_01
```

The minimal comparison matrix uses four separate fresh namespaces/output directories:

| Image | Case | Written response pieces |
|---|---|---|
| native | zero-window | 292 then 85 B |
| prepared | zero-window | 316 then 93 B |
| native | constrained-window | 292 then 85 B |
| prepared | constrained-window | 316 then 93 B |

`python3 -B lin/linux_window_probe.py --preflight-only --image prepared` verifies helper identities and independent fixture bytes without a namespace, socket, capture or model run. It explicitly reports `executed=false`.

## Original freeze and local checks (historical)

| File | SHA-256 |
|---|---|
| `lin/linux_window_probe.py` | `40a998491d95a961d789a9ac1e41e0d35945390db6d4c8280fbe024b36ae1ac6` |
| `lin/test_linux_window_probe.py` | `b51f5cd75e9baab31fe9b644f097133c600a4b2057fbe292dc0749eb22325a5a` |

The executable pins `linux_handshake_probe.py=599b4a41...`, `model_kernel_read.py=1d535e27...`, `model_functional_read.py=17501d07...`, and `functional_model_support.py=8d939e22...`. The kernel owner confirmed the 1d535e27 freeze changes only the source-admission qualifier/associated constants, a pure hashlib import and the reviewed support import pin; all reused socket/window/capture helpers remain unchanged. This lane inspected the new module-level/source-qualification code before binding the new whole-file hash. The earlier probe's d59acbbf pin correctly rejected that source change; that failed check was retained before the reviewed update.

The first test run failed because the new executable module did not exist. Before the final child-end repair, three new subcases failed because selected zero/constrained ACKs at response offset 0 and a reopened ACK inside a child lacked a prerequisite blocker. The five-line repair preserves their observed window effect and adds the separate current-gate incompatibility. One intervening test command used the wrong test class name and failed to load; the corrected command produced those three intended failures. After implementation, all seven new pure tests passed. They exercise actual-byte interpretation on explicitly synthetic captures: exact WS7 scaling, real-packet evidence requirements, positive constraints versus a merely configured clamp, zero/reopen versus FIN-only or pre-data windows, both fixed fixture images, changed segmentation, child-end ACK compatibility, complete stream/ACK/close/checksum validation, sequence wrap and retransmission. They do not establish a Linux window effect.

`python -m unittest lin.test_linux_window_probe lin.test_model_kernel_read` passed **28 tests in 1.845 seconds** (seven new and 21 existing kernel-helper tests). Prepared-image CLI preflight reported `executed=false`, pieces `[316,93]`, and 16 independently validated fixture samples. Both new Python files pass Python 3.8 grammar and local bytecode checks. No shared source/helper was edited, and no SSH, model, physical network or hardware action was performed by this lane.

Actual Linux results must state separately whether each image produced a genuine constrained window, zero window and non-FIN reopening, whether its two fixed pieces survived kernel segmentation, and whether the selected/reopened ACK identities fit the current gate. Even a positive private-software result would not qualify P4 window translation, native/output ACK mapping, retransmission/replay, deadline quarantine, CLRT precision, capacity or hardware behavior. Those require their separate candidate gates.

## Retained negative Linux evidence

The four existing runs used the original post-connect constraint behavior on kernel `5.15.0-139-generic`. Every exchange completed, both exact handshake profiles passed, and the two fixed TCP pieces were preserved. Every eligible data-phase client ACK nevertheless advertised raw window 500, or **64,000 B** at the observed WS7. None observed its required constrained-window or zero/reopen effect. These are completed negative characterizations, not passing window prerequisites.

| Retained evidence directory | Response pieces | Exchange completed | Required effect | Piece boundaries |
|---|---|---|---|---|
| `evidence/linux_window_native_constrained_window_01` | 292, 85 B | yes | false | preserved |
| `evidence/linux_window_prepared_constrained_window_01` | 316, 93 B | yes | false | preserved |
| `evidence/linux_window_native_zero_window_01` | 292, 85 B | yes | false | preserved |
| `evidence/linux_window_prepared_zero_window_01` | 316, 93 B | yes | false | preserved |

`evidence/linux_window_feature_01/feature.json` separately records that `net.ipv4.tcp_shrink_window` is unavailable on that kernel. The original captures, reports, source hashes and pins remain unchanged.

## Opt-in small initial client buffer

`--small-initial-client-buffer` requests exactly `net.ipv4.tcp_rmem = 1024 2048 6291456` in the private **client** namespace before either capture or TCP socket creation. It does not alter the server namespace or use a client `SO_RCVBUF` setter. The shared kernel helper remains unchanged. After the genuine handshake, this variant retains the 1152 B `TCP_WINDOW_CLAMP` setter and records its actual readback.

Each access to `/proc/sys/net/ipv4/tcp_rmem` is immediately preceded by a fresh check of the original and private user/network namespace identities, one-UID mapping and exact `lo`/`veth18` interface inventory. The client report retains the original vector, requested vector, write/readback namespace snapshots and actual vector readback. A mismatching readback fails before creating capture/TCP sockets. `initial_rcvbuf` remains the actual newly created socket's `SO_RCVBUF` readback; connected and post-clamp socket observations are retained separately. A requested vector or socket readback does not count as an advertised-window observation.

This is a hypothesis for a **positive constrained window**, not a prediction of zero-window success. Upstream Linux 5.15 initializes the socket receive buffer from `tcp_rmem[1]`, while initial scale selection also considers the high maximum. Its transmit-side window selection preserves an outstanding receive-window grant and rounds to the negotiated scale. With WS7, established advertised windows have 128 B granularity. A grant large enough for a complete 292/316 B first piece leaves a positive remainder after that piece; subsequent rounding and the shorter 85/93 B tail prevent treating a small initial buffer as proof of closure or reopening. These are source-based inferences, not measurements of the opt-in variant. See [socket initialization](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp.c#L404-L447), [initial window and scale selection](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp_output.c#L193-L231), and [non-shrinking advertised-window selection](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp_output.c#L239-L271).

The first bounded owner-run probe should use `--case constrained-window` for each existing image, in a fresh private namespace and unused output directory:

```bash
window_probe_parent_netns=$(readlink /proc/self/ns/net)
window_probe_parent_userns=$(readlink /proc/self/ns/user)
unshare -Urn -- python3 -B lin/linux_window_probe.py \
  --parent-netns "$window_probe_parent_netns" \
  --parent-userns "$window_probe_parent_userns" \
  --small-initial-client-buffer --image prepared --case constrained-window \
  --output evidence/linux_window_prepared_small_initial_01
```

Use a separate fresh invocation/output for `--image native`. No host sysctl, additional payload, synthetic/proxy ACK, kernel change, parameter sweep or timing-budget extension is part of this variant. Exact client40/WS7 and server40/WS0 options, complete original/prepared bytes, genuine ACK progress, fixed TCP pieces, child-end identities and the 3000 ms deadline remain mandatory. Exit 2 still records a missing effect or another prerequisite blocker; no effect remains a failed prerequisite.

## Opt-in source freeze and local validation

| File | SHA-256 |
|---|---|
| `lin/linux_window_probe.py` | `c5cea7a227c4f4959c239f4d1127f3d202850fa34b0c810d64b0744935601d5c` |
| `lin/test_linux_window_probe.py` | `243764a88696dd4132ebbc8665c9715741afef4419d1c9e56e1a8ff12dad37af` |

Current whole-file pins migrate only `model_functional_read.py` from `17501d07...` to `7cea6b90...` and `model_kernel_read.py` from `1d535e27...` to `381ba7b4...`. The promoted functional change was independently reviewed: strict ACK/capsule/interval timing proof replaces payload-substring evidence, missing static ordinals use actual list order, incomplete live prefixes remain unready, and ACK checksums no longer require importing the kernel helper. Inverse-replacing the kernel's new functional hash reproduces its exact prior `1d535e27...` digest; its behavior did not change. Handshake `599b4a41...` and support `8d939e22...` pins remain unchanged. This probe does not invoke the handshake entrypoint with its historical pins.

The new ordering/guard/readback tests failed before implementation because the helpers and pre-socket configuration were absent. After implementation, `python -B -m unittest lin.test_linux_window_probe lin.test_model_kernel_read -v` passed **36 tests in 1.996 s**: 15 probe tests and 21 retained kernel-helper tests. Coverage includes client-only opt-in, no sysctl access in default/server paths, a fresh namespace guard before each read/write/readback, rejection of parent user/network namespaces at every access, exact readback failure with actual values retained, no client receive-buffer user lock, configuration before capture/TCP creation, actual initial socket readback logging, unchanged default helper delegation and settings that cannot substitute for an actual wire effect. These are pure unit/integration fixtures with mocked sockets and sysctl access, not Linux execution evidence.

Four local CLI preflight cells (native/prepared, default/opt-in) passed. Each reported `executed=false` and validated all 16 retained independent fixture samples. Both owned Python files pass Python 3.8 grammar parsing. No Linux probe, socket exchange, namespace/sysctl mutation, SDK/model or hardware run was performed for this source freeze. The opt-in mode remains **unmeasured** until the owner retains its actual captures and reports.
