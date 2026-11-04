# Functional gate contract for integrated READ padding

Status: read-only gate design from the retained local tools, 2026-11-02. No compiler, model, endpoint, remote or hardware run was performed for this note. This is not a qualification result. The unfinished SBO adapter remains frozen and unused.

The immediate target is a working public-path READ implementation: native input traverses **N → x → T → E**, sizing completes before timing, and the original receiver can complete the response. SELECT-before-OPERATE is a transaction type; its separate carrier work is not this gate's priority. Functional correctness comes before further stage cuts. The c72 stage layout, including four x stages, is a comparison baseline, not the candidate rejection limit. Actual compiler/resource overflow remains a failure.

## 1. First establish a padding-only public-path result

Use one fresh isolated validation copy and an exclusive result directory. Freeze the full integrated source, its N/x/T/E segment hashes, constants, profile, configuration helpers, independent encoder/checker and input fixtures. Package and compile that source with SDE 9.13.2 using the existing `scripts/profile.py` interface; retain the compiler manifest and actual artifacts. A compile of an isolated component is not a compile of the integrated candidate.

After the narrow compatibility changes in section 4, reuse `model_packets.PacketGate.configure` and `handshake`, `model_driver.Model`, packet helpers and the unchanged loop reflectors. Add one small focused driver for the new response shape. `PacketGate.exchange` deliberately requires one exact output frame, so collect the two response outputs explicitly in this driver rather than weakening its global assertion. Current `run_model.py` accepts only its enumerated legacy driver names; no integrated split-READ driver is supplied by that interface today.

Run **size enabled, timing disabled** first. Install the real endpoint, direction, link-address, E commit and x enable rows, then send SYN/SYNACK/ACK, an actual supported READ request and the genuine server ACK through the endpoint ports. Do not write transaction ownership or child state to manufacture admission. Use the port map supplied by the candidate package; the retained model defaults are master dev9 and relay dev64.

The first decisive case is deliberately sequential:

1. Inject the first native 292-byte TCP payload at the relay endpoint port. Observe a 316-byte payload at the master endpoint port **before injecting the tail**. A diagnostic copy at T or an E progress event is not external delivery.
2. Send the receiver ACK for that first output. With native start S and output start W, ACK `W + 316` must reach the sender as `S + 292`. This is necessary when the sender waits for its first piece to be acknowledged before sending the tail.
3. Inject the contiguous native 85-byte tail. Observe the 93-byte output at sequence `W + 316`, then translate final ACK `W + 409` to `S + 377`.
4. Complete a second READ on the same connection, then a genuine teardown and reconnect. This checks that completion retires ownership rather than leaving the lane stuck.

Assert actual bytes independently, including IP/TCP lengths and checksums, DNP3 link lengths and CRCs, transport sequence/FIR/FIN, a single application header, unchanged original object bytes and original point values/flags. The expected payload chunks are `[316, 93]`, containing complete link frames `[24, 292, 93]`; the original counter value continuing between the two native frames must decode correctly. Preserve the original bytes within their input TCP child. Expansion is 24 bytes for the first child and 8 for the second, 32 total, committed once each at final E release. A duplicate must not grow the stream again.

Use the independently generated `lin/split_fixture.py` constructions and `scripts/model/dnp3_std.py` checker as the oracle, with the generator, planner, checker and fixture hashes retained. Do not derive expected bytes from the candidate's own output. Validate the two output chunks as a complete application fragment as well as checking their separate framing. The legacy 91→141 and 134→158 images remain byte-exact requirements.

## 2. Prove receiver acceptance, then existing timing

The retained `lin/software_receiver_gate.py` is useful as an independent receiver baseline. Its `verify` checks genuine task success, completed scans, unchanged original points/flags, IIN and the five added indices. Its existing prepared case, however, uses its own software transform and two independently terminated TCP connections. It does not prove acceptance of new P4 output until the exact **captured candidate bytes** are supplied, hashed and independently checked as that receiver fixture's input. A small fixture-input extension is sufficient for this encoding check; a new padding solver is unnecessary.

Keep the unchanged retained master and outstation identities and genuine receiver behavior. The receiver observes the synthetic indices; do not call them ignored or transparent. Software receiver acceptance does not qualify end-to-end P4 sequence/ACK/window translation.

Only after padding-only passes, enable the existing timing behavior. Start with combined at D=5 ms, then run D=5/10/15/20 ms with both ACK-first and response-first arrival orders. Add these three distinguishing cases:

- Both pieces are prepared before the threshold: release in child order after the single threshold.
- The first piece is prepared without a tail: release it after the threshold without waiting for the whole response.
- The tail arrives after the threshold: release it once prepared and its predecessor has been released, without restarting D.

Use one `H = matching genuine ACK commitment + D`. Record the actual ACK commitment and both actual child release actions, identity/epoch/tag and final endpoint outputs. Preserve the 3,000 ms transaction deadline. Report first-response CLRT, complete-response CLRT and the inter-piece gap separately. A delayed tail can move completion beyond D. Model clock assertions describe the model's scheduling behavior, not hardware timing precision; host/model wall time is a separate quantity.

`model_response_ready.committed_problems` supplies useful one-threshold assertions, but its current proof is for one release and its log queries name `release_response_counted`. It cannot prove the two-child case unchanged. Reuse its assertions in an explicit two-child proof rather than fabricating an old action or counting only the first child.

Then demonstrate all four configurations explicitly: off preserves native bytes; timing-only preserves native lengths; size-only emits the prepared images; combined emits those same images under the shared threshold. The legacy runner sets `PAD_ENABLE=1`, and `PacketGate.configure` initially disables timing; inherited environment changes alone do not prove the four configurations.

## 3. Genuine TCP progress remains a separate required gate

In the inspected `lin` and `scripts/model` tools I found private raw-packet model drivers and a TCP-terminating software proxy, not an existing end-to-end kernel TCP runner through the compiled candidate. Packet injection can prove the mappings in section 1; it cannot prove retransmission/window progress of real endpoint stacks. Keep this qualification pending until an isolated endpoint-to-model connection is available. Do not use the software proxy's independent ACKs as substitutes.

The smallest real-stack gate must preserve **one end-to-end TCP connection through the candidate**, without proxy ACKs or application CONFIRMs. Reuse the retained endpoints and private model interfaces; no broad adaptation framework is needed. Require:

- A sender that withholds the tail until the first piece is acknowledged; both pieces and the next transaction still complete.
- Delayed/lost ACK and lost first/tail data with genuine retransmission; replay uses the committed images and adds no second expansion.
- A constrained advertised window, then zero-window and reopening; ACK and advertised-right-edge translations stay consistent and progress resumes.
- Failure after partial release: retain valid mapping for safe ACK/teardown, reject further application exchanges on that connection and recover only through genuine reconnect. Never revert an expanded stream to native bypass.

Retain both directions, endpoint logs, actual sequence/ACK/window fields, times, retransmissions and source/build identities. The 3,000 ms transaction budget must be reported unchanged; a slow functional model is not a reason to silently relax it or claim a passing live-progress gate. No physical interface, relay command or switch deployment is permitted.

## 4. Narrow prerequisite compatibility changes

Make these only in the fresh validation copy, bound to the reviewed frozen integrated source. Keep patches, before/after hashes and ordered initialization/configuration plans. The unfinished SBO adapter and ACK-bank-removal adapter are not suitable substitutes.

| Existing hook | Required change and preserved check |
|---|---|
| `scripts/profile.py:40`, `:69`, `:93` | Package the actual integrated source and its complete closure; keep inline/separate profile equality and compiler/artifact verification. Declare two children honestly; do not leave `t_child_count=1` to bypass preflight. |
| `scripts/model/model_profile.py:13` and `scripts/hardware/sealed_profile.py:8`, `:94` | Add an explicit bounded two-child profile/ABI case. Keep raw source/segment/artifact hashes, reset/restart requirement, current D semantics and exact compiled child-bank inventory. |
| `scripts/model/model_profile.py:193` | Replace historical role bounds **for this new functional profile** with an explicit candidate resource policy. Retain valid placement, physical target limits and one physical allocation per logical T bank; report c72 resource deltas. Do not disable the whole resource audit. |
| `scripts/hardware/readback.py:9`, `:93`; `bringup_composite.py:122` | Derive every added bank and its reset sentinel from the actual frozen source and compiled BFRT, including the second child and request identity if present. Extend initialization and readback inventories together, including E/N additions. Filtering the old map cannot initialize a bank absent from that map. No aliases for absent symbols. |
| `scripts/model/cp_base.py:69`, `:93`; `cp.py:17`, `:28`; `bringup_composite.py:99` | Retain first-pass port provenance, both flow directions, DNP3 link-address rows and qualified E commits. Mirror size enable at E and x. Preserve x-enable-before-N ordering. Add a row only when the actual compiled ABI requires it. Compare full ordered plans for all four configurations and D values; use default dry-run only. |
| `scripts/hardware/bringup_composite.py:34` | Its source parser/port recognizer must accept only the reviewed integrated provenance path while preserving literal port/loop/reserved-field guards. Do not apply an unrelated SBO carrier normalization or accept arbitrary changed source. |
| `scripts/model/telemetry_from_log.py:39` and action map | Review actual changed/new N/T/E action bodies and full source hash. Record raw model actions and approved semantic mappings separately. Verify preparation, matching epoch/tag, predecessor release and final E grant. Do not rename injected events or silently omit an unmapped action. |
| `scripts/model/reset_application_check.py:87`; timing/replay drivers | Update explicit release recognition if the new action name differs: the current substring `release_response` does not match `release_split_response`. Preserve reset ordering, actual master copies and release counts with two-child semantics. Exact old-name queries also occur in response-ready, repeat, duplicate, contention and rearm proofs; enumerate the real differences before the legacy gate. |

Any validation patch must explain a contract extension, not reinterpret failing packet behavior as success. Keep c72 reference expectations independently runnable; do not change historical results.

The existing package commands are `python3 scripts/profile.py <new-build> --source <frozen-source> --compile --event-logger`, followed by `python3 scripts/profile.py <new-build> --verify`. After compatibility is verified, existing legacy checks use `python3 scripts/model/run_model.py <new-build> <driver-name> <fresh-attempt-number>`. These are interfaces inspected here, not commands run in this lane. A new split driver must be explicitly registered or launched with equivalent source/configuration/retention guards; merely naming a legacy driver does not add split coverage.

## 5. Short regression sequence after the first functional result

Run these progressively, retaining failures rather than starting with a costly full sweep:

1. Padding-only ordered first/tail, mapped ACKs and next READ, followed by actual-output receiver acceptance.
2. First-child replay before/after tail, tail replay, tail-first arrival followed by first, stale epoch/tag, missing/late tail and reconnect/reset. Require in-order external delivery and no duplicate commitment.
3. Combined shared-threshold cases, all D values and all four configurations, then genuine TCP progress.
4. TCP sequence wrap, DNP3 transport 63→0 and application 15→0, busy/retry paths, malformed/unsupported inputs and deadline failure after partial release. Arbitrary TCP cuts inside a link frame and confirmation-dependent application-fragment series keep their documented unsupported disposition; test it. Preserve the candidate's explicit admitted IP/TCP-header shape and test IHL≠5 as appropriate rather than widening it by assumption.
5. The existing full **17-driver** regression gate on the integrated frozen build, including both legacy READ classes and guarded SELECT/OPERATE behavior. Keep all failed cases, exact source observation bindings, dependency closure, reset postchecks, raw logs and retention manifests. Full-gate completion cannot be inferred from a subset or source tests.

## 6. Original driver anchors and evidence boundaries

- `scripts/model/model_packets.py:260` (`PacketGate`), `:270` (configuration), `:304` (one exact output), `:321` (public handshake), `:328` (whole-READ request/ACK/image/mapped ACK) are the shortest reusable public-path scaffold.
- `scripts/model/model_driver.py:28` (`same_frame`), `:42` (shared T parameter conversion), `:81` (`Model`); `model_packets.py:98`–`:148` contain packet extraction and checksum checks. Preserve independent byte checks, including bounded Ethernet minimum padding.
- `scripts/model/model_drive_composite.py:49`, `:84` retain loop/provenance checks and byte-for-byte reflectors. A reflector must not create ACKs, strip new metadata to rescue a failure or repair candidate bytes.
- `scripts/model/model_response_ready.py:20`, `:213`, `:692` cover the D sweep and actual model-clock evidence; the present one-child raw-name queries require the explicit extension above.
- `scripts/model/driver_split_t_bound.py:1`, `:54`, `:103` is a private T-only diagnostic with synthetic events and state writes. Its own scope excludes N/x/E and receiver/TCP qualification. Retain it as a diagnostic, not the integrated positive case.
- `lin/software_receiver_gate.py:59`, `:127`, `:172`, `:300` provides the independent transform, private namespace guard, two-leg proxy and genuine receiver verification. Its returned `not_proven` list at `:341` remains accurate.
- `scripts/model/run_model.py:16`, `:22`, `:94`–`:110`, `:128`–`:157` retain the 17-driver list, sanitized environment, preflights and output retention. `scripts/model/launch_model.sh:41`, `:77` creates private veths in a new network namespace. Model isolation legitimately has those private veths; standalone software fixtures require a separate lo-only namespace.

The first report should state which of **compile, public-path model delivery, independent receiver acceptance, genuine TCP progress and complete legacy gate** actually passed, with exact identities and remaining failures. None can stand in for another. All candidate results remain offline; retained c72 hardware measurements remain historical and separately labelled.
