# N split-READ ownership checkpoint

This is an independent N probe copied from canonical c72. E, T and x are byte-identical to that baseline in this file. It is not an integrated split-response implementation. No hardware or endpoint execution was performed in this lane.

In particular, the isolated file emits the new tagged full-READ request/ACK stages while its copied canonical T does not accept those stages. It cannot be called a passing legacy full-READ runtime by itself. Full-READ 134-byte behavioral regression needs the separately integrated T binding variant; preserving the original const rows alone does not establish parity.

## Frozen source and available evidence

- Current ownership source: `p4/response_only_split_n.p4`, SHA-256 `4c1fe06b74f0507770158bc47fb915875ac8a21b3a453e8b182d85c0ace56dc4`.
- The first frozen source `68f601da0042d5cfaf0a80eddf3ff7bb8f2dd7c7293c1317bf15b27bb02249ee` **failed** SDE 9.13.2 with four RegisterAction-count errors: descriptor A had six actions, B/C had five, and application state had five. Limit is four per bank. Parent retained the actual failed compilation in `results/builds/lin_split_n_01`.
- Initial 12 source-table checks passed, then a 13th regression **failed** on `68f601da`: quarantine kind 40 selected `next_stage` instead of carrying its newly committed owner value. Checkpoint `713afe438d28012bc36e3fa627fd327c5d9fd0dcd5400b05c46d5118f6bc4e53` corrected that error and added tagged genuine READ ACKs. It was not compiler-qualified.
- Checkpoint `ea3e015323e49014c6157319746c06b6515e28841fc0c78609a3171ef81bbe87` reduced each bank to four actions and added the E6 guard, but **failed** SALU compilation: C's nested 0/2/1 outputs were unsupported, as was concatenating two register fields into an output parameter. No resource-fit result was produced.
- Checkpoint `cd46eafc` repaired those SALU forms, but **failed** the actual compiler's table-order analysis (`lin_split_n_03`): the separate E6 shortcut applied epoch/owner/descriptors before `read_input_t`, reversing their regular-path order. The matching full-tail prerequisite probe `a4cfdc0e` failed the same cycle. These failures did not establish parser or MAU fit.
- Checkpoint `4fbaf1af` repaired the table-order cycle, but actual N04 compilation **failed** in the backend: `Current path with historic data usage has an intersection with a previously analyzed historic data path at node ingress::normalized_input`. No complete resource result was produced. It routes tagged E6 through the same readonly common table sites as native/work traffic, with work operation 0, no snapshot/owner mutation, and explicit descriptor reads even if another work item is busy. It also fixed the owner-10 missing-tag regression. These changes remain unqualified.
- Checkpoint `36a24c13` moved copies beside their packet extractions, but N05 **failed** by timeout (exit124, 600seconds). Its final log warned that parser successors cleared packet-derived `split_proof_start` and `split_ack_proof`. Those warnings identify an unsupported overwrite to remove; they do not establish why the compiler timed out. There was no resource-fit result.
- Checkpoint `edc29056` retains the extracted metadata and removes all later parser clears of those fields, wire ACK, normalized epoch and same-SYN. A small MAU scope table runs before other N dispatch. Only E1/magic4c53/code130-or131/pureACK on the normalized lap retains a split proof. Ordinary E1/reserved0 retains its same-SYN bit and clears only the proof code in MAU; every other scope clears proof code/same-SYN in MAU. Actual N06 and matching tail05 `c26e2926` both **failed by timeout** at 600 seconds/exit124. Both retained PHV logs stop at the first allocation attempt; neither has a finished allocation or MAU result. These logs do not prove that the dependency chain or PHV capacity caused the timeout.
- Current `4c1fe06b` moves full E6 native-start/tag equality into a dedicated two-comparison descriptor-A SALU and removes the redundant 32-bit tag subtraction/key/metadata. It shares the existing A writer for the legacy kind-7 native-start update, preserving that path's first word. The suite has 27 passing source checks, including source-interpreted SALU assignments and actual const-table admission checks. These tests do not execute compiled P4, prove receiver acceptance, or establish a resource fit.
- Actual N07 (`4c1fe06b`) and tail06 (`bac8b25c`) also **failed by 600-second timeout/exit124**. They produced no completed fit/overflow result. There is no N model pass and no compiled-behavior claim from these attempts. Required ceiling remains p0 ingress/egress 10/10 and p1 ingress/egress 8/4; no increase is accepted.

The retained final manifests for these two builds were checked against their source/log bytes. Both identify `p4c9.13.2 (SHA:1baf055)`, compiler SHA-256 `787631a6498d593be3d9dd4ca1c69f93e3e0ec5b11562859789275d550059c14`, `timed_out:true`, `exit_code:124`, `milestone:compile_failed` and an empty `artifact_sha256` map. N07 elapsed600.035seconds; tail06 elapsed600.036seconds.

| Retained build | Manifest SHA-256 | Compile-log SHA-256 |
|---|---|---|
| `results/builds/lin_split_n_07` | `182366343c3b3c270d976864088bd486fc42fecac226b19ef1a30255877231a5` | `2879659973291c59d6aaef1a4857fbb2fcde09b2a04258ddeacb8831ce74d8e7` |
| `results/builds/lin_split_n_tail_06` | `72e4209fb6d1484d367438ffa535628e502caf70fde77e0bcc4bbba284fa82c1` | `210cd63dfd5d1098c89e16c4937a666cd3bcfc8df4157b273dc107779ce9ea07` |

## Bounded quick-PHV diagnostic

`p4/response_only_split_n_quick.p4`, SHA-256 `76ad72dd2d52b8c2b699c7ba4a6448f59ce953dfecceaeec780af45559605f05`, is an exact byte copy of the frozen ownership source `4c1fe06b` with one `@pa_quick_phv_alloc` annotation immediately before the program's `Switch(p0,p1)` instance. Removing precisely that annotation restores the original source bytes and hash. The frozen N/tail files are unchanged.

The retained SDE9.13.2 help in `evidence/compiler_pragmas_01.txt:917`, SHA-256 `4ce425ff1b1e593429c6fff66cb46c7535dfce3027c588a944860904a40b9fd0`, documents this option as reducing the PHV allocation search space and warns that allocation may become unsuccessful. This variant is a compiler-search diagnostic only. A quick-search failure would not prove general allocation infeasibility, and a completed compile would still require the original resource ceiling and fresh behavioral gates. There are no parser, table, bank, timing, traversal, producer or E8 changes in this variant. The 28 local checks include exact source normalization and the unchanged frozen hashes; they are source checks, not model or allocation proof.

Actual `results/builds/lin_split_n_quick_01` **failed by timeout** after 600.035 seconds, exit124, with `timed_out:true`, `milestone:compile_failed` and an empty artifact map. Its compiler identity is the same SDE 9.13.2 binary pinned above. The retained compiled-input copy equals the local quick source byte for byte; removing its sole annotation yields the frozen `4c1fe06b` N source exactly. The 1,169-byte PHV log ends at the first allocation attempt. The 169-byte pragma log contains only an empty alias table, so it does not independently prove that the quick-allocation heuristic was activated. Neither log contains a final allocation or resource-fit result. No N model run or execution pass follows this failed gate, and all N code/tests are frozen.

| Quick diagnostic evidence | SHA-256 |
|---|---|
| `results/builds/lin_split_n_quick_01/manifest.json` | `e850b666b840b0d969207bfd199cd70cb82f0c8b9b90ede4105303d3de30eed7` |
| `results/builds/lin_split_n_quick_01/compile.log` | `6d06a06d8c4fda8ca68dae9a4fc84c548102477723f4509d46f651fd31051d67` |
| `results/builds/lin_split_n_quick_01/out/p0/logs/phv_allocation_0.log` | `98da44c80a2dc0e57de37edcc915b4170917d45547095930fa050df2320d7a12` |
| `results/builds/lin_split_n_quick_01/out/p0/logs/pragmas.log` | `43df920a1cc771ea622b6f057c69b65364c7ea6ee4c95f26e948dd1739da8b5e` |

## Persistent descriptor

One admitted full READ stores the request work generation once as its immutable tag. Later work-packet generations do not replace it. The existing owner low 16 bits remain the connection lifetime identity.

The three SBO object-pair banks are reused under mutually exclusive READ ownership. The existing SBO accesses and new READ accesses occupy opposite control branches, with one operation per bank per traversal:

| Existing bank | READ meaning |
|---|---|
| `pair_real_links_native_start` | immutable request tag, saved native response start S |
| `pair_real_tcp_dst_real_tcp_ports` | connection epoch, original request sequence R |
| `pair_native_end_server_start` | request end C, learned first transport sequence (0x100 means unknown) |

This is a new action interpretation of existing storage, not a change to its width or count. The compiler must still prove that the alternative SALU actions and table sites fit. READ preparation sets the existing writers' inputs before invoking them. The combined descriptor-A reader returns its tag only after a start match, except the explicitly qualified full-READ relay-ACK lookup. A new request cannot reuse these banks while owner 17, 18 or 19 is retained. A split child validates the saved start/epoch/C; a tail uses native sequence minus 292 only as a comparison probe against the saved start, never as a newly invented descriptor. Tail transport sequence minus one, modulo 64, must agree with the learned first sequence after either child has arrived.

The E6-specific A reader returns the saved full 32-bit request tag only when both its saved native S and incoming E6 tag agree. Zero or mismatching results still fail the existing nonzero-tag guard. To remain within four SALU actions on A, the native-start-only writer is consolidated into `write_real_links`: kind 7 updates only the second word, while the existing kind-5 SELECT and kind-9 full-READ writes update both. The table rows, bank width, bank access order and exclusive READ/SBO branches are unchanged. The remaining E6 guard still checks owner14, current envelope epoch, request R/C, application identity and descriptor epoch; no truncated tag or connection-only substitute is used.

The regression was added first and failed on the old source: the E6-specific reader was absent, and invoking the old shared writer for kind7 overwrote the first word. The revised checks interpret the actual small SALU source bodies for matching/mismatching native starts, low/high-bit tag differences and representative 32-bit values. They also verify unchanged legacy `real_links_t` rows and the kind7 writer call. This is a source-semantics check; compiler lowering and model behavior remain unverified.

The full READ application identity remains in `application_state.read_identity`; child 0 validates it. Child 1 does not decode continuation bytes as a second application header. A readonly application-context lookup distinguishes full READ ACKs from mixed READ ACKs, avoiding stale descriptor dependence on the legacy mixed path. The shared application writer updates only READ identity for kind 9, preserving CROB; for control requests it writes CROB and invalidates the READ identity to 0xffff.

## Owner transitions

| Initial owner | Input | Work kind | Published owner |
|---|---|---:|---|
| 14, full READ pending | child 0 | 32 | 17, first seen |
| 14, full READ pending | child 1 | 33 | 18, tail seen |
| 18 | child 0 | 34 | 19, both seen |
| 17 | child 1 | 35 | 19, both seen |
| 17/18/19, corresponding child already seen | exact eligible replay | 36 | unchanged |
| retained owner | descriptor/profile mismatch | 40 | 6, quarantine |
| 17/18/19 | qualified genuine ACK progress | 38/39 | unchanged |
| 19 | qualified aggregate ACK | 37 | **unchanged in this checkpoint** |

Owner 19 means both children were admitted, not E completion. Both admission orders retain ownership and replays. A tail-first frontier becomes S+377; admitting its predecessor does not rewind it to S+292. Initial child admission learns transport sequence, and later children/replays require it.

Qualified FIN/RST rows from the pending READ lifecycle are extended to the retained split phases with their existing sequence/flag qualifications. A mismatch cannot restore native bypass. The full deadline/failure lifecycle and unrecognized-packet disposition have not been implemented or tested for this new profile.

## Request and response provenance

The request's saved tag travels in the existing t0/aux field through E5/E6 normalization, leaving the genuine wire ACK in `wgen` until account commitment. After E6 return only, N emits kind 9/stage 128/reserved 0 with `wgen=request_tag` and zero t0. A qualified duplicate full request emits kind 16/stage 128 with the same tag. A qualified full-READ genuine ACK emits kind 10/stage 128/reserved 0 with t0=request tag; T still timestamps genuine ACK commitment with its actual release clock. Ordinary mixed READ remains stage 0. A small native full READ response remains the legacy response profile; a tagged request is not itself proof of a split response.

The new E6 return gate checks owner 14, the current connection epoch, saved request R/C/native S/application identity and the nonzero saved tag against E6 aux. It follows the common readonly table order, does not allocate a new N work item or add a hop, and skips owner/snapshot writes. A stale return for a previous request, epoch or owner cannot use the old unconditional shortcut. Repeated E6 for the same still-pending identity needs the existing T request lifecycle/deduplication to be qualified; this source gate alone is not proof of exactly-once T admission. The global N allocation counter is never reset on reconnect: it issues 1 through 0x7ffffffe monotonically, then returns zero rather than wrapping. The E watermark design relies on that explicit exhaustion boundary.

The normalization scope is based on each field's consumers. `split_proof_start` is read only by `split_ack_probe`, whose const rows require the scoped proof code130/131 and packet kind3. Keeping the raw aux value in other scopes cannot select that action. `same_syn` is used only in two kind1 first-event rows; the scope table retains it only for ordinary normalized E1 and clears it otherwise. Wire ACK/normalized epoch feed the existing snapshot and retry-origin actions. E6 is handled by its committed shortcut or the common readonly committed branch, neither of which snapshots, retries or emits an origin; retaining those extracted metadata values there has no packet/state effect. The actual header wire-ACK/tag fields are unchanged.

## Existing 134-byte integrity response path

The new positive source-path test decodes both retained integrity fixtures in `tests/fixtures/vectors/two_read_templates_relay.json` using the archived CRC-validating decoder. Each has the real 27-byte full request and 134-byte response, with the existing 158-byte output target. It checks the actual P4 const tables rather than a separate invented transition implementation:

1. Request LEN 0x14 and objects `3c0206 3c0306 3c0406 3c0106` match `read_request_full_profile`. `read_input_t` saves identity 0x101; `next_seq_t` advances 27 bytes. Existing admission owners 4/5/10 now all select `first_full_read`.
2. Request work phase 1 claims owner 13, writes the saved READ descriptor under mutually exclusive SBO access, and stores the READ identity without changing CROB. Phase 2 publishes owner 14. E5/E6 preserves the tag until the fresh readonly return gate emits tagged kind 9/stage 128.
3. Response LEN 0x73, transport d1, application c1/function81 and first G1V2 object match the original complete response profile. Its split shape stays zero. `read_input_t` derives identity 0x101 independently of the transport sequence; the application-state comparison therefore binds it to that full request.
4. With matching native TCP frontiers, `first_event` selects the original `first_read_response`. Its work claims owner 15, stores native end S+134 and publishes owner 5. No split prepared/replay mapping is invented for this complete response. The t0 field is zero and the final handoff stays kind 11/stage 0.
5. Canonical x/T/E text remains byte-identical in this standalone N copy. Integrated bound T must accept the tagged request and preserve the complete stage-0 response path before runtime parity can be claimed. This file alone still contains canonical T, so the new source-path test is **not** a positive model, receiver or end-to-end result.

The all-admission-phase regression initially failed at owner 10 (`first_read_request`, zero tag), then passed after adding its narrowly scoped full-READ row. Both failures and the absence of integrated execution are retained here.

Raw logical children leave N as kind 11/stages 32/33, magic `0x4c53`, t0/aux=request tag, epoch unchanged. These stages still contain the native network/header layout. They are **not** the new compressed x carrier. Prepared stages 128/129 are an x/T contract implemented in other probes.

## Genuine aggregate ACK contract and remaining retirement gate

E's initial reverse mapper may stamp stage 130/131 and magic `0x4c53` only on an actual committed split cache, returning saved native start S in aux and preserving the original genuine wire ACK in wgen. N validates that S, the descriptor epoch/tag and C before constructing a work item. Proof 131 plus native ACK exactly S+377 and owner 19 selects work kind 37. Other qualified ACKs are progress kinds 38/39.

This frozen checkpoint emits E4 stage 132 for progress and stage 133 for kind 37. It deliberately does not publish owner 5 before E account synchronization. There is no qualified E-sync return yet, so connection retirement/progress after aggregate completion is an **unimplemented acceptance gate**. It must not be reported as working transaction completion.

A coordinated next probe can replace the existing kind-37 phase-2-to-phase-3 N return hop with E8/code 37/magic `0x4c53` on port 48. It carries the existing full 28-byte N work header: epoch, work generation, expected owner, event, request tag and genuine-ACK origin. E must check epoch/tag/current completed context, sync the account exactly once and return all 28 bytes as phase 3/code 37/reserved 0. N then checks the expected work phase, epoch and owner before publishing owner 5. The final genuine ACK uses ordinary E4. This substitutes one existing hop; it must not add another preparation traversal. Delayed duplicate E8 and post-completion proof/replay lifetimes remain explicit test requirements.

## Parser, validation and compaction gates

The current N parser checks the fixed first-frame header/profile and first CRC block, with persistent native intervals and protocol state. It does **not** yet validate all native CRCs, all object continuation bytes, or the complete TCP checksum. A broad 85-byte length is not admitted by itself, but this remains weaker than the required complete fixed-profile validation. Compiler success cannot close that gap.

The final proposed x compact carrier uses stages 34/35, distinct from this checkpoint's native stages 32/33:

```
TEV16 | MAC12 | compactIPv4 18 | compactTCP 13 | timestamps8 | child payload
```

Omitted, previously validated constants total 20 bytes: EtherType 0800 (2), IP version/IHL 45 plus protocol 06 (2), timestamp marker 0101080a (4), fixed TCP ports (4), urgent zero (2), TCP offset/reserved 80 (1) and the fixed G10V2 object header (5, tail only). All variable MAC/IP/flags/point bytes must survive. The master port default is 54321 and both producer and consumer must agree on any compile override.

For the tail, N must additionally omit native link header 10 and first three CRCs 6, retaining all 65 native user octets apart from the validated five-byte G10 header, plus the last two CRCs: 64 bytes. Internal virtual IPv4 length is 116, with checksums for the reconstructed standard headers plus those 64 payload bytes; the private physical network header is only 51 bytes. x's corrected egress arithmetic is 27 intrinsic + 16 TEV + 51 network + 64 payload = 158 bytes. That is a proposed format, not evidence that N produces it or that a compiler accepts it.

N's full public-tail extraction and every private work-return layout require separate actual compiler accounting. An ingress intrinsic estimate must not be substituted for the compiler-reported 27-byte x egress overhead. The current shallow probe does not implement this producer. No unvalidated constant may be omitted merely to fit a parser budget.

The separate `p4/response_only_split_n_compact.p4` SHA-256 `bac8b25c95608568162df55c1767d2b259ad95ad9698b60569472d88984f7734` is currently a **prerequisite public-tail parser/validation probe**, not a compact producer. It extracts the complete native 85-byte tail on its public pass, retains the genuine TCP checksum result, validates the link CRC plus all five block CRCs and the fixed G10 header, and drops a failed validation before acquiring work. Its work-return format stays native/shallow. It includes the same focused A-SALU/tag-dependency reduction as the current ownership source.

The preceding `8c4b8184` tail02 compile **failed** because `split_last_fb` selected metadata `m.stage`, which the parser target rejected as a non-packet select. Tail03 `cba9a156` selected `hdr.event.phase` instead, but **failed** the same provenance criterion: the public parser writes that field as constant E2. Tail04 `7864992a` introduced disjoint paths but **failed by 600-second timeout**. Public `native_prefix` enters its own Ethernet/IP dispatch; only native IPv4 length137 takes dedicated TCP/timestamp/link/tail states. Every selector there reads an actual extracted packet field. Other public profiles retain their original parser routes, and private work returns use the shallow tail states without a metadata/phase select. Tail05 `c26e2926` retained those paths and added the parser-clear/MAU-scope repair; it also **failed by 600-second timeout**. The current checkpoint preserves those parser/proof fixes. No traversal or packet byte is added, and all 85 native tail bytes and CRC checks remain required.

Compiler success is pending; the possible 16-byte ingress/intrinsic-port overhead would imply 167 bytes, so no fit is assumed. The first 292-byte child's full original CRC/object validation remains unresolved independently of this tail probe. Its earlier `b1b545aa` source inherited the failed `ea3e0153` SALU forms and was not a qualified parser result.

## Still required

Fresh compilation; integrated model cases; complete native profile/CRC/TCP validation; lossless compact producer/consumer comparison; qualified E-sync retirement; shared T threshold and request binding; retained replay/partial/cumulative ACK/window translation; 3,000 ms failure behavior; all four configurations; isolated real TCP endpoint progress; all baseline drivers; no new stage or traversal. For the new profile, size-disabled modes must restore native 292/85 and use zero stream expansion, while size-enabled modes produce 316/93 and account 24/8 exactly once. Normalized aggregate completion remains native S+377 in both cases. Those four-arm paths are pending other probes and integration. Source-table tests cover none of those execution claims.
