# Functional N checkpoint

This is an offline source checkpoint. No N compiler, model, endpoint-progress or integrated N→x→T→E pass is claimed for it. The earlier N, tail and quick-allocation probes remain unchanged with their actual failures and 600-second compiler timeouts.

The user changed priority to a working implementation before stage reduction. The c72 stage counts remain comparisons; the physical compiler limit is 12 stages. Only this new N variant removes N's old `@stage(9)` placement pins. Actual PHV/parser/resource errors remain failed gates.

## Current tail-only checksum checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `a8f55f21422b27dbdabf6aeb7c58a296bd7578309cab40c11112e88502d1e00e`.
- `lin/test_split_n_functional.py`: SHA-256 `5942017e569efed8ae9680026d105960a5491a531f0a5dc070d6abe0aa75cd89`.
- Fresh local run: 33 byte/source-contract checks pass in0.672 seconds. The updated alias, condition and byte checks first failed in six cases against the retained9945 source.

The final tail uses separate generated `split_tail_ip` and `split_tail_tcp` aliases. Early preparation copies the genuine variable fields and virtual checksum context into those still-invalid aliases. Only the existing fully qualified private phase11/code35 action makes them valid. The deparser updates their IP and TCP checksums unconditionally and emits them in the same compact network order. The old explicit checksum conditions and their two metadata flags are removed.

The first piece continues using the existing `split_ip` and `split_tcp` aliases with the original native checksums. Public and intermediate private first/tail paths keep their full native headers and bytes. Both sets of generated aliases begin invalid on every parse; none is extracted or invalidated later. The common native-header stripping action runs only under the same final construction decisions. This avoids making headers valid early on paths that must still emit native bytes, and avoids reintroducing the generated-header invalidation pattern associated with N04's compiler ICE.

The [upstream Tofino checksum lowering](https://raw.githubusercontent.com/p4lang/p4c/main/backends/tofino/bf-p4c/parde/deparser_checksum_update.cpp) documents the distinction: explicit update conditions create a final table combining the condition with destination-header validity, while an unconditional update uses the emitted header's existing validity directly; `add_checksum_condition_table` returns for unconditional checksums. This source-level explanation matches N11's actual dependency names. It is not a claim that the upstream compiler exactly matches SDE9.13.2 or that the new source fits.

The six native/compact layout checks now evaluate the actual deparser checksum tuples using source field widths, then compare emitted bytes against an independent standard-packet checksum oracle. The qualified tail must carry virtual IP length116 and TCP length96 with exact checksums; the first piece must retain its original checksum bytes. Exact native bytes are checked before and after early preparation on every path. Existing ownership, E8, complete native CRC/TCP validation and traversal checks remain. This introduces31 bytes of additional generated header declarations and removes two metadata bits; actual PHV packing may fail and remains the compiler's gate. No admission rule, stateful operation, timing policy, original object byte or traversal changes.

## Preserved full-word retirement checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `9945699d19c88daf4cb4f02a773b76b229d1afb1d206b28f891735f039eae186`.
- `lin/test_split_n_functional.py`: SHA-256 `de205333c552bcf2046eb11517061fe5bec1816b2e0c7eb05f3879ebd67603c3`.
- Fresh local run: 33 byte/source-contract checks pass in0.660 seconds. The new retirement action/table checks first failed against the retained4512 source.

The existing apply-block initialization captures the complete32-bit expected owner word before any table. On the checked E8 stage3/kind37 path, the earlier `owner_command` selects `NoAction`; every other earlier table action leaves that word unchanged. The former retirement table invoked shared `split_publish`, which redundantly copied the word again after matching only its high16 bits against19. The compiler's warning identifies that late copy as a PHV32 write from a specialized constant19 of a different width.

A dedicated `split_retire` action now sets only desired owner `(5 << 16) | generation` and the CAS opcode. It leaves the early complete expected word intact. The table's E8, work-phase, epoch, phase19, nonzero-tag and normalized-epoch conditions are unchanged. Shared `split_publish` and the ordinary owner paths remain unchanged. This adds no table, register operation or traversal.

The source checks require the early full-word capture, trace all preceding table actions for writes, require `owner_command` to be a no-op on this path, and pin the actual `compare_owner` full-word difference/equality/update. They exercise generations1,73,0x8000 and0xffff with matching and mismatched owner/generation words. These are source semantics checks, not compiled SALU execution. A fresh SDK result must confirm that the warning is removed, and the model must prove the exact CAS behavior before retirement is qualified.

## Preserved early MAU context checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `4512edc46e1d446ffc8a28a6cbf07d028e23e83a25eab43fd402d6f03240698e`.
- `lin/test_split_n_functional.py`: SHA-256 `99f23bae1b14b67d940b1f026b7326234950886a79e6b41d50fb772e0d2c5dac`.
- Fresh local run: 32 byte/source-contract checks pass in0.627 seconds. The three replacement context checks first failed in six subcases against the retained bb431d source.

The parser now initializes `wire_ack` and `normalized_epoch` to zero but never copies either from a previously extracted header. It still extracts exactly the same TEV and origin headers, preserves all parser classifications, and takes the same paths. This removes the historical parser-field copies named by the actual N10 compiler failure without restoring the unsupported E8 double assignment.

The first applied control table, `input_context`, recovers the two fields before any consumer or modification of their sources. An actually extracted valid `origin` has priority. Otherwise, only the actual parser's normalized-lap or committed-return classification selects TEV generation/epoch. Public native input and private split-response work retain zero defaults. Connection enablement is not a substitute for parser provenance. The actions only copy the two metadata values; they do not validate, authorize, mutate packets or access registers.

The checks trace all four accepted normalization parser paths, evaluate the actual constant table and actions, verify origin priority across all key combinations, and require this table to precede every other control table and any direct source mutation. Exact E8 extractions and proof classification remain checked. No packet format, CRC/TCP validation, ownership decision, stateful operation, traversal or placement annotation changed. Adding early MAU copies changes compiler dependencies and PHV lifetimes, so fresh SDK and packet qualification are required.

The current x carrier still represents the archived link-source0 profile. `split_tail_crc_guard` explicitly rejects link-source10 from the isolated software endpoint. This newly observed profile mismatch is an open interface gate; this parser-context repair does not broaden admission or reinterpret raw34/35.

## Preserved branch-local normalization checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `bb431d6496547c86f31cb899fbb05ed05faa6dd90e433889cbada634a6e441cc`.
- `lin/test_split_n_functional.py`: SHA-256 `aa48d016bd52a4f6811f7e8d93cc6a49af4d6e5b2fbd22e1bd7fd2ca53c95fdc`.
- Fresh local run: 31 byte/source-contract checks pass. The new parser-graph predecessor check failed on the shared `normalized_context` node before the repair.

The two TEV metadata assignments now reside directly in each disjoint `normalized_input`, `split_normalized_input` and `committed_input` branch. The shared context state is removed. Each of those branches immediately follows the single normalized-envelope extraction state, so this source avoids the multiple-parent back-reference node named by the actual SDK error. E8 continues reaching `origin` without TEV metadata assignments; its genuine wire ACK and normalized epoch are assigned there once. The tests still trace all four valid paths and the same exact header extractions. No input/output bytes, stateful operation, validation, traversal or placement annotation changed. Fresh SDK lowering remains required.

## Preserved normalization-provenance repair checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `eee95856080413d1c16a146fb6f4ff644f4061336f8f65940fa825b4cf9d80b7`.
- `lin/test_split_n_functional.py`: SHA-256 `c5cb06963e089d52b2bf759909439b410a6ed744d121cdb4fd297978ed05463d`.
- Fresh local run: 30 byte/source-contract checks pass. The actual-parser-path regression first failed on the E8 `normalized → split_sync_return_code → split_sync_return → origin` path.

The actual N07 compiler warns that `m.wire_ack` and `m.normalized_epoch` are assigned from extracted TEV fields in `normalized`, then overwritten by extracted origin fields on the E8 return path. Tofino reports that parser clear-on-write reassignment as unsupported. E8's work generation is not its genuine wire ACK; its retained origin is the required source. Treating this as harmless would leave the completion proof unqualified.

The common `normalized` state now only extracts the same TEV fields and proof metadata. Ordinary normalized and committed returns enter a parser-only `normalized_context` state, which assigns those two metadata fields from TEV once. The E8 return instead reaches `origin` directly and assigns them once from the retained genuine origin. Tests trace all four actual normalization parser paths and verify exactly one packet-derived assignment per field, the same extraction sequence, and unchanged E8 return classification. No packet format, register operation, work visit, CRC validation or timing policy changed. Fresh SDK behavior remains required; no hardware corruption is inferred solely from the warning.

## Preserved early draft-checksum checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `dc6982f653093f0940461f9dd20e2fa192bed1084faa917662dce4437dfb3a76`.
- `lin/test_split_n_functional.py`: SHA-256 `1de1c26ace5e4cd409b086879eb11fa9a339535cce62a4c1fd8498a3fc4a3d9c`.
- Fresh local run: 28 byte/source-contract checks pass. The early-checksum and adapted intermediate-layout cases failed against6312 before the repair.

Two draft checksum-enable assignments move into the early tail preparation. The deparser can compute checksums for the generated aliases on any parsed tail visit, while those aliases remain invalid until the same fully qualified late phase11/raw35 decision. Public and intermediate private visits retain their original valid native headers; the generated checksum targets cannot alter native IP/TCP checksum fields. Only the existing late validity decision makes generated aliases visible and strips native headers. This removes the source dependency from final admission to checksum predicates. It does not change admission, output bytes, registers, validation or traversal count. It is not evidence that this dependency caused the compiler timeout or that allocation now fits.

## Preserved early-copy repair checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `6312c676f98b53fdb143e7294d547cf9fe12567802324e9b2981e77065a1f4f5`.
- `lin/test_split_n_functional.py`: SHA-256 `94fa489db933a8831dfa372a8c081b0f29c8ba1e602e9106a19b36feffd687dd`.
- Fresh local run: 27 byte/source-contract checks pass. The new early-copy and immutable-scope checks, and the adapted two-step layout cases, failed against c16eed before this repair.

The constant `split_prepare_layout` table now copies the complete compact network fields and, for the tail, the compact payload and genuine checksum context before ownership processing. These generated aliases remain invalid. It neither modifies the genuine native headers nor enables a checksum or compact emission. Public and intermediate private visits therefore still carry the complete native packet with its original checksums. Only the existing qualified final phase11/raw34 or35 decision enables the generated headers, strips native headers and enables the tail checksum calculations. No register operation, validation rule or traversal changed.

The new one-bit `split_private` metadata is initialized to zero and set only in `split_work_proof`, after the actual private return-port envelope, magic, phase and code parser checks. It is never written by MAU. The final layout and abort-tag scope tables use that immutable parser provenance rather than `split_carrier`, which is also written late when a public response first acquires ownership. The late tables keep their existing qualification and disposition. This removes the source dependency on public `split_mint_t` without treating connection enablement as private provenance.

The test interpreter now tracks draft field bytes separately from header validity. Six table-selected native/compact layouts check that early preparation emits exactly the original native bytes, leaves both checksum enables zero, and produces the same final compact bytes and context when qualified. Existing complete-frame CRC coverage, fixed-field proofs, native TCP verification, ownership/retirement and legacy134-byte table checks remain present. These checks do not run P4; fresh SDK allocation, compiled byte behavior and integrated protocol progress remain open gates. Moving copies earlier can change PHV lifetimes, so a successful allocation is not assumed.

## Preserved action-condition repair checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `c16eed9a1a3e1e4fdcfbc2ed8879178a920e78960872ed20acfcc46c25dd44d2`.
- `lin/test_split_n_functional.py`: SHA-256 `0a7fcf35f6294b06bc847a68bb5598aa7f96cab35ccf3f2cc078ef1470ce480d`.
- Fresh local run: 25 byte/source-contract checks pass. The new scope-table and condition-free abort assertions failed against00724 before the repair.

The two ordinary actions `go_ret_abort()` and `abort_work()` no longer branch on `m.split_carrier`. A final constant table keyed by the existing return-abort flag and carrier bit invalidates `t0` only for an aborted legacy carrier. Split aborts retain the immutable Ntag. `go_ret_abort()` still sets its existing ownership/quarantine flag at the same point; `abort_work()` sets that flag only after the current visit's ownership processing. The new table runs after continuation and before deparse preparation. No register operation, packet-byte construction, CRC/TCP validation, timing policy or traversal was added or removed. The actual SDK and model gates remain open.

## Preserved generated-only header repair checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `00724ef3646725754961377e858dae360a04b84d2d85a6bc4b81ed167c753206`.
- `lin/test_split_n_functional.py`: SHA-256 `cb81fbd47f878adc054a69663ab34da158212c595f99c744d630381d4418f576`.
- Fresh local run: 24 byte/source-contract checks pass. The new generated-header regression failed against d083 before the repair; the six native/compact byte-layout cases continue to pass.

The only P4 change removes six redundant `setInvalid()` operations from `deparse_native()`. These compact aliases are never extracted by the native public/private parser, so each parse already leaves them invalid. Only the final compact construction sets them valid. The native action is now empty; final field copies, checksum preparation, bytes, validation, persistent state and traversal count are unchanged. The byte-layout fixtures now begin with the native parser's actual validity set rather than pre-populating generated aliases absent from any input parser path.

The actual debug event log narrows the prior ICE to `ResetInvalidatedChecksumHeaders`, after `InsertParsedValidBits`. The [upstream compiler implementation](https://raw.githubusercontent.com/p4lang/p4c/main/backends/tofino/bf-p4c/parde/reset_invalidated_checksum_headers.h) creates parsed-valid bits only for parser-extracted invalidated checksum-source headers, then looks up such a bit when inserting its reset table. N's generated-only compact aliases were invalidated but have no parser extraction. Removing the redundant invalidations avoids that input pattern. This is a source-grounded diagnosis using upstream code, not proof that the installed SDE9.13.2 code is identical or that this repair compiles. Fresh SDK/model qualification is required.

## Preserved checksum-input repair checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `d083b725515176e7de7c700458b6be645e190c5d56a9b9be39e91952f57a6f64`.
- `lin/test_split_n_functional.py`: SHA-256 `81916966ddb12943c5b3ecdb18d7c3d99e50587e44a11579ceb7f4e81c478632`.
- Fresh local run: 23 byte/source-contract checks pass. The new nonzero-checksum-input and parsed-context checks failed against the prior native-work source before the repair.

Before standard headers are invalidated for the final compact tail, MAU copies their genuine extracted IPv4 version/IHL/protocol, TCP ports/offset/reserved and timestamp marker words into88 bits of dedicated checksum metadata. The existing otherwise unused `tcp_length` field is set to96 at that same final handoff. Both deparser checksum tuples now contain only live compact-header fields, that prepared metadata and zero literals. No deparser checksum input reads invalidated standard headers or reconstructs a nonzero protocol constant. Native validation, byte layout, persistent ownership, CRC coverage, E8, timing and traversal count remain unchanged. Fresh SDK qualification is required.

## Preserved native-work repair checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `de9aeea031c62522ed5e6f00fa3530a97e8045a4c94b89f412a14aa6a6cbdde6`.
- `lin/test_split_n_functional.py`: SHA-256 `a7f257e5fcfcd90bda894d846c77e4df30bc873915021a9d729b51b644841b21`.
- Fresh local run: 22 byte/source-contract checks pass. Seven new native-work/layout assertions failed against the N02 source before this implementation.

The three existing private N work visits now carry the complete native Ethernet, IPv4, TCP, timestamp and DNP3 bytes. Private work contains TEV16 plus the immutable Ntag4, then that standard native packet. It omits the unused ACK origin and no longer carries a separate six-byte CRC proof. After validating private magic, phase and work code, the parser enters the same standard Ethernet/IP/TCP path used by the public packet. It verifies actual extracted wire fields instead of reconstructing constants in parser checksum inputs.

Only the final phase11/raw34 or35 x handoff creates compact network51 and payload292 or64. MAU copies all live fields into the compact output headers and removes the already validated constants. The final tail checksum and IP length116 are prepared only at that handoff. Internal tail packets retain IP length137, native85 bytes and the original checksums. The tests evaluate six actual table-selected native/compact layouts. Ownership, four-visit first CRC schedule, E8 retirement, timing contract and final x carrier fields remain unchanged. No additional traversal or compile/model fit is claimed.

## Preserved deparser repair checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `2c453f2d6f2e36d470301a53f2b9db85b568f029c4e0af8011ce4c0308eba256`.
- `lin/test_split_n_functional.py`: SHA-256 `05db8584a4cc91cfc7581f27e8467be5448fc0b6b8963db99fa0f28e4604837c`.
- Fresh local run: 22 byte/source-contract checks pass. The new deparser predicate/layout checks failed against the retained failed source before the repair.

The ingress control now selects header validity and two single-bit checksum enables in one constant table after its normal work decisions. The deparser has two top-level single-bit checksum guards and emits each header unconditionally once. It does not compare event fields, select a layout, copy one checksum result to a second header, or read invalidated standard network headers. The compact IP/TCP checksum targets use the compact headers that will be emitted plus previously validated network constants. The tests evaluate the actual constant table/actions and emit order for five native/compact first/tail layouts; they remain source/byte checks, not compiler or packet execution.

## Actual failed SDE gates

`results/builds/lin_n_functional_11/manifest.json` records source `4512edc46e1d446ffc8a28a6cbf07d028e23e83a25eab43fd402d6f03240698e`, SDE9.13.2 exit124 after600.036 seconds, `timed_out: true`, milestone `compile_failed`. Its compile log SHA-256 is `e85d36be93b715f8527dfc129daf90add128f7600e467721b910cff8a54ca748`; the manifest SHA-256 is `e86591bbadef884c5b9f7139bda26729e3809a64b44d2962f3e4dadc6116b5c8`. The prior historic-path parser errors are absent; allocation still does not complete. Its PHV log stops at the first allocation attempt, not a proved overflow.

The actual preallocation graph has `split_deparse_layout` at index11 and two compiler-generated checksum-condition tables at12, each with an `IXBAR_READ` dependency on the final layout. The graph SHA-256 is `4025e415f4fd9edac862e095121ca4b6d137d7290e45a839fb5994f0b530d036`; the PHV log SHA-256 is `07043c879fb98a1fc1f648874e30a3c49582bd543fc870de7d81db4677e605c7`. These are preliminary constraints, not final stage/resource reports. The current tail-only checksum construction targets those condition tables. Its success, PHV cost and packet behavior require fresh SDK/model evidence; the timeout's cause is not established solely by the graph.

`results/builds/lin_n_functional_10/manifest.json` records source `bb431d6496547c86f31cb899fbb05ed05faa6dd90e433889cbada634a6e441cc`, SDE9.13.2 exit134 after67.833 seconds, milestone `compile_failed`. Its compile log SHA-256 is `b2bc02396b2660800e77751b3b24bac5bcde57c0e8a8acde2a85da6a2f1eeeff`; the manifest SHA-256 is `4b887d50468ff732e64d3f056ad477521bf5cab28d292bfbc8649a661073ab69`. The compiler reports historical-data-path intersections at `ingress::split_normalized_input` and `ingress::normalized_input`, then aborts with `Util::CompilationError`. It also retains the unresolved `split_publish` width warning described below. There is no completed parser/PHV allocation or model evidence. The current repair removes all parser copies into the two context metadata fields instead of merely moving those back-references to different parser states.

`results/builds/lin_n_functional_08/manifest.json` records source `dc6982f653093f0940461f9dd20e2fa192bed1084faa917662dce4437dfb3a76`, SDE9.13.2 exit124 after600.036 seconds, `timed_out: true`, milestone `compile_failed`. Its compile log SHA-256 is `1e6974eb105cfc5191c44ef58ea4fb92773e148097ec6a5245ca8427f60990a7`; the manifest SHA-256 is `413b0e8f0da6756c3f76945982571f1848d4ad18add890898f70654ee9fc2542`. This independently retained early-checksum attempt did not complete allocation. The timeout establishes neither resource fit nor a proved overflow cause.

`results/builds/lin_n_functional_09/manifest.json` records source `eee95856080413d1c16a146fb6f4ff644f4061336f8f65940fa825b4cf9d80b7`, SDE9.13.2 exit4 after68.637 seconds, milestone `compile_failed`. The compile log SHA-256 is `0c4db5db155490577c71f69cfdb37b453ae20c0dacf59c8fd4541f92f6011ff9`; the manifest SHA-256 is `1d3679eff838cc44f7d4746574e242543b528d36913916c41bff8555e50b844a`. Its concrete error is `Cannot resolve negative extract because of multiple paths to the node ingress::normalized_context`. The earlier clear-on-write warnings are absent from this log, but that does not qualify the replacement parser. The current branch-local repair removes the named shared node while preserving the single-assignment behavior.

N09's partial reports do not establish resource fit: `mau.json` has no tables, PHV allocation has no occupied containers, and the resource summaries report zero use. The label `Final Allocation` in an otherwise empty report is not a completed allocation result.

The same compile retains a warning in `split_publish`: instruction selection reports a constant19 read whose width differs from the `m.expected` PHV destination. In source, both `m.expected` and `hdr.expected_cell.expected_cell` are32 bits; `m.desired` concatenates a16-bit phase and16-bit owner generation. That action is shared between normal split publication and the retirement table, whose key fixes `expected_cell[31:16]` to19. Specialization of that partial key is a possible explanation, but no allocated/BFA instruction exists in this failed attempt to prove its behavior. The action is unchanged. Before qualification, the actual compiled CAS must preserve the full `(19 << 16) | owner_generation` expected word and publish owner5 only on the matching E8 return. No corruption or harmlessness is assumed from the warning alone.

`results/builds/lin_n_functional_07/manifest.json` records source `6312c676f98b53fdb143e7294d547cf9fe12567802324e9b2981e77065a1f4f5`, SDE9.13.2 exit124 after600.035 seconds, `timed_out: true`, milestone `compile_failed`. Its compile log SHA-256 is `7aa7a402aa5f9692c899fac78e607745932bebc793b55e49bc692ca47f35ba4a`; the manifest SHA-256 is `8c3c92f2d8573850ea1651ab5a314769a3af5752ad2e5989f2c6915eedca59ac`. The PHV log again stops at its first allocation attempt, with no final allocation, resource-overflow report or packet result.

The actual preliminary graph places draft preparation at stage0 and final layout at11, versus final layout12 in N06. Its two checksum predicate tables remain at12 because the final layout writes their enable flags. The current early-checksum repair removes precisely that dependency. The graph SHA-256 is `0fe753b1cbb077dffa57a8b0dfb18bc1a9a8a4105e879ed60e29af3c724deeb7`; the PHV log SHA-256 is `07043c879fb98a1fc1f648874e30a3c49582bd543fc870de7d81db4677e605c7`; the JSONL event log SHA-256 is `619b1058412bec80e669d3767f405125eb87e7510f688f6cdf65e79435268b8f`. These reports do not establish the cause of the timeout.

A read-only audit also found seven inherited N placement annotations. In N07's preallocation graph, `input_tail_t` has minimum stage1 and chain length10 but is pinned to2; `crc_t` has minimum0 and chain11 but is pinned to1; `rd_request_two_crc_t` has minimum1 and chain10 but is pinned to2. Those pins would extend those preliminary chains through index12. The later early-checksum repair may shorten the chains by one; whether the remaining pins still prevent a physical12-stage allocation requires the new compiler result. No N pin was removed during this audit. Three annotated legacy helper tables are unused in the actual graph. These observations are constraints to investigate, not a final stage-overflow report.

`results/builds/lin_n_functional_06/manifest.json` records source `c16eed9a1a3e1e4fdcfbc2ed8879178a920e78960872ed20acfcc46c25dd44d2`, SDE9.13.2 exit124 after600.036 seconds, `timed_out: true`, milestone `compile_failed`. Its compile log SHA-256 is `f5d5dc81e4f139315eb717b26b2b21195f58a928d1f2e877b7e7074975cbf8e3`; the manifest SHA-256 is `5fc94b013361c89551529cd7d388474ac44bbed760433e1d18c2442014a8a127`. This is a failed completion gate. It is not a successful allocation or an explicit PHV/stage-overflow report.

The retained p0 PHV log stops at the first allocation attempt. The event log's last completed passes around82 seconds include `PackConflicts`, `ActionPhvConstraints` and `PHV::CollectTableKeys`. The `Just Before PHV allocation` dependency graph places the request/response admission at preliminary zero-based stage10, public `split_mint_t` at11, the final layout and abort scope at12, and the compact checksum conditions at13. These are preallocation dependency positions, not a completed hardware stage report. The current repair removes the unnecessary late byte-copy and writable-carrier dependencies; the compiler must establish whether that source change completes allocation within physical resources.

`results/builds/lin_n_functional_05/manifest.json` records source `00724ef3646725754961377e858dae360a04b84d2d85a6bc4b81ed167c753206`, SDE9.13.2 exit3 after65.855 seconds, milestone `compile_failed`. The compile log SHA-256 is `ce63bc5e740da2912992c27373c1a32b3812ff3cbca7ac828867fcc65bbc6784`; the manifest SHA-256 is `6f3b171ccd6107ca5e2d05a33c450db3f5251c0911110e0b8ef81179473eed62`. The build progresses beyond the prior internal error and reports two target errors: conditions in an action must compare an action-data parameter, or move into control flow/table keys. No source location accompanies those errors. The owned N control contains exactly two ordinary-action conditions, both the carrier-dependent abort `t0` invalidation; the current repair moves that decision to a table. This progression does not prove resource fit or packet execution.

`results/builds/lin_n_functional_debug_01/result.json` records an immutable d083 diagnostic compile with exit4 after68.79553730785847 seconds. The retained log SHA-256 is `5b45631a08a42fab93b7a5a238f8a2899ad36a5dadd13a1f15b61021dd4bc35d`; its JSONL event log SHA-256 is `b5b2738a35103d32f5907216a97a0cd25ee7eae7beb4d4dcc61f229e354a0293`. This separate verbose/event-logger run is diagnostic evidence, not a standard passing build.

The event log's last completed passes are `CollectPovBitToFields`, `CollectInvalidatedHeaders` and `InsertParsedValidBits`, in manager110, whose name is `ResetInvalidatedChecksumHeaders`. No explicit exception or source line is recorded. This narrows the relevant compiler transformation; it does not establish parser depth, PHV overflow or stage failure. The current generated-only header repair targets its invalidation/parsed-valid relationship while preserving the full native parser and checksum validation.

`results/builds/lin_n_functional_04/manifest.json` records source `d083b725515176e7de7c700458b6be645e190c5d56a9b9be39e91952f57a6f64`, SDE9.13.2 exit4 after64.517 seconds, with milestone `compile_failed`. Its retained compile log SHA-256 is `09c530774b51f68b15bc2c5c85e2ea44700e840e909242de54056edfc2cf6176`; its manifest SHA-256 is `5656d894e76d89ad7fb12e4014ac5117a9170dedff001a4da01cdec158be1d99`. The nonzero checksum-literal errors are absent, but the compiler ends with `1 error, 49 warnings` and a generic internal compiler error without a source line or crashing-pass name.

The N04 partial output does not prove that either pipe fits. Both parser logs and the p0 BFA are zero bytes. The p0 context has empty tables and PHV allocation, the PHV report has no allocated containers, and the MAU summaries report zero resources with no placed tables. The events log says logging is disabled. The later summary-logging errors about missing p1 output are secondary diagnostics; no retained evidence establishes them as the compiler failure's cause. The compile already requested `-Xp4c=-Tlower_parser:5`, which produced no parser-log content. A pass-level diagnostic rerun using switches confirmed by the installed SDK is required before attributing the failure to the full-first parser, checksum context, PHV capacity or another source construct. No source or test change was made during this read-only diagnosis.

`results/builds/lin_n_functional_03/manifest.json` records source `de9aeea031c62522ed5e6f00fa3530a97e8045a4c94b89f412a14aa6a6cbdde6`, SDE9.13.2 exit3 after60.708 seconds. Its retained compile log SHA-256 is `9c68ed801980e115272ea4652df0d4d9227bca32d0c26cd6d14e02c4641a97f2`; its manifest SHA-256 is `b23512e35fd3c695a32e1419cd32b0162f5229506eb453d4686c4b50033e7fca`. The earlier parser constant-checksum error cleared; the next error was a nonzero deparser checksum literal (`8w0x45` at the compact IP checksum update, source line784). The current repair removes all nonzero literals from both checksum tuples, including those that would otherwise remain in the virtual TCP calculation. This is another failed gate, not resource-fit evidence.

`results/builds/lin_n_functional_02/manifest.json` records SDE9.13.2, source `2c453f2d6f2e36d470301a53f2b9db85b568f029c4e0af8011ce4c0308eba256`, exit1 after65.595 seconds, with milestone `compile_failed`. Its retained compile log SHA-256 is `8f871ae2950bfa7a843af150b208f75ca161c5deea020a51a9e9165257ce9ad6`.

The compiler stopped in `extract_parser.cpp:1320`: nonzero constant input was unsupported in checksum calculation4 at the reconstructed private `ic.add(hdr.ip)`. This is the reason for retaining full native headers internally. It was not an ingress-depth or stage-overflow diagnostic. Separately, root reported an actual x model/BFA counterexample where narrow compact extracts shared a container with restored constants and produced incorrect IP/TCP bytes. The N repair removes analogous private parser reconstruction; actual N packet behavior still needs model proof.

`results/builds/lin_n_functional_01/manifest.json` records SDE9.13.2, source `a6c84aac653b9b432b250a4959f4e0e7d1d7299cce7d6ec991571e343c37612b`, exit3 after62.068 seconds, with milestone `compile_failed`. The retained log SHA-256 is `b50a4aa31c77b4f5693b0deae10e33d17e886847753f5da0585a162ed41c81dd`.

Its six legacy deparser errors reject the compound checksum conditions on event phase/code and carrier/shape, plus the conditional emit layout. This is a real failed compiler gate. It provides no completed parser/PHV/hash/stage allocation result. The current repair addresses those source constructs; fresh compilation remains required.

## Preserved full-first source checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `a6c84aac653b9b432b250a4959f4e0e7d1d7299cce7d6ec991571e343c37612b`.
- `lin/test_split_n_functional.py`: SHA-256 `90c762b4c58b437a388923648384ba867c079e40b6f4913c5a18f8010e244bc3`.
- Fresh local run: 20 byte/source-contract checks pass. New full-first parser/CRC coverage checks failed before their source implementation. A test helper was corrected to read the actual single-key CRC table entries and assert all four entries; no acceptance condition was removed.

The full-first source parses and preserves the complete first292-byte frame, checks its original TCP checksum, and checks all of its DNP3 CRC blocks across the four existing N visits. This implementation is retained in the current repair. It is source implementation, not completed compiler/model qualification. No new traversal was introduced. Root owns the fresh SDE and integrated execution gates.

## Preserved first functional checkpoint

- `p4/response_only_split_n_functional.p4`: SHA-256 `5a62253338d991fae0c8fa7d8c895363016ba6d127ea90e097d5d0504afa93c1`.
- `lin/test_split_n_functional.py`: SHA-256 `be06a071f1fee402f223825cf1445785977ed596097b4f936a28804232444da7`.
- Fresh local run: 17 byte/source-contract checks pass. The initial missing-source tests failed before implementation; the added abort/quarantine/placement checks also failed before their repairs.

These checks inspect actual source tables/actions and use the retained 16-vector archive for byte/checksum oracles. They do not run P4 or prove compiler lowering, receiver transparency, timing, TCP progress, or resource fit.

## Interfaces

The final x input is unchanged from the agreed contract: TEV16 `(epoch, wgen, Ntag, kind11, raw child34/35, magic0x4c53)`, compact network51, and payload292/64. Omitted constants are EtherType0800, IPv4 version/IHL45 and protocol06, TCP ports20000→54321, offset/reserved80, urgent0000, and timestamp marker0101080a. N checks these before minting a public response into the compact work domain. Every variable MAC/IP/TCP/timestamp field remains present.

Response wgen becomes the current nonzero connection epoch. It does not use the old response `origin.wire_ack`, which was zero. T's response admission uses epoch and the full Ntag; T replaces wgen with its own generation on e3 export. Request9/duplicate16 stage128 still carry Ntag in wgen, and genuine ACK10/stage128 still carries it in t0q. No timing policy changed.

N retains full work generation, expected owner, connection epoch and immutable request tag during its existing response work passes. Split response work omits the unused eight-byte ACK origin: TEV16 + Ntag4 =20 bytes, followed by the complete native network66 and DNP3 response piece. The retained compiler resources and SDK headers establish16 bytes of ingress intrinsic/port metadata. The current public/private full-first layouts therefore total374/394 bytes, and the private tail totals187 bytes. These are layout sums; their parser/PHV/hash fit requires compilation. No N ingress160-byte cap has been established. The retained explicit160-byte failures belonged to egress parsers; see `lin/parser_budget_audit.md`.

## First-piece validation

The shared native parser graph extracts the original link header, first full CRC block, another14 full CRC blocks, and the final10 data bytes plus CRC. Both public and private visits subtract the complete original292-byte payload and use the actual TCP checksum result. The deparser emits those original headers in their original byte order. The fixed G1V2, G30V1 and G20V1 layout fields, coupled with the descriptor/application/transport identity checks, restrict admission to the pinned profile rather than length alone. The counter continuing across the first/second frame boundary remains intact.

All16 data-block CRCs are covered without an additional N visit. The link and first data-block CRC are checked on each visit. The remaining15 blocks use four residue outputs: public admission checks blocks1–4; the existing phase1, phase2 and phase3 visits check blocks5–8,9–12 and13–15. The unused fourth output on phase3 is explicitly the accepted residue. The fixed later object headers are checked on every visit. The table tests enumerate the actual selected hash inputs and establish that every remaining block is selected once.

Ownership recorded before the last visit is provisional. A failing later CRC group becomes sticky abort code255 and follows the existing work-generation/epoch/expected-owner path into quarantine. It cannot mint the final x carrier. The parseable native-work abort envelope retains the request tag and original packet bytes on subsequent visits. Whether the compiler can lower these full-frame headers and selected hash operations within physical resources is still an open gate.

## Tail validation and construction

The public and private native85-byte tail parser extracts its link header, four complete data-blocks with CRCs, and the final data byte with CRC. Every visit subtracts all native85 bytes from the genuine TCP checksum and checks all five data-block CRCs plus the link header CRC and exact existing G10V2 header. It does not replace the TCP result with the legacy shallow-admission constant.

Only the final handoff removes the link header, first three CRC fields and fixed G10V2 header, producing compact64 bytes, and computes the virtual standard TCP checksum with payload64 and TCP length96. IP length116 describes that final virtual carrier; x reconstructs native85 or prepared93 according to its configured size mode. The original native packet remains intact through the preceding N work visits.

Bad private work retains a parseable full work/tag envelope through abort-to-quarantine. The same work-generation/epoch/expected-owner checks prevent a stale failed pass from changing newer ownership. This disposition is source-checked; actual compiler/model behavior remains unqualified.

## Ownership and completion

Owners17/18/19 mean first seen, tail seen, and both seen. None means E completed release. The existing late genuine ACK rows for owners17/18/19 retain the same request tag. Missing-tail ownership refuses a new application exchange. Qualified mapped ACKs can progress under quarantine owner6 without freeing ownership or restoring native bypass. Qualified native-frontier teardown remains available.

The complete native ACK must have actual E proof131, match the saved S, normalize exactly to S+377, and pass current owner19/epoch/request descriptors. Its kind37 phase2 work pass uses E8/code37/magic0x4c53 on the existing48 loop in place of the phase2→phase3 N return. The full28-byte ACK work carrier is retained: epoch, workgen, expectedOwner, event, Ntag, genuine wireACK, normalizedEpoch. E must validate/retire the full active tag before synchronizing its frozen account state, then return phase3/code37/reserved0 with the same proof.

N publishes owner5 only on that returned phase3, a matching expected-work generation/phase, current epoch, expected owner19, nonzero tag and normalized epoch. Its owner CAS must succeed before it emits an ordinary final E4 ACK. Cached E proof under already-retired owner5 is scoped back to ordinary ACK handling rather than reopening or quarantining the retired transaction solely because the cache persists. No extra N/preparation pass, proxy TCP ACK or application CONFIRM was added.

## Deadline ownership

There is no new N or T 3,000ms timer. The existing master computes its monotonic transaction deadline in `scripts/hardware/active_harness/session.py:204`, uses the remaining budget on every send/receive, and reports a complete late response as deadline-exceeded. `scripts/hardware/relay_master.py:33` defaults budget_ms to3000. Its workload breaks on a failed exchange and exits the Session context, closing the connection. Isolated endpoint verification must prove that the delivered master also closes/reconnects after partial-response failure. N cannot infer a master's expired application deadline from packet timing alone.

## Remaining gates

- The complete first292-byte CRC/TCP validation is implemented in source and covered by byte/source-contract checks. Its actual P4 execution, malformed-packet rejection and full-frame parser/PHV/hash allocation remain unqualified.
- SDE9.13.2 parser, PHV, SALU, stage and resource allocation have not passed for this functional source.
- E's guarded predecessor failed PHV fragmentation; the new E functional source requires fresh compilation. E8 correctness is an interface/source checkpoint until integrated model evidence exists.
- Actual initialization must install the matching20000→54321 reverse flow and private ports. Source checks do not verify the generated BFRT operations.
- Both READ classes, byte-exact legacy images, all four new-profile configurations, stale/reordered E6/E8, out-of-order children, replay/partial ACKs, wraps, malformed/cut inputs and reset/reconnect require the integrated gate.
- Real software endpoints must verify zero/constrained windows, loss/delayed ACKs, retransmission, partial-failure closure and genuine progress.
- No candidate hardware deployment, physical relay command, new hardware measurement or hardware qualification occurred.

The canonical E/T/x suffix is byte-identical to the frozen N basis so the parent can integrate the separately owned, hash-pinned lanes. This file alone is not an integrated executable claim.
