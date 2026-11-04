# Functional split E: full-word barriers and bounded hash staging

## Scope and evidence

This new lane follows the user's functionality-first instruction. Physical 12-stage placement is required; c72's p0 I/E 10/10 and p1 I/E 8/4 are comparison measurements, not rejection limits. No stage-reduction work is included. The failed guarded source, tests, notes and compiler records remain unchanged. Only `p4/response_only_split_e_functional.p4`, `lin/test_split_e_functional.py` and this note are owned by this lane.

The new source is derived from guarded11 SHA-256 `03e782887204c09e017a6a72ffa4831384fa9b707c55ca64193ce071e8f89aad`. Its N, T and x are still canonical; this file is an E-only checkpoint, not an integrated implementation.

The retained actual guarded11 manifest reports SDE 9.13.2 SHA1baf055 and exit 3. Its compile log (`results/builds/lin_split_e_guarded_11/compile.log`, SHA-256 `7341a0220baab8cbe1146353f08f2bfa33f9f319e987c8d8d6230f45ab81a542`) requires eight PHV sources for full-width sequence/ACK arithmetic after splitting the participating words at [6:0], [7], [22:8] and [31:23]. It reports 76 unallocated slices. The allocation log explicitly recognizes the previous `@pa_atomic("egress","m.tail_wnd")` constraint; recognition did not repair the allocation. No successful E stage placement is established by that run.

## Bounded repair

The original window table selects zero when the right edge is negative, an exact scaled value when `wnd & 0xff800000 == 0`, or 65535 otherwise. Those keys, row priority and predicates remain byte-for-byte unchanged.

Functional01 initially changed its actions to write a full 32-bit `window_export` scratch: `wnd >> 7`, zero or 65535. A following one-action table copied `window_export[15:0]` through the existing identity hash to the TCP window. This replaced the direct non-byte-aligned `wnd[22:7]` copy. The existing stage-9 decision and new stage-10 export execute only on the same `wide` branch. The change added one 32-bit scratch, one table and two targeted atomic constraints (`wnd` and `window_export`); the previous `tail_wnd` constraint remained. Later allocation failures and the current barrier repair are recorded below.

In the exact branch, the original mask proves `wnd < 2^23`, so `wnd >> 7` fits in 16 bits. In the other branches, zero and 65535 also fit. Thus the exported low 16 bits equal the original field value. Modular window arithmetic, the full-width `r` sign predicate, checksum consumers and when the window changes remain unchanged.

The hypothesis is that a full-width shift followed by a bit-0-aligned copy breaks the allocator's propagated seven-bit packing requirement. Source/software equivalence does not prove this hypothesis: optimizer folding or another constraint may retain the failure. A fresh compiler allocation report is required. No broad sequence/ACK pragmas, traversal, state change, stream commitment move or proxy ACK were added.

## Unchanged N/T/x/E interface

T receives prepared READ kind 11, child stage 128/129, magic `0x4c53` and immutable N request tag in `t0q`. Released E3 retains the child, magic and request tag; `wgen` becomes T's bounded generation and may be zero with timing disabled. E reads the unchanged request tag as provenance `aux`; it does not treat E3 `wgen` as N work identity. Ordinary released genuine ACKs use E3/stage 0/reserved 0 and the legacy normalization path.

The E child/profile lengths remain:

| Child | Actual IPv4 length | Native TCP interval | Output TCP bytes |
|---|---:|---:|---:|
| 128 | 344 / 368 | 292 | 292 / 316 |
| 129 | 137 / 145 | 85 | 85 / 93 |

Fresh first-child grant requires full legacy outstanding U to be zero and actual native/padded mode to match policy. Later child/replay decisions use retained mode. Commitment remains at final E release: 292 then 85 or 316 then 93, exactly once per child, with no early aggregate reservation. Native and protected inverse mappings, including protected wire cut 316 to native 292, are unchanged. Legacy U retains all 32 bits.

The early identity word retains every legal N tag bit with an ACTIVE MSB. N must allocate tags monotonically from 1 through `0x7ffffffe`, stop at exhaustion and not reset that allocator on reconnect. Genuine SYNACK clears ACTIVE while retaining the watermark. A coordinated program/state reset must reset N and E together. A stale completion cannot mutate the canonical account, and a retired same-tag first child cannot reopen the transaction.

Completion replaces an existing N work return, rather than adding a traversal. N must validate genuine proof 131, current owner 19, current epoch/full descriptor/full request tag, both-seen state, cached native start S and native ACK exactly S+377 before emitting this 28-byte carrier on existing port 48 with egress enabled:

| Bytes | Meaning |
|---|---|
| 0–3 | N epoch |
| 4–7 | N work generation |
| 8–11 | Expected N owner |
| 12–15 | E8 / code 37 / magic `0x4c53` |
| 16–19 | Immutable full request tag |
| 20–23 | Original genuine wire ACK |
| 24–27 | Normalized epoch |

E validates its lifetime and exact active identity, retires early identity before account synchronization, then synchronizes `{original wire ACK, U=0}` and retires the late BOTH context. The returned carrier retains all fields except event phase becomes 3 and reserved becomes 0; code remains 37. It returns on the same port 48 loop. N may free owner 19 only after validating this phase-3 return against expected work, owner and epoch. The final genuine ACK then uses ordinary E4. The E-only source does not implement that N counterpart, and tag equality alone is not a substitute for N's actual completed-cache proof.

## Verification and remaining gates

Before the P4 patch, the new suite ran 44 checks and failed the three new source expectations for projection, atomics and the bounded diff. After the patch, `python lin/test_split_e_functional.py` passed 44/44, exit 0. The suite retains all 40 guarded source/software contracts and adds projection checks. It exhausts all 65,536 advertised input windows with 15 relevant offsets and five sign-edge cases (4,915,200 comparisons), plus clamp/low-seven-bit boundaries. A source check reconstructs the new file from guarded11 using only the listed projection edits, proving the account, identity, context, cache, replay, mapper, parser, N, T and x source blocks were not changed by this repair.

Failed functional01 source SHA-256: `f9f8f8ef746ec335855fe18672998faa273ce63f4cee61329c60854e60b82c1f`.

Functional01 test SHA-256: `435b7ebca6e8df62e1d7a4da59b41e3b117c35c2e7b8b5df04acfc9915c2d017`.

The actual functional01 reports have now been inspected at `results/builds/lin_e_functional_01/`. The source hash exactly matches the frozen `f9f8f8ef…` file. Manifest SHA-256 `175590a83faffd896b8bfcdaf3aae11fa308092ecd071d6ad38e13c5d843a493` reports SDE 9.13.2, exit 3 and 80.045 seconds. Compile-log SHA-256 `66da53875754149ba8165da4e6dd85a2fa1c79132cb83882595d607cb86a2d86` reports [7:0], [15:8] and [31:16] fragmentation and 60 unallocated slices rather than guarded11's 76. Full-width sequence/ACK arithmetic needs six PHV sources and proof copies `aux = p` need three, where two are supported. This is a failed allocation, not a stage-count rejection.

The allocation history's first supercluster contains all 20 affected 32-bit fields. Arithmetic metadata and TCP sequence/ACK fields already have `no_split`; provenance `aux` and `wgen` have `exact_containers` without `no_split`. The added metadata atomic annotations are recognized, but none prevents this failure.

The next frozen probe adds only `@pa_atomic("egress","hdr.prov.aux")` on the instantiated E control, targeting the actual failing full-word proof destination. Whether this forces its linked word-copy cluster into whole containers remains a compiler hypothesis. The failed functional01 source/reports remain immutable; parent also retained its source/test in checkpoint42 and the fresh source-check evidence separately.

Before adding that annotation, the updated suite failed two source checks: the exact atomic allowlist and the exact single-annotation difference from the retained actual functional01 source. After adding it, `python lin/test_split_e_functional.py` passed 45/45, exit 0. All prior numerical/state/source checks remain; a new equality assertion proves that removing this one annotation gives exactly the retained functional01 source. No executable arithmetic, state, commitment, parser or interface change is in this probe.

Failed functional02 source SHA-256: `8cecee09d1a7d3c161e4884bc3e9bccfb091ea805effcb439750b86ccd7f79cb`.

Functional02 test SHA-256: `2ebca1dfe4d92f9d5642b07a59059544aeaa18643f307481679fed8a554f2112`.

The actual functional02 source, manifest, compile log and allocation history have been inspected at `results/builds/lin_e_functional_02/`. The manifest reports SDE 9.13.2 exit 3 after 79.5 seconds. Compile-log SHA-256 is `90462f128be67a8a3d372fa3c7324f1a8a87eee03355f83a5bd75ba7819ab002`. The atomic `aux` annotation is recognized, but the same 20-word cluster remains fragmented into [7:0], [15:8] and [31:16], with 60 unallocated slices. The header-only probe is a failed allocation repair; neither functional01 nor functional02 establishes stage placement.

The next frozen checkpoint replaces three direct copies with full-width identity-hash output: genuine TCP ACK to provenance `wgen`, and cached native start `p` to provenance `aux` in each of the two proof actions. A separate `Hash<bit<32>>(IDENTITY)` is used for ACK capture and proof start; both proof calls have exactly the same one-word tuple. This follows the source's existing full-word identity-hash operand pattern. Since each input tuple is exactly 32 bits and the algorithm/output width is identity/32, every bit, including bit31 and wraparound values, remains unchanged. No event condition, source value, action ordering, table or state transition changed. The intended allocator effect is to remove the direct PHV copy relationship between these deparsed header words and the arithmetic cluster; that effect still requires actual compiler evidence. Reusing the proof hash with an identical tuple may produce the compiler's existing multi-call control-plane-API warning; it does not require changing the configured fixed identity algorithm.

The updated suite first failed three source checks on unmodified functional02. After the barrier patch, `python lin/test_split_e_functional.py` passed 46/46, exit 0. Source assertions require complete 32-bit tuples and verify that these three copies and two hash declarations are the only differences from retained functional02. The 40 guarded contracts and full-window numerical checks remain. These are source/software checks, not execution of the hash extern in the SDE model.

Failed functional03 source SHA-256: `cb3c028cfedb3bf5eb07326c600060e854c7ba9cdd0d6f568fbd6e7ce8a6af58`.

Functional03 test SHA-256: `307fdbd7c548e98da29836b38a0689c216ace548c4e51ca2fd8fc43399d1c0d8`.

The actual functional03 reports have now been inspected at `results/builds/lin_e_functional_03/`. The manifest reports SDE 9.13.2 exit 3 after 83.765 seconds; compile-log SHA-256 is `44cf6fb5a1703487aae19392bd1edf303c0418ca8d58a0d2a68ecb00ba8e7fd4`. Provenance `wgen` and `aux` no longer appear in the failed cluster, demonstrating that the identity barriers separated those fields. The remaining 18 arithmetic words, including generated temporaries, still have [7:0], [15:8] and [31:16] fragments, with 54 unallocated slices. This remains an unsuccessful allocation, not successful stage placement.

The current checkpoint applies the same full-word barrier to the export scratch: exact selection stores `Hash<bit<32>>(IDENTITY).get({wnd})` without shifting. Clamp stores `0x007fff80` and zero stores zero. Only the later export reads scratch bits [22:7]. This keeps that narrow output slice after the hash barrier, separate from the full-width arithmetic input. For exact values, those bits are precisely the original advertised window; for clamp, `0x007fff80 >> 7` is 65535. All original masks and the negative-edge predicate remain unchanged. No hash-width truncation rule is assumed: input and output of the new barrier are both exactly 32 bits, while the later 16-bit hash still receives the same 16-bit slice as the original window code.

This checkpoint changes only three window expressions and adds one identity-hash instance relative to functional03. It adds no table, scratch, traversal, state transition or commitment. The existing canonical low-byte legacy span key remains unchanged; whether it independently causes residual fragmentation must be determined from the next compiler report, not assumed.

The new suite first failed four source checks on unchanged functional03. After the window-barrier patch, `python lin/test_split_e_functional.py -q` passed 47/47, exit 0. The full-window comparison now models the encoded scratch followed by [22:7] extraction and still covers 4,915,200 combinations. Exact-source assertions retain all guarded/source contracts and require only this bounded difference from actual functional03.

Failed functional04 source SHA-256: `ded70186216f2fe6957d6897e2657b137c3ef37d4d10f74bfe428f708237c548`.

Functional04 test SHA-256: `0b4eb88fd63fb26444441b0a0e7c6e477faa49045ffdece09f18a2457295c6ba`.

The actual functional04 source, manifest, compile log, preprocessed source and available allocation reports have been inspected at `results/builds/lin_e_functional_04/`. SDE 9.13.2 exited 3 after 74.112 seconds. Compile-log SHA-256 is `6fbff151c66de28af7b7c39b85318563c651ded9611ef55708b330227b51f1cd`. This run reached table allocation without reporting the previous PHV fragmentation error, then rejected the immediate pathway demand: 64 bits in `prep_t` and 96 bits in `split_tag_t`, where 32 are available. Its final context has no table allocation, so this is not successful stage placement or a stage-count rejection. The retained reports do not provide an allocated per-table hash-distribution breakdown; the next change tests the source-grounded hypothesis that distinct full-width hashes and the ACTIVE literal in those tables exceed this immediate pathway.

## Functional05: separate hash distributions before consumers

The functional05 source keeps the original full-word ACK preparation action bodies. `prep_t` retains its original kind/flag priority, except E8 temporarily selects native `prep_ack`. An immediately following `prep_sync_t` invokes the original `qualified_sync_ack` only for E8, replacing `ina` with the original genuine wire ACK and retaining the same native ACK in `qx`. No consumer or state operation occurs between those tables. Other kinds keep exactly the original result. This separates the sync and ordinary 32-bit hash distributions into different tables without introducing a new traversal.

Tag extraction is likewise separated: the existing table extracts provenance `aux` for split roles 1, 2 and 3; `split_sync_tag_t` extracts the 32-bit sync request tag only for role 4. Each action writes only `split_tag`. A following `split_expected_t` copies the complete tag for roles 1–3 or ORs the ACTIVE MSB for role 4. For every input bit pattern, these values equal the former paired identity-hash outputs; legal N tags retain all 31 allocated bits and no tag-domain restriction is added. The early identity bank runs only after both staging operations. Two duplicate identity-hash instances are removed.

This change adds three tables. It does not change a register action, state transition, parser path, byte mapping, image cache, replay condition, genuine ACK proof, account update, release commitment or N/T/x source. The fixed stage annotations elsewhere remain unchanged. Whether these extra dependencies fit the physical 12 stages and whether the optimizer retains the intended distinct hash placements require fresh compilation; source equivalence cannot establish either result.

Before the patch, the updated suite ran 49 checks and failed five new staging/source expectations on unchanged functional04. After the patch, `python lin/test_split_e_functional.py -q` passed 49/49, exit 0, in 2.628 seconds. The prior numerical/state/source contracts remain. A new comparison checks the combined ACK-preparation priority for all 65,536 kind/flag combinations. Exact-source reconstruction proves that only the listed hash-staging transformations differ from retained actual functional04; the broader guarded-source reconstruction still constrains all earlier changes. These checks do not execute the P4 externs or dataplane.

Failed functional05 source SHA-256: `9905be7d70fae1ef7e125e63eb1ccd86e186056fe8def8f41b4c6a53920cec1a`.

Functional05 test SHA-256: `00859dc557121f9a0ca00da4085a750c1ca8d4f7fc3c5cc57c8c6aac05c4537e`.

The actual functional05 source, manifest, compile log and available backend reports have been inspected at `results/builds/lin_e_functional_05/`. SDE 9.13.2 exited 4 after 73.54 seconds. Compile-log SHA-256 is `a047e0b62ccd8d6300f6051bd265fa8ea6f58fd880e102ee9b811868026dc5ce`. The former 64/96-bit immediate-path errors are not reported in this run. Instead, the backend rejects keyless `reverse_window_base_t`: its hash needs the hit pathway, while its programmable action data leaves the driver only a miss-path programming route. This remains a failed compilation; absent old diagnostics do not establish complete resource placement.

## Functional06: explicit hit for reverse window preparation

The existing `reverse_window_base_t` now has an exact three-bit `m.shape` key, a constant ACK entry calling the unchanged `reverse_window_base` action, and a `NoAction` default. The table has one existing apply, guarded by `m.shape == r_SH_ACK` together with the original direction/mode/normalization conditions. Every reachable invocation therefore matches that hit entry. The action still computes the same full-width `wnd` and `tail_wnd` values from the same inputs, at the same point before `img_wend`; no action arithmetic, state transition, commit, field, table count or traversal changes. The non-ACK default is unreachable at that apply and supplies no alternate stream behavior.

The test suite first ran 50 checks and failed three new keyed-hit/source expectations on unchanged functional05. After the table-only patch, `python lin/test_split_e_functional.py -q` passed 50/50, exit 0, in 2.838 seconds. The added contract checks the exact ACK hit row and the single ACK-guarded invocation. Exact-source comparison with retained functional05 proves that only this existing table definition changed; the broader reconstruction and all earlier numerical/state checks remain. These are source/software checks, not a successful SDK or model run.

Failed functional06 source SHA-256: `776c95250427b8a1a69657760bc1a5d5c1d763568a4428d1e0b431da68f2fe58`.

Functional06 test SHA-256: `a30935ba4b15661eff2a382205869dad27090c3701a60cfc9bc71300381b23bb`.

The actual functional06 source, manifest, compile log, PHV allocation summaries and table placement report have been inspected at `results/builds/lin_e_functional_06/`. SDE 9.13.2 exited 5 after 118.525 seconds. Compile-log SHA-256 is `0984ab9bb4865652f4f5c08ab94133b3918a0253c9e5486b83929d0247270086`. The keyless reverse-window error is not reported. The new rejection is explicit: `front_t` cannot fit its input crossbar by itself because the `front` bank requires more than two PHV inputs. The retained `phv_allocation_summary_3.log` assigns TCP sequence to W26, effective length to W21 and `split_guard` to B46, matching the three operands read by `front_step`. This establishes a local operand failure, not a successful physical-stage allocation. The dependency report places the earliest front access at stage 11; removing its local input failure may still expose a longer dependency chain.

## Functional07: select the read-only frontier path before the SALU

The prior `front_step` computed `rv = seq - frontier` and advanced the frontier only when `seq == frontier` and `split_guard != 3`. The guard check now moves into the existing `front_t` table. Its original genuine-SYNACK arm entry remains first. A following exact guard-3 row selects `front_observe`, which returns the same modular difference and never changes the stored frontier. The ordinary ACK row selects `front_step`, which retains the sequence-equality test and length addition while reading only the two full-width operands `seq` and `leff`.

There are now three register actions on the same existing bank; a packet still executes one of them at the same point in the apply sequence. No register storage, table count, traversal, account/cache state, release commitment, byte mapping, parser, genuine-ACK proof or N/T/x block changes. Retired replay remains read-only even when its sequence happens to equal the current frontier. No width or range bound is imposed on the 32-bit effective length or frontier arithmetic.

Before the P4 edit, the updated suite ran 53 checks and failed five front-guard/source expectations on unchanged functional06. After the patch, `python lin/test_split_e_functional.py -q` passed 53/53, exit 0, in 2.904 seconds. The new table-priority comparison checks 49,152 kind/direction/shape/guard-class combinations. A numerical comparison checks 55,296 modular frontier cases, including every 8-bit guard value, wrap boundaries, exact-frontier replay and full-width lengths. The inherited watermark assertion now checks the equivalent read-only guard-3 selection rather than requiring the old predicate spelling. Exact-source comparison proves these frontier representation changes are the only differences from retained functional06; all prior state/window/source contracts remain. These are source/software checks, not P4 execution or physical-resource proof.

Failed functional07 source SHA-256: `d89990dd64ef2a173ffb4678746218820b0b338aa10d68a987cb8b64f8174d7f`.

Functional07 test SHA-256: `c60229cfcf388fd72c97be2c5c668731d6fc7ed23ab1c01188e6e070e8b05530`.

The actual functional07 source, manifest, compile log, PHV allocation summary and table-placement reports have been inspected at `results/builds/lin_e_functional_07/`. SDE 9.13.2 exited 3 after 118.076 seconds. Compile-log SHA-256 is `eb9a27ed7cd84a006d4e6e401d10efb26d55de8a5e302448687caaa5039370c8`. The prior frontier operand error is not reported. Instead, the compiler rejects both `split_acct_t` (source line 1191) and `acct_t` (1253): their shared `acct` bank requires more than two PHV inputs. The allocation summary assigns `split` to B45, `leff` to W21 and `ina` to W29, matching the three source operands. This is an actual account input-crossbar failure, not successful stage placement.

## Functional08: two-input account and context operations

The account repair adds one full-width `acct_delta` scratch. An early one-entry table, immediately after the existing split-profile selection, sets it to zero for first-child split reads and to `leff` otherwise. Profile selection is the last writer of `leff` before the account access. The account bank therefore reads only `ina` and `acct_delta`; it no longer reads the split-role flag. Storage remains the same 64-bit `{wire endpoint, U}` register, with four register actions and one access at the original point in the sequence.

The split account read now uses the existing grow operation with zero delta. That operation returns the complete OLD 32-bit U before adding delta to either stored word, so the split read returns the same U and changes neither word, including at wrap boundaries. Legacy grow ignores the newly returned value. Legacy try retains its old-U output and zero-U/otherwise arithmetic, using `acct_delta == leff` on its legacy path. Ordinary reverse accounting still computes `wire endpoint - genuine ACK`. Qualified E8 synchronization uses the existing arm operation, which already writes exactly `{genuine wire ACK, 0}`. Early identity retirement, the genuine completion proof and the following context retirement retain their original ordering. There is no early 409-byte reservation or new account access.

The same checkpoint addresses a separate, source-proven context operand issue preventively. Functional07 does not report a `split_ctx` diagnostic; its source nevertheless makes that bank read tag, requested phase, full U and normalized-read flag. A new full-width `split_ctl` scratch folds the last three inputs into a control selected by the existing post-account grant table. The original legacy-grant row stays first. Eligible native/padded first children receive 17/25, noneligible first children and tails receive phase 1/9, normalized reads receive 32 and other cases receive zero. Mask `0x10` denotes eligibility; mask `0x20` denotes normalized read. These are control masks, not restrictions on U or the request tag.

The first-context operation still requires a strictly newer full request tag. Its grant predicate now reads control mask `0x10`, and its granted phase is control masked with 9. On nongrant it preserves the previous padded/native bit and records FAILED exactly as before. Tail commitment still requires the same full tag and exact stored FIRST phase, then advances once to BOTH. Context reads return the complete stored phase for the same tag or a genuine normalized-read control. Lifecycle retirement is unchanged. All four actions now read only full tag and packed control. No context storage, phase encoding, bank order, atomic access, byte mapping or release commitment changes.

The table-priority equivalence relies on existing reachable-path facts, not arbitrary metadata combinations: only genuine E0 normalization sets `normalize`, while prepared children are E3; only legacy account try sets `acct_attempt`, and it runs on the nonsplit branch. Thus a legacy-grant row cannot hide a valid split control, and a first/tail action cannot receive the normalized-read control. Exact source checks preserve these producer and consumer relationships. A balanced source audit now finds at most two distinct input fields in every E register bank's action union; this is a source audit, not proof of physical PHV packing or target legality.

The combined repair adds two 32-bit metadata words and one early table, and extends the existing post-account grant table to eight constant entries. It does not change register layout, bank access order, traversal count, parser/envelope, N/T/x code, image mapping, genuine-ACK proof or final-release commitment. Whether masked control writes and the resulting table dependencies compile and fit the physical target remains a fresh SDK gate.

Before the P4 patch, the updated suite ran 58 checks and failed eight source expectations on unchanged functional07. After both repairs, `python lin/test_split_e_functional.py -q` passed 58/58, exit 0, in 3.005 seconds. Exact-source reconstruction requires only the account and context transformations relative to immutable functional07. The independent account comparison covers 103,680 operation/input combinations with full-width high bits, zero and modular wrap, including OLD U returned before mutation. Context checks compare legacy-grant priority over 450 metadata combinations and compare first/tail/read decisions across legal tag boundaries, native/padded phases, full-U boundaries, failed grants and normalized reads. Earlier watermark, replay, window, proof and frontier checks remain. These are source and software-model comparisons, not execution of the P4 or its externs.

Failed functional08 source SHA-256: `29c8b165f00b4f3b432758cefaf7d9c19b1d46f28a8125bd2440405f31a6e2ba`.

Functional08 test SHA-256: `7f9e49c613ed311a4ddcd2dc5e2e513fd2c955150118a8083fbdf56a72dca247`.

The actual functional08 source, manifest and compile log have now been inspected at `results/builds/lin_e_functional_08/`. SDE 9.13.2 exited 3 after 0.195 seconds in the frontend: the new action parameter named `control` is a reserved P4 keyword. The verified compile-log SHA-256 is `bb731848cb4950f7c32fa530125309b6237832cf5f0ade01a10559b83bd85329` (correcting the earlier parent-message transcription). This is a syntax failure, with no account/context resource-placement result. The passing source/software checks did not parse P4 and therefore did not catch it. All prior failed sources and reports remain immutable; the preventive context repair remains distinct from the compiler-observed functional07 account failure.

## Functional09: legal action parameter identifier

The only P4 change from failed functional08 is renaming `set_split_control`'s parameter from `control` to `ctrl_value` and changing its matching reference. No action expression, parameter width, table, constant, state operation or ordering changes.

Before the source change, the updated suite ran 60 checks and failed four new/updated source expectations. After the rename, `python lin/test_split_e_functional.py -q` passed 60/60, exit 0, in 2.948 seconds. The new syntax regression rejects the compiler-rejected `control` keyword as an action parameter. A separate byte-level assertion reverses exactly this rename and requires the frozen functional08 SHA-256, proving that no other P4 bytes changed. Earlier numerical, state and source comparisons remain. These tests do not replace SDK parsing, compilation or model execution.

Failed functional09 source SHA-256: `db90b7ac9263903e1601dff90ac484750e1581ee317b852408beeae3133cce9b`.

Functional09 test SHA-256: `32e82a292ab6374c8265e36f15f2c9e31732f67cb8190e432631d95353e99ee6`.

The actual functional09 source, manifest, compile log, initial/final PHV allocation histories and characterization report have been inspected at `results/builds/lin_e_functional_09/`. SDE 9.13.2 exited 3 after 105.597 seconds; compile-log SHA-256 is `973c59712797c72463b026f9ab9c6828e73577e2326448a78c8caaf25b8c8eff`. The syntax error and previous local account input diagnostic are not reported. PHV allocation instead fails with 36 unallocated slices in an 18-word arithmetic cluster, split at [7:0]/[31:8]. `finish_forward_sequence` and `rev_translate` require four PHV sources for two full-width operands; `split_withhold_tail` needs two sliced PHV sources plus its constant where only one PHV source is supported with a constant. This is an allocation failure, not a stage-count rejection.

## Functional10: whole-word account delta

The final allocation history's first failed supercluster gives all 17 other words `no_split` whole-word slice lists. The newly introduced `acct_delta` is the sole word without that constraint: its low and high parts appear only as separate rotational slices. The initial history places both parts in W16; the later allocation still fails. This is the concrete reason for targeting that operand, rather than repeating a constraint on a word already marked `no_split`.

The only P4 edit adds `@pa_atomic("egress","m.acct_delta")` to the existing annotations on the instantiated E control. The retained actual SDE pragma help (`evidence/compiler_pragmas_01.txt`, lines 668–681) defines `pa_atomic` as preventing a field from splitting across containers. This is a new whole-word requirement on a full 32-bit account input. There are no new hashes, actions, tables, storage, arithmetic expressions, casts, traversals or commitment changes. The existing full-U, genuine completion, replay, mapping and window contracts remain byte-for-byte unchanged. Whether the allocator honors this new word constraint and whether allocation then fits the physical target are fresh compiler questions.

A source audit covered all 122 ordinary E action definitions. The relevant direct-copy groups are ACK preparation into `ina`/`qx`, `acct_delta` from `leff`, classifier `q`/`pm` into `qx`, and withheld ACKs from `p`. The arithmetic groups are native-end derivation, forward preparation, split wire-end preparation, final sequence addition, reverse-gap/window preparation and inverse ACK translation. Individual non-extern ALU expressions use at most two field operands; their source form is not a proof of target input count because each field can occupy multiple containers, as the actual diagnostic demonstrates. No broad rewrite of these existing groups is included in this probe.

Before the annotation, the updated suite ran 61 checks and failed two source expectations. After it, `python lin/test_split_e_functional.py -q` passed 61/61, exit 0, in 2.986 seconds. The new byte-level test removes exactly the one annotation line and requires equality with immutable actual functional09. The exact annotation allowlist, prior bounded-diff checks and all numerical/state checks remain. These are source/software checks, not P4 execution, successful resource placement or endpoint progress.

Failed functional10 source SHA-256: `9e7434c4914056afa82b884ae2a69581fe8b72df025fe6601238dd964943e099`.

Functional10 test SHA-256: `ab130a7fe2bd4eb7013a3194a5a553a06ab76cb4c21df92b1a3d83ad0b0d3ba2`.

The actual functional10 source, manifest, compile log and final PHV allocation history have been inspected at `results/builds/lin_e_functional_10/`. SDE 9.13.2 exited 3 after 105.452 seconds; verified compile-log SHA-256 is `ee91c6ba22428eb70b3693b3808d567991538fb2202b2ed0d64f3d9f2818388f`. The pragma takes effect: `acct_delta` now has a `meta no_split` whole-word slice list at the start of the failed allocation history. Nevertheless, the same 18-word [7:0]/[31:8] cluster fails with 36 unallocated slices and the same ordinary sequence/ACK action operand diagnostics. The single-constraint probe did not solve physical packing. No resource fit is established, and no further annotation sweep is proposed.

## Functional11: isolate the legacy span-byte key

The retained functional10 source has only one direct subword read of any field in that failed arithmetic cluster: legacy `classify_rev` uses `s_end[7:0]` at line 1452. The other narrow window output already reads a scratch behind a full-word identity hash. The next repair applies that boundary pattern to the legacy span key rather than changing accounting or another word annotation.

One new 32-bit `span_key` scratch receives `Hash<bit<32>>(IDENTITY).get({s_end})` after `reverse_gap` computes the full native span. Its one-entry table has an explicit ACK hit and a `NoAction` default. The table's sole invocation remains inside the existing genuine, normalized, mapped reverse-ACK guard, so every reachable invocation hits. The later legacy classifier reads `span_key[7:0]`; every existing row, mask, action, priority and default remains unchanged. All input and output hash bits are retained, with no narrowing assumption. For every 32-bit span, including nonzero high bytes and wraparound values, the classifier still observes exactly the same low eight bits. Split classifiers continue to use full `s_end` directly.

This adds one scratch, hash instance, action and table. Span-key preparation depends on the reverse-gap result and is independent of the existing reverse-window preparation; it does not alter that window's arithmetic. Account/context/frontier accesses, byte maps, replay, genuine ACK proof, early identity, E8 retirement, release commitment, parser, N/T/x and traversal count do not change. The earlier unsuccessful account-word annotation is retained unchanged. The intended allocator effect is to keep this eight-bit match boundary out of the arithmetic cluster; whether the compiler preserves the barrier and fits the physical 12 stages remains unproven.

Before the source patch, the updated suite ran 63 checks and failed five source expectations. After it, `python lin/test_split_e_functional.py -q` passed 63/63, exit 0, in 3.100 seconds. Exact-source reconstruction requires precisely four transformations relative to immutable functional10: scratch declaration, full-width hash/table declaration, legacy key-source change and guarded invocation. A new boundary check requires the complete 32-bit identity-hash tuple, an ACK hit at the sole invocation and no remaining direct subword reads of the failed arithmetic fields. Prior numerical/state/source checks remain. These checks establish the bounded source contract, not execution of the hash extern, target allocation or TCP progress.

Failed functional11 source SHA-256: `c3984f2a846fa092b1da85d6741d5716c8d441645e95adf1cd84e211ea71b5f8`.

Functional11 test SHA-256: `f69faff5fc53127d1c858c4697978413bf8144481cc3cb03e4b0bb4a0cc09895`.

The actual functional11 source, manifest, compile log, PHV histories and dependency reports have been inspected at `results/builds/lin_e_functional_11/`. SDE 9.13.2 exited 4 after 104.351 seconds; compile-log SHA-256 is `d524331a8209e684bdfcae2038c4d802ddc5f3e9f4999dd8a68edc86633ba872`. The old sliced-operand diagnostics are absent: the failed supercluster now contains 18 complete 32-bit words. This clears the earlier fragmentation boundary, but target allocation still fails.

The initial PHV history successfully places that cluster in 16 W containers, overlaying `acct_delta`, `$tmp96` and `$tmp97` in W16. The final history rejects the cluster at its second allocation attempt, when the transaction still reports 16 empty egress W containers and 32 unassigned W containers. The final partial allocation occupies all 64 MAU W containers with other fields after rejecting the cluster. These observations do not establish that the program simply exceeds total available bits or that deleting one word would solve it.

There is also an actual dependency problem. `table_dependency_summary.log:227` gives a normalization-to-window chain ending at virtual stage 23; `table_summary.log` marks later minimum stages outside the physical target's permitted scope. The chain includes output dependencies between unconditional preparations that select mutually exclusive packet classes. In `table_dependency_graph.log:1015`, ordinary `prep_t` precedes E8 `prep_sync_t` because both can write `ina`/`qx`. Lines 1048–1050 similarly serialize normalization's `aux` stamp, the scoped auxiliary-tag hash and the E8 sync-tag hash. This is a source-grounded scheduling and liveness concern. The actual compiler failure remains PHV allocation; there is no successful physical stage placement.

## Functional12: expose mutually exclusive read-only preparations

Only three apply-block transformations differ from immutable actual functional11. First, scoped tag and expected-word preparation runs before normalization can stamp `prov.aux`. The parser admits scoped split children only as E3, scoped progress only as E4 and completion only as E8. E0 normalization therefore has `split==0` and selects neither tag hash. For every admitted scoped packet, the new early observation reads the same immutable auxiliary or sync request tag as before. On packets that fail the existing lifetime guard, these metadata values have no register or packet-output consumer.

Second, `split==4` explicitly selects the E8 sync-tag table; its opposite selects the auxiliary-tag table. Third, kind E8 explicitly selects sync ACK preparation and other kinds select ordinary preparation. Previously E8 ran ordinary `prep_ack` and then overwrote both outputs in `qualified_sync_ack`; the new branch produces the same final full-width values directly. Existing action bodies, table rows, widths, hashes and defaults remain byte-for-byte unchanged. This avoids combining multiple hash distributions into one action, which failed an earlier compiler gate.

The lifetime/ISN checks, early identity bank, identity-result guard, frontier, full-width account, context, image banks, release classifier and commitment retain their original order and guards. No register operation moves. There is no new table, hash, metadata word, parser change, traversal, mapping change or legacy SBO change. The intended effect is to remove false serial dependencies and improve the allocator's lifetime problem; whether the compiler realizes that effect remains a fresh SDK question.

The updated suite first ran 67 tests against frozen functional11 and failed six source expectations. After the three apply changes and correcting a test's substring count to require a complete table identifier, `python lin/test_split_e_functional.py -q` passed 67/67, exit 0, in 3.631 seconds. The new byte-level comparison requires exactly these three transformations relative to actual functional11. New behavioral comparisons cover 104,000 tag observations at state-consumer boundaries, including high bits, invalid tag words, scoped parser kinds and failed lifetime guards, and 393,216 full-word ACK-preparation combinations across all 256 kinds and 256 flag bytes. The prior numerical state/window checks remain. These are source/software comparisons, not execution of P4, hash externs, the compiler or endpoints.

Failed functional12 source SHA-256: `e3e23292573598289013a7ea0a45d2147549dd51704d72feeb58a9a6e8c9ed81`.

Functional12 test SHA-256: `dda19c99d77fb7b5b74b1191d0b23bb6e88d0b745a79249ca4d6478ab66ac143`.

The actual functional12 source, manifest, compile log, PHV histories and dependency reports have now been inspected at `results/builds/lin_e_functional_12/`. SDE 9.13.2 exited 4 after 103.145 seconds; compile-log SHA-256 is `a81456d69027d0a06613fb8e91c3ee06ac03464ebc333399df33a6c5d239b5c2`. PHV allocation still rejects the same 18 whole 32-bit words, without the earlier sliced-operand action diagnostic. The read-only dispatch repair changes the reported dependency chain from ending at virtual stage 23 to virtual stage 17. Nevertheless, the initial table summary reports 19 egress stages and a critical path length of 18. This is a failed compilation, not physical fit.

The final PHV history rejects that arithmetic supercluster while 16 egress W containers and 32 unassigned W containers remain available. Initial allocation fits the cluster into 16 W containers using overlays. As with functional11, the later partial allocation's full 64-container count does not prove a simple total-bit overflow. The reports also retain inherited fixed stage annotations: for example, account minimum stage 8 conflicts with a propagated maximum of 2, and context minimum 10 with a propagated maximum of 4. These maxima depend on the old later-table placements. They motivate removing those placement constraints, without assuming that their removal will make the dependency chain or PHV allocation fit.

## Functional13: remove inherited E placement pins

The only P4 differences from immutable actual functional12 are these eight removed annotations:

| Table | Removed annotation |
|---|---|
| `classify_fwd` | `@stage(7)` |
| `classify_split_fwd` | `@stage(7)` |
| `img_wend_t` | `@stage(7)` |
| `classify_rev` | `@stage(8)` |
| `classify_split_rev` | `@stage(8)` |
| `classify_split_native_rev` | `@stage(8)` |
| `window_t` | `@stage(9)` |
| `window_export_t` | `@stage(10)` |

All annotations outside E remain unchanged. There is no executable expression, action, table key or entry, register layout or action, control flow, parser, interface, traversal or commitment change. The existing control/data contracts remain explicit: lifetime and ISN qualification precede early identity; its result guards frontier/account access; full OLD U feeds grant/control selection; the selected control feeds the atomic context operation; its grant feeds image commit selection; native image endpoints feed forward preparation; the resulting increment feeds wire-end commitment; cached wire-end output feeds sequence and reverse-ACK/window translation. The unchanged E8 path retains early identity retirement before account synchronization and late-context retirement. Removing placement pins is not a replacement for these contracts. Fresh dependency/placement reports and subsequent model tests must verify their realized target ordering.

Before the P4 edit, the updated suite ran 69 checks and failed eight source expectations against unchanged functional12. After removing the eight annotations, `python lin/test_split_e_functional.py -q` passed 69/69, exit 0, in 3.304 seconds. The new whole-source comparison applies exactly the eight listed removals to immutable actual functional12 and requires equality with the current file. A separate assertion requires identical E apply/deparser text and identical register-action definitions; no E placement pins remain. The inherited tail-action arithmetic check now uses the following table name as its parsing boundary instead of the removed annotation. All 67 earlier source/software checks remain. These checks do not execute P4, its externs or the target model.

Failed functional13 source SHA-256: `df0186e769a7c30314b2aafa8b84fa47cadc0b7113aff01cb2221e5faa58abb3`.

Functional13 test SHA-256: `caa2028af455b58f718eb143922234fd571eece9bd89faf645a1e888968521eb`.

The actual functional13 source, manifest, compile log, PHV history and table/dependency reports have now been inspected at `results/builds/lin_e_functional_13/`. SDE 9.13.2 exited 4 after 106.015 seconds; verified compile-log SHA-256 is `49c54b126cda04bfa254c4f68c4127528b6f4a53decf77a94a95eb297ea7a4ab`. The same 18 whole words fail PHV allocation. At that allocation attempt, 16 egress W containers and 32 unassigned W containers remain. Initial allocation still reports 19 egress stages and an 18-stage critical path, with the longest dependency chain ending at virtual stage 17. Removing the pins did not change this failure frontier.

The source pins are absent, but derived maximum-stage conflicts remain: account `[8,2]`, context `[10,4]`, forward classification `[13,7]` and window export `[17,11]`. An early message incorrectly generalized from the top E rows' unbounded maxima; inspection of these later rows corrected that interpretation. Those conflicts remain consistent with a dependency chain exceeding the physical target. No total-bit-overflow diagnosis or successful fit is inferred.

## Functional14: direction-exclusive post-image dispatch

The actual functional13 dependency graph explicitly contains forward-classifier-to-reverse-classifier OUTPUT edges (`table_dependency_graph.log:1340`) and the intervening split-error drop-to-reverse OUTPUT edge (`:1342`). Later allocation reports also identify container conflicts between the two classifiers. Forward classification requires direction 1; reverse normalization requires direction 2. The previous sequence of separate conditionals did not expose that exclusivity to the compiler.

The only P4 edit replaces the post-image dispatch block with a direction-1 `if` and an opposite-direction `else`. Forward classification and final sequence translation remain in the first branch. Genuine normalized reverse-ACK classification, proof generation and window export remain in the second, with their original guards and internal order. Each branch performs the existing split-error drop at its original relative point: after forward classification, or before reverse classification. It is the same existing action and arguments; no new action or table definition is added.

One unchanged padding call site follows the branch. This relies on an explicit source invariant: the parser initializes `pad` to zero, and only the forward legacy `out_commit` and `out_replay` actions write it to one. No reverse action can enable it. Thus forward packets still classify, apply any split-error drop and then reconstruct; reverse packets still apply any split-error drop and then normalize, without running padding. The change preserves the action sequence on every admitted input, including invalid reverse-context drops, both READ classes, legacy SBO and padded/native split handling. The E8 return remains after the same work and under the same error guard.

All register operations, accesses and ordering, image commitment, replay tables, full-width U/tag values, byte mappings, window arithmetic, packet checksum consumers, parser, N/T/x, interfaces and traversal count remain unchanged. There is no new field, register, hash, table or annotation. The fresh compiler must determine whether explicit mutual exclusion removes the observed false edges and whether physical allocation then fits; the source rewrite is not evidence of either result.

Before the P4 edit, three targeted checks ran: the behavioral comparison passed and the two new source expectations failed on functional13. After the single block replacement, `python lin/test_split_e_functional.py -q` passed 72/72, exit 0, in 3.670 seconds. The new exact-source comparison applies precisely this block substitution to immutable actual functional13. A producer check pins zero initialization, the two forward-only `pad` writers and one call site per classifier/padder. The independent trace comparison covers 32,768 combinations of direction, shape, mode, normalization, split error, forward padding verdict, READ/control reconstruction, window export, split/legacy forward choice and reverse route. It requires the same ordered calls, including drops, proof and window operations. Earlier numerical, state and source checks remain. These are source/software checks, not execution of P4, its externs, target allocation or genuine TCP progress.

Failed functional14 source SHA-256: `6c7b4bd6e4ce7560402325035ed6526b3d87b1166c8cb3fa224767cafa2270f0`.

Functional14 test SHA-256: `c00a2ba639c2b264a10ec9ba7252ab8744458c2ce1a6a36bdb58aa92732be29c`.

The actual functional14 source, manifest, compile log, PHV histories and dependency reports have now been inspected at `results/builds/lin_e_functional_14/`. SDE 9.13.2 exited 4 after 103.287 seconds; compile-log SHA-256 is `4632e6f7fad72c7ee07c1b67fa516ed34f5794e80499f6768baa84f5ec2d5206`. The same 18 complete 32-bit words remain unallocated: `acct_delta`, `ina`, TCP sequence, `qx`, `s_end`, `leff`, `$tmp96`, `q`, `p`, `wnd`, `t`, `y`, `z`, `pm`, `r`, TCP ACK, `tail_wnd` and `$tmp97`. This is still an actual compiler failure.

The direction rewrite removes the reported forward-to-reverse classifier dependency, but not the split-error drop dependency before reverse classification. The reported critical path falls from 18 to 17 and its longest chain ends at virtual stage 16 rather than 17. The initial summary still reports 19 egress stages, so this improvement is not physical fit. In the final PHV history the failed cluster is rejected while 16 egress W containers and 32 unassigned W containers remain. Its initial allocation uses W16 through W31 with overlays. These reports still do not establish a simple total-bit overflow.

## Functional15: reuse dead forward scratch lifetimes

The next bounded repair follows a complete source read/write audit. The ordinary forward classifier requires `y = q + leff` and `z = p + leff`. Neither temporary has another reader or a packet/checksum consumer. Two existing 32-bit metadata fields are dead before this preparation on the forward path, so the current checkpoint reuses their storage explicitly:

| Existing scratch | Earlier use that must finish | Reused forward value |
|---|---|---|
| `s_end` | Native endpoint consumed by `img_end.end_commit` | Former `y = q + leff` |
| `acct_delta` | The sole mutually exclusive canonical/split account-bank access | Former `z = p + leff` |

The complete P4 difference from immutable functional14 is five text substitutions: remove the `y`/`z` declarations; change those two destinations in each of the three ordinary forward preparation actions; and rename the two corresponding classifier key fields in place. The expressions, 32-bit widths, key positions, masks, row priority, actions and defaults are unchanged. There is no table, hash, annotation, state layout or traversal addition. All register-action definitions and the entire apply/deparser text remain byte-for-byte identical to functional14. No commitment or state authority moves.

The account delta is consumed only by `acct_try`/`acct_grow`, before the context/image accesses and forward preparation; no later account access occurs in the same packet. E8 uses its existing account-arm path and never runs forward preparation. The original native endpoint is consumed before forward preparation, whose `q` comes from the image-end bank and whose `p` comes from the image-start bank. That preserves the actual dependency on the preceding image accesses. The existing whole-word atomic annotation on `acct_delta` remains.

Reverse ACK, proof and window consumers are preserved: only direction 2 runs reverse preparation, which writes `s_end = q - p` before every reverse-span, proof or window read. Ordinary forward preparation requires immutable direction 1 and ACK/NOACK shape. Split forward preparation is separate and does not use these aliases. The two paths cannot run on the same packet. The audit includes zero-length, duplicate/replay, FIN/RST, malformed-profile, split-error/drop, lifetime-rejection and default classifier paths. Forward malformed/drop paths still receive exactly the same classifier key values; a drop flag does not create a later scratch consumer. `window_export` is confined to the reverse path. The deparser and all incremental checksum lists do not consume `s_end`, `acct_delta`, `y` or `z`.

Before editing P4, the four new targeted tests failed on unchanged functional14. After the five source substitutions, the first full suite run exposed an inventory-test counting error: the reverse-dispatch line reads `s_end` twice. Correcting that expected count to the audited 14 occurrences, without changing P4, yields `python -m unittest test_split_e_functional`: 76/76 pass, exit 0, in 4.603 seconds. The new tests require the exact five substitutions, unchanged full-width state operations and apply/deparser order, and the complete ordinary-action consumer inventory. A small interpreter executes the actual old and new preparation action expressions modulo 2^32, then compares the complete forward classifier key at 13,500 combinations of preparation variant, `q`, `p` and `leff`, including both high-bit boundaries and wraparound values. All 256 TCP flag octets retain their key position/value. The earlier source/state/window/progress-contract comparisons remain. These are source/software equivalence checks, not P4 execution or endpoint progress.

Failed functional15 source SHA-256: `dcaa4e3743ae3de2036b75f4a6478192159ffe490ba29053f52452e0b3e261a4`.

Functional15 test SHA-256: `cf2711ff5545bf648f39eda886966a81fa31ae2d6abadd0168d76d7df7ad3555`.

The actual functional15 source, manifest, compile log and parser allocation report have now been inspected at `results/builds/lin_e_functional_15/`. SDE 9.13.2 exited 3 after 123.103 seconds. The previous unallocated 18-word PHV diagnostic is absent; the compiler reaches a later failure: insufficient parser match registers for `split_ip.$split_0`'s IPv4 protocol byte. This is a changed failure frontier, not a successful build or integrated qualification.

The actual parser report at lines 719–726 assigns a byte register to the retained child stage, another to IPv4 version/IHL and the halfword register to IPv4 length. Protocol therefore has no register. The device provides one 16-bit and two 8-bit match registers. The child stage and IP length are also retained through `split_ts12`, whose source select redundantly repeats the previously checked child/length combinations along with the timestamp and TCP flags. The retained X repair uses a different compact carrier, so its header-constant restoration is not copied into this complete-wire-header E path.

## Functional16: bounded split-parser state factoring

The P4 difference from immutable functional15 is confined to five parser substitutions. `split_first` and `split_last` retain their scoped child identity through distinct Ethernet/IPv4 paths. Each IPv4 select still validates version 4, IHL 5 and protocol 6, then permits only that child's original pair of lengths: 344/368 or 137/145. Its key is 32 bits rather than 40. Both paths merge only after this validation. No packet header, metadata field, byte layout, checksum operation or constant restoration is added.

TCP offset 8 and flags 16/24 are checked together before the timestamp marker. The later select checks only the complete 32-bit `0x0101080a` marker. Rechecking child/length there is redundant because only the validated child-specific IP paths reach it. Invalid flags with offset 8 go to a dedicated timestamp-extraction/reject state: the same 12 timestamp bytes are extracted before rejection as in the original parser. Other offsets reject before the timestamp, also as before. This preserves the extraction state even on malformed input, without assuming that a parser reject automatically drops a packet. The source adds three parser states; extraction depth/bytes along every compared path remain unchanged.

The ordinary parser, E8 completion graph, full MAU control, register actions, account/context/identity authority, mapper, release commitment, replay, ACK/window arithmetic and entire deparser remain byte-for-byte unchanged. No N/T/x source or private carrier changes. Every checksum subtract call has identical source and ordered input fields; accepted packets and malformed-flag paths extract the same full headers. This preserves the existing checksum validation/update behavior rather than bypassing or replacing it.

Before editing P4, seven targeted tests ran against frozen functional15: three parser comparisons passed, two new source expectations failed and two reported the expected missing new state names. After the five parser substitutions, `python -m unittest test_split_e_functional` passed 81/81, exit 0, in 7.516 seconds. The suite reconstructs the full file from immutable functional15 using exactly those substitutions and requires all non-parser text and checksum calls to remain identical. Closed-graph assertions retain the separate E8 and split READ paths.

A small interpreter evaluates the actual old/new scoped parser state graphs, including packet-data selects, extraction sizes, metadata assignments and ordered checksum calls. It checks all 65,536 IPv4 lengths for each child, every protocol byte, every 13-bit fragment offset, all version/IHL/flag/data-offset values, stage/child mismatches, single-bit timestamp-marker mutations and all input lengths 0–66 for valid and invalid flag/offset combinations. Each comparison requires the same accept/reject or short-input outcome, byte cursor, extracted headers, metadata and checksum-call trace. These are source/software observations; actual target parser lowering and model packet behavior still require fresh execution.

Failed functional16 source SHA-256: `d2f8c76854e1d07177c1fc2e63fc336c66c596761df56597ee431ade6064db18`.

Functional16 test SHA-256: `dbfe97cff48c0c816a8f3ad04b91a6b7c0ec402c39847c88b40481db10138c63`.

The actual functional16 source, manifest, compile log and parser register report have now been inspected at `results/builds/lin_e_functional_16/`. SDE 9.13.2 exited 3 after 119.832 seconds; compile-log SHA-256 is `15d289e7816d33e4caac1029672360203d59b4420f6284d692d25e55ef0c8d59`. Parser allocation fails on `split_last_ip.$split_0`'s 16-bit IP length. Functional16 remains a failed build.

The report disproves a possible nibble-packing explanation: version and IHL share one byte register (`parser.log:642` and `:729`). The first-child IP path receives the nominal one-halfword/two-byte register assignment successfully. The final allocation sequence then loads the shared fragment check from PHV header fields into the halfword register (`:732`); the last-child IP path receives a byte register for version/IHL (`:736`) and fails to allocate its length halfword. This shows that nominal source key width alone did not establish a legal cross-path allocation. The available log does not fully explain the allocator's interference decisions, so no complete internal root-cause proof is claimed.

## Functional17: early byte-wide IP prefix guard

Two bounded parser-block substitutions differ from immutable functional16. Before extracting an IP header, each child path now checks `pkt.lookahead<bit<8>>() == 0x45`, precisely the encoded version-4/IHL-5 byte. A successful check goes to that child's full-header extraction and protocol/length select, now 24 bits. The complete header, including all original version/IHL, length and protocol bits, is still extracted without any constant assignment or byte reconstruction. Child-specific lengths, protocol 6, fragmentation checks, TCP flags/offset checks and timestamp marker remain unchanged.

A bad prefix routes to a shared state that extracts the complete IP header before rejecting, matching the original rejection cursor and header validity. With no IP byte available, lookahead fails without advancing or extracting an IP header; the prior full-header extraction also failed without completing that header. With 1–19 IP bytes, either valid-prefix extraction or the bad-prefix extraction fails with the same completed headers and cursor. The source/software checks explicitly compare these observable short-input states. Actual parser-error and packet behavior in the target model remain an execution gate.

The new source adds three parser states and no packet field, scratch, checksum call, header restoration, MAU table or traversal. All text outside this parser change, including the complete MAU control, every register action, final commitment/replay/ACK/window logic and deparser, remains identical to functional16. Existing full checksum validation/update behavior and all raw packet bytes are preserved at the source level. Whether this earlier packet-byte proof actually resolves the allocator conflict is a fresh compiler question.

Before editing P4, the three targeted tests ran: the prefix/short-input comparison passed on frozen functional16 and both new source expectations failed. After the two parser-block substitutions, `python -m unittest test_split_e_functional` passed 84/84, exit 0, in 7.833 seconds. A subsequent comment-only spacing fix changes no test behavior. New exact-source checks require only these two substitutions relative to actual functional16, a packet-data lookahead rather than a metadata select, and full-header extraction on the rejection branch. The parser interpreter now compares against immutable functional16. Its short-input observations record completed extractions, byte cursor, metadata, checksum calls and short-input status; they do not treat a failed extraction attempt as a completed header. A new exhaustive comparison covers all 256 version/IHL bytes with every available IP length 0–20 for each of the four profiles. The earlier full-length, field-mutation, flag, truncation, state, accounting, window and mapper checks remain. These are source/software checks, not actual parser allocation or model execution.

Failed functional17 source SHA-256: `8f3a52f1ba9e858690cf860019f31e0c9253f47dd852dc1c016a352527d230fe`.

Functional17 test SHA-256: `76ea323278846ee4f8646349fc865ba9011d06374d204ff446f6dbb290b09afe`.

The actual functional17 source, manifest, compile log and parser register report have been inspected at `results/builds/lin_e_functional_17/`. SDE 9.13.2 exited 3 after 120.287 seconds; compile-log SHA-256 is `6d109d7709317982c517bedaab88979c97abe67b972215f218b34dbe0a87e981`. Parser allocation now fails on `split_last_ip_body.$split_0`'s protocol byte. The early byte guard did not clear the physical allocation failure.

The final parser trace allocates the first child's protocol into a byte register at line 733 and its length into the halfword at line 734. The shared `split_ip_frag` check is loaded from PHV fields into the halfword at line 735. The last child's length then consumes both byte registers at line 740, leaving no register for its protocol byte. This is direct allocation evidence for testing a later merge of the two child paths. It does not prove every internal allocator interference decision or guarantee that distinct source states will remain distinct after lowering.

## Functional18: separate child fragment checks

The P4 difference from immutable actual functional17 is exactly three parser substitutions: the first-child IP body's two successful rows target `split_first_ip_frag`; the last-child body's two successful rows target `split_last_ip_frag`; and the prior common fragment state becomes those two states. Both new state bodies are byte-for-byte equal to the original body's `(frag=0, flags=0 or 2)` check and merge into the same existing `split_tcp`. This adds one parser state. There is no new extraction, field, constant assignment, checksum call, state operation, MAU table, header restoration or packet traversal.

The intended change is source-level path separation through the fragment predicate. Full header extraction, supported lengths, version/IHL/protocol checks, TCP and timestamp predicates, malformed rejection points and short-input completed-header/cursor behavior are preserved. Every byte outside these three parser substitutions remains identical to actual functional17, including the complete E apply/deparser and every register action. Whether lowering retains a useful separation and allocates legal match registers is a fresh compiler question.

Before the P4 patch, six targeted tests ran: the two new source expectations failed against unchanged functional17, while all four parser behavior comparisons passed. After the three substitutions, `python -m unittest test_split_e_functional` passed 86/86, exit 0, in 7.607 seconds. New assertions require exactly those substitutions, identical original fragment predicates for each child, no common fragment state, and no extraction or metadata work in either new state. The parser interpreter compares the actual current graph against immutable functional17 over the complete length and field-mutation/truncation sets described above. All prior account, full-tag, replay, mapper, window and commitment checks remain. These are source/software checks, not actual parser lowering or target packet execution.

Failed functional18 source SHA-256: `74456d7d1ad392997fe4ee23cf8f0dfcbbbb6a3774d7d299bdb798e85b715cef`.

Functional18 test SHA-256: `02c58b086d12813ff4a61bf38d45bca06ecd6d0636a1c0cd75ab227f4c99447e`.

The actual functional18 manifest, compile log and generated BFA have been inspected at `results/builds/lin_e_functional_18/`. SDE 9.13.2 exited 2 after 144.018 seconds; compile-log SHA-256 is `b02d8fc062be6a214a43bf8d28b3451546069d9de65c115c11644dffa7ae33cb`. Parser allocation progresses beyond the previous failure and the compiler prints zero errors and 106 warnings before assembly. The build nevertheless fails at the assembler with two `Syntax error, expecting register slice` errors. No successful complete build or resource qualification follows from the intermediate compiler message.

The rejected BFA lines are 54126, `neq hi, (phv_hi & 16)`, and 54140, `equ hi, (hi & 7), -2`, both in the split-context bank. Their source predicates are the first-child control-bit check and completion's low-three-bit phase check respectively. Elsewhere the same BFA emits a register slice as `phv_hi(0..7)`; retained successful X08 BFA also uses that syntax. This identifies the emitted masked compare expressions as the immediate assembler failure. The generated file remains unedited.

## Functional19: explicit SALU compare slices

Only two P4 predicate expressions differ from immutable actual functional18. `(m.split_ctl & 32w16) != 0` becomes `m.split_ctl[4:4] != 1w0`. `(v.hi & 32w7) == r_SPLIT_CTX_BOTH` becomes `v.hi[2:0] == (bit<3>)r_SPLIT_CTX_BOTH`; the existing constant remains 2. For every 32-bit input word, the first check tests exactly bit 4 and the second tests exactly the low three bits against 2. High bits are ignored by both versions. No whole word, tag, phase storage, account value or arithmetic update is narrowed.

The two context-bank PHV inputs, four RegisterActions, all memory assignments, predicate return values, tag comparisons and bank access order remain unchanged. The complete parser, packet bytes, checksums, tables, apply/deparser, commitment, replay, genuine ACK proof and E8 handshake are unchanged. This is a source-level compare-operand repair; a fresh compiler must demonstrate legal emitted instructions and successful assembly.

Before the P4 patch, three targeted tests ran: the two new source expectations failed on unchanged functional18 and the predicate/state comparison passed. After replacing the two predicates, `python -m unittest test_split_e_functional` passed 89/89, exit 0, in 8.540 seconds. The new whole-file comparison permits exactly those two substitutions. A bank inventory requires the same four actions and only the full tag and packed control as PHV inputs. Predicate comparisons exhaust all 256 relevant low-byte values with every higher bit independently and representative all-high-bit patterns; high-bit independence also follows directly from the two bit identities. First-child and retirement result comparisons include equal, old and new full tags, arbitrary high phase/control bits and modular phase updates. Earlier source/software checks remain. These do not execute the SALU, assembler or model.

Failed functional19 source SHA-256: `1250caf883a54c13192709871ce2bb7d0db29de768b81db4a9778851c24c2b4b`.

Functional19 test SHA-256: `7696c7d7aa27b377752308c5a6f8a0e5bfc1035f8c1603bc4d5ddbec8583cae7`.

The actual functional19 source, manifest and compile log have been inspected at `results/builds/lin_e_functional_19/`. SDE 9.13.2 exited 3 after 54.005 seconds; compile-log SHA-256 is `1ac3f4c2ca00c2dfd49fab555fffa7154e1f8651cc50bc2f07e3522639acf4a5`. The target rejects the memory operand `v.hi[2:0]` at source line 1209: `slice of register value in condition is not supported`. This disproves the memory-slice formulation; it does not establish assembly or resource fit. The log reports no corresponding PHV control-bit-slice error, which is not by itself proof that the remaining source assembles.

## Functional20: retained completion mode and full-word phase equality

The N owner and root acknowledged this private ABI before E source changes. Complete normalization proof 131 now identifies the native committed image and 135 identifies the padded committed image. E selects that distinction from the stored context mode bit, never the current enable flag. First-piece proof remains 130 for either mode. N must accept 135 only through the same full genuine-completion checks as 131: exact normalized `S+377`, owner 19, current full request tag, epoch, descriptor and actual complete-cache proof. N preserves native/padded completion as private work kind 37/41 respectively through its existing returns and emits the same 28-byte E8 carrier with code 37/41. These are new coordinated producer requirements, not an independently completed N qualification in this E-only checkpoint.

E admits both E8 codes into the unchanged bounded ACK parser. A new two-entry `split_completion_control_t` selects exact expected BOTH phase 2 for native code 37 and 10 for padded code 41. Its key is the already parsed event code. This table runs only for scoped completion (`split==4`), exclusively in place of the legacy grant table at the same point after the account operation and before late context access. The legacy grant table's key, priorities, entries and defaults remain unchanged. Both E completion modes still return phase 3/code 37/reserved 0, with every other carrier field intact; the N owner confirmed that return is compatible with the existing full generation/phase and owner-CAS checks.

Late retirement now uses exactly two full-word comparisons: saved context tag equals the full immutable request tag, and saved context phase equals the retained expected phase. It performs the same `phase += 2` and return assignment on success. The first-child eligibility predicate keeps the PHV control-bit slice from functional19; no memory slice or masked memory comparison remains in the lifecycle condition. The bank still has four actions, the same two full-width PHV inputs and unchanged storage. Every legal native/padded phase transition is preserved. Invalid phase words with unrelated high bits are rejected rather than treated as a valid BOTH phase; full tag and U domains are unchanged.

The complete P4 difference from immutable actual functional19 is five bounded substitutions: admit E8 code 41; replace the memory-slice predicate with full-word equality; add the two-entry control table; dispatch to it exclusively for completion at the existing location; and distinguish the complete proof's committed mode in the existing proof table. One proof action and one table are added. No register bank, private field, packet traversal, DNP3 byte, stream mapping, checksum, account update or commitment point is added or moved. Actual target allocation and assembly remain required.

### Failure semantics and trust boundary

Existing E8 ordering remains early identity retirement, legacy-account synchronization, then late-context retirement. A wrong-mode or wrong-phase current-tag E8 therefore returns no success but can already have cleared ACTIVE and synchronized the account. This is explicitly not a zero-mutation rejection. Its native/wire replay cache and context phase remain intact. Repeated E8 then fails the early identity guard. N must retain owner 19 until a validated success return and its existing CAS; without that return it must refuse new application admission and unsafe native bypass while allowing genuine ACK/teardown and requiring a genuine reconnect for recovery. The N owner acknowledged that requirement. Isolated integrated execution still has to verify the resulting progress and reconnect behavior.

Full-tag stale or halfword-alias completions continue to fail before account synchronization. Trusted internal E-to-N retained-mode propagation is necessary: this repair does not add an independent pre-mutation authority for a corrupted mode code. No physical traffic, proxy ACK, de-obfuscation endpoint or failure timer is introduced.

Before the P4 patch, six targeted tests ran against unchanged functional19: five failed and the stale-tag comparison passed. After the five substitutions, the first full run exposed four historical test-maintenance issues: later ABI changes needed to be reversed in old exact-source checks, and a comparison counter was counting type-angle brackets. Those tests were corrected without another P4 edit. `python -m unittest test_split_e_functional` then passed 95/95, exit 0, in 8.335 seconds.

The new whole-file check permits exactly those five substitutions. Source checks pin the full-word predicate, unchanged legacy grant table, account/control/context/image order, bounded shared carrier and common return code. A source-coupled E state model covers both committed modes while live enable changes, full-tag boundaries and same-low-halfword aliases, 32-bit native/wire wrap, wrong-mode and wrong-phase rejection, unchanged replay caches and the existing early updates on late rejection. These are source/software contract observations; the model deliberately does not execute N's producer/CAS, the SALU, assembly or endpoint progress.

Failed functional20 source SHA-256: `73c8cec948d1bd49edd056bb76c083d2f33d014ab1abfd0d5a7c9ed2361581b5`.

Functional20 test SHA-256: `433ed785a9b2fc52f83f751f0230d22674d3a4bb0d5422adbe721ff396de0402`.

The actual functional20 manifest, compile log, final PHV report and placement trace have been inspected at `results/builds/lin_e_functional_20/`. SDE 9.13.2 exited 4 after 145.113 seconds; compile-log SHA-256 is `2fa82f4ed176b9730bbcfea8706c3f61024640323eb4ceb8ab1b43b7add4da19`. It passes the earlier memory-slice rejection, then reports that `split_context_t_0` cannot fit within the input crossbar by itself. The final placement trace (`table_placement_7.log:37746-37754`) reports failure for both the complete table and a one-entry minimum attempt. No successful assembly result is reached.

The final allocation report spreads `split_ctl` across six physical containers: byte PHVs 101, 112, 117, 118 and 119, and halfword PHV 149. Bit 4 has a separate byte-container slot. `split_tag` occupies one 32-bit PHV; `front_ret` and `split_phase` each occupy two halfwords. This is a concrete fragmented stateful operand in the failing table, despite the bank having only two logical metadata inputs. The report does not prove that this fragmentation is the only crossbar issue or that a source change will repair placement.

## Functional21: full-word FIRST eligibility predicate

Only one P4 predicate differs from immutable actual functional20: FIRST's `m.split_ctl[4:4] != 1w0` becomes `m.split_ctl >= 32w16`. The actual producer/caller composition admits only control words 1/9 on nongrant and 17/25 on grant into that action. The two predicates agree on every one of those four values. Control 32 belongs to normalized reads, and completion controls 2/10 belong to lifecycle retirement; they do not enter FIRST. The repair removes the direct subword read that isolates eligibility bit 4 in the actual allocation, while keeping the complete 32-bit operand and the same two source comparisons. Whether the allocator now groups it legally is a fresh SDK question.

The caller proof is part of this change's contract. Scoped first children are parsed only from E3/child 128 and have normalize 0; the sole normalize-1 action is selected for E0. They bypass canonical `do_acct_try`, the sole nonzero attempt writer. Existing phase/policy, frontier and guard priority then select FIRST only for the native/padded phase pair. All source predicates, table rows and priority outside the one eligibility expression remain unchanged. Future changes to those producers or callers must requalify this equivalence; the threshold is not equivalent to a single-bit test for arbitrary unproduced control words.

There is no new table, metadata field, annotation, register bank, action, traversal, state layout or commitment change. Native/padded retained-mode proof and E8 ABI, full tag/U values, early/late failure ordering, every memory assignment, mapper, replay cache, checksum and packet byte remain unchanged. No wide-zero guard is removed or replaced with a truncated comparison.

Before the P4 patch, five targeted tests ran: the two new source expectations failed and three producer/caller/behavior checks passed. After the one predicate replacement, the first full run exposed two historical test issues: the inherited comparison counter did not recognize `>=`, and an older exact-delta check needed to reverse this later predicate change. Both were corrected in the owned test file without another P4 edit. `python -m unittest test_split_e_functional` then passed 100/100, exit 0, in 8.835 seconds.

The new exact-source check permits precisely that one replacement. The composition test evaluates the actual grant and context rows across every split, direction, guard/policy class and declared phase, with exact zero and representative full-width nonzero U/frontier values. It requires the complete admitted set `{1,9,17,25}`. Separate source assertions pin the parser/normalizer and attempt-writer facts. Mutation tests deliberately expand the caller's phase guard or permit normalized children; those produce extra controls 0 or 32 and demonstrate that the invariant would fail. Numerical result comparisons include legal full-tag boundaries, same-low-halfword values and high stored phase bits. The updated action counter recognizes all relational operators in conditions and retains the two-comparison bound. These remain source/software contract checks, not target SALU or crossbar execution.

Failed functional21 source SHA-256: `d2bdf8e7713b5f38603a77a2ca2bf6949b612cc861dcac365b91994e4fe3dd44`.

Functional21 test SHA-256: `aca9334d2382c545c5709ccf6557ef1ed35011dd33e5de92de3af7e6c909397e`.

The actual functional21 source, manifest, compile log and generated BFA have been inspected at `results/builds/lin_e_functional_21/`. The SDK process reported exit 0 after 132.198 seconds, but this is a failed build. Its log contains an assembler error at generated BFA line 54226: `instruction slot 6 used multiple times in action split_context_first_0`, followed by `Assembler BUG`, `failed command assembler` and missing summary logs. The manifest records `milestone: evidence_failed`, `full_target: false`, and `successful compiler omitted required artifacts`; no p0 `tofino.bin` is present. Process exit status alone must not be reported as compilation success. Compile-log SHA-256: `1f62565c9241a589f37f186dc86786723cdf09d8697ef31d028089d78b3f34be`.

The actual FIRST BFA at lines 54220–54227 contains an old-mode `and ... hi, hi, 8`, a constant-3 contribution, then an eligible `and ... hi, phv_hi, 9`. The assembler identifies the last AND as the colliding instruction. The control word is now delivered through the two halfword inputs at offsets 96 and 112, rather than the functional20 six-container allocation. That is a changed failure frontier, not successful assembly or physical-resource qualification. Generated BFA is preserved unchanged.

## Functional22: common FIRST control contribution

Only two bounded P4 blocks differ from immutable actual functional21. Four existing split-FIRST producer values are re-encoded: zero-U native/padded controls 17/25 become the already desired FIRST phases 1/9; nonzero-U controls 1/9 become FAILED control 3. All producer keys, priority, defaults and legacy grant behavior stay unchanged. Tail controls remain 1/9, normalized-read control remains 32 and completion controls remain 2/10. No new control word reaches FIRST: the complete actual producer/caller composition admits exactly `{1,3,9}`. Expanding the caller phase guard or allowing normalized children exposes controls 0 or 32 and fails this contract.

Within the unchanged full-tag `saved < current` guard, FIRST retains `old_phase & 8` only for FAILED control 3 and clears that contribution otherwise. It then ORs the common full-word control into the result. Nongrant still records the new full tag, writes FAILED phase 3/11 according to the old cached mode and returns grant 0. Eligible native/padded FIRST still writes phase 1/9 and returns grant 1. Equal or older request tags leave state unchanged and return 0. These identities hold for arbitrary 32-bit saved phase words, including unrelated high bits. This avoids requesting two distinct hi AND operations in the source formulation, but whether the compiler uses legal instruction slots remains a fresh assembly gate.

All other register actions, complete state values and widths, the four-action bank limit, two full-word PHV operands, early identity/account/context/image ordering, release commitment, replay mapping, ACK/window arithmetic, retained-mode E8 ABI, parsing, checksums and packet bytes remain identical. No field, bank, table, action, traversal or annotation is added. A read of FIRST's changed control sees the same full-tag/normalized-read decision because only equality to control 32 matters there. Current-tag failure/quarantine assumptions and the late-rejection trust boundary above remain required.

Before editing P4, four focused tests ran: three new source/composition checks failed on unchanged functional21 and the complete state-result comparison passed. After the two substitutions, the first full run passed 104/104 in 8.490 seconds. Reusing the existing named full-width FAILED constant in the predicate preserves that value and avoids leaving it unused; the final fresh `python -m unittest test_split_e_functional` run passed 104/104, exit 0, in 8.558 seconds. Historical exact-source checks reverse this later transform before asserting earlier checkpoints. The new whole-file comparison permits only the two declared substitutions. Actual table composition is tested together with caller-mutation rejection; numerical result comparisons include both policy modes, zero/full-width nonzero U, every low phase combination, each independent higher phase bit, full legal tag boundaries, duplicate tags and same-low-halfword aliases. These are source/software checks, not SALU/model execution.

Failed functional22 source SHA-256: `3820409b732a2fc1bdf2561b7cc97cfae4583062f290345a59d83d9adbd2f67a`.

Functional22 test SHA-256: `21104387fbb841fc1225df3df7b2c0c60b67de984d430a6a8594880ea701554b`.

The actual functional22 source, manifest, compile log and generated BFA have been inspected at `results/builds/lin_e_functional_22/`. The SDK process reported exit 0 after 128.444 seconds, but assembly failed. Generated BFA line 54226 reports `instruction slot 6 used multiple times in action split_context_first_0`. The FIRST action still performs a conditional old-mode AND followed by a common control-word OR. The manifest records `milestone: evidence_failed`, `full_target: false`, and missing required artifacts; p0 `tofino.bin` is absent. Compile-log SHA-256: `b786340298553682d339f751593ff361ba1daadb0909bfd7314f4ec2a360c474`. This is a failed target gate despite process exit 0. Generated BFA and actual build evidence remain unchanged.

## Functional23: explicit FAILED flag

The first, unfrozen software draft attempted to share phase 3/11 between failure and retirement. Its source SHA-256 was `ebe6cb4eac8ba90aba1b12dba3f351a7d0562205f8b9479639e83d13f5a94130`. A software test caught that a previously unknown word 8 became 11 through nongrant OR 3, making that corrupted word appear valid. The draft was rejected and never sent for target compilation. The test for that fault remains. No successful compiler or model result is attributed to that draft.

The current candidate instead keeps normal FIRST 1/9, BOTH 2/10 and RETIRED 4/12 exactly as before. Lifecycle still compares the full saved tag and full retained-mode phase, then adds 2. FAILED becomes the separate full-word flag `0x80000000` in the existing phase word. This flag occupies no tag or legacy-account bit. The existing private nongrant opcode remains 3; it is distinct from the newly encoded memory flag.

| State or operation | Functional22 | Current candidate |
|---|---|---|
| Eligible native/padded FIRST | 1 / 9 | 1 / 9 |
| Tail commitment | 1→2 / 9→10 | 1→2 / 9→10 |
| Successful retirement | 2→4 / 10→12 | 2→4 / 10→12 |
| New-tag FIRST nongrant | `(old & 8) \| 3` | `old \| 0x80000000` |
| Duplicate or older FIRST tag | No state change, grant 0 | No state change, grant 0 |

Inside the existing `saved_tag < current_tag` guard, nongrant now performs one hi-word OR; eligible FIRST directly assigns its existing phase and grant. The two branches no longer require a serial old-mode AND and control OR. Failure is idempotent, retains the old cached mode bit 8, and cannot wrap through repeated nongrant. It never equals a valid replay or retirement phase. The actual SDK must still prove that this formulation assembles legally.

From constructor 0, eligible FIRST, tail, retirement and nongrant produce exactly the seven base words `{0,1,2,4,9,10,12}` and those words with FAILED set. This is a representation change for failed states, not numeric equivalence for arbitrary corrupted memory. Nongrant retains unrelated fault bits instead of clearing them. Fault 8 becomes `0x80000008`, which is not a declared state; old failure words 3/11 and their flagged variants are also undeclared in this new encoding. Full-word validation rejects them. A strictly newer, qualified zero-U transaction still performs the existing explicit FIRST initialization; it does not grant authority to an unknown phase for an old transaction.

Three consumers are adjusted with full-width checks. Genuine split ACK context admission accepts only exact active phases 1/2/9/10. Cached-span reverse normalization accepts exact normal nonzero base phases and the seven declared flagged failure words so genuine ACK progress can use the retained cache and mode; its default drops unknown words. This normalization does not authorize E8 retirement. Forward replay retains all original native/padded geometry and offsets, with guard 3 (the verified inactive same-tag identity) required for each of the four RETIRED 4/12 rows. Every flagged state is excluded from replay regardless of that guard. Fault bits cannot alias an allowed state through a three-bit phase mask.

The complete P4 delta from immutable actual functional22 is six declared blocks: the FAILED constant, the FIRST body, the full-word split ACK admission table, the replay table's guard key/retired guard entries, one reverse-context whitelist table and its guarded call replacing the old low-bit predicate. Register banks, widths, four-action limit, two full-word stateful inputs, account/context/cache action bodies outside FIRST, memory access order, release commitment, 28-byte retained-mode E8 ABI, parser, checksums, window/sequence mapping and traversal remain unchanged. The new whitelist adds one table; resource fit is unverified. Existing legacy cache spans bypass this split-specific whitelist.

Before replacing the rejected shared-phase draft, eight focused tests ran: four failed source/consumer expectations and four passed. After applying the current six substitutions, the eight focused tests passed. The first full run then found one historical comparison that needed to reverse the newly changed constant when checking a prior parser-only checkpoint. That comparison was corrected without another P4 change. Fresh `python lin/test_split_e_functional.py -q` passed 112/112, exit 0, in 9.991 seconds.

The suite pins the immutable actual functional22 hash and reconstructs the current whole source using only those six substitutions. Existing historical source comparisons reverse the later representation changes before checking earlier deltas. New checks cover the finite state closure, actual FIRST producer/caller composition, duplicate/old full tags, full-width U and tag boundaries retained by the earlier contracts, mode preservation on failure, idempotence, all declared failed phases, unknown low/high-bit faults, the fault-8 regression, current/stale completion, unchanged late-rejection mutation, replay offsets and wrong-image rejection. Removing a retired row's identity guard in the software table model permits an active replay and exposes the invariant violation. Genuine SYNACK retains the identity watermark and resets cache geometry to native span 61, which cannot match split replay spans 292/377; same-tag FIRST remains closed and only a strictly newer tag can reopen identity. These are source/software checks, not SALU execution, target assembly or an integrated endpoint test.

Current source SHA-256: `a3489333381d384b4d89f2398974185ba0d0e51c7ad14ffca330ef90de1c3b04`.

Actual SDE 9.13.2 functional23 failed with exit 2 after 136.740 seconds. The source, manifest, complete compile log, placement reports and generated BFA are retained at results/builds/lin_e_functional_23/. Compile-log SHA-256 is 53da1b96f66740d963465011c43e6ef899a290066170cd8164c104838fef98b5. The earlier FIRST instruction collision is absent, but BFA line 58627 rejects 20 stages against the physical limit of 12 and produces no binary. The placement report gives a final 20-stage schedule and an 18-stage dependency lower bound; the initial placement estimates are separate. This is a failed physical-fit gate. Functional22 already scheduled 20 stages, so the FAILED flag alone did not introduce this limit.

No P4 execution, integrated four-mode result, genuine endpoint progress or hardware result is claimed. Further required evidence includes physical-12-stage compilation and initialization, integrated N completion production/return checks, current-epoch/replay/ACK/window behavior, both-piece receiver acceptance and real isolated TCP progress. The existing master enforces the 3,000 ms transaction deadline; there is no autonomous T timer, as detailed in `lin/t_functional_integration.md`. This E-only change adds neither a dataplane timer nor failure quarantine. Split policy flips remain a progress gap when x rebuilds a cached response with a new live policy: E rejects the wrong image safely but does not supply per-transaction policy retention upstream. Failure after partial release must retain stream mapping and permit genuine ACK/teardown/reconnect while refusing further application exchanges; the integrated candidate still needs that proof.


## Current checkpoint: earlier native-CRC verdict

Only the existing three native-CRC comparisons move in this checkpoint. Their hashes, byte swaps, operands and flag assignments remain byte identical. They now execute after isn_access, normalization and mode_t, inside the same direction/TCP/lifetime qualification, before identity/frontier processing. Every stateful access and table call retains its original order. No packet field, checksum, frame construction, identity authority, full-width account operation, commitment point or E8 ABI changes.

The actual functional23 dependency graph places these comparisons after the identity guard, then places account processing after the comparisons. CRC hashes and original packet CRC fields do not depend on identity/frontier operations. The intervening action audit finds no producer of those CRC operands and no consumer of the three verdict flags. Their consumers remain the existing account and forward-classification keys; the deparser reads none. The move also computes flags on an identity-rejected packet, but that branch still drops before any flag consumer or account access. The lifetime-rejected and unbound paths remain outside the moved block.

This is a bounded dependency repair. It may remove approximately one stage from the recorded path; it does not establish that the complete program fits in 12. The later account/grant/context and reverse-window dependencies remain. No physical allocation saving is claimed before a fresh actual compiler result.

Before the P4 edit, four focused tests ran: the new placement expectation failed and the other three checks passed. After the move, the first full run exposed two historical byte-exact checks because a local file write had converted LF to CRLF. The owned source/test files were restored to LF without another semantic change. Fresh python lin/test_split_e_functional.py -q passed 116/116, exit 0, in 9.592 seconds.

The new whole-file comparison permits exactly one scoped block move from immutable actual functional23. Further checks retain all table calls in the same order, audit the moved interval for CRC writers/flag readers and compare observable verdicts across all direction/TCP/lifetime/provenance/identity guard combinations and CRC mismatch combinations. All 65,536 16-bit CRC values retain the same byte-order conversion. These are source/software contracts, not execution of P4 or the target model.

Current source SHA-256: 55efce06186c00881bfc398893edb06a97477ed1d633190e86cdeada9ddd54e6.

Current test SHA-256: 0070f40a33d2a2e2fa50b7887845b23c4b7f66a388aa7dcbe1a621828bd8502a.

Fresh SDK compilation and integrated protocol validation remain required. The prior failed build and all progress/policy/deadline limitations above remain in force.
