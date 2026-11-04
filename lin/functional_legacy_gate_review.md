# Existing 17-driver gate on the functional two-child READ candidate

Initial read-only review, 2026-11-02, followed by the bounded compatibility implementation recorded below. The initial review launched no compiler/model; neither did this implementation. The SBO validation adapter remains paused. The component files were read while other agents worked; identities in the initial review bind those observations, not a later integrated build.

## Recommendation

Reuse the existing runner and all 17 scenario bodies in an isolated validation copy, with a small, explicit compatibility patch for this one functional profile. Preserve the legacy packet, timing, replay, reset and coverage expectations. Package the actual joined source with `lin/package_functional.py`, not the original one-child template. Freeze the compatibility patch and observation map before packaging so their real bytes enter the package closure.

The original helpers reject this candidate before traffic. A launcher-only bypass is insufficient: the drivers repeatedly resolve the profile, `rearm` resolves the sealed child-bank schema, and the independent summary repeats the checks. There is also one direct false expectation to repair: `model_response_ready.py:959` asserts that the declared child count is one.

This is a harness-readiness recommendation. Passing the old gate would establish regression coverage for its existing workloads; it would not establish two-child receiver acceptance, genuine TCP progress or sizing-before-timing for SBO. The integrated READ candidate deliberately retains SBO's legacy after-T reconstruction.

## Inspected identities and limits

| Input | SHA-256 |
|---|---|
| N, `p4/response_only_split_n_functional.p4` | `c16eed9a1a3e1e4fdcfbc2ed8879178a920e78960872ed20acfcc46c25dd44d2` |
| E, `p4/response_only_split_e_functional.p4` | `9e7434c4914056afa82b884ae2a69581fe8b72df025fe6601238dd964943e099` |
| T, `p4/response_only_split_t_bound.p4` | `502fc3fb45b24ceac73b9cb5e6af4bb8ebe8437d26fcde6113011cbf54bf5f4a` |
| x, `p4/response_only_split_x_padding_focus.p4` | `05aca90ca890b2a2b2f546c89010230cd86eec84c0fbd1933b8e7ed36175dd41` |
| `scripts/model/action_observations.json` | `0f04b0e921cfcf945c86a296dfb87698670fddfcad404fe3a7b5fbabe8cca233` |
| `lin/package_functional.py` | `d6a7d949896aa26a22e91266f4b5b8be8f984f35ec8f542fdf913cc8c07e7ec4` |
| `lin/functional_model_support.py` | `3b5a0addac1302c154d7b390d3be727341d6bd8323205284e25ce8d9a2d3cc90` |

E changed during inspection; the action-body comparison was repeated against the E hash above. At the final inspection, `p4/response_only_lin_functional.p4` and `lin/functional_components.json` were absent locally. This review has not verified a joined source, its compilation, private model startup or any end-to-end model result. Recheck the eventual whole-source and component-manifest hashes before applying this recommendation.

## Required compatibility changes

### 1. Profile identity, independently at every entry point

`scripts/model/model_profile.py:13` currently verifies the original package, source, inline/separate profile, segment hashes, timing contract and clock, but rejects `t_child_count != 1` at line 30. Add a bounded branch for **profile_version `lin-two-child-read-377-to-409-v1`**, requiring the functional component manifest and strict `lin/package_functional.verify_package` result. Do not replace the old one-child path or accept an arbitrary count of two.

Require the declared legacy images 91->141 and 134->158, new image 377->409, child lengths [292,85]->[316,93], frames [24,292,93], one application fragment, the explicit unsupported cuts and the preserved D-only timing contract. Keep the candidate/unqualified and no-hardware labels. An offline model may validate an unqualified candidate without changing its delivery claim to qualified.

Retain `reset_restart_required`, source/input identity, inline/separate profile equality, segment identity and exact source-derived clock checks. Keep the real build milestone in inputs/launch records. The current resolver's returned `milestone='m10'` is an internal legacy-scenario selector; if retained, document it as that selector rather than relabelling the candidate or claiming historical qualification.

This branch must be reached by `run_model.py:94`, `model_driver.t_params_for_build` at `model_driver.py:64`, dynamically imported `from_env` users, `model_summary.required_drivers` at `model_summary.py:22`, and the repeated resolution in `summarize_v3` at line 598. Catching the first exception and continuing would leave the others broken.

`scripts/hardware/sealed_profile.py:8` independently rejects two children. Its bounded candidate branch must preserve successful SDE 9.13.2/source/artifact checks, exact `gap,budget,enabled` ABI, absence of removed OPERATE hold state, and exact compiled child-bank inventory `{child_seen0_reg,child_seen1_reg}`. `rearm` calls it directly at `model_rearm.py:120`; a runner-only override misses that call. Here `sealed` describes the verified state schema, not hardware qualification.

### 2. Physical placement policy, not a disabled audit

`model_profile.compiled_t_state_of_build` at line 193 uses historical role limits N/E/T/x = 10/10/8/4. Under the user's current functional-first instruction, those are comparison values, not the candidate's rejection limits.

For this explicit profile only, reuse the checks in `lin/functional_model_support.physical_layout:140`: require actual placement in physical stages 0..11 for every gress, valid nonempty placement, one physical allocation per logical state bank and the existing no-J T state audit. Retain the audit's `problems` contract for runner and summary consumers. Report the actual stage/resource deltas from c72. Do not return an unconditional empty `problems` list or infer placement from source annotations.

`functional_model_support.verify_build` already verifies source/artifacts, compiled parameter ABI and source/BFRT reset inventory. Its original-package verification is not a substitute for the stricter functional component-manifest verification; run that strict check as well. Neither helper makes a failed compiler run usable.

### 3. Review the actual observation map

`telemetry_from_log.verified_observations:39` requires the exact whole-source SHA and every pinned action body. Reading the three current role regions with that module's own `_actions` extractor found **60 of 61 old pinned bodies identical**, no missing old bodies, and one changed body:

```
canonical n_Ingress.abort_work:
    next_stage(); hdr.event.code=8w255; hdr.t0.setInvalid();
current N n_Ingress.abort_work:
    next_stage(); hdr.event.code=8w255; m.return_abort=1;
```

The new flag selects later deparse behavior. Its output/abort behavior must be reviewed before updating that body's pin. Merely replacing the observation map's whole-source hash would still fail and would not review the semantic change. The comparison above covers the old observed action bodies, not all new P4 actions or complete control-flow equivalence.

Produce a candidate-specific map from the actual joined source and a retained review listing unchanged, changed and newly observed actions. Preserve raw SDK log names and model-versus-physical labels. Keep all old semantic mappings unless a documented source change requires a more precise observation. In particular, `release_split_response` is not automatically a transaction-completion event: it is executed once per released child. Do not silently count only the first child or invent a legacy action name in the raw log.

If a new split event is mapped to the existing packet-release observation cell, explicitly retain that per-child meaning and require two actual releases in the split proof. Do not change the old one-response proof to accept two releases.

### 4. Keep the invalid-ID matrix, fix its declared capacity and state inventory

`model_response_ready.ReadyGate.invalid_child_ids` at lines 958-1010 currently asserts `t_child_count == 1`. For the explicit functional profile, assert the honest count of two. Keep its full existing probe matrix and actual ingress-branch evidence.

T's parser shows why these legacy negatives remain valid (`response_only_split_t_bound.p4:1481-1525`):

- ordinary response, reserved=0: stage 0 only;
- prepared response, reserved=0x4c53: stages 128/129 only;
- held legacy roles 14/15: child 0 only;
- held split role 16: children 128/129, followed by the matching complete TEV and magic.

The old invalid IDs **1,2,255 remain invalid**. They must not become valid merely because the profile declares two child banks. Preserve the policy-off child-0 blocker positive control and all before/after equality checks. Extend `negative_state:942`, the exact inventory checks in `model_summary._single_child_problems:376`, and `removed_operate_token_problems:400` to include the new T `child_seen1_reg` and `request_tag_reg`. Check other exact-set consumers of these snapshots together; adding fields only to the producer causes a false failure, while removing the exact-set check hides missing state.

Use the compiled/source inventory to identify any new E/N functional banks that must join a claim of full-state immutability. `model_rearm.private_snapshot:187` already obtains every compiled N bank, but its ordinary T snapshot adds only the child banks and ACK commitment registers, not `request_tag_reg`. Include that request identity in the candidate's relevant immutability snapshots. Never satisfy a missing-bank read by substituting zero.

The old matrix remains regression coverage for the old invalid formats. Add reserved/magic/tag/epoch/predecessor negatives for the split path separately, including stages 128/129 on the wrong format/port. Do not replace the old matrix with the new one or claim the old matrix exercises authenticated split retention.

### 5. Leave legacy release proofs exact

T still has `release_response_counted(){release_response();}` and the ordinary held-role row still selects it. `release_ack_commit` also remains. Thus the 17 old workloads need no fabricated release aliases.

Keep the exact queries in `repeat_clock_proof` (`model_repeat.py:126`), response-ready clock proofs (`model_response_ready.py:692`), and the legacy contention/rearm proofs. They require one genuine ACK commitment and one ordinary response release for their existing transactions.

`reset_application_check.classify:87` recognizes releases by the substring `release_response`; that does **not** recognize `release_split_response`. This is a gap when applying that checker to split traffic, not a reason to weaken legacy timing proofs. If the reset checker is extended, recognize the actual new action explicitly, retain all packet/epoch attribution and count each released child. Apply the same reviewed checker in the live `model_log_view` import and the runner's separate reset-postcheck process. The old checker remains sufficient only for genuinely unchanged one-response stimuli.

## Work that is not required just to start the old gate

The old drivers install `cp.py`/`cp_base.py` rows directly and use a fresh SDK model instance. They do not all invoke the physical bringup/readback planner. Do not make a broad `bringup_composite.py` port-parser rewrite a prerequisite for these model runs without an executed call or a compiled ABI difference that requires it.

Keep source/BFRT constructor reset validation for every new bank before traffic; `functional_model_support.register_resets` and `initialize_registers` provide a reviewed method. Preserve actual source initial values, readback and the pre-handshake reset boundary. Do not reset ownership in the middle of a failing scenario. Hardware startup/readback compatibility remains a distinct, pending deliverable.

Keep the original two legacy READ encoders and byte oracles. `read_policy_expect` must continue selecting 91->141 and 134->158; do not globally add 377 as a single-frame shape. `PacketGate.exchange` deliberately requires one exact output. The focused functional driver must collect the two new outputs itself; do not relax the shared assertion.

The paused `lin/sbo_model_adapter.py` is pinned to a different one-child SBO source, different E representation and additional release aliases. It cannot serve as the functional READ adapter unchanged. Reuse its practice of input hashes and retained patches if useful, not its approved-source constant or semantic substitutions.

## Preserve runner, closure and summary rigor

Keep all 17 names exactly as enumerated by `run_model.py:16`:

`abandon, abort, contention, control_timing, dup, fin_busy, packets, policy, policy_boundary, rearm, relay_sbo, repeat, response_ready, select_lifecycle, smoke, smoke_sizeoff, two_read_robust`.

The no-J profile already redirects `control_timing` and `dup` to explicit portions of `model_response_ready` (`model_control_timing.py:28`, `model_dup.py:69`). Preserve those dispatches and record both wrapper and actually executed module identities. Do not patch unreachable historical J-only branches as a substitute for adapting the code that runs.

Keep the runner's sanitized environment and fixed coverage knobs (`run_model.py:22`), including contention sections, 64 repeat cycles, three timed cycles and no external timeline/loss modifiers. Retain the explicit old-HB port 181 for the drivers that probe it. The functional build's smaller positive-port set must not remove that negative-test surface.

Reuse `launch_model.sh` unchanged: exclusive output directory, private network namespace, local BFRT/model endpoints, exact compiled configuration and byte-for-byte reflectors. Preserve compiler-evidence verification and the reset postcheck, every startup/driver failure, raw logs, retention manifest and immutable attempt numbering. A failed first attempt stays in the report even if a later one passes.

`record_closure.py` records executed Python plus model/vector JSON. It does not automatically discover `lin/functional_components.json`, the functional construction fixture or every new `lin` data input. Bind those through the strict package closure and explicit launch/adapter manifest, including:

- joined source SHA, N/E/T/x section and original-component hashes;
- component manifest, strict package profile and full `package_files` closure;
- compatibility patch, before/after helper hashes and observation-map review;
- compiler manifest/artifact hashes, actual initialization readback and ordered row plan;
- executed module/dependency closure, postcheck closure and retained raw logs/results.

The independent `model_summary.py` must receive the same explicit profile/resource and exact snapshot-inventory adaptation. Preserve the 17-driver requirement, latest-attempt rule, coverage reconciliation, source/dependency hashes, unresolved failures, reset ordering and model-clock predicates. A model process exiting zero without the summary passing is not a full-gate pass. Do not fall back to its smaller nine-driver base list after a profile error.

## Minimal execution order for the owner

1. Freeze the actual joined source and component manifest. Apply the reviewed compatibility patch only in the isolated validation copy; retain its exact diff/hashes and verify its negative cases (wrong profile/count, missing bank, stale source, altered map/artifact, absent placement).
2. Recompute/package the complete closure there with `lin/package_functional.py`. Require strict package verification, successful SDE 9.13.2 artifact verification and physical/schema/reset preflight. Do not alter old build artifacts to match the new profile.
3. Run `smoke`, `smoke_sizeoff`, `packets`, `two_read_robust` as early legacy sentinels. In particular, keep 134->158 on the public full-READ request path; N now tags that request for possible split replies, while ordinary responses retain stage 0. Source-level admission paths are not proof that this mixed old/new path works.
4. Run the remaining unchanged legacy scenarios, then the full independent summary with all 17 present. Retain every failure instead of omitting the scenario or changing its expected bytes/state.
5. Report this gate separately from `lin/model_functional_read.py` and receiver/real-stack gates. The new driver's two real releases, both output images, one shared ACK+D threshold, ACK mappings and follow-on transaction are additional requirements. A private T-binding diagnostic is not that public-path result.

No run in this review establishes candidate timing precision, capacity, real endpoint progress or fresh hardware qualification. Those claims remain pending their respective actual evidence.

## Implemented compatibility, 2026-11-02

Only the five assigned helpers and the new `lin/test_functional_legacy_gate.py` were changed. No P4, runner, construction, canonical observation map, hardware bringup, initialization hook or model scenario body was changed.

- `model_profile.resolve` retains the original package/source/profile/timing checks and adds an exact `lin-two-child-read-377-to-409-v1` branch. That branch requires integer child count two, strict `package_functional.verify_package`, and actual `functional_model_support.verify_build` evidence. A label or source SHA alone cannot authorize the new schema. Both imported adapters are loaded lazily; the adapter calls only the pure state audit in this module, avoiding a resolver cycle.
- `compiled_t_state_of_build` keeps the historical limits for other profiles. Only the exact functional profile, after the same strict package/compiler/schema/bank verification, receives physical stage indices 0..11. Its returned actual layout, context hashes, no-J audit, duplicate-bank checks and error list remain active.
- `sealed_profile` recognizes the explicit two-bank descriptor, independently invokes the strict functional preflight, and retains the existing artifact, source, SDE 9.13.2, D-only parameter and compiled child-bank checks. Its resolver remains read-only.
- `functional_register_inventory` derives N/E/T bank names **and every field name** from verified source/BFRT reset rows. It rejects missing domains, duplicate banks and unknown domains. It does not write, reinterpret, or replace source constructor values. Source-derived `child_seen0/1_reg` and `ack_commit_gen_reg` sentinels remain `0xffffffff`.
- `ReadyGate.negative_state` reads every bank in that inventory for functional builds. The invalid-child capacity assertion declares two honestly, while the existing response/held/blocker matrix, invalid IDs 1/2/255, policy-off child-zero positive control, full ingress binding and release queries remain unchanged. The independent summary uses the same expanded inventory. Packed N/E fields are checked exactly; missing, extra, boolean or incomplete cell readbacks fail.
- `telemetry_from_log` keeps the canonical map as the legacy default. Only a strictly resolved functional build can select `scripts/model/action_observations_functional.json`, and its actual bytes must be pinned by that package. The whole-source SHA and each observed action-body SHA are still checked. No release aliases or blanket substitutions were added.

The companion functional observation map is intentionally **not created or approved here**. The parent must review it against the final joined source, retain the action-body change review, and include its exact bytes when packaging the final closure. The local joined source and component manifest were still absent at the implementation check. Actual joined-source packaging, SDE artifacts, initialization, model launch and the complete 17-driver result remain pending. The `m10` value returned by the resolver is only the unchanged internal legacy-scenario version.

Initialization remains a separate prerequisite. The new resolver and inventory functions never reset state. If the SDK model does not honor source constructors for the new banks, the owner must provide one recorded constructor initialization/readback before the genuine handshake in every relevant driver. Resetting only `ReadyGate`, or resetting ownership during a scenario, would not satisfy the common gate. The existing focused functional driver already has its explicit initialization path.

### Local checks and limitations

The tests use temporary unit fixtures and explicit verifier stubs where needed; they do not fabricate a successful compilation, BFRT session, model execution or receiver result.

- `python -m unittest lin.test_functional_legacy_gate -v`: 18 passed. Coverage includes real original-package resolution, rejected spoofed profiles/counts, strict package-before-compiler ordering, actual field/sentinel extraction, physical-policy dispatch, overflow/duplicate-bank rejection, both capacity assertions, the full 17-probe invalid-ID matrix, exact packed-field negatives and observation-map/action-body tampering.
- Final combined `python -m unittest lin.test_functional_legacy_gate lin.test_package_functional -v`: 32 passed in 6.364 seconds (18 compatibility, 14 packaging). An earlier companion compatibility test failed because its local fake gate lacked `set_timing`. Adding that fixture method corrected the test; no runtime expectation was changed.
- Existing targeted pytest checks for build/profile, response-ready stimuli, independent summary coverage, rearm, abort and current closure: 35 passed; the one `/usr/bin/python3` import/oracle check was explicitly deselected on Windows. No Linux import/oracle result is claimed.
- The earlier six-file targeted suite retained 41 passed and three FIN observation failures. The failures are Windows CRLF handling in unmodified FIN observer/fixtures: a retained `\r` and an 89-versus-88-byte log offset. They were not hidden by altering the fixtures.
- The additional closure-recorder suite retained two passed and four Windows path-separator failures (`lib\\by_path.py` versus `lib/by_path.py`, and relocated checker path matching). Those recorder/checker code paths were not changed by this implementation.
- All six assigned Python files parse with Python 3.8 grammar and pass bytecode compilation on the local interpreter. This is syntax evidence, not an SDE Python 3.8 execution result.

Repackage after the final helper/map freeze: changing these shared helper bytes invalidates prior package closures. Run the remaining Linux checks and real 17-driver gate against that frozen package. Keep the Windows failures and all subsequent failed attempts in the evidence report.

### Independent-review strictness repair

The independent review found two gaps in the first freeze: the summary validated only the `before` field types, allowing an `after` boolean to compare equal to an integer, and the shared readback validator ignored unexpected keys with non-list values. Two new regression tests failed against that freeze before any repair.

The functional summary now validates source-bound fields in both `before` and `after` independently. The shared validator requires the exact verified field-key set and validates every cell directly, so additional scalar, null, string, dictionary or boolean keys fail. No retained SDK register readback establishes an `action_name` or `is_default_entry` metadata exception; neither is allowed. This matches the existing exact-field constructor-readback rule. Any later metadata exception must be supported by retained actual SDK output and applied consistently to initialization and snapshots.

The repair touches only `model_response_ready.py`, `model_summary.py`, the new compatibility test and this note. The legacy path, source/profile verification, expected bank sets, scenario matrix, runner and initialization remain unchanged. The final local combined suite passed **34 tests in 6.366 seconds** (20 compatibility and 14 packaging); the targeted existing suite passed **35 with one Linux-only test deselected in 1.50 seconds**. All three changed Python files passed Python 3.8 grammar and bytecode checks. These are local unit/static results; no compiler or model process was launched by this lane.

### Independent constructor-record acceptance and launcher binding

The subsequent constructor hook is owned separately in `model_driver.py`. The changes in this lane are limited to `model_summary.py`, `run_model.py`, the new `lin/test_functional_constructor_summary.py`, and this note. The summary never calls the hook, resets a register or obtains a live BFRT connection.

For every attempt of the strictly resolved functional profile, the summary records `constructor_initialization_problems`. A missing, incomplete, malformed, stale or changed record cannot qualify the latest attempt. Earlier failed constructor records retain their specific problems in `runs`; a later fully valid attempt may qualify the same driver. Existing unresolved failure-note rules continue independently. The original one-child summary does not require this new record.

The independent check requires the exact `functional-constructor-initialization-v1` schema and the launcher's SHA-256 of the actual record. It invokes strict package/compiler/source/schema/physical-bank verification again and compares the complete returned identity, including source, inputs, separate profile, compiler manifest, BFRT, preprocessed source, original helper hashes, package verification and resource/reset evidence. It separately re-derives the constructor plan from the current source and BFRT ABI, expands every table index in sorted source-bound table order, and compares both the complete initialization rows and the alternating ordered write/raw-read operations. Missing, extra, reordered or changed rows, unexpected fields, boolean cells and floating-point substitutes fail. The source-defined `0xffffffff` T sentinels remain literal reset values.

The runtime check re-derives `noagent.conf` from the original compiler configuration and actual pipeline inventory, verifies its binding and hashes, and requires the exact declared launch command, endpoints, ports and interface inventory. It requires a recorded namespace distinct from the parent namespace pinned by this launch. The binding must contain the exact driver/recorder paths and current hashes, repository, output, program and local gRPC endpoint. The final executed dependency closure must be hash-bound by the launcher, name the same driver/repository, contain the required current helpers, and retain current hashes for every listed repository file. The position string and `complete:true` alone are insufficient.

The summary reads the actual retained model log independently. It checks the captured prefix's basename, byte count, SHA-256, complete UTF-8 lines, recognized timestamped startup and absence of ingress. It also checks the exact structured `Begin packet processing` marker, including the pipe `-` form outside the ordinary ingress parser. A forged zero ingress count cannot hide such traffic. Scenario traffic after the prefix is allowed. Constructor baseline values are not compared with post-scenario state: lifecycle, negative-probe and timing experiments are expected to change that state. Ordering evidence consists of the pinned producer/driver execution, exact readbacks and actual startup prefix; these local tests do not establish that evidence for a real SDK process.

Only the functional launcher path captures `os.readlink('/proc/self/ns/net')` before entering the private namespace, replaces any inherited `LIN_PARENT_NETNS`, and records that actual parent marker. After driver exit it hashes the raw constructor JSON regardless of whether the producer completed; absence is recorded as `None`. The original launch fields, sanitized coverage controls, driver set, legacy environment behavior and launch record remain intact. These two extra launch fields are absent on the legacy path.

Test-first evidence: the first eight new checks failed because the independent validator and functional launcher argument did not exist. The added latest-attempt fixture initially omitted the existing profile pin/reset-required fields; those fixture omissions were corrected without changing gate requirements. Final local `python -m unittest lin.test_functional_constructor_summary lin.test_functional_legacy_gate lin.test_package_functional lin.test_functional_legacy_initialization` passed **56 tests in 9.791 seconds** (11 summary/launcher, 20 compatibility, 14 package, 11 producer).

The targeted existing build/profile, response-ready stimulus, summary coverage, rearm, abort and closure suite passed **35 with one deselected in 1.60 seconds**. The preceding invocation retained **35 passed and one failed** because the exclusion name was mistyped and the unmodified Linux-only `/usr/bin/python3` import/oracle test was attempted on Windows (`FileNotFoundError`). The final invocation explicitly deselects that exact test; it does not claim a Linux result. All three changed Python files pass Python 3.8 grammar and local bytecode checks. No compiler, model, receiver or hardware process was launched by this lane. Repackage after the final helper freeze and run actual SDK startup and the 17-driver gate before claiming qualification.
