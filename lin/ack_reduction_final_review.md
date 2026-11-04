# Independent review of ACK-bank gate 02

Reviewed 2 November 2026. This is a read-only review of retained compiler/model evidence. No compiler, model, switch, endpoint or hardware run was started by this review.

## Finding

The retained evidence supports a **passing offline ACK-bank reduction gate for the exact candidate `8118721f…`**. The candidate was freshly compiled with SDE 9.13.2; the focused reference and candidate runs each contain 13 cases and 190 passing Boolean assertions; all 17 candidate regression drivers completed with exit code zero. I independently checked their result records, source/build/configuration bindings and retained-file hashes. No contradictory result was found in those checks.

This finding concerns the single-bank T change. It does not qualify the proposed SBO move, two-piece P4 implementation, software TCP progress of that future implementation, or fresh hardware timing. It is not completion of the whole Lin offline plan.

## Evidence identities

Paths below are relative to the local mirror `build/lin_offline/source`. The gate mirror is `evidence/ack_compact_gate_02`; its remote original is `results/lin_runs/validation/ack_compact_gate_02`.

| Input | SHA-256 |
|---|---|
| c72 reference P4 | `97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e` |
| Candidate P4 | `8118721fb5c23ebfc73a7bb5430e62805f2854e47b7b814236a3eca151c732d8` |
| Executed runner, gate `evidence/runner.py` | `6cd46d2c14be699c8f17661902d8d223d62d7f5ec4a07f8797814f9fd9a1f203` |
| Final gate `evidence/validation.json` | `e477156e62b705bab2ce800434cb079a9d4ceaafae02a339b3069730689e2b1a` |
| Gate `evidence/validation_source_sha256.json` | `eae212fad63b30cccc798e16d22fadb3320db83e08cef72826483cac625c04fb` |
| Gate `evidence/observation_derivation.json` | `22d1493f2771dc89cd7603e37e095f89368c839872dd356b1c756ca2bb404ae6` |
| Gate `evidence/validation_only.patch` | `06fce9c4b315e0544694f063c2fc0fac3edeebf756db72af5008d602234da099` |
| Gate candidate `results/builds/ack_compact/compile_local/manifest.json` | `8ec757178e9713655fae6490e3f71b0ebae8bf49fd91a78e78e905b1fc5ce4f3` |
| Reference `results/builds/c72/compile_local/manifest.json` | `210da0637250363903ae8a7ab7808281941738ebbb7ece4096b011ce8cf4b33b` |
| `evidence/ack_gate_02_retained_inventory.json` | `d97b4352aa27235fc621a56393a17f03eb9b3db3c7cb40d3ec2447abb75229b4` |

## What was checked

- All 20 command records have exit code zero: compilation, the two focused runs, and the 17 candidate drivers. Their console SHA-256 values match the actual console bytes.
- All 284 entries in the frozen validation-source inventory match the local gate copy. The copied reference and candidate P4 files match their full approved hashes; so do the candidate build source and compiler's staged source.
- The candidate manifest records `p4c 9.13.2 (SHA: 1baf055)`, compiler binary SHA `787631a6498d593be3d9dd4ca1c69f93e3e0ec5b11562859789275d550059c14`, and successful compilation. All nine named compiled artifacts, including both binaries and contexts, match their manifest hashes. Available resource-report hashes also match.
- Each of the 17 launch records binds the same candidate source, candidate compile manifest, supported-profile/port input, captured driver source, dependency closure, libraries and derived model configuration. I checked 758 project-file hash references across these records. `hardware=false`, no injected PB override, no timeline injection and no retention error are recorded in every launch. The retained launcher uses `unshare -Urn --pid --fork --kill-child --mount-proc`, then local model and switchd processes with namespace-local veth interfaces.
- Each result's `cases` array contains only `ok=true`; its summary exactly agrees with that array. The 6,339 case entries are **test assertions**, not physical transactions or independent experimental samples. The separate contention reset postcheck has four PASS verdicts, a zero checker exit code and consistent input/report/dependency hashes.
- Both focused reports bind to the correct reference/candidate compile manifests, actual model-config files and identical focused-driver bytes. Both contain 13 cases and 190 true assertions. They explicitly distinguish the real c72 `ack_commit_gen_reg` from its absence in the candidate; no candidate alias is present. Cases cover zero/nonzero generation without an ACK, ACK-first/response-first at all four D settings, timing disabled, OPEN/RESET exhaustion and generation saturation. These are private T diagnostics using initialized state and opaque test events, not receiver or genuine TCP qualification.
- The final report records `validation_source_unchanged=true` and `original_copied_files_unchanged=true`. Frozen gate bytes and the six original/adapted pairs were independently checked. The runner's transient complete original-before inventory was not itself retained, so the broad original-before/after equality is a recorded runner assertion rather than a separately reconstructed before/after comparison.

| Candidate driver | Passing case entries |
|---|---:|
| abandon | 12 |
| abort | 84 |
| contention | 457 |
| control_timing | 417 |
| dup | 308 |
| fin_busy | 193 |
| packets | 763 |
| policy | 281 |
| policy_boundary | 206 |
| rearm | 798 |
| relay_sbo | 1,069 |
| repeat | 526 |
| response_ready | 838 |
| select_lifecycle | 146 |
| smoke | 30 |
| smoke_sizeoff | 30 |
| two_read_robust | 181 |

## Validation adaptations preserve the actual schema

I reproduced the six-file adaptation from the retained adapter and original source bytes under UTF-8; the resulting full adapted file hashes and unified patch bytes match the retained copies exactly. The changed files are `model_response_ready.py`, `model_control_timing.py`, `model_dup.py`, `model_rearm.py`, `model_summary.py` and `scripts/hardware/readback.py`.

The patch removes obsolete inventory/readback requests for `ack_commit_gen_reg`. The response-ready checker observes actual `ack_done_reg` generation association alongside `ack_commit_at_reg`; its separate exactly-once ACK completion-transition checks remain present. It does not fabricate a BFRT name or alias the removed register. This is an explicit candidate-only validation adaptation, not a byte-identical execution of the unmodified c72 checker.

The observation map differs from the original JSON only in `source_sha256`. All 61 declared action-body hashes match the candidate, all remaining JSON fields are unchanged, and the retained P4 diff is reproducible from the exact two sources. This verifies the declared event mapping for this reviewed source; identical action wrappers alone would not establish equivalence of arbitrary changed helpers or table decisions.

## Compiled resource result

I read the gate's actual `p0/context.json` and `p1/context.json`, compared them with c72's contexts, and recomputed occupied stage indices rather than relying only on the gate summary. They remain p0 ingress/egress **10/10** and p1 ingress/egress **8/4**. No stage was saved.

T has seven stateful allocations in c72 and six in the candidate. Each retained T register has one physical stage allocation. The candidate has `ack_done_reg` at stage 4, `ack_commit_at_reg` at stage 5 and `resp_done_reg` at stage 6. `ack_commit_gen_reg` is absent; all other T banks and their stage positions remain. This layout is consistent with the required shared ACK-completion access preceding the timestamp access. The model cases exercise ordering; the layout alone is not a proof of every packet interleaving.

The first 12 stage rows in the actual pipe resource summaries yield:

| Compiler pipe resource total | c72 | Candidate |
|---|---:|---:|
| p1 SRAM | 36 | 33 |
| p1 Map RAM | 14 | 12 |
| p1 TCAM | 36 | 34 |
| p1 Meter ALU | 7 | 6 |
| p1 ternary match input crossbar | 151 | 155 |

The corresponding p0 totals are unchanged. These compiler report units are not measured packet-processing capacity. The four-unit p1 ternary input crossbar increase is a real tradeoff; the reduction is not an across-the-board resource decrease.

## Executed runner versus current source

Gate 02 executed the retained **v2** runner `6cd46d2c…`. Its bytes were saved after the run began, at `2026-11-02T23:20:07.011218+00:00`; `runner_retention.json` records that their hash matches the original run-start hash, and I checked that equality against both retained files.

The current `lin/run_ack_compact_validation.py` hash at this review is `bdaa77b90543b7eb284037e21dcc978d6d27624c0531ca62d4ee317950f100cd`. It adds a full candidate-source allowlist, an explicit full reference-source check in observation derivation, an approved-source field, and retention of its own bytes at startup. **Those newer guards were not exercised by gate 02.** V2 checked mapped action bodies but did not by itself reject every change outside those wrappers. The exact gate 02 source nevertheless matches the approved full `8118721f…` hash independently in the retained P4, staged source, compile manifest, derived map and launch bindings. This bounds the finding to that source rather than treating v2 as a safe generic rebinding mechanism.

## Retention and limits

The retained inventory lists 786 files. I hashed all **743 locally present** files and checked their byte lengths; all match. The other **43 files**, totalling **3,950,786,295 bytes**, are model files larger than 5 MB, consistent with the stated remote-retention rule. They were not fetched or independently replayed locally.

All 34 model-log/stdout retention manifests agree with the inventory's archive hashes and with raw-file hashes where raw files are inventory-listed. Stdout is retained in compressed form. Twelve locally available XZ streams (model log plus stdout for abandon, fin_busy, select_lifecycle, smoke, smoke_sizeoff and two_read_robust) were independently decompressed in memory: their combined 389,390,392 decoded bytes match their recorded raw hashes and sizes. The 22 larger archives remain remote. Six captured sent/received PCAP hashes recorded in result metadata also match their local files. This is byte-integrity checking, not independent re-evaluation of every raw-log oracle.

The reference manifest and both c72 contexts are local and verified, but the reference binaries, BFRT JSON and original configuration are not locally present in this snapshot. Their identities are recorded by the reference manifest and focused model-binding record; they were not independently rehashed locally. The dependency closure names `/etc/python3.8/sitecustomize.py` outside the project without retaining its bytes, so that external startup file is also outside this independent hash review.

The 17-driver candidate gate is the existing fixed regression suite, not a complete fresh reference-versus-candidate differential sweep of every combination. The separate initialization matrix covers all four configurations and D=5/10/15/20 ms; its review is `lin/ack_initialization_notes.md`. It does not extend this model gate to new protocol profiles. No fresh hardware timing, capacity, physical relay behavior, or two-piece candidate receiver acceptance follows from these results.

## Minimal read-only reproduction

From the local mirror root, use Python with UTF-8 enabled (`python -X utf8 -B -` and paste the following). This checks the principal retained identities and all 17 result/launch bindings without launching a model or writing files. It does not replace the more detailed resource, adaptation and archive checks described above.

```python
from pathlib import Path
import hashlib, json

root = Path.cwd()
gate = root / 'evidence/ack_compact_gate_02'
read = lambda p: json.loads(p.read_text(encoding='utf-8'))
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
report = read(gate / 'evidence/validation.json')
assert sha(gate / 'evidence/validation.json') == \
    'e477156e62b705bab2ce800434cb079a9d4ceaafae02a339b3069730689e2b1a'
assert report['complete'] and report['passed']
assert sha(gate / 'evidence/runner.py') == report['runner_sha256']
for command in report['commands']:
    assert command['exit_code'] == 0
    assert sha(gate / 'evidence' / Path(command['console']).name) == \
        command['console_sha256']
for name, expected in read(gate / 'evidence/validation_source_sha256.json').items():
    assert sha(gate / name) == expected, name
build = gate / 'results/builds/ack_compact'
manifest_sha = sha(build / 'compile_local/manifest.json')
manifest = read(build / 'compile_local/manifest.json')
assert manifest['source_sha256'] == report['source_sha256'] == \
    '8118721fb5c23ebfc73a7bb5430e62805f2854e47b7b814236a3eca151c732d8'
for name, expected in manifest['artifact_sha256'].items():
    assert sha(build / 'compile_local/out' / name) == expected
for driver in report['required_drivers']:
    run = gate / 'results/models/ack_compact' / ('model_' + driver + '_ack_compact_01')
    launch = read(run / 'launch_command.json')
    closure = read(run / 'dependency_closure.json')
    assert launch['exit_code'] == 0 and launch['hardware'] is False
    assert launch['source_sha256'] == report['source_sha256']
    assert launch['compile_manifest_sha256'] == manifest_sha
    assert sha(run / 'dependency_closure.json') == launch['dependency_closure_sha256']
    for name, expected in closure['files'].items():
        assert sha(gate / name) == expected
    results = [read(p) for p in run.glob('*results.json')]
    assert len(results) == 1
    result = results[0]
    assert all(case['ok'] is True for case in result['cases'])
    assert result['summary'] == dict(failed=[], passed=len(result['cases']),
                                     total=len(result['cases']))
print('Retained identity and 17-driver record checks PASS')
```
