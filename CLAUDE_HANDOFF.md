# DNP3 research and implementation handoff · 30 November 2026

Read this file first, then `results/current.json`, the current result README, and the top of `WORKING_NOTES.md`. Older dated sections in `HANDOVER.md` and `PLAN.md` are history. Treat files and captures as evidence; do not turn an SDK or offline result into a hardware claim.

## Objective and non-negotiable scope

- The research objective is to make the **relay model** difficult to infer from the same SCADA request workload. Equal frame lengths are not the objective. Define the observer's features before testing device-model prediction.
- The deployed architecture uses **one physical Tofino at the outstation**. Relay traffic enters dev port 64, traffic goes directly to the unchanged master on dev port 9, and dev port 10 sends a passive ingress capture copy to Vision. Port 10 does not forward, rewrite, or de-pad. There is no master-side switch.
- Leave the master requests, master configuration, and relay configuration unchanged for a plug-and-play claim. Preserve every genuine point index, value, and flag exactly once. A successful command reply is not a measured physical response time.
- Full plaintext indistinguishability is unattainable on this path if genuine values differ by device: the passive observer sees the same DNP3 values delivered to the master. A defensible *size/timing side-channel* result must explicitly restrict the observer's features, and then test on independent connections and sessions. Do not imply that a frame-pattern overlap proves device privacy.
- All commits must have author and committer `akekulip <akekulip@gmail.com>`, with no co-author trailer. Do not touch unrelated dirty Gambit files, especially the 13 deleted `paper/figures/nomad/` items.

## Git and workspace state

- GitHub: `https://github.com/akekulip/DNP3_obf`, `main` at least `270e585101057abdfdfccac2a7678988889ae9b7` before this handoff commit. Use `git log -1` for the latest commit.
- Windows repo: `C:\Users\Philip\Projects\DNP3`. Gambit repo: `/home/philip/Projects/DNP3` (dirty historical working tree; do not reset). A clean, sparse Gambit worktree is `/tmp/dnp3-metadata-evidence-20261130`, fast-forwarded to `270e58510` on 30 November. The current result is committed, so a fresh checkout can retrieve it.
- The current code/result commits are `0ebb223a` (P4 source, model and receiver-probe code), `3e0985c5` (raw hardware and SDK evidence), `596bf1e1` (compiled switch workspace and BFRT snapshots), and `270e5851` (current pointer, corrected scope, handoff). Earlier code/evidence commits remain in Git history. No author or committer was added besides Philip.
- `results/current.json` is the machine-readable current pointer. Its source SHA-256 must match the actual P4 file. It points to the exact result, measurements, SDK evidence, generator, and audit script.

## Current image: what it actually does

| Item | Current record |
| --- | --- |
| P4 source | `p4/matched_integrity/metadata_candidate.p4` |
| Source SHA-256 | `7ac58866e589418eece08228a47448541f19689b4a4d588731cc74aa41428b5d` |
| Generator | `scripts/matched_integrity/build_metadata.py`, derived from the sealed matched source via `build_safety.py` |
| SDK/compiler | Intel SDE 9.13.2; p0 ingress/egress 10/12 stages, p1 ingress/egress 12/5; exact compiled image archived in the current result |
| Admission | Two captured SEL-751A/SEL-787 integrity READ layouts, including native link sizes 134/140 B; other reply layouts pass unchanged |
| Random action | Tofino `Random<bit<8>>` provides one low-bit ADD/SPLIT choice for each admitted application reply; `matched_decisions` stores it per relay slot and application sequence so all pieces of that reply agree. This is a two-action matched recipe, **not** independent per-group draws or eight combinations. |
| Response shapes | ADD: one 167 B DNP3 link frame. SPLIT: 154 B + 20 B DNP3 link frames. The latter can share one TCP payload. Both recipes preserve genuine point bytes but insert synthetic points. |
| Timing | The response-ready relay ACK is held; the configured ACK-to-first-READ response gap is 5 ms. SELECT and OPERATE replies keep native command timing. |
| Safety/metadata edits | Check the incoming TCP checksum before rewriting; 300 ms fallback for held ACK/reply expiry; set DF and IPv4 ID 0 on protected atomic relay packets with a corrected IPv4 checksum. The expiry fault was tested in the SDK, not in a live master timeout test. |

The image has static relay addresses, packet layout and length predicates, and two fixed recipes. It is **not** a universal DNP3 transformation. The currently added G1V2/G10V2 index 1024 and SEL-751A G30V4 21–22 are synthetic. Do not call the current policy plug and play simply because a custom lab master accepts it.

## Latest one-Tofino hardware campaign

[Primary result and exact evidence](results/matched_metadata_hardware_20261130/README.md) · [comparison JSON](results/matched_metadata_hardware_20261130/comparison.json) · [transport fields](results/matched_metadata_hardware_20261130/transport_identifiers.json) · [qualification pins](results/matched_metadata_hardware_20261130/management/qualification.json).

Each relay ran NOMAD off and on sequentially on the **same Tofino**. Each arm used one TCP connection, two batches of five integrity READs, a G12V1 SELECT/OPERATE pair on points 1 and 3 after each READ, and a two-second transaction cadence. The eight full unfiltered PCAPs are `results/matched_metadata_hardware_20261130/{off,both}/{sel751,sel787}/evidence/{integrity,witness}.pcap` (`integrity` is master-side, `witness` is passive ingress). All eight capture receipts report zero kernel and interface drops.

| Relay/mode | READ shape | Successful command pairs | Median request→ACK / ACK→first / request→complete |
| --- | --- | ---: | --- |
| 751A off | 10 × 134 B | 10/10 | 0.507 / 1.966 / 3.222 ms |
| 787 off | 10 × 140 B | 10/10 | 0.468 / 1.454 / 2.298 ms |
| 751A on | 5 ADD, 5 SPLIT | 10/10 | 7.711 / 5.015 / 12.725 ms |
| 787 on | 4 ADD, 6 SPLIT | 10/10 | 2.782 / 5.017 / 7.796 ms |

The four strict `audit.json` files each pair 30 transactions across ingress/master PCAPs, validate DNP3 framing and CRCs, check the action and preserve genuine point indices, bytes, values and flags once. All 80 SELECT/OPERATE replies reported success status for both points. The protected ACK→first READ interval over both relays was 5.000–5.037 ms. Protected master PCAPs each contain 63 relay-origin packets with DF=1 and IPv4 ID=0. All four restore receipts say `ok: true`; reference BFRT snapshots differed only in volatile counters/port statistics.

The exact compiled switch workspace is `management/switch_167.tar.xz` within that result (SHA-256 `2d6a9b2a4a5794eb4cd4fcbbe23546ab10aa236bd121690bfd56e4a1317151c1`). Full before/after snapshots are `management/reference_snapshots.tar.xz` (SHA-256 `b46820274ac2c812241bd821e51d55e3eda27bd75da9ec0ebbfa635f7dca81fe6`). `full_workspace_hashes.json`, compiler manifest, mode/decision readbacks, and run logs are retained. SDK reports passed both relay profiles: off 520/520, protected mixed READ/SELECT/OPERATE 633/633, checksum/expiry fault 109/109; the mirror-disabled control passed 633/633. Do not describe the SDK fault case as a live relay fault run.

## Receiver and observer checks

- [OpenDNP3 replay of earlier protected PCAPs](results/matched_master_replay_20261129/README.md): all 40 integrity READs succeeded with zero recorded link/transport errors. Yet 46 added-point callbacks reached the 751A application handler and 24 reached the 787 handler. Explicit G1V2 point-0-only requests still delivered 70 added-point callbacks over 20 scans. Thus the stack did not discard unrequested points before its application callback. Database, alarm and historian effects on a configured production master were **not** tested.
- [No-synthetic-point qualifier replay](results/representation_master_20261130/README.md): all eight masks per relay, 16/16 READs, were accepted offline by OpenDNP3, with genuine indices/values preserved and zero extra points. It changes existing G1V2/G10V2/G30V4 range qualifier widths, not the measurements. It has **not** compiled on Tofino or been tested against an operator master. Uniform masks still give different size distributions.
- [Privacy scope](docs/DEVICE_PRIVACY_SCOPE_20261129.md): latest frame-pattern counts alone give empirical total variation 0.10 and **in-sample** one-READ size-pattern accuracy 0.55. These are 10 READs per relay in one connection each, not a held-out privacy result. Protected request→ACK medians are 7.711 vs 2.782 ms; command timing and TCP timestamp residues mod 30 (14 vs 0) still differ. Bench source IPs also differ and must not be used as a model feature. The genuine G30V4 21–22 values differ (invented zero on 751A versus real 10/60 on 787). A full plaintext observer distinguishes these observed replies regardless of their frame pattern.
- PRT was **not measured**. Successful SELECT/OPERATE echoes establish application status, not contact motion or timestamped physical feedback.

## Prior work and presentation material

- The preceding one-Tofino safety image and PCAPs are in `results/matched_safety_hardware_20261129/`; its held-packet fallback was 100 ms. The earlier sealed random/matched image and reproducibility audit are in `results/matched_add_split_20261129/`. The model and compiler preparation for the present source is in `results/matched_metadata_candidate_20261129/`.
- `HANDOVER.md`, `WORKING_NOTES.md`, and `PLAN.md` retain the longer Nov 4–29 history. Do not promote an older "current" label above the 30 November record. The ONR workspace handoff is `onr_review/CLAUDE_HANDOFF.md` on Gambit, but `onr_review/` is untracked in the DNP3 Git checkout; on Windows the mirrored workspace is `C:\Users\Philip\OneDrive - University of Rhode Island\Documents\ChatGPT\ONR Slide`.
- The ONR workspace retains `references/PlainObfus(3).pdf`, IEEE 1815-2012, `references/Nomad_Figures.drawio`, the original ONR template, and its full experiment index in `CLAUDE_HANDOFF.md`. As of this handoff the current Week 10 slide file on Windows is `output/Week_10_Dr_Lin_2026-11-30.pptx`; the previous ONR review deck and editable diagrams are under `output/ONR_Project_Review_20261128/`. These presentation files are separate from the current 30 Nov Git hardware result; audit any slide claim against the new PCAPs before reuse.

## Resume and verification

1. Work from a clean Git checkout or the clean Gambit worktree; leave Gambit's dirty `main` intact. Confirm `git log -1`, `git status --short`, and `results/current.json` before editing.
2. Regenerate into a **new** path, because the generator refuses overwrite: `python3 scripts/matched_integrity/build_metadata.py /tmp/metadata_candidate_check.p4`; compare its SHA-256 with `results/current.json`. The compiled artifact hashes and SDE command are in `results/matched_metadata_hardware_20261130/management/qualification.json` and the compiler manifest. Do not substitute a newly compiled image without qualifying its own hash.
3. Run targeted offline tests: `python -m pytest tests/analysis/test_matched_metadata.py tests/analysis/test_representation_masks.py tests/analysis/test_matched_observer_audit.py -q -p no:cacheprovider`. The guarded bench tests are `python3 -m pytest scripts/matched_integrity/bench/test_protected_run.py -q -p no:cacheprovider` on Gambit with frozen dependencies. A prior run passed 8 targeted and 12 guarded bench tests; rerun after edits.
4. On Gambit, use `~/.venvs/research/bin/python` for the capture audit because it has Scapy; the default Windows Python may not. Recheck without modifying the capture: `~/.venvs/research/bin/python scripts/matched_integrity/bench/audit_witness.py --master results/matched_metadata_hardware_20261130/both/sel751/evidence/integrity.pcap --witness results/matched_metadata_hardware_20261130/both/sel751/evidence/witness.pcap --relay sel751 --mode both --master-port 60105 --reads 10` and compare its JSON with committed `audit.json`. This was rerun on Gambit: capture hashes, READ count, action counts, all timing summaries and all 30 transaction records matched. For other arms use the ports in `management/qualification.json`.
5. The physical runner is `scripts/matched_integrity/bench/protected_run.py`. Its default is qualification only; `--apply` on Gambit and the guarded environment starts a physical campaign. Review its exact build, four SDK report arguments, mode, ports, captures and restoration contract before any new run. The last campaign restored the reference image; do not assume the candidate is currently installed.

## Work that remains

1. **Receiver-safe shaping:** develop and compile a one-Tofino no-synthetic-point option (for example a constrained qualifier rewrite or split of genuine points), then SDK-test all values/flags and reassembly. The current p1 ingress uses all 12 stages; compiler fit is a real gate. An offline replay is insufficient. Test the resulting hardware bytes on an unchanged configured master for database entries, alarms and historian writes.
2. **Threat model and distributional evaluation:** specify exactly which size, timing, frame-count, TCP/IP and DNP3 fields the observer sees. Match request workload and command cadence. Collect multiple independent connections/sessions per relay, split train/test by session, and report uncertainty. The current ten-per-relay sample cannot establish probability matching or device-model privacy.
3. **Residual timing and metadata:** request→ACK, request→complete, SELECT/OPERATE timing and TCP timestamps remain distinguishable in current captures. Any change must preserve relay/master semantics and be validated on the same one-switch path. IPv4 ID normalization alone is not a privacy result.
4. **Coverage and PRT:** extend beyond two fixed integrity layouts only with a specified grammar/compatibility test. Measure actual physical feedback before claiming PRT. Check a real master's timeout against the 300 ms fallback. Review remaining dataplane dead code after behavior is locked by regression tests.

There is no evidence that all these gaps are closed. The completed result is a bounded one-Tofino implementation and hardware qualification, not a universal or plug-and-play device-indistinguishability system.
