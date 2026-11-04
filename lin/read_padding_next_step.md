# READ padding before existing timing: bounded next check

## Scope and result

The objective is object-aware READ padding, completed with framing and CRCs
before entering existing timing control. SBO means SELECT-before-OPERATE;
SBO-specific compatibility work is paused. This probe changes no timing policy.

Both legacy READ constructions already finish sizing before T. The new two-piece
READ has software construction and receiver evidence, but its P4 integration is
not qualified. Its retained x17 build compiles and fails the four-stage x cap.
The next probe changes only x checksum-selector packing annotations.

## Planner to prepared response to T

| Step | Existing evidence | Remaining qualification |
|---|---|---|
| Inventory objects and calculate exact encoded growth | `lin/padding_planner.py`: `inventory`, `plan_padding`; catalogue G1V2, G10V2, G20V1/2, G30V1–5; existing types searched before approved fallback; unreachable exact targets rejected | This is an offline planner, not a runtime P4 solver or a generator of arbitrary x implementations. |
| Preserve legacy READ wire images | `_legacy` calls `scripts/model/read_policy_expect.py:construct` with retained constants for 91→141 and 134→158 B | Continue byte-exact differential checks; the broader catalogue does not broaden supported P4 profiles. |
| Construct the approved split READ | `construct_split`, `lin/split_fixture.py`, `lin/fixtures/split409_vectors_00.json` and `_01.json`: native `[292,85]`, prepared `[316,93]`, frames `[24,292,93]` | Qualify the compact producer and x implementation, then full-path TCP mapping and progress. |
| Finish legacy framing before T | `p4/response_only.p4:2181–2221`: connection/profile/CRC gates, `prefix_mx` and `prefix_full`; x deparser finalizes checksums | Existing c72 path; no new candidate qualification is implied. |
| Enter existing timing | N → x on dev180 → dev180 loopback → T → E; canonical T accepts the prepared legacy response and treats its Ethernet payload opaquely | Canonical T does not admit the new split magic/stages. A pre-T x diagnostic can qualify padding bytes without pretending to qualify this missing integration. |

Physical pipe numbers do not express chronological processing. The bindings at
`p4/response_only.p4:2254–2255` place N/E in p0 and T/x in p1.

The split prefix contains G1V2 indices 1024–1027, an existing response type.
The tail appends G1V2 index 1028 after the final original object. One application
header is retained; original object bytes stay in their original TCP children.
The G20 counter continuing across the complete-frame boundary remains intact.
Size-disabled arms restore the native `[292,85]` images.

`evidence/receiver_02/verification.json` records unchanged OpenDNP3 receiver
acceptance over two software TCP legs. It also records that the master observes
synthetic indices 1024–1028: it does **not** ignore them. This proves neither
P4 sequence/ACK translation nor P4 ACK+D scheduling. Catalogue receiver evidence
under `evidence/catalog_receiver_01/` similarly remains software evidence.

The fixture provenance pins an earlier planner SHA `97c52f8f…`; the current
planner is `ead62712…`. Before replacing fixture provenance, regenerate separately
and compare every wire image. Historical provenance must not be relabelled.

## Actual compiler finding

Frozen x17 SHA-256:
`7bb5f0dd80c2b47aaf6061127eae25bf97d6df671fd13454744c34203314eebb`.
`results/builds/lin_split_x_17/manifest.json` records SDE 9.13.2, exit 0,
p0 ingress/egress 10/10 and p1 ingress/egress 8/5. **The x cap remains failed.**

The final placement report
`results/builds/lin_split_x_17/out/p1/logs/table_placement_6.log:4300`
explicitly attributes moving the IP checksum encoder from stage 3 to stage 4
to a PHV allocation dependency on `tbl_response_only_split_x2452`, the final
scoped drop decision. Construction, final tail preparation and that drop
decision occupy stage 3; the generated IP/TCP checksum encoders occupy stage 4.

The actual BFA allocation explains the candidate repair:

- `drop_ctl` and the IP original-checksum selector share B17.
- The IP updated-checksum selector shares W44 with live construction flags.
- Six TCP checksum selectors share B28 with `conn_ok` and `split_first_ready`.

Thus the report supports a packing-induced dependency to investigate, rather
than proving the construction intrinsically requires five stages. It does not
prove that annotations will recover a stage.

The retained compact16 x build used a pipeline-specific `pa_no_pack` selector
list and placed its checksum encoders in stage 3. The same x arrangement remains
in compact18, whose actual manifest records 10/10 and 8/4. This is evidence for
the compiler tactic only; compact18 is not qualification of this READ profile.

## Single frozen probe

`p4/response_only_split_x_padding_focus.p4` copies x17 byte for byte and inserts
one 399-byte `@pa_no_pack("p1","egress",...)` immediately before `x_Egress`.
Its list contains the two generated IP checksum selectors, all six generated
TCP checksum selectors, and `eg_intr_md_for_dprsr.drop_ctl`. This separates the
selectors and directly constrains the observed B17 drop/selector pair.

Probe SHA-256:
`05aca90ca890b2a2b2f546c89010230cd86eec84c0fbd1933b8e7ed36175dd41`.

Removing exactly this annotation reproduces pinned x17 bytes. Parser, actions,
tables, checksum tuples, private carrier assumptions, profile gates, N/T/E,
stream commitments and traversal count are unchanged. No policy or new protocol
support is added. Annotations can increase PHV use; only the fresh compiler
allocation and final placement can establish fit.

## Verification and disposition

Test-first check: before the probe existed, three evidence checks passed and
the candidate-equivalence check failed because the probe was absent. After
creating it, this command passed all 24 checks in 7.796 seconds:

```powershell
& 'C:/Users/Philip/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe' -m unittest lin.test_read_padding_focus lin.test_split_x -v
```

The four new checks pin x17, compare full source bytes after removing only the
annotation, verify its fields against actual allocation, and retain the failed
five-stage gate. The 20 existing split-x checks run unchanged against frozen
x17; byte equivalence transfers their executable-source coverage to the probe.
These are source/construction checks, not compiler or model results.

The next gate is a fresh SDE 9.13.2 build of the frozen probe: accepted annotation,
unchanged 158-byte parser bound, no overflow, p0 at most 10/10 and p1 at most 8/4.
Inspect final checksum selector containers, dependency reports, BFRT tables and
register layout; explain any layout difference. If x stays at five stages,
retain that failure rather than relaxing the cap or altering the construction.

After compiler fit, validate x output at the pre-T boundary against both flag
fixtures, all transport sequences, native/padded arms, legacy images, CRC/profile
misses and malformed carriers. Preserve the separate missing N compact-producer
and new split T/E integration gates. This bounded padding check does not require
a new timing policy and cannot establish complete TCP progress by itself.

This lane ran no remote command, compiler, model, physical traffic or commit.
The source is frozen for the leader's fresh compiler run. No deployment or
hardware qualification is claimed.

## Actual build result and stage-limit clarification

This result supersedes the pending compiler status above. The leader ran fresh
SDE build `results/builds/lin_read_padding_focus_01/` from source `05aca90c…`.
It returned exit 0 in 99.944 seconds, with final p0 ingress/egress 10/10 and
p1 ingress/egress 8/5. The 26 stateful-table inventory entries are exactly equal
to x17. Local source, compile-log and manifest report hashes were verified.

Manifest SHA-256:
`53caa53cfa0f3bc36c10f2b389f5d69e3ddb23713bf24374864a8219822bf7d8`.
Compile-log SHA-256:
`c4f1c58f67a538d035e358f0c73d0a7e9d7e6afe1d8e2e6ec2e60f1131634f71`.

**Five x stages is one stage above the c72 baseline, not hardware overflow.**
The four-stage restriction came from the approved no-stage-increase regression
requirement. It is not the target's physical stage count. The fresh compiler's
`out/p1/logs/resources.json:19133` explicitly reports
`resources.mau.nStages = 12`; its SHA-256 is
`070f60f4e38787baad4f9469fa69bc6c3c0b8d085d7950e454eeaaad3f35cde8`.
The compiler accepted this placement; the baseline regression requirement
remains unmet. Neither fact establishes hardware timing or throughput.

The annotation was effective: all nine listed fields occupy distinct containers,
and the compile log contains no missing-field warning for them. The original
B17 drop/selector sharing is removed. The final placement report at
`out/p1/logs/table_placement_6.log:4300` instead attributes moving the IP encoder
to stage 4 to a PHV dependency from `prepare_split_tail_t_0`.

The final BFA places the IP original-checksum selector in W44(25), sharing W44
with the `sc0`, `sc1`, `sc2` and `slast` validities set by tail preparation.
This identifies another allocation dependency; it does not justify calling
five stages a hardware-capacity failure or prove a smaller implementation.

Further packing probes are stopped while the baseline restriction is reviewed.
This follow-up changed only this note. P4 and tests remain frozen; no model,
hardware traffic or new experiment was run in this lane.
