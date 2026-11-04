# Stage C: SBO preparation before T

Status: **exploratory candidates; compiler/model acceptance pending or failed**.
Canonical `p4/response_only.p4` is unchanged. The prepared-only focused candidate,
full-copy dual-view probe, and compact dual-view candidate are distinct files.
No commit, SSH access, switch deployment, or physical traffic was performed by
this implementation lane. This is derived from the isolated c72 copy, with no
c76 changes.

## Prepared-only changes and contract

- x admits the existing native SBO profile at IPv4 length101 and DNP3 LEN38.
  The native profile, CRC tables, and exact 49-to-60-byte action moved from E to x.
  The existing connection enable table remains the size-mode switch.
- The prepared wire image has IPv4 length112, first DNP3 LEN21, and a second
  DNP3 LEN23 frame. The TCP payload is60 bytes, with the original32 application
  bytes and one application header. The two frames are28 and32 bytes.
- E recognizes the prepared profile and uses a49-byte native sequence interval,
  a60-byte output image, and11-byte expansion. x does not write stream state.
  E's lifecycle, frontier, account, image-start/end/window, and forward classifier
  tables remain unchanged. Commitment/replay authority remains at final E release.
- E validates both link headers, the first data block, and all64 legal transport
  sequence pairs. x validates/rebuilds every native CRC before T. E parses40 of
  the60 payload bytes; the remaining20 bytes stay opaque and unchanged.
  Its control-release action changes
  only checksum-update metadata. It performs no DNP3 reconstruction or IP-length
  change. Its incremental TCP checksum branch handles the already prepared image.
- The N and T regions are unchanged. READ prefix/profile/construction actions are
  unchanged. No preparation traversal was introduced.

The private provenance carries the epoch through T; TCP sequence identifies the
native interval; the prepared layout identifies this profile. This is a fixed
single-child contract, not a general transaction/child scheme.

## Known failed legacy gate: busy account without a grant

The original E decision is not merely connection enablement. For a frontier
response, `acct_try` grants expansion only when its outstanding-byte account is
zero. If that account is nonzero it grows by the native interval; the forward
classifier chooses `out_translate`, leaves `m.pad=0`, and forwards the49-byte
native response. A valid replay is a separate classifier decision.

An x padder cannot read those E registers across the two physical pipes. After
preparing60 bytes it cannot reproduce a native49-byte decision by forwarding the
same image. The experiment explicitly drops a prepared image that E does not
commit or replay. **That differs from c72 and is not an accepted fallback.**
The frontier/account state may already have advanced before this guard, so this
drop also does not implement the planned partial-failure recovery contract.

`test_busy_nongrant_is_legacy_equivalent` retains this discrepancy as an expected
failure. A successful test process does not make this gate pass. The candidate
must not replace the canonical source or be called legacy-equivalent.

This also exposes a non-grant risk for the existing pre-T READ padder. This lane
does not change or qualify READ behavior.

## Bounded dual-view investigation

A final E decision can select prebuilt native/prepared views using header
validity without committing state in x or adding a traversal. The current
prepared-only format does not carry the native view. Simply retaining native
header instances is insufficient: x must serialize the alternate fields through
the loop and T, and E must parse them back into PHV.

For this fixed profile, the views can share the seven unchanged link-header
octets,32 original application octets, and the unchanged final two-byte CRC:
41 shared octets. A literal union therefore needs68 octets for the49- and60-byte
DNP3 views, rather than109 octets for two complete copies. This is a representation
calculation, not a compiler or receiver result. Reconstructing both views using
this union also requires distinct validity units for the native/prepared LEN,
header CRC, first transport byte, first-block CRC, native second-block CRC, and
the prepared continuation frame.

IP/TCP alternatives matter too. Selecting a native DNP3 view after T while
leaving the prepared IP length/checksum and TCP checksum is invalid. To keep all
length/CRC construction before T, the envelope needs both prebuilt IP
length/checksum pairs and TCP checksums, or complete alternative network headers.
For this fixed profile the native length101 is implied; retaining the native IP
and TCP checksums needs four additional octets. Final sequence/ACK/window translation can then update the selected TCP
checksum without changing its payload length.

A private format discriminator must survive both direct T passthrough and the
held-response path. `tev.t0q` is insufficient because `export_held` resets it to
zero. A private inner EtherType is one possible bounded discriminator, because T
keeps the inner Ethernet header; this has not been implemented or admitted.

The deparser must emit the shared fields in both legal orders while selecting
one set of headers, and the parser checksum residual must cover only the chosen
wire view. The current `subtract_all_and_deposit` layout cannot be assumed correct
for an envelope containing additional alternate fields. An independent
source-level encoder/selector can establish the byte representation, but a
separate focused compiler/model experiment is required for parser PHV,
deparser/checksum ordering, and the stage limits. The two source experiments
below explore these choices; neither is qualified by the scalar checks.

## Compact dual-view candidate

`p4/response_only_sbo_compact_view.p4`, SHA-256
`0b4f45b5f28e85bc4027c5a9bb33e06303ec83bddefdc692f223a1af54162213`,
implements a reversible private representation. It retains both prebuilt DNP3
views and the native IP/TCP checksums. Final E chooses native or prepared header
validity after its existing account/classification decision. It calculates no
DNP3 CRC and creates no DNP3 framing after T. Restoring omitted fixed protocol
octets is private-carrier decoding.

The source layout is:

| Parsed component | Octets |
|---|---:|
| Tagged provenance: tag, epoch, kind | 6 |
| Both unchanged MAC addresses | 12 |
| IPv4 excluding fixed version/IHL45 and protocol6 | 18 |
| TCP header | 20 |
| Timestamp values excluding fixed0101080a marker | 8 |
| Prebuilt native IP and TCP checksums | 4 |
| DNP3 union prefix | 65 |
| **Extracted private carrier** | **133** |
| Compiler-confirmed egress intrinsic overhead (reported by root) | 27 |
| **Inferred parser depth** | **160** |

The common final status+CRC3 remains opaque. This table establishes a source
layout calculation, **not compiler fit**. Match-register allocation, extraction
alignment, PHV, deparser order and stage resources can still reject it.

The68-byte DNP3 union shares the unchanged link-header fields, first15 application
octets and following15 original object octets. Separate prebuilt LEN, CRC and
transport fields represent each view. E creates one one-octet alias of `off_lo`
so the fixed deparser order can place it before the native tail CRC or after the
prepared tail CRC. Source-bound selection reproduces both original49 and
prepared60-byte DNP3 images for all64 transport sequences with three status pairs.

Before T, x marks the compact response using private `tev.t0q=0x4c494e33`. T
retains its compact MAC/body format through response child0x80 and emits tagged
six-byte provenance only when forwarding that response to E. The tag0xf7 is
disjoint from the first byte of a live bounded epoch (whose high bit is clear).
Normal requests, ACKs, READs and native packet-format branches keep their existing
serialization. T's genuine generation/ACK-threshold decisions are unchanged.

The compact E parser deposits separate native/prepared TCP residuals after every
header extraction. Neither subtracts the shared opaque suffix. Minimal selected
checksum updates cover only translated sequence, ACK and window fields; ordinary
payload-checksum branches are explicitly excluded for compact packets.
Each checksum operand is subtracted in the state that extracts it: both use
`compact_tcp` for sequence, ACK and window; that state also subtracts the
prepared TCP checksum. The native checksum is subtracted in `compact_checks`.
Only the deposits occur at the end. This preserves the intended subtraction
sets and the opaque suffix boundary while addressing compact02's diagnostic.

The control selects four single-bit checksum flags. The E deparser uses only
simple checksum predicates, with no compound expression, nested selection or
`else` branch. All sixteen combinations of compact, pad, changed and
continuation-header validity are checked against the original checksum branches.

E, T and x now have unconditional header emission in a fixed order. E hides its
logical aliases and alternate view using final-control header validity. T selects
compact or full provenance using a validity table. x invalidates normal headers
in its existing packing action and computes the prepared checksum from physical
union fields. The source-level checksum operand list reproduces the prepared
timestamps and complete DNP3 wire image. No target checksum behavior or resource
acceptance is implied by these source checks.

x copies the validated original timestamp marker and IPv4 version/IHL/protocol
to32-bit,8-bit and8-bit metadata before invalidating their normal headers. Compact
checksum tuples use these whole fields, avoiding both nonzero deparser literals
and dependence on invalid header contents. This adds six declared metadata
octets with no-overlay annotations; physical PHV allocation remains unmeasured.
Parser residual boundaries are unchanged. Retaining the marker in a specialized
residual is an alternative if this additional metadata prevents resource fit,
but that alternative has not been implemented in this SBO candidate.

For native block0 validation, x now hashes the original sixteen data octets and
their two unchanged CRC octets, requiring residue0x993a. This removes the
byte-swapped PHV comparison between computed `in_cb0` and native `cb0.crc0`.
The result reuses existing `in_rb0`: the SBO `if (hdr.cb0.isValid())` branch and
READ `else if (hdr.c0.isValid())` branch are mutually exclusive. The x-only
`in_cb0` field was removed, reducing declared scratch by two octets relative to
9ef6. Native/prepared output CRC fields are unchanged.

The affected live intervals are distinct: native `cb0.crc0` arrives from the
parser and remains a source through CRC admission and packing; computed CRC
scratch lives from its hash to admission; `u_nbcrc` and `u_pbcrc` are created in
packing and remain live through the private deparser. The previous equality
coupled opposite byte positions of the first two values while the action also
copied/XORed the native value into the two output headers. The residue gate
removes that equality coupling, not the output values. Whether this permits
allocation is a fresh compiler question, not evidence of capacity reduction.

For the fixed timestamps profile, the x-to-T carrier is146 bytes, including its
16-byte private event prefix, compared with131 bytes for the original native
SBO carrier. A held compact response is138 bytes versus123 bytes for the native
held response. These are declared-format byte counts, **not measured traffic or
latency costs**. No traversal was added, but carrying both views changes bytes
on existing retention passes and requires later cost evaluation.

The full-copy diagnostic `p4/response_only_sbo_dual_view.p4` has SHA-256
`129d7158239d2b121d2968f4961d6e232837ffcf603dd9140f46cef25cbe60f9`.
It carries a full native backup privately. Its actual declared extraction path
is231 bytes, with an inferred258-byte total; it is retained as a failed layout
probe. No compile result for that probe is claimed.

## Recorded compiler failure and revised checkpoint

Root compiled focused source SHA-256
`7bc0c0198da8e84bc5ec1cf1c598ccbc907e8083eba3fb98bab3c980f5d8febd`
with SDE9.13.2. Its full prepared E parse failed, exit3:
`Parser r_EgParser: longest path through parser (169B) exceeds maximum parse depth (160B)`.
This is an actual compiler failure reported by root, with no placement/resource
success implied.

The revised source SHA-256
`99bcc59da37a29b141f2115d59eefbef322ec39b7812076e3e0ee2356e01a4b4`
parses a40-byte prepared prefix. The unchanged tail has even20-byte length, so
the incremental checksum list retains even alignment. Target checksum behavior,
resources, and model regression were not proved. Root's actual compile02 failed
with `Ran out of parser match registers` for `egress::ts12 hdr.tso.a bit0..31`.
The same run reported requested-stage warnings: `classify_rev`8 became9 and
`window_t`9 became10. That is a failed gate, not an accepted resource result.

The next prepared-only source SHA-256
`a6394c0f2246696d498d5cf5eec811e32c212faf40cc79ce9900e883a534fe76`
dispatches IP112 before TS parsing rather than retaining the IP-length match
through TS extraction. Root's focused03 compile also failed with the same ts12
parser-match-register overflow and requested-stage9/10 warnings. This causal
attempt did not repair the gate and must not be rerun unchanged. The source
also still fails the non-grant behavior gate.

Root's compact01 compile of SHA-256
`6736efb0eccd46184ea3493ea48c13443ecbba7d4b6dcd8f09d3056d1263755d`
failed exit3 after50.585 seconds, before placement. Diagnostics at the E deparser
predicates named `m.compact`, `m.changed` and `m.native_view` as destinations that
must be intrinsic metadata. There were no explicit metadata assignments there;
the failed conditions combined or nested metadata/header-validity predicates.
The revised8b5d checkpoint computes those decisions in the control and leaves
simple read-only flags in the deparser. No successful placement, parser fit or
model result is implied by this change.

Root's compact02 compile of SHA-256
`8b5dfeb172765870c4282bb27ffe347329325432019eb009d00eca5436d22a94`
failed exit3 after56.241 seconds. The reported error names `hdr.tcp.seq` in
`tcp_old_0` as not extracted in `compact_ts`: checksum field operations must
share their operand's extraction state. The a60d checkpoint moves explicit
subtractions to their TCP/checksum carrier extraction states, retaining both
residual deposits after all extractions. Its actual compiler failure follows.

Root's compact03 compile of SHA-256
`a60d37a87ba99d78572a7112e14b10de3786839f0d7457b7619be4cd100b7108`
failed with21 reported errors and35 warnings. The retained local
`results/builds/lin_sbo_compact_03/compile.log` reports unsupported conditional
`pkt.emit` calls in E at1473–1476. The a176 checkpoint removes conditional packet
emission in E, T and x, selecting header validity in control instead. No parser
fit or placement success is claimed for the failed build or this revised source.

Root's compact04 compile of SHA-256
`a17643badee66ca51cbbd52a4a6b9ed064f20e72a45f6157cffdb4993440a828`
failed on the nonzero32-bit timestamp-marker literal in `tcp_ctl.update` at2509.
The a22d checkpoint replaces it with the explicit original-field copy. It also
replaces the compact IPv4 checksum's nonzero version/IHL/protocol literals with
the corresponding original-field copies, addressing the same source pattern.
No actual IPv4-literal diagnostic, successful fit or model result is claimed.

Root's compact05 compile of SHA-256
`a22ddd9e83943dc9abe58ae0a4b66f3c0074abfff6c55f851c277ddbfa0c7064`
failed exit3 on two unexpected types: metadata slices
`m.ctl_ip_fixed[15:8]` and `m.ctl_ip_fixed[7:0]` in the IPv4 checksum tuple.
Root reported full compile-log SHA-256
`04cb639ce31cebbc0f85698ad38c2bf38b5c46e3207c424db0414e227e146564`.
The00dc checkpoint replaces those slices with named8-bit `ctl_vihl` and
`ctl_protocol` fields sourced from the same validated originals. Declared
metadata remains six octets. Its subsequent allocation failure follows.

Root's compact06 compile of SHA-256
`00dc7efde10e39bb94cc118ebc807dad242311c244ed9e370644d248535ed264`
failed exit3 on PHV action constraints. `ctl_eligible` must pack
`cip.len[15:8]` with `cip.tos`, but the constant length and rotated native-TOS
copy cannot share that container in one action. Root also reported15 unallocated
slices, including native/prepared CRCs, `in_cb0` and version/IHL fields. This does
not establish capacity exhaustion; action-source constraints can prevent packing.
The9ef6 checkpoint moves only the TOS copy into the existing earlier `in_dl`
action, leaving the constant length update at eligibility. It adds no table,
metadata or traversal and keeps the physical private format. Native TOS values
0,1,0x2e and0xff are preserved in the scalar check. No successful allocation,
stage count or model result is claimed; further constraints require the fresh
compiler result rather than speculative annotations.

Root's compact07 compile of SHA-256
`9ef60f262c4d2983958668625766c60f27319f8a5201f1741a07a4f182d2e57b`
failed exit2 on PHV allocation. The earlier TOS/length rotated-copy error was
gone. Eight unallocated slices remained: both byte halves of native `cb0.crc0`,
computed `in_cb0`, `u_nbcrc` and `u_pbcrc`. The6e63 checkpoint uses residue
admission and shared READ scratch as described above. The old and new admission
decisions agree for four native block fixtures and all144 single-bit corruptions
of each block. These scalar checks do not establish target allocation or model
behavior; the revised compiler/model gates remain pending.

Root's compact08 compile of SHA-256
`6e63fb31d50b6928656def39d445beaa16cf0bb8514c3e3a5f57aa72a2b80df6`
failed exit3 on parser match-register allocation for the full32-bit timestamp
selector in `egress::ts12`. The diagnostic reported one16-bit and two8-bit
registers available. This is a distinct failure from compact07's PHV failure;
it is not a successful overall PHV, parser or stage qualification.

Before changing P4, the new targeted timestamp-selector regression failed on
the existing full32-bit match. The0b4f checkpoint splits the exact0x0101080a
selector into serial16-bit high/low checks on all five such paths: E's `ts12`,
`ts12_mid`, `ts12_short`, `ts12_prepared`, and x's `ts12`. The complete timestamp
header is still extracted once and checksum copies remain unchanged. Each added
tail state extracts no bytes. Successful/default destinations are unchanged.
The targeted check covers the valid marker and every single-bit marker mutation
on each path. Declared extraction depth is unchanged; actual parser, PHV, stage
and model acceptance remain pending.

Root's compact09 compile of SHA-256
`0b4f45b5f28e85bc4027c5a9bb33e06303ec83bddefdc692f223a1af54162213`
completed with exit0. Its reported stage counts were p0 ingress/egress10/12
and p1 ingress/egress9/9, exceeding the10/10 and8/4 ceilings. This is a failed
resource gate, not an accepted candidate. No target-model result follows from
compilation. Root is retrieving the final contexts and dependency reports.

The87f4 checkpoint removes logical SBO reconstruction that became obsolete
when the complete physical native/prepared union was added. It no longer
rewrites logical link lengths, CRCs, transport flags, continuation fields or
IPv4 length immediately before invalidating those aliases. The physical union,
checksum operands, native fallback, final E state decisions and traversal count
are unchanged. Both native continuation aliases are still explicitly invalidated.
The new source contract failed before this deletion; the complete source suite
then passed twenty-one checks, with the same two explicitly expected diagnostic
failures. This proves the checked packet images and source contracts only;
stage improvement and compiler/model acceptance remain pending.

The next checkpoint addresses two dependency edges visible in compact09's actual
context and dependency reports. `leff_t` ran at stage1, then the separate prepared
length overwrite at2 forced `front_t` to3. An added first row in the existing
`leff_t` now derives native49 from the parser-validated IP112 prepared profile;
the eight original rows are preserved with a false prepared-header key. No E
register or commitment table changes. Separately, `deparser_flags_t` now precedes
view selection: its compact rows do not depend on the `cd2` validity that the
selector clears, while ordinary packets do not execute either selector. Both
targeted source contracts failed before editing. Twenty-three source checks now
succeed with the same two diagnostic expected failures. Stage counts remain a
pending compiler result; the actual compact09 failed counts are not replaced by
an inferred improvement.

The6584 checkpoint separates x's four native CRC mismatch verdicts into
`ctl_badh`, `ctl_bad0`, `ctl_badt` and `ctl_bads`. The original comparisons are
unchanged; packing still requires the same profile and all four verdicts clear.
Each flag is initialized clear and kept solitary for independent writes. This
removes the source-level shared-output dependency that compact09 placed across
stages1,2,3 and4. It adds three declared flag bits; allocated PHV cost and stage
placement require a fresh compiler result. The new source-bound CRC gate test
failed on the original shared destination, then accepted the native49 image and
rejected every one of392 single-bit corruptions across all49 bytes. Twenty-four
checks now succeed, with the same two diagnostic expected failures. No malformed
packet or resource/model acceptance claim is inferred from these scalar checks.

Root's compact11 compile of SHA-256
`fa615d8d288a692888d943ce8cd0ff169edb5a01a89e7825e7e904c71e3b425a`
failed exit3: the first new `leff_t` row used `_` for the exact TCP-offset key.
This is a compiler failure, with no fresh placement result. The6584 parallel-CRC
checkpoint inherited it and was not compiled. The8646 repair binds that exact
key to offset8, already enforced by compact TCP parsing. First-row priority and
native49 accounting are retained; the original eight rows remain unchanged
apart from their added false prepared-header key. A regression rejects wildcards
in every exact `leff_t` key and failed before the repair.

The8646 checkpoint also makes a separate admission-guard correction. It deletes
the abandoned ordinary-IP112/LEN21 prepared-only parser path and its four states.
An untagged60-byte DNP3 response must keep the canonical60-byte native interval;
only the compact pre-T contract supplies the prepared native49 alias. A bounded
source parser walk driven by an independently encoded60-byte fixture failed
before editing: the abandoned path extracted `cb0`, `cd2` and `ctfirst`.
It now reaches canonical acceptance with only `tso` and `dl` parsed. Compact
`ctfirst` alias creation remains intact. This source/fixture check does not
replace a target-model malformed-input gate. Twenty-six checks succeed, with
the same two diagnostic expected failures; fresh compilation/model work is
pending. Four remaining timestamp paths use the serial16-bit checks.

Root's compact12 compile of8646 failed exit2 on PHV allocation, before an
accepted placement result. The actual unallocated list contains both octets of
six16-bit fields: `u_nhcrc.v`, `in_dl`, `dl.crc`, `u_phcrc.v`, `u_pdl2.crc` and
`pll.crc`. The actual p1 PHV allocation history at5774–5805 puts these into two
byte-alignment clusters, coupling byte-swapped `in_dl` with the other CRC fields.
No stage improvement is claimed from this failed allocation.

The1fdf checkpoint applies the smallest repair: validate the complete10-byte native
link-header CRC by fixed residue0x993a, rather than comparing its CRC to a
byte-swapped expected value. It reuses existing READ-only `co_c0` scratch in the
mutually exclusive SBO branch, removing x's separate16-bit `in_dl`. This leaves
carried native/prepared CRCs, all wire bytes and framing unchanged while
removing the swapped comparison that links the failed allocation cluster.
The targeted source contract failed before editing. The old expected-CRC rule
and the new source-bound hash/residue rule agree for four valid headers varying
control/address bytes and all80 single-bit corruptions of each header. The full
49-byte corruption gate and byte-exact native/prepared images also pass. Fresh
target allocation and stage checks remain pending; no layout or T folding is
included in this checkpoint.

The dual-view depth problem is stronger than PHV growth alone. A literal
deduplicated68-byte DNP3 union has only a three-byte identical suffix, so E would
need to reach at least65 payload octets to select either image. c72's49-byte
native parse already consumes158 of160 allowed octets. Keeping all existing
provenance and network headers leaves insufficient depth, even before alternative
network-checksum words. A private representation or parser-path change is needed;
full side-by-side images are not a bounded fix. This is a layout calculation,
not a claimed compiler run of a dual-view implementation.

## Fresh verification in this lane

### Proposed T serialization reduction (not applied)

Compact09 placed `provenance_format_t` at ingress stage8 after the final verdict
tables at7. A bounded proposed repair is to choose the output format in those
same verdict actions, using the existing parser-derived `ceth` validity:

- Keep ordinary `passthrough_tev_forward` and `export_held` on full16-byte TEV;
  remove their creation of the6-byte compact alternative.
- Add one compact forward action: build `cprov` from the fresh TEV epoch/kind,
  invalidate TEV and use the same forward port. Two `tin_verdict` rows select it:
  disabled timing, and the already-completed response generation.
- Add one compact held-release action: build `cprov` from ladder epoch with the
  existing released kind0xe3, invalidate the ladder and use the same forward port.
  Only the existing successful response-release row selects it.
- Add `ceth.isValid()` as a ternary key in those two verdict tables. Insert each
  compact-specific row immediately before its original; retain original order
  and wildcard the extra key on all original rows. Remove the trailing format
  table and its call. Drops, retention, ACK export and all registers stay exact.

Before applying, lock actual verdict/action output bytes for fresh native and
compact responses with timing disabled, already-completed responses, held release,
retention, duplicate and stale drops, and native ACK release. Compare full TEV
and compact provenance at epoch boundaries, including the bounded maximum. Also
restore each extended table by removing only the new key/rows/actions and compare
it exactly with the current table. Root requires the8646 compiler result before
this proposal is applied. It has no fresh compiler/model or stage-saving evidence.

Command: `python -m unittest lin.test_sbo_pre_t -v`.

- Thirty checks: twenty-eight successful, **two expected failures** (prepared-only
  non-grant equivalence; full-copy dual-view parser depth). These are source-level
  counterexamples, not a
  measured model run. A separate successful check executes the actual busy
  `acct_try` branch, first matching `classify_fwd` row, translation action, and
  prepared-image default drop action. The failure compares their resulting
  disposition with c72 native forwarding.
- The scalar interpreter executes the actual moved action and CRC table rows.
  Its outputs match the retained `relay_sbo_templates.json` native/image pairs.
- All64 transport sequences with five pairs of success/failure statuses match
  the existing independent encoder. The complete application octets, transport
  sequence advancement,28/32 frame boundaries, and CRC residues are checked.
- All256 native status/tail CRC rows are independently checked.
- Native block0 CRC-residue admission agrees with the original expected-CRC
  gate for four fixtures and all single-bit corruptions of their18-byte blocks.
- Compact E/T/x output headers each appear once, outside conditional blocks.
  Physical checksum operands reproduce the prepared timestamps and complete
  DNP3 image for four selected transport sequences and mixed status values.
- Four timestamp-marker parser paths retain exact admission/rejection behavior
  while using serial16-bit selectors with one original header extraction.
- Current T verdict rows/actions preserve source-executed16-byte native and
  6-byte compact provenance for timing-off and completed fresh responses, held
  releases, retention, duplicate/stale drops, and native ACK release. Encoding
  fixtures include epochs0,1 and0x7fffffff. These start at the verdict inputs;
  they do not execute register/lifetime/timing decisions or prove epoch admission.
- For the prepared-only candidate, N/T source regions and READ actions/profiles
  are checked against the unmodified local canonical source. E state-decision
  tables also remain unchanged in the compact candidate. Compact T serialization
  is a new path and needs model regression; no T equivalence claim is made.
- `python -m py_compile lin/test_sbo_pre_t.py` succeeds.

Compiler9.13.2, resource comparisons, full17-driver gate, initialization dry run,
live software receiver, retransmission/window progress, and hardware validation
are **not evidenced by this lane's checks**. Root owns compilation/model execution
and must record their actual outcomes separately. Hardware is out of scope.

Stage ceilings remain p0 ingress/egress10/10 and p1 ingress/egress8/4. Moving CRC
lookups/hashes into x risks its four-stage budget and PHV allocation. Do not
increase limits or omit the non-grant case to obtain a passing summary.

### Compact13 actual placement and read-only assessment

Root's fresh SDE9.13.2 build of
`1fdf69d7bb6d574f8758e0e622ab9da1d35ba7550b866d8cb9cb0e0f59fd3a5b`
exits0, with0 errors and100 warnings. The actual artifacts are retained in
`results/builds/lin_sbo_compact_13/`. This resolves the compact12 PHV failure;
it does not pass the resource gate. Final stage counts are p0 ingress/egress
10/11 and p1 ingress/egress9/6, against unchanged ceilings10/10 and8/4.
No candidate model, receiver or hardware acceptance is claimed.

The two proposed reductions below were assessed without editing P4 or tests.
They do not resolve x's remaining six-versus-four-stage failure.

**T serialization.** Actual `out/p1/context.json` places `tin_verdict` and
`held_verdict` at stage7 and `provenance_format_t` at8. The dependency log records
verdict-to-format IXBAR_READ/OUTPUT edges (first occurrences343-347), not an
additional timing/register calculation. The proposed verdict-action folding
above therefore targets a real final dependency. `ceth` validity comes from the
compact response parser or held response child128; fresh compact admission is
restricted to response kind11, stage0 and the LIN3 discriminator
(`response_only_sbo_compact_view.p4:1616-1634`). Thus the two fresh compact
forward rows and the single held compact response-release row cover the valid
compact export paths. Native reset/ACK exports keep full TEV. Retention and
drop paths do not need a newly valid provenance header.

This is a source/placement argument for a bounded next change, not a promise
that an enlarged verdict key/action set fits stage7. Before applying it,
retain the existing verdict-output byte tests and add a table-restoration check
for original row order/priority. Fresh compilation and model tests are required.

**E cannot select the physical view immediately after `acct`.** `m.pad` is set
by `classify_fwd`, not by the accounting grant alone. The actual classifier
(`:1234-1242`) reads image positions produced by `img_end_t`, `img_start_t`
and `fwd_prep_t` after accounting (`:1392-1404`). Executing its first matching
source rows gives this counterexample, with unsigned32-bit arithmetic:

| Input at final classifier | Committed-image replay | Native retransmission |
|---|---:|---:|
| `front_ret` | -49 | -49 |
| `grant`, `leff`, `ctl_shape`, TCP flags | 0,49,1,0x18 | 0,49,1,0x18 |
| `q`, `p`, `y`, `z` | -49,0,0,49 | 0,49,49,98 |
| First matching source row | 15: `out_replay` | 7: `out_translate` |
| Required physical view | prepared60 (`pad=1`) | native49 (`pad=0`) |

All CRC verdicts are zero and `read_shape=0` in both fixtures. The replay uses
an image starting at the current sequence and ending49 native octets later.
The native case uses a previous image ending at the current sequence, followed
by a busy frontier segment that advanced `front` by49 without committing a new
image; retransmitting that segment produces the second row. These are
source-derived state/row executions, not target-model observations. Choosing
the view from the identical after-account frontier/grant/length fields would
mis-handle one of them. Moving existing image reads earlier to recover the
missing information would be a different state-order change.

**Narrower E prospect.** Actual `out/p0/context.json` places accounting at3,
image start/end at4, forward preparation at5, classifier at7, final forward
sequence at8, and both compact view selectors plus deparser flags at9. At10,
four compiler-added invalidated-checksum reset tables zero the logical
`dl`, `cb0`, `cd2` and `ctfirst` aliases; the checksum-update condition tables
are also at10. The late selector invalidates these aliases even though compact
checksums use the precomputed native/prepared residuals. The aliases are
distinct from the prebuilt physical `u_*` views.

A bounded alternative is to separate retirement of compact logical aliases
from the later physical-view choice. Retire aliases only after their actual
consumers, including `envelope_result`, header CRC/profile checks and forward
preparation; keep the physical choice after the unchanged classifier. Compact
deparser-flag rows ignore `cd2` validity and `changed`, whereas ordinary rows
must keep their current behavior. Successful, unknown-connection, bad-lifetime
and non-mapping paths all still need one retirement and the correct fallback.
This could move the alias-reset dependency earlier without guessing replay,
but the current source does not implement it. A simple post-classifier move
also remains coupled to the global deparser-flags table and its reverse/window
dependencies. Neither move alone establishes an E stage saving. Do not change
register commitment, reset behavior, CRC validation or native49 accounting to
force placement.

An additional future E option, requested for documentation only, is folding
physical-view selection into compact-specific classifier actions once `q/p/y`
are known. Such wrappers could share the existing verdict stage, with an extra
compact discriminator and preserved original row priority. This is **not** the
unsafe after-account decision. It would still need native fallback outside the
classifier, alias/checksum dependency review, targeted regression and a fresh
compile. No E or x change is included below.

### T-only format folding checkpoint for compact14

Frozen source SHA-256:
`acb7a821691fbcb53bad2845d8b375e91f0f0708cdb40aa450ef082b261a191f`.

The new structural regression failed before editing because the trailing
`provenance_format_t` was still present. The expanded source-execution tests
passed on the old source, locking all distinct original terminal actions,
including both blocker queues, native reset exports, request clones, ACK holds,
response holds/releases, duplicate/stale drops and exhausted generations.

The P4 change implements only the T proposal above: two fresh compact forward
rows and one held compact release row select two compact-only output actions.
Original rows receive a wildcard compact key and retain their exact order.
Ordinary forward/export actions keep full TEV and no longer construct a compact
alternative. The compact actions construct only their6-byte provenance and
invalidate full TEV. The late format table, its two actions and its final call
are deleted. Drops transmit no output; held returns retain the ladder without
either provenance header. Fresh compact parsing still limits admission to
response kind11/stage0/LIN3, and held compact parsing to role15/child128.

Fresh command `python -m unittest lin.test_sbo_pre_t -q` runs31 tests:
29 succeed and the same two historical diagnostic expected failures remain.
`python -m py_compile lin/test_sbo_pre_t.py` also succeeds. Added checks restore
the extended verdict keys, rows, actions and defaults to the original tables,
and verify each compact row immediately precedes its original wildcard row.
All other T tables and the complete register/timing declaration prefix remain
identical to canonical source. Actual terminal actions execute against native
reference fixtures; compact fresh and held grids exercise timing enablement,
completed generations, duplicate/stale/old-epoch drops, holds, forward ports and
single-format outputs. These checks start at verdict inputs and do not execute
the preceding registers or certify target behavior.

A separate comparison with compact13's frozen source verifies that every byte
outside `t_Ingress` is unchanged. T's apply sequence is exact after removing only
the final format call. E, x, register access order, timing thresholds, CRCs and
the physical carrier layout are unchanged in this checkpoint.

At freeze, compact14 compiler, stage and model results were pending. Removing
the final T dependency alone was not evidence that its replacement verdict
layout fit. The subsequent actual compiler result is recorded below. No further
E/x implementation is authorized in this checkpoint.

### Final compact14 compiler result

The retained manifest records p4c9.13.2 (SHA1baf055), exit0 in109.841 seconds.
The actual log ends with0 errors and100 warnings. Verified local artifacts:

| Artifact under `results/builds/lin_sbo_compact_14/` | SHA-256 |
|---|---|
| `manifest.json` | `b0f198e4ce9d323c497539a5f8bf686f64852727c60235fdec4b93aa94e99fa3` |
| `source/response_only_sbo_compact_view.p4` | `acb7a821691fbcb53bad2845d8b375e91f0f0708cdb40aa450ef082b261a191f` |
| `compile.log` | `f8f1de466d043023f90d19cdbeb43b32d8f861bc17e0c729ac1ed5e4b3dc97d0` |

The manifest and final `out/p0/context.json`/`out/p1/context.json` agree:

| Stage count | Actual | Ceiling | Gate |
|---|---:|---:|---|
| p0 ingress (N) | 10 | 10 | pass |
| p0 egress (E) | 11 | 10 | **fail** |
| p1 ingress (T) | 8 | 8 | pass |
| p1 egress (x) | 6 | 4 | **fail** |

Both T verdicts remain at stage7 and no `provenance_format` table remains in
the final contexts. Thus this fresh build confirms removal of the exploratory
ninth T stage. E/x counts are unchanged from compact13, so the complete SBO
candidate still **fails the resource gate**. The manifest correctly labels
this `primitive_compiled`, with `full_target=false`.

Independent bounded source review in `lin/sbo_format_review.md` found no
source-level blocker in the T-only delta. It also records the internal
difference on fresh compact drops: TEV may remain valid where the former late
formatter invalidated it; unchanged drop control suppresses the packet and no
new clone is introduced. The source-level verdict fixtures and review do not
constitute a full candidate model or receiver gate. Those remain unevidenced
for this frozen candidate. Lin-plan acceptance is incomplete, no fresh hardware
qualification is claimed, and no further code or tests were changed after
this compiler result.
