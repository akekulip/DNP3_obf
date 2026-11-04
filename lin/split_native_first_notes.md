# Native-first / compact-tail functional checkpoint

## Change and success criteria

Create a separate paired N/x candidate. Preserve the reference N `a8f55f…`,
reference x `234ad7…`, their probes and the existing model driver.

1. Record failing source regressions against untouched copies.
2. Emit native first-piece headers/data after the existing four validated N
   visits; remove the first-only compact network aliases/copies.
3. Accept that versioned format in a disjoint x parser path. Preserve sizing,
   first native residual/checksum arithmetic and the opaque 264-byte suffix.
4. Preserve compact tail35 exactly, including virtual IP116/TCP checksum.
5. Run source/byte checks and offline CLI preflight; freeze exact hashes for
   root-owned fresh SDE/model gates. No compilation or model result is implied
   by those local checks.

Raw first phase 11/stage 48 (`0x30`) is reserved by this candidate. A read-only
inventory of existing `p4/**/*.p4` raw constants found 34/35; no existing
`hdr.tev.stage` or `hdr.event.code` assignment used 48. The separate source-10
proposal uses 36/37, so those IDs are avoided. Prepared 128/129, magic 0x4c53,
full N tag, epochs and all T/E contracts remain unchanged.

## Byte contract

| Child | N output to x | Physical size | x parser extent, including 27 B intrinsic |
|---|---|---:|---:|
| First 48 | TEV 16 + native Ethernet 14/IP 20/TCP 20/TS 12 + native 292 | 374 B | 137 B; 264 B opaque |
| Tail 35 | TEV 16 + compact network 51 + compact 64 | 131 B | 158 B |

First IPv4 length 344 and native TCP checksum are preserved by N. x changes
these only when sizing is enabled; its native-first checksum tuple includes
the original timestamp marker. Tail virtual IP 116 and its virtual TCP
checksum keep the qualified compact format. Wire payloads remain 292/85 with
sizing disabled and 316/93 with sizing enabled.

The first child uses its actual native headers. It cannot read the invalid
compact timestamp fields, and its checksum update includes the timestamp
marker that was omitted from the compact checksum residual. The compact
tail parser, serialization and checksum tuples are unchanged. Generated
headers are emitted only after the existing qualified final N visit.

The complete standalone N and x programs are module checkpoints. Their other
pipeline blocks retain the copied references; these files are not a joined
N/x/T/E candidate. Root-owned integration must select the matching blocks.

## Local regression evidence

The initial behavior regression against an untouched reference copy failed:
`test_n_has_no_first_compact_aliases_or_early_copy` reported that first-only
aliases must be removed. The first hybrid checkpoint passed all 11 local
tests in 11.765 s on 3 November 2026. Root preserved that checkpoint in
checkpoint 86 before the parser repair below.

The tests establish:

- Pinned reference files remain unchanged; N parser, ownership/register
  actions, control order, E8 handling and four-visit structure are preserved.
- First-only compact aliases/copy actions are removed, while tail preparation
  and checksum serialization match the reference.
- The actual native-first x parser guards and timestamp checksum tuple match
  the new carrier. Other control tables/actions remain unchanged.
- 2,048 independent checksum/byte comparisons cover two point policies,
  16 archived application-sequence samples and all 64 transport starts.
  They preserve the opaque 264-byte suffix.
- Fixture serialization matches the actual N source fields. Native-header
  variations retain valid IP/TCP checksums and expected output bytes.
- Source-guard interpretation rejects malformed native-first fixtures. This
  is a source test, not an execution of the P4 parser on the SDK model.

Both adapter preflights passed with 394 cases per point policy. The adapter
retains the existing 108-case matrix, adds 244 transport-start cases, eight
native-header variations and 34 malformed native-first cases. Every
original tail case remains unchanged. The report explicitly states
`offline-preflight-only`, `model_execution: false` and `hardware: false`.

The adapter imports a private instance of the pinned existing runner. It
reuses artifact/configuration binding, private-namespace checks, raw capture
retention and assertions instead of copying or weakening the SDK runner.

## Actual first hybrid compiler failure and focused repair

The actual SDE 9.13.2 builds failed with exit 3:

| Build | Elapsed | Source SHA-256 | Compile log SHA-256 |
|---|---:|---|---|
| `lin_x_functional_09` | 113.86 s | `cd076b9a3ae48d8891b6b4ddb073fbc8f6de7f0a8bd0d01667753bf4f64c5022` | `ad56f78328926fa5261cdbc4ef5cebf67e718bd661f944120248653da6cebb0b` |
| `lin_read_padding_functional_17` | 13.12 s | `a21b48dab7292bb7030cb437ce592a36006b9c0618a4d75b0dd00f34f0992970` | `8ca7077b16637b481dd8677476859498221af2cef87ad7cd1c0ce612d115dd35` |
| `lin_read_padding_functional_18` | 12.973 s | `a21b48dab7292bb7030cb437ce592a36006b9c0618a4d75b0dd00f34f0992970` | `995567760bd7d4b33f8e4edcd0a9422949b2e32eb0600ebfb482f86bf0f0db8b` |

The retained local logs match their manifest hashes. All three report that
`native_first_tcp` exhausted parser match registers for TCP offset/reserved.
The compiler states that the device has one 16-bit and two 8-bit match
registers. The single select used 56 bits: two 16-bit ports, two 4-bit shape
fields and a 16-bit urgent pointer.

A source regression was added before editing and failed with `56 not less
than or equal to 32`. The repair keeps the TCP extract and checksum calls in
their original order, checks the 32-bit port pair, then checks the 24-bit
offset/reserved/urgent tuple in a separate state. Every accepted value and
default rejection is retained. SDK help in
`evidence/compiler_pragmas_01.txt:203-215` documents the applied
`@dontmerge("egress")` annotation, which prevents the shape state being
merged back into its predecessor.

The source-guard interpreter now follows actual parser-state transitions,
so it evaluates the additional shape state for every malformed fixture.
Fresh verification passed all 12 local tests in 13.338 s, Python compilation,
and both 394-case preflights. This checks predicate preservation and source
selector widths; it does not prove target register live ranges. A new actual
compiler gate remains required. N and the tail path were not edited by this
repair.

## N14 timeout and data-only allocation experiment

Actual N14 used source
`a5529bce855fa23f3debf6283c97c24249504c9c953c6bfe8153b95e1f968ad7`
and timed out with exit 124 after 600.036 s. Its retained compile-log SHA-256
is `2f9c4a557439ee516e7d16a3da3f449481c5d11b9d436194c686815157da5229`.
The manifest/log hashes were checked locally. The event log stops at the
first PHV allocation attempt, after clustering at t = 87 s. No final PHV,
resource or overflow result exists. Its preliminary dependency frontier and
N13's both end at stage 11; this is not a completed placement result.

The next reversible experiment adds only three SDK-documented
`pa_mutually_exclusive` facts:

| First-piece storage | Tail-only DATA view | Bytes in tail view |
|---|---|---:|
| `hdr.split_first_blocks[11]` | `hdr.split_u0` | 16 |
| `hdr.split_first_blocks[12]` | `hdr.split_u1` | 16 |
| `hdr.split_first_blocks[13]` | `hdr.split_b2_compact` | 11 |

SDK help `evidence/compiler_pragmas_01.txt:800-814`, SHA-256
`4ce425ff1b1e593429c6fff66cb46c7535dfce3027c588a944860904a40b9fd0`,
states that field/header exclusivity gives the allocator an overlay option;
it does not guarantee an overlay. Recognition of the header-stack instance
names remains an actual compiler gate. Ignored or unrecognized hints do not
establish a successful experiment.

The source path proof checks that the complete first stack is extracted only
on shape 1, tail DATA is written only by shape-2 preparation, and shape is
not reassigned by MAU control. The deparser reads these tail DATA fields
unconditionally, but writes only the separate tail IP/TCP checksum fields.
Those destinations and every metadata/state field are excluded from the
new facts. Reads of invalid tail DATA can therefore affect only an invalid,
non-emitted checksum; the experiment does not assume that such reads vanish.

Tests first failed because the facts were absent. Four focused checks then
passed in 15.067 s, and the complete 16-test suite passed in 30.631 s.
Python compilation passed. The new byte oracle checks 768 paths across all
32 archived fixture pairs: first/tail, two initial storage fills, and six
public/private/final/failure serialization states. It models DATA sharing
and deliberately executes both unconditional checksum assignments, even
when their headers are invalid. All emitted native/compact bytes match the
existing independent oracle; all first-piece stack bytes remain unchanged.
This is an independent source/byte check, not SDK execution.

Removing the three annotation lines reproduces immutable N14 exactly. No
parser, checksum, CRC, visit, state/ownership, E8 or packet-format behavior
was changed. The source offers up to 43 B of DATA overlay opportunity, with
no measured PHV saving or causal claim about the timeout.

## Current frozen files

| File | SHA-256 |
|---|---|
| `p4/response_only_split_n_native_first.p4` | `286613c8046506e0caaa903e038324a781748d272e03146e0033edac70fce0d7` |
| `p4/response_only_split_x_native_first.p4` | `3ee226fb469b915203c7c8b1c70245b9acb12c98ca26a76331ea042769766bd2` |
| `p4/probes/read_padding_native_first.p4` | `17d429b3ddd9511c585c814585ad0d09b8ce516bedb886cc2d5f7787b8071fb2` |
| `lin/model_read_padding_native_first.py` | `720ac490049542333cabd2953c6135e0c45ac706386d5341a58fbf2594fe4b41` |
| `lin/test_split_native_first.py` | `35b051956b396681c1964ad2bbc105761d51c30bee88c983db76264d4f2b8141` |
| `lin/test_split_n_retained_mode.py` | `c4a5de6bde298b5fa0369ef8b771515028223a80837f25f5eff28e1c0e2e1e29` |

Reference pins checked by the tests:

| File | SHA-256 |
|---|---|
| `p4/response_only_split_n_functional.p4` | `a8f55f21422b27dbdabf6aeb7c58a296bd7578309cab40c11112e88502d1e00e` |
| `p4/response_only_split_x_functional.p4` | `234ad71599ebe44e428c960ce68986c832a0d544e8e76ab7ef207cd16dc7ceb7` |
| `p4/probes/read_padding_functional.p4` | `dbf461c7bad5d03c509deecf378334b51cae12e978bce2c6017ed7ff84f074cb` |
| `lin/model_read_padding.py` | `73868cec8c582f50a23336a0d15f5cf2d39f159551fe338e9f1c47d804e1086f` |

## Reproduction commands

Run the local checks from the candidate source root with the existing Python
runtime. The commands below use `python3` for the Gambit environment:

```sh
python3 -m unittest discover -s lin -p test_split_native_first.py -q
python3 -m unittest discover -s lin -p test_split_n_retained_mode.py -q
python3 -m py_compile lin/test_split_native_first.py lin/test_split_n_retained_mode.py lin/model_read_padding_native_first.py
python3 lin/model_read_padding_native_first.py --point-octet 0 --preflight
python3 lin/model_read_padding_native_first.py --point-octet 1 --preflight
```

Root captured the initial P4 trio in checkpoint 85 and the complete source,
adapter, test and note bundle in checkpoint 86
(`1ea74ca536ef07509250281b9055cc0b6af900a5d68264abb2a3b00d5c45a367`).
The X09/probe17/18 failures and N14 timeout are recorded above. No successful
allocation or model result is claimed for this hybrid candidate.
For a fresh reproduction, use new output directories; the following commands
are build recipes, not completed evidence:

```sh
python3 scripts/build.py p4/response_only_split_n_native_first.p4 results/builds/lin_native_first_n_repro_01 --timeout 600 --event-logger --parser-debug
python3 scripts/build.py p4/response_only_split_x_native_first.p4 results/builds/lin_native_first_x_repro_01 --timeout 600 --event-logger --parser-debug
python3 scripts/build.py p4/probes/read_padding_native_first.p4 results/builds/lin_native_first_probe0_repro_01 --timeout 600 --event-logger --parser-debug
python3 scripts/build.py p4/probes/read_padding_native_first.p4 results/builds/lin_native_first_probe1_repro_01 --timeout 600 --event-logger --parser-debug -D LIN_SPLIT_PADDING_ONLINE=1
```

Only after the matching probe has a successful verified build, root can run
the corresponding private model gate. Each output directory must be new:

```sh
env -u PORT_MAP -u MODEL_NO_PORTMAP -u MODEL_INT_PORT_LOOP -u MODEL_EXTRA MODEL_SDE=/home/philip/bf-sde-9.13.2 bash scripts/model/launch_model.sh -p results/builds/lin_native_first_probe0_repro_01/out -o results/models/lin_native_first_probe0_repro_01 -P "9 180" -d lin/model_read_padding_native_first.py -- --sdk-run --point-octet 0
env -u PORT_MAP -u MODEL_NO_PORTMAP -u MODEL_INT_PORT_LOOP -u MODEL_EXTRA MODEL_SDE=/home/philip/bf-sde-9.13.2 bash scripts/model/launch_model.sh -p results/builds/lin_native_first_probe1_repro_01/out -o results/models/lin_native_first_probe1_repro_01 -P "9 180" -d lin/model_read_padding_native_first.py -- --sdk-run --point-octet 1
```

These gates exercise x construction only. An x probe pass does not prove N
producer admission, complete native CRC/TCP validation, genuine stream
progress, timing, E retirement or preservation of all legacy paths.

## Open gates

The N13 reference timed out at 600.035 s; its quick allocator diagnostic timed
out at 180.002 s. No overflow or successful allocation was proved. The hybrid
change removes 43 B of first-path duplicate copy lifetime; 31 B of first-only
header declarations disappear and the shared 12 B MAC alias remains tail-only.
This is source accounting, not a measured physical PHV saving.

Fresh compiler, model, integrated N→x→T→E, receiver/TCP progress and legacy
gates remain required. No physical testbed traffic is authorized or issued.

## Retained-mode completion ABI repair

The preceding N15 allocation experiment remains pinned to source
`e0be1e9c1abfa7452e59e5ec86a56890e950d3181eae439c4c6ee38b215b280a`.
This section describes the subsequent source repair; it does not change
that attempt. N15's actual outcome is recorded below.

E's complete normalization proof now distinguishes the mode retained when
the response was committed: proof131 means native, and proof135 means
padded. Partial proof130 is unchanged. N validates either complete proof
against the same current descriptor, nonzero full request tag, epoch,
protocol context, owner19 and normalized native ACK span377. Only then
does it create work code37 for native or41 for padded. Current padding
configuration is not a mode selector.

Both codes follow the existing phase1/phase2 work path. The existing E8
action changes phase and reserved marker without overwriting the work
code. Its envelope remains28B: epoch, full work generation, expected owner,
event, full request tag, genuine original wire ACK and normalized epoch.
E returns phase3/code37/reserved0 for either mode. N's return parser,
expected-work checks, full-word retirement CAS and generation preservation
are unchanged. No register, field, traversal or stream-commit step is added.
Unrelated CRC/CROB constants37 and131 are unchanged.

A wrong-mode E8 can mutate E identity/account state before E's late mode
guard rejects it. This repair makes no zero-mutation claim. Without E's
qualified success return, N cannot publish owner5: owner19 continues to
block another application exchange and unsafe native bypass until genuine
reconnect. Integrated model and real software-endpoint progress gates
remain required.

The new source-table regression first failed because proof135 selected
`NoAction` instead of padded completion41. After the repair, seven ABI
checks passed in1.126s, including27 unchanged functional methods executed
against the current N source. They cover both directions of configuration
flip, current tag/epoch/protocol guards, incomplete and quarantined owners,
exact native completion span including wrap arithmetic, preserved28B
envelopes, return code37 and rejection of retirement without a success
return. An exact source transformation check permits only the listed
parser/table additions and removal of the forced code37 assignment; it
also checks table capacities.

All16 hybrid allocation/byte checks passed in27.512s. Their two historical
isolation comparisons project only the separately exact-tested ABI delta;
their parser byte, checksum, DATA overlay and fixture checks still read the
current source. Python compilation passed. The unchanged33-test functional
reference suite also passed in0.745s on its pinned reference source.

The literal33-test reference suite contains six assertions tied to an older
ABI or compact-first format. They are not silently reported as33 passes on
the hybrid. The remaining27 methods run against the current source in the
ABI suite; the following six have explicit current replacements:

| Older assertion | Current check |
|---|---|
| First compact34 carrier | Native-first48 source serialization and byte fixtures |
| Early compact-first copies | No first aliases/copy plus unchanged tail preparation |
| Tail alias check requiring deleted first action | Tail preparation/checksum tuple equality and DATA path oracle |
| Generated first checksum aliases | No first aliases; unchanged native-first checksum responsibilities |
| Compact-first validity serialization | All first/tail fixture serialization and768 DATA-sharing paths |
| E8 always assigns code37 | Actual-source37/41 propagation, unchanged success-return/CAS and no-return rejection |

These are source and independent byte-oracle results. The repaired N source
has no completed fresh compiler, integrated model or receiver qualification
at this freeze.

## Actual N15 outcome

`results/builds/lin_n_functional_15/manifest.json` records compiler 9.13.2,
source `e0be1e9c1abfa7452e59e5ec86a56890e950d3181eae439c4c6ee38b215b280a`,
exit 124, `timed_out:true` and 600.039 s elapsed. Its SHA-256 is
`77e55a5a86264dca84250c31ee0fe79a41400dc48433726daaed54737816ec0d`.
The retained compile log matches its manifest hash:
`45e0d7455b2134fc4826d6c1be1ae55d102b9ff05d8c4af40a3aeaadc68d5f5b`.
No final PHV allocation, resource fit or overflow was proved. The three DATA
hint names are not listed as ignored; only pre-existing `md.clone_ses`
warnings report ignored fields. This does not establish applied overlays
or measured savings.

## Separate shared-CRC legality probe

The production N source remains frozen at 286613c8. A separate probe is
`p4/probes/split_crc_shared_lookahead.p4`, source SHA-256
`f363cbc6673181d7e1effd91eacbe60667d1e2ea0345c48fe03250d5e8234eb3`.
It tests a possible functional allocation repair before changing full N.
The subsequent diagnostic-only hash-table repair is frozen at
`c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043`;
the initial f363cbc6 attempt remains a separate failed compiler gate below.

The original proposal selected merged `m.stage` in the parser. Retained
tail02/tail03 failures already show constant public-path selector problems,
so the new probe does not rely on that route. Its public path directly
enters phase 0. Its private path extracts a phase byte and dispatches 0–3
before four static parser chains merge. Each chain retains the same native
10 B link header, 18 B first block, fourteen 18 B raw blocks and 12 B tail,
including every original checksum subtraction. Only the active four raw
blocks, or the final two in phase 3, are also read by fixed 18 B non-consuming
lookahead into four non-emitted views. Phase 3 retains the original raw tail
CRC and fourth-column residue sentinel. Raw block 0's 40-bit guard and the
tail's 40-bit guard stay in the MAU.

[P4_16 v1.2.5 §13.8.3](https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html)
defines fixed-width lookahead as non-consuming, rejecting short input and
returning valid headers. This language rule does not prove SDK 9.13.2
supports this assigned 18 B lookahead or that full N will fit. No raw/header
alias, tagalong allocation directive or new DATA overlay is introduced by
the probe. It has no N owner, epoch, request-tag, timing or TCP mapping.

The tiny diagnostic's output format deliberately begins with 2 B containing
its raw parser-checksum result, followed by the optional 1 B input phase and
the unchanged 292 B native frame. The result prefix keeps the parser-checksum
calculation live; it is not a proposed production carrier. Input is the
292 B native frame on ordinary ingress, or phase byte plus native frame on
private port 48. Parser errors are explicitly dropped. No physical traffic
is authorized by these diagnostic port numbers.

Seven source/byte checks passed in 1.056 s after the missing-probe test first
failed. They check exact header widths and CRC tuple ordering, every
extract/subtraction, private packet-derived dispatch, native byte order,
all 32 archived fixture variants across four phases, data/CRC corruption in
each of fourteen blocks across all fixtures/phases, raw tail corruption,
an invalid profile with a newly valid tail CRC, and all 292 short-input cuts
across four phases. The source interpreter records completed native
extractions and cursor state; it does not execute SDK parser lowering.

Fresh recipe, not completed compiler evidence:

```sh
python3 -m unittest discover -s lin -p test_split_crc_shared.py -q
python3 scripts/build.py p4/probes/split_crc_shared_lookahead.p4 results/builds/lin_split_crc_shared_probe_01 --timeout 180 --event-logger --parser-debug
```

Even a passing tiny probe would not prove full N PHV fit or genuine protocol
progress. Adapting the complete N graph requires a separately reviewed
route for phase dispatch with unchanged state/ABI and existing four visits.

## Python runtime scope

The new retained-mode tests now use a small copy/update helper in place of
dictionary union, preserving Python 3.8 runtime compatibility for their own
focused ABI cases. After that test-only change, all seven checks passed on
the local Windows runtime in 1.095 s; Python compilation passed. The original
reference suite still contains dictionary unions, and the 27-method wrapper
executes those original methods unchanged. That inherited wrapper is not
qualified on Python 3.8. Neither grammar checks nor the Windows run establish
a Linux runtime pass; no such pass is claimed.

## Tiny probe01 immediate-pathway failure and probe02 repair

The actual SDK 9.13.2 probe01 run of initial source f363cbc6 finished
with exit 3 after 6.659 s. The parser passed its frontend checks, but table
`crc_stage` failed packing: its combined action required 80 immediate-pathway
bits while only 32 were available. This is a real failed compiler gate,
not a parser-legality or complete allocation pass. The retained source,
manifest and compile log were locally checked after verified snapshot 59
extraction. The manifest SHA-256 is
`c5ce691639216c77e4b130d60b10de9ad1205adb6f9f32e7761cca91dbf93f8b`;
the compile log matches its recorded SHA-256
`635478695f34f028d359afcc0e6c2fe1493da030c99a7788223869c3b02ceebc`.
The retained source matches the full f363cbc6 hash given above. The
manifest has no `timed_out` field, so no such value is inferred.

The diagnostic-only repair follows full N's existing separate hash tables.
`crc0_stage` through `crc3_stage` each select an action that writes one CRC
result and calls at most one hash. Column 2 still uses the original raw
tail CRC in phase 3; column 3 still supplies residue 0x993a in that phase.
The tables run in the same column order before the unchanged raw guard.
All parser states, shared views, consuming extracts, checksum subtraction,
diagnostic output, native emission and parser-error disposition stay
unchanged. Full N remains frozen at 286613c8.
Direct block comparisons against that immutable failed source confirmed
identical header/metadata declarations, ingress parser, raw guard, ingress
deparser and all three empty egress blocks in the repaired source.

The new regression first failed because the four separate tables were
absent. All eight probe source/byte checks then passed in 1.281 s. The test
file SHA-256 is
`fc785b0186cd7d5b28ecac9d6b9d5b8ac72be69c2e6f7790f5b03d624ac2c5e9`.
The repaired source remains unqualified until a fresh SDK compile succeeds;
no physical resource fit, stage reduction or full N support is claimed.

## Tiny probe02 actual compile and full N shared-view candidate

The subsequent actual SDK 9.13.2 probe02 compile succeeded: exit 0 after
7.292 s, milestone `primitive_compiled`, p0 ingress 3 and egress 0 stages,
with no stateful tables. Its retained source matches c90163ec above.
The verified snapshot 60 manifest is
`results/builds/lin_split_crc_shared_probe_02/manifest.json`, SHA-256
`2125fa5548217e666bdcff9d6c75d0eea24bad2269ff8d0513eb5831916c5c59`.
The retained compile log matches its manifest SHA-256
`42a9a67e217b8d7c6414433c11953ae8a80b8b06db2580f818e49ef7a59e15b6`.
This qualifies the tiny assigned-lookahead/static-phase pattern. It does
not qualify the full N parser, its PHV allocation, TCP progress, or hardware.

Full N now applies that bounded pattern, source SHA-256
`03deee11230013cd5c3299e629dd5edad21bb08e7141f59a7c8898784a43eabb`.
Its exact input is frozen retained-mode source 286613c8. Four new 18 B
headers are never emitted. Normal block CRC actions read these views, while
the original fourteen raw extracts, all parser-checksum subtractions and
the native deparser remain unchanged. Block 0's two raw profile anchors,
the raw tail anchor, phase 3's raw tail CRC, and its fourth-column residue
sentinel remain unchanged. Existing hash externs, actions, tables and their
application order are preserved. No metadata, state bank, ownership,
retirement, timing policy, carrier ABI or traversal was changed.

Private work dispatches its extracted phase 1, 2 or 3 before entering
three separate first-piece parser paths. Each has the original Ethernet,
IPv4 and response TCP/timestamp predicates and checksum operations. Only
the existing first-piece length/frame branch continues to its static
fourteen-block chain. All other network cases rejoin their original parser
states, preserving legacy and tail behavior. Public/normalized phase 0
keeps the original path. The active visit captures each relevant block by
non-consuming lookahead before its unchanged consuming extract; it does
not select a merged constant-derived parser metadata value. The previous
three DATA overlay hints remain unchanged. No tagalong directive, raw-field
alias or resource saving is asserted.

The regression first failed on the absent packet-phase dispatch. Eight
focused checks then passed in 2.806 s on Windows Python 3.12.14. They check
the exact source delta, all public/private paths, original native cursor
and checksum-subtraction order, all 32 archived fixtures across four
visits, the counter continuing between native frames, all fourteen block
data/CRC corruptions, raw tail corruption, all three guarded object-profile
fields with newly valid CRCs, and every short-input cut. The original
16 hybrid checks passed in 30.400 s. The seven retained-mode checks passed
in 1.874 s, including 24 original functional methods run unchanged and
three explicit replacements for the changed dispatch, complete native-byte
path, and CRC mapping. The six older compact-first/fixed-mode methods
retain their previously documented hybrid/retained-mode replacements.
No failed case was discarded or reported as a literal 33-method pass.

The tiny suite's historical `test_full_n_is_not_changed_by_tiny_probe`
continues to pin 286613c8 and is left unchanged. It describes the tiny-only
checkpoint; it is not a current-source gate after this separately approved
full N edit. The new exact-delta gate checks the current N candidate.

All results above are source/fixture interpretation, apart from the actual
tiny probe02 SDK compile. Full N's fresh compiler/model gates are pending.
Linux Python 3.8 runtime checks are also pending; inherited reference methods
still contain the separately documented dictionary-union gap. The new
focused helpers use Python 3.8-compatible copy/update operations, but a local
Python 3.12 run is not evidence of a Python 3.8 runtime pass.

Fresh full-N recipes, not completed compiler/model evidence:

```sh
python3 -m unittest discover -s lin -p test_split_n_shared_crc.py -q
python3 -m unittest discover -s lin -p test_split_n_retained_mode.py -q
python3 -m unittest discover -s lin -p test_split_native_first.py -q
python3 scripts/build.py p4/response_only_split_n_native_first.p4 results/builds/lin_n_functional_17 --timeout 600 --event-logger --parser-debug
```

## N17 timeout and bounded N18 hash consolidation

The actual N17 SDK run of source 03deee11 timed out: exit 124 after
600.041 s, `timed_out:true`, milestone `compile_failed`. The retained
manifest SHA-256 is
`e361713614b732a36b9d572543935c1a730c63b52fdb65a70ce64b27e50109ed`;
its compile log matches recorded SHA-256
`dc670bad2704d77dd1c56664f08d92d5af43077ff985f571d9f9ced84c824d57`.
The full report is `results/builds/lin_n_functional_17/`. It ends during the
first default PHV allocation attempt. Its preliminary dependency graph is
identical to N16 after generated source-line names are normalized and has
last stage 11. Neither that preliminary graph nor the timeout proves final
allocation, fit, or overflow. The 600 s deadline is a build timeout.

A read-only source comparison identified a smaller remaining difference
from compiled tiny02: fourteen normal block Hash externs/actions still
performed four identical shared-view computations. Within each column,
the 4/4/3/3 normal action bodies are byte-identical after only action and
Hash instance names are normalized. All externs use the same custom CRC
polynomial. Tiny02 uses one normal Hash/action per view column instead.
This establishes equivalence of those computations, not the cause of
the PHV timeout.

The bounded N18 source is
`ae9b8b534c117d05cb1252f0b1a184921187f3888cb59f4f85b997717b9a7d6a`.
It retains `split_first_crc{0,1,2,3}_0` and their Hash instances 0–3 as the
four canonical normal actions. Each existing table's normal phase rows
now select its canonical action. The ten duplicate normal actions and
unused Hash instances 4–13 are removed. Raw tail action/Hash instance 14
and the phase-3 sentinel remain unchanged. Existing table names, stage
keys, sizes, defaults, four phase rows and column application order stay
the same. The first-piece source has five Hash instances and six actions
including tail/sentinel; these are source counts, not compiled resource
measurements. Raw extracts, parser-checksum subtraction, native emission,
profile guards, ownership, ABI and four visits are unchanged.

The new one-Hash-per-column regression first failed on N17's fifteen
instances. Nine focused checks then passed in 3.392 s. The retained-mode
seven checks passed in 2.164 s and the sixteen hybrid checks passed in
33.050 s, all on local Windows Python 3.12.14. The new check resolves every
actual table phase to its action and verifies the exact result column,
Hash instance and ordered data fields; the original all-block corruption,
tail/profile guard, fixture-byte and truncation interpretations remain.
The exact-source oracle now accepts only the separately pinned shared-view
and identical-hash consolidation deltas. No failed input is filtered out.
These software checks do not establish a compiler fit or Python 3.8 pass.

Separately, the actual SDK tiny02 model run is **failed**, despite its
successful compile. `results/models/lin_crc_shared_probe_02_02/crc_shared_model.json`
has SHA-256
`55290fadf1b66a1a3ba24ecd41b04f848b23af2afcfb0e8ae88aed0157e0043b`.
It recorded 380 passing cases and then case 381,
`policy0-sample0-truncated-291-p64-0`, produced output where a drop was
required. The planned run had 387 cases and stopped at that failure.
The parser-underflow cause and repair are under a separate diagnostic
lane. N18 does not change parser/disposition behavior or claim to resolve
that SDK failure. Its source truncation oracle remains an expected-language
contract, with actual target qualification open. Full N18 compiler/model
gates remain pending.

Fresh compile recipe, not completed evidence:

```sh
python3 scripts/build.py p4/response_only_split_n_native_first.p4 results/builds/lin_n_functional_18 --timeout 600 --event-logger --parser-debug
```
