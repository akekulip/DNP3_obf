# READ x functional parser repair

## Retained failure and cause

The actual SDK run `results/models/lin_read_padding_diag_00_03/` failed its first
case, `archive0-pad0-child0`. Input was observed, the model log became idle, and
dev180 capture was empty. This remains a failed x construction gate.

The failing sources remain immutable: full candidate SHA-256
`05aca90ca890b2a2b2f546c89010230cd86eec84c0fbd1933b8e7ed36175dd41` and diagnostic
probe `85c1d242168fefdbee67ee3b51cb8da5727a3435c8a2f82e996f14251f5a27b0`.
The retained report, model log and compiled BFA hashes are:

- `read_padding_diagnostic.json`: `876114bbdd9c9f7ff4288e7a90341ddaa63df02d3957d278e2e07170e588fd04`.
- `model.out`: `98fc11854289777e95f666e5398b0cc9d6203984aaa91a2a9fc1ae252bbabd29`.
- `results/builds/lin_read_padding_diag_00/out/p1/read_padding_diagnostic.bfa`:
  `19aa193205104612c3745abd46bd816b693b2b60149c3a3ca234f42758f339bb`.

Three concrete defects appear in those artifacts:

1. BFA `split_ip_frag` extracts bytes 7..8 into H28 for the low-byte TCP flags.
   H28 also contains reconstructed offset/reserved. The model ORs the preceding
   ACK byte `0x44` and flags `0x10` into restored `0x8000`, producing `0xc410`.
   `split_first_profile` then misses because TCP reserved is 4 instead of 0.
   The independent first-block CRC residue was the expected `0x993a`.
2. BFA `split_eth` similarly places restored version/IHL and carried TOS in TH4.
   Its two-byte input includes the preceding MAC byte `0x02`, and the model
   changes restored `0x4500` to `0x4712`; IHL becomes 7. This would corrupt the
   output even if the TCP profile check were bypassed.
3. The compact TCP checksum occupies bytes 11..12 of a 13-byte parse view.
   The generated residual engine uses mask 11..12, swap 96 and end_pos 12.
   The model reports `byte_swap 0x00060 selects bytes beyond end_pos 12`.

No expected image, profile requirement or CRC check was changed to accept these
outputs. These are actual compiled/model observations, not a packet-generator
timing hypothesis.

The first repair, full source `d73596d2a371b3bec706daa223ff06b70bc60181466ee6d449b9165e7963d1b7`
and probe `8427d815f3a68f3a227171ee6144d7b0faf91ccc7ca16e3dffb516bba0567466`,
also failed its actual SDE compiler gate. Retained builds
`lin_x_functional_01`, `lin_read_padding_functional_00` and
`lin_read_padding_functional_01` all exited 4. The logs identify
`split_parser_state.cpp:182`: concatenating the two extracted timestamp parts
in the parser produces an unsupported high-slice extraction into
`hdr.tso.b[31:24]`, with clear-on-write warnings. The full-build manifest SHA-256
is `fa55b9e2d43c4fb10742287b47e617a5bd23db7fe0f255409973dc47588b5f92`,
and compile log `cdbd8eaf4c36f1353291ff96bbc902f6b167f30552d12552a1c4e184f4cab62e`.
The two probe manifest hashes are
`cea17ca0178b95075530edceaebc9a629b8a36e13f88be268dbb42de182aba81` and
`027aa9c6cde215cdf58bdc85ff1340861a7abbd0ab0c9fc66f8d3ba5ea27a814`.
Their immutable source snapshots remain separate from the current candidate.

The next source, `54962d8910e64a51f9fbfb70b1e42d142c10a8a74d3ebc8185409032a3853dd9`,
and probe `c23e36c73a2ea5d37544efb310f325058ccd7aeb0243aea5085b4138b76c56f4`
passed actual SDE 9.13.2 compilation. The full build `lin_x_functional_02`
placed p0 ingress/egress at 10/10 stages and p1 at 8/6. Both policy probes,
`lin_read_padding_functional_02` and `03`, also exited 0 and placed x at six
stages. Full-build manifest SHA-256 is
`79e3259f2f77093bfbba1c57d7c795a244cd2ad0d73819f5252be2f69073420d`;
probe manifests are
`8a1f75a66116ee2a13063d69925696a96a5d0e9480515c573ecb3c8acc2bf040`
and `67fd59739ae4e24e67e9982cf626fee2722cb6313766195acdf69ffe79d63ccd`.

Actual model run `lin_read_padding_functional_02_01` then passed the first
native child byte-for-byte and failed the second. Its output is retained; this
is not a passing packet gate. The compiled BFA places
`hdr.sb2c.before[39:32]`, TCP offset and TCP reserved together in B20, declaring
the compact data and TCP fields mutually exclusive. No x source annotation
made that promise: these fields coexist when a compact tail reconstructs TCP.
The parser extracts the correct original byte `0x1c`, then the early restore
action sets B20 to `0x80`. Third-block reconstruction reads that overwritten
byte. Its regenerated DNP3 CRC and TCP checksum are valid for the corrupted
payload, so those checksum differences do not identify a separate residual
error. Only the original byte, its DNP3 CRC and TCP checksum differ from the
expected packet.

This run also exposes an independent diagnostic issue. The SDK ingress log
records the 131 sent bytes plus exactly four zero trailer bytes, and declares
135 bytes. The old matcher accepts only a prefix of the sent input, so it misses
that complete dump. The first 359-byte input is logged as 363 bytes but its dump
is capped at 256 bytes. The replacement matcher requires the exact input, or
the exact input plus four zero bytes with the SDK's 256-byte dump cap. It does
not accept arbitrary shorter prefixes or nonzero/differently sized trailers.
The raw egress capture and byte-exact output checks remain unchanged.

Retained actual evidence hashes:

- `read_padding_diagnostic.json`:
  `f779b421d1662831cd8adbc1fad601c436e13c11b388dc5211d4397a20044ff6`.
- `model.out`:
  `09e3f268a58238464d6f34c185e1da3dc6ab1f0a368572f6b9b2beb1e56c57ce`.
- `read_padding_raw_frames.jsonl`:
  `d18ac46da86fa44601dab97ba1211cd4035d6c3e189c6cdf7418b6d03e0a3764`.

The attempted packing repair, source
`75170d37516cff7946da1eab2cf4bc14760909ee7ab1e1bf24c49e97203d1216`
and probe `3ee3af7b16c8492d193da5f9304f1daa600798feb071131670a4c24052bc909d`,
also compiled successfully. Full build `lin_x_functional_03` and policy probes
`lin_read_padding_functional_04`/`05` retain six x stages. Their manifest hashes
are respectively
`6d517989dcfae09a1afdb36b51369b105311695e6f7b2e9e46dc8e01b8e58783`,
`227ef1a75d82888bd5247700bec0a40c0458bc0a66d3f716cdf25da422d64836`
and `125692312013ce5b82b3d396d1996e91640f6de0f90b86567b6e3bc11eff4ffe`.
The actual probe04 BFA hash,
`76e657f282bff053291003a2515c9ab52706cdb0683fc47532364774e09861cc`,
matches its build manifest and still places the three live fields in B20.
The two `pa_no_pack` hints did not remove this overlay.

Actual model run `lin_read_padding_functional_04_01` again passes the first
native child and fails the second with the same byte, DNP3 CRC and TCP checksum
differences. Ingress observation and log-idle checks now both pass; the driver
correctly rejects the observed 167-byte tail because its bytes differ. This
confirms the log matcher repair independently of the unresolved P4 corruption.
The failed report, model log and raw-capture hashes are respectively
`247b08583bd6733e16dbf6039ffa2e51aa80c8dc35314552dbb3f0e4d1a81c32`,
`2ee5a8bba031a7795223c1488fedbbfcfd71b1ae73bae4658c3ed17b0664d531`
and `761f52e960ccbb33875fde566f041b7d6b5a1a883244a01c6e88a6a15a03448d`.

Direct no-overlay source
`8ca16fe48131392f9a4b8ca0b3e78fdcc40500c244c6d7101fedadd6ddeab203`
and probe `92b148ab135084c068f8c06ba198548e8dc46912897c12a8608728f330ee9e34`
passed actual compilation in full build `lin_x_functional_04` and policy probes
`lin_read_padding_functional_06`/`07`. Full placement remains p0 10/10 and p1
8/6. Their manifest hashes are respectively
`f8cd0d0ef8283ec7af7e762709722fa540a356dd128487f04dc80198579ee024`,
`8d5b7a5ea57edb602915051cfcc65ab2929ae7401f228033de0186af2cc62f81`
and `c25c24e3bc6c2823b2442e4ea41ff360065f3765256042a83eff2368f0e6f127`.
The full compile-log hash is
`9360db5785b028154f9c426eca7b6e8ba3cbdcec710be42c9621327ff9207474`.

The probe06 BFA hash,
`073f633e12a2b1210468d3f91b0c8b5385e0cbf2fcc6bdb8a462ef9b8736f19a`,
matches its build manifest. Independent inspection confirms that TCP
offset/reserved occupy H28, while the original compact bytes occupy W25/B20.
The `hdr.sb2c.before` allocation no longer declares mutual exclusion with TCP.
The direct no-overlay constraint removed the alias that packing hints retained.

Actual model run `lin_read_padding_functional_06_01`, independently read from
snapshot30, passes all 76 valid archive/wrap cases byte-for-byte for point-octet
0. It also passes four malformed/drop cases, then fails case 81,
`old-raw-marker-child0-pad0`. The rejected private input is forwarded unchanged;
ingress observation and model-idle checks both pass. The remaining 27 cases
were not executed, so this is a failed full gate. Point-octet 1 has compiled
evidence only; it has no actual model result from this attempt.

Retained report, model-log and raw-capture hashes are respectively
`8b8885c5ab24ddaadbe8d167891bcb337752a39114bb872ca84d760f8fbf0e47`,
`f521a86d0c083454c84f1a97705bc81b99ddc2d2842a39e5521575f24607bc87`
and `dd8bb344dd1bbba9f2d5b0b877a222bfc63da4ef8835ceffbf5c2953367a5c47`.

The source cause is separate from reconstruction. Old raw markers 0x20/0x21
transition to parser `reject` before `m.split` is assigned. The previous x
control does not consume `eg_prsr_md.parser_err`; with `m.split` still zero,
the final missing-preparation drop does not fire. A parser-error guard must run
before epoch/tag reads or restored header fields. Merely naming a reject state
does not establish an egress-drop result.

Adding the intrinsic parser-error guard did not fix that gate. Source
`2257342ef68c2526d7cbc35cfe7db468c4634825dc8f08f752295f39d789f838`
and probe `e579e436272e1a2879fcfad9f83732e170c9c51959130fc7ca8e95dec32ddaa4`
compiled successfully in full build `lin_x_functional_05` and probes
`lin_read_padding_functional_08`/`10`. Their manifest hashes are respectively
`646c137a9c0ef1d66a4404e3d0141d57503d4a6183e0009b99ad7d309891741b`,
`0dbc8d1db0fca56a19e72a5b134432538413c6fd44b9cb1b1c77f446d2f7496b`
and `a96053a3c7b372b22cf6d96956a1404d9db03113bcc9b375f379635a10021673`.
Probe09 used an unintended unused define and is extra policy-00 evidence,
not policy-01 coverage. The correct policy-01 command in probe10 contains
`-DLIN_SPLIT_PADDING_ONLINE=1`.

Snapshot31 independently confirms the failed outcome in
`lin_read_padding_functional_08_01`: 76 byte-exact valid cases and four expected
drops, followed by the same unchanged old-marker output at case 81. It is still
a failed full gate. Report, log and raw-capture hashes are
`9de5659f64ca454933b7005e80f9667a78d4bbbcf2f6c81f1be1d33b564a46ae`,
`e501e1aec4eff536db24d16853977aa3a75ee65a60642ecf26bf0fd3ac797afa`
and `2637e6bfcdd8cb9e8b0f28a1d44dd681d50a8c507341861f3ee8c2d3c71b208c`.

The probe08 BFA hash
`4b16eb0c65a22a74f68a79ccff47fb753c87dd4b01f0ba8a57c28d5f1bef3650`
matches its manifest. It allocates `parser_err` to H18 and retains the MAU
error guard. Both old markers still lead to `min_parse_depth_reject_initial`,
whose terminal routes are `next: end` without setting a nonzero error. The
actual failing packet follows the error guard's zero-value next table and
continues through control. This supports an explicit metadata drop signal;
the source spelling `reject` is insufficient in this compiler lowering.

The explicit-reject variant, full source
`60d7d0fb591c613bb73d0392a432c9b5e6e13f6a2987deb2a83836a9db05546d`
and probe `6d2c5b7a29fdf897018fed27d5a43e19957a9556cc6f2f322a53501a9cee4a70`,
compiled successfully in full build `lin_x_functional_06` and probes11/12,
again with six x stages. Their manifest hashes are
`b616217a3e8a7b73b9ec561d9a402f20abcae9a6180b892ac7796bfbf637222a`,
`7eacd0a4afcbaf168d1bbeb79275fe2c64f2518da5f4aef449ade43d70deb773`
and `366f6a592fa8b5cde285572ba5c904b6a57f55d9bcc9bec5b984169144560db5`.
It does not pass the packet gate: actual run `lin_read_padding_functional_11_01`
fails its first case. The 374-byte output differs only at offset39, where IPv4
protocol is `0xaf` instead of `0x06`. Input observation and idle checks pass.
Report, model-log and raw-capture hashes are
`f660e2b7953f5e3a944cde2067a991482f3677e719c0f420ef847db0a7ac2f1d`,
`b3334a81ea10bed48660168d78356755c702e79223ddf7e6079bea73449f94f1`
and `a55b5e55d1e3355e5ede68bf01cc5cb91b5ddce5e2d01dbf68aaed077f6b26c6`.

Snapshot34 independently confirms why. Probe11 BFA hash
`64392fa259baee8b9cdc738f1b922d5be3a19d2de0ac0036512ceab86c0664f3`
matches its manifest. Flags, fragment offset, TTL and protocol now share TW0.
The compact parse extracts bytes17..20, including checksum high byte `0xad`
after the carried TTL, then combines them with protocol constant6. The model
records input `0x400025ad` changing the previously constant-filled word to
`0x400025af`. This is the same narrow parser-write failure class; moving the
protocol restoration into the existing MAU action avoids that parser constant.
The first-case failure means this attempt provides no new rejection result.

Moving protocol restoration into MAU, source
`2edbcb74b1bd138f24e236d8e56ff2d57df6d06f86721fe9f3b1339b02782e6e`
and probe `49c5b83987ad15728ff74d97309b2624a85a07ea1fb55d5ecea52d8964c6112c`,
passed actual SDE compilation. Snapshot37 full build `lin_x_functional_07`
exited 0 in 100.349 seconds, with p0 ingress/egress 10/10 and p1 8/6.
Its manifest SHA-256 is
`a96954dd10611f029747f0655fa007c77d75578b97c60b7d1cd3d0a4a4ab0613`.
Both policy probes `lin_read_padding_functional_13`/`14` also exited 0;
their manifest hashes are respectively
`392b9837b5de0057b396f50072097b3c67e1a3415684c3b773e59d549277dcbc`
and `68aa75acb9efd9180266f284b12bfe8feeaa56e829f3b5c41a8ea3ff7d43aa9e`.

Actual point-octet-0 model run `lin_read_padding_functional_13_01` passes
76 byte-exact valid cases, 13 expected drops and one opaque unprepared case.
It then fails case91, `truncated-tail-child1-pad0`. Input observation and idle
checks both pass. The 128-byte private carrier is three bytes shorter than the
131-byte tail contract. The model emits 164 bytes rather than the native
167-byte image. Independent checking rejects its IPv4 length and final DNP3
data-block CRC. Four zero trailer bytes in the model input let extraction
continue without establishing a valid complete packet. This remains a failed
gate; the last 17 cases were not executed. Policy01 still has no actual model
result from this attempt.

Retained actual report, model log and raw capture SHA-256 values are:

- `c09f5cb07465bd6ad9edbae409cca72d9791664c02f7f11c077b198f242b0726`.
- `f4114cf070bf549c39b94a38bf2fd12baf709ed03e81fba669a986d492a18afe`.
- `89854779987182de3c19f310d1daf0ef33be360eb3d39da53ad8252452c5f419`.

The exact carrier-length constants come from actual intrinsic dumps, rather
than an assumed CRC convention. The final two bytes of each 27-byte egress
intrinsic header give `eg.pkt_length`; the dumped packet begins immediately
after that header with the exact input TEV:

| Actual input | Sent bytes | Egress intrinsic `pkt_length` |
|---|---:|---:|
| Valid first carrier, retained SDK06_01 | 359 | 363 (`0x016b`) |
| Valid tail carrier, retained SDK06_01 | 131 | 135 (`0x0087`) |
| Truncated tail, SDK13_01 case91 | 128 | 132 (`0x0084`) |

The dumps consistently contain four extra model trailer bytes. A source test
reads the retained raw dumps, verifies their declared lengths and input bytes,
and pins these field values. The first dump has the SDK's 256-byte print cap;
both tail dumps are complete. No output capture or expectation is extended
with zeros to make the failed packet pass.

## Separate candidate

`p4/response_only_split_x_functional.p4` SHA-256:
`234ad71599ebe44e428c960ce68986c832a0d544e8e76ab7ef207cd16dc7ceb7`.

`p4/probes/read_padding_functional.p4` SHA-256:
`dbf461c7bad5d03c509deecf378334b51cae12e978bce2c6017ed7ff84f074cb`.

The new candidate makes only these changes to the frozen full candidate:

- Restore IPv4 version/IHL and TCP offset/reserved in one early split-only MAU
  action/table, after zero epoch/generation rejection and before connection or
  profile consumers. These constants no longer share parser writes with the
  narrow carried fields. Their required values remain 4/5 and 8/0.
- Extract the first timestamp-value byte at the end of the compact TCP view:
  TCP view becomes 14 bytes, and the following TS view becomes 7 bytes. Subtract
  `{checksum, first_timestamp_byte}` before depositing the residual. Concatenate
  that byte with the next three timestamp bytes in the early MAU restore action
  to restore the full TS value. Keep both temporary headers valid until this
  read, then invalidate them; the parser no longer assigns `hdr.tso.b`.
  The explicit tuple and subsequent automatic stream retain the same checksum
  byte sequence; the explicit checksum boundary now includes byte 13.
- Replace the two ineffective packing hints with one pipeline-scoped
  `@pa_no_overlay("p1","egress","hdr.sb2c.before")`. This is the only P4 delta
  relative to failed 75170. Parser states, actions, tables, checksum tuples and
  deparser remain byte-for-byte unchanged. The two TCP nibbles may still occupy
  the same byte; the original data must remain separate through reconstruction.
  Actual 8ca16 BFA allocation and model bytes verify this repair for the 76
  executed valid point-octet-0 cases above. The upstream
  compiler implements `pa_no_overlay` as a direct overlay prohibition, whereas
  `pa_no_pack` is a packing suggestion. See the primary compiler implementations for
  [no-overlay](https://raw.githubusercontent.com/p4lang/p4c/main/backends/tofino/bf-p4c/phv/pragma/pa_no_overlay.cpp)
  and [no-pack](https://raw.githubusercontent.com/p4lang/p4c/main/backends/tofino/bf-p4c/phv/pragma/pa_no_pack.cpp).
- Test `eg_prsr_md.parser_err != 16w0` as the first x-control condition and drop
  errors before any packet-field consumers. The previous epoch guard becomes
  an `else if`. These are the only two changed P4 lines relative to 8ca16;
  parser, tables, actions and checksums remain identical. This intentionally
  makes parser-error input fail closed. Successful parses and the parser's
  explicit default-accept unknown-magic path remain unchanged. Fresh BFA and
  model output disproved the expected propagation for explicit reject paths,
  as recorded above. The intrinsic guard remains for genuine parser errors.
- Route exactly six explicit x-parser reject edges to one `split_reject` state.
  It assigns existing metadata `m.split = 8w255` and transitions to `accept`.
  The first x-control condition drops that marker, before the intrinsic-error
  guard or any packet-field consumer. This is the only change relative to
  failed 22573: six edge destinations, one state and one control condition.
  It adds no metadata field, serialized byte, table or traversal. All successful
  parses, unknown-magic default accepts, actions, tables, checksum tuples and
  deparser remain unchanged. Actual allocation and rejection still require a
  fresh compiler/model run.
- Move only `hdr.ip.proto = 8w6` from `split_ip` into the existing early
  `restore_split_headers` action. These are the only two P4 lines changed from
  failed 60d7. The compact path needs no protocol selector before MAU; the
  unchanged ordinary-packet path still parses and validates its wire protocol.
  No new field, table, traversal, profile or checksum tuple is introduced.
- Add exactly two scoped length guards before epoch checks and any packet
  reconstruction: `m.split == 1` requires `eg.pkt_length == 363`, and
  `m.split == 2` requires `135`. These are the only P4 lines added relative to
  failed 2edb. An incorrect length drops before header restore, profile actions
  or prepared tagging. Unknown-magic `m.split == 0` disposition stays unchanged.
  Parser, actions, tables, checksum tuples, deparser and serialized carrier
  bytes are identical. Using the intrinsic length may change PHV allocation;
  byte-exact success and malformed rejection must be verified again on the SDK.

The compact carrier remains TEV16 + network51 + child payload. N producers need
no serialization change. The source parser budget remains 158 bytes including
27 intrinsic bytes. All existing profile tables, DNP3 CRC constructions,
replay/prepared markers, control-plane table names and the complete deparser
are unchanged. There is one additional MAU restore table and no traversal.
Actual placement must be reported; the old four-stage baseline is not a
physical capacity claim. Stage optimization is deferred.

The matching probe retains the same two-pipe opaque stub and extracts exactly
the new x implementation. It observes dev180 before any T ingress. It provides
no N ownership, E stream mapping, timing, TCP-progress or hardware qualification.

## Checks and next actual SDK run

Seventeen new tests lock the exact source delta, preserve the retained failed
model outcomes, check restore ordering/profile conservation, verify the 14+7
wire view and 158-byte source budget, and compare all archived constructions
for both flag policies with their pinned images and independent checksum
algebra. The new regression explicitly requires whole timestamp reconstruction
in MAU before temporary invalidation, and verifies the failed d735 source hash.
It also preserves both compiled 54962 and ineffective 75170 hashes, checks both
actual B20 allocations and corrupted packets, and tests the ingress matcher
against retained log records and corrupted/truncated/wrong-port inputs. The
direct no-overlay requirement failed before the current change. Together with
the previous 34 checks, 51 tests pass in 8.142 seconds. The explicit-reject
regression failed before insertion. It checks all six paths and the drop-marker
guard's ordering, while requiring the exact bounded parser delta from 22573.
The protocol-in-MAU regression also failed before its edit, and the retained
actual 60d7 output must remain a failure with only offset39 different:

```bash
python3 -m unittest lin.test_split_x_functional lin.test_model_read_padding \
  lin.test_read_padding_focus lin.test_split_x -v
python3 lin/model_read_padding.py --functional --point-octet 0 --preflight
python3 lin/model_read_padding.py --functional --point-octet 1 --preflight
```

Both original and functional checkpoints retain 108 diagnostic cases per flag
policy, and preflight reports `model_execution:false`. The driver adds only an
explicit `--functional` choice of pinned source/probe and the bounded ingress
log matcher. Default source selection remains the frozen original. Compiler
source/config identity and private-network guards still apply before BFRT or
raw sockets; the expectation matrix and egress assertions are unchanged.
The exact carrier-length source test also failed before insertion. Its actual
evidence regression preserves the 2edb failed result and the invalid emitted
packet, and reads all three intrinsic-length values from retained SDK logs.
Driver and new test parse under Python 3.8 grammar. Current driver SHA-256 is
`01c29a551e09b28598d101109696f48be4f699ed554384561b340c63c35d142b`,
and test SHA-256 is
`610b4f3d7cfe4216c0c21e39a4bf6dfcbee97565aa63ef0476fde637f8cb3e85`.

The leader must compile the new probe separately for policies 00 and 01, bind
those exact artifacts into fresh private model bundles, then run the existing
launcher with `-- --sdk-run --functional --point-octet 0` or `1`. Raw observed
frames remain saved before assertions. Require byte-exact native/prepared
outputs and no unexplained parser/checksum-engine errors; expected rejection of
the deliberately malformed cases remains part of the gate. If the new lowering
still fails, retain the failed artifacts rather than changing
expected bytes or dropping cases.

Check the new BFA before the model run: no bits of `hdr.sb2c.before` may overlap
TCP offset/reserved while both are live. The prior actual BFA remains retained
as evidence that packing hints alone did not establish this property.
Also require explicit-reject routes to set the drop marker and a control branch
to drop it before restoring headers. Passing valid images does not satisfy the
rejection gate.

This lane has not run SSH, a compiler, a model or hardware. The leader ran the
retained compiler/model attempts above. Current 234ad candidate compiler/model
qualification is pending; source tests do not prove the allocation repair or
resource fit. The six-stage actual 54962/75170/8ca16 checkpoints are two stages above c72's
four-stage baseline, not a claim of hardware overflow. Functional qualification
comes first; stage reduction remains deferred.
