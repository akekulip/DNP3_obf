# Split READ x construction: bounded offline candidate

This lane changes only x in a copy of c72. Canonical N, T and E do not admit,
retain or map this profile. The source is inert for the new profile until an
independently qualified N producer and two-child T/E contract exist. Compilation
and these structural tests do not establish end-to-end protocol support.

The external profile is exactly native TCP pieces `[292,85]`. With sizing enabled,
prepared pieces are `[316,93]` and prepared DNP frames `[24,292,93]`. With sizing
disabled, x restores the native `[292,85]` pieces and `[292,85]` DNP frames. Timing
configuration does not change these x constructions. The four original object ranges
are G1V2 0..15, G30V1 0..41, G20V1 0..7 and G10V2 0..22. The original counter
point crossing the application cut at 249 remains in its original child.

## Input contract

Both children arrive at x on dev180 with the existing 16-byte TEV before Ethernet.
TEV has kind 11, nonzero epoch and work generation, and reserved `0x4c53`.
Its t0q is the immutable N request tag, preserved through x. The stage field is
an explicit private provenance marker:

| Raw stage | Child | Internal TCP payload | Native external payload |
|---|---:|---:|---:|
| `0x22` | 0 | 292 B complete native link frame | 292 B |
| `0x23` | 1 | 64 B compact carrier described below | 85 B |

These new stages identify compressed network headers. The failed predecessor's
stages `0x20/0x21` are rejected; they must not be reinterpreted as this format.

The N producer must establish transaction/epoch ownership, child identity from
native TCP intervals and transport state, and the entire pinned fragment shape.
It must validate native IPv4/TCP checksums, link headers, all block CRCs and original
object boundaries. Length alone does not identify a child. It must bind these
facts to the private marker and keep replay/stream commitment at final E release.
This x lane does not implement or claim those producer responsibilities.

The virtual network format is IPv4 IHL 5, TCP offset 8, timestamps `01 01 08 0a`
followed by eight timestamp octets. A size-enabled p1_conn row selects padding;
absence selects native reconstruction for a valid scoped carrier. Other
network options and cuts inside DNP link frames are outside this contract.

The producer removes only these validated fixed fields: Ethernet type `0800`
(2 B), IPv4 version/IHL `45` and protocol `06` (2 B), TCP source/destination
ports (4 B), TCP offset/reserved `80` (1 B), urgent pointer `0000` (2 B), and
timestamp marker `0101080a` (4 B). The network saving is 15 B. Every MAC,
IPv4 address, TTL, TOS, ID, flags, sequence/ACK, window, timestamp value and
checksum word remains present.

Serialized order after TEV:

| Header | Retained fields in wire order | Size |
|---|---|---:|
| MAC | destination48, source48 | 12 B |
| IPv4 | TOS8, length16, ID16, flags3, fragment13, TTL8, checksum16, source32, destination32 | 18 B |
| TCP | sequence32, ACK32, flags8, window16, checksum16 | 13 B |
| Timestamp | value32, echo32 | 8 B |

The default fixed TCP ports are relay 20000 and master **54321**. Override only
the master port at compile time with `-DLIN_SPLIT_MASTER_PORT=59410` when the
producer and generated initialization use that same explicit value. N must
validate the compiled port pair before dropping it. This restriction applies
only to the new scoped split carrier; existing c72 connections stay unchanged.

### Compact child1

Native child 1 is the complete link frame with header bytes
`05 64 46 44 01 00 00 00 d0 28`, 65 user octets and five block CRCs. N removes
the ten-byte link header and the first three two-byte block CRCs. It also removes
the validated existing G10V2 header `0a02000016` at `user[37:42]`. The remaining
user bytes and final two original block CRCs are serialized in this order:

`user[0:16] | user[16:32] | user[32:37] | user[42:48] | user[48:64] | crc3 | user[64] | crc4`

This is 64 B. N changes the virtual IP length 137→116 and recomputes the
IPv4/TCP checksums against restored standard headers (20 B IPv4, 32 B TCP) and
this 64 B payload. The physical compact header sequence is private serialization;
its checksum contract is this virtual packet, not a truncated standard packet.
N does not change TCP sequence/ACK,
timestamps, original data or transaction timing. The carrier is private protocol
content, never a valid endpoint-visible DNP response.

SDE 9.13.2 rejected both flag builds of source
`49b38bdb78b6e267157627a320b60308e59ce5d05b72fe002d2b950dd80a6edf`:
its 69 B carrier consumed **178 B**, exceeding 160 B. The egress intrinsic
overhead is **27 B**, and the earlier 8 B source assumption was wrong.
Tests preserve the failed calculation `27+16+66+69=178`.

The revised path consumes `27+16+51+64=158 B`; child 0 parses
`27+16+51+28=122 B`. This is a source estimate using the compiler-grounded
intrinsic size. A fresh compiler parser-depth report is still required.

The next source, `a0152dcb8660e1a6f71625167013e2d978f9f8f4edd4147fbbcca6ff2d29fa6d`,
failed SDE 9.13.2 at the parser's nonzero constant checksum subtraction:
`tcp_old.subtract({32w0x0101080a})`. The revised calculation leaves that fixed
timestamp marker's virtual contribution in the residual. Separate split-only
deparser tuples omit the marker and add only the eight carried timestamp bytes.
This changes no private bytes or extraction depth and adds no MAU arithmetic.
Fresh compiler placement and checksum-model checks remain required.

Both flag builds of source
`34ed1f7c8b2315e5fa4636b57cabdc28a49fa9495e68a609fb51d001a547fb63`
then failed because SDE permits checksum-update conditions only on a one-bit flag
equal to zero or one; the tail branch compared an eight-bit preparation state to
two. A distinct `bit<1>` tail-checksum flag now starts clear and is set only when
tail construction completes. The preparation state and carrier stay unchanged.
The regression checks every x deparser checksum condition's field and literal
width. Compiler fit remains unproven until a successful fresh build.

Both flag builds of source
`f5df523adcd9daf08c78e96f8f2212dfb1d6cbb0e16745ae220b249dd2ef4de0`
failed next-table propagation because shared tables were applied from multiple
branches. The revised control applies `p1_conn` once for a parsed first block or
qualified tail. Legacy and split-first handling share the single first-block CRC
check and prefix CRC table calls, selecting only their profile-specific tables
and transformations. Each reachable legacy/first-child table order and the CRC
residue admission condition are preserved. A source regression rejects duplicate
x table applications; control-plane table names and keys are unchanged.

Both flag builds of source
`a58ddd45c4c6c0346394edd71882de8970853aaf1ac9dbc4cd23e84fb38d7441`
passed the earlier duplicate-table check but failed parser select lowering:
the selector `m.split` was assigned constants rather than obtained from packet
input. The four affected selects now read the extracted TEV stage directly,
using raw stages `0x22/0x23` and legacy stage zero. The metadata still records
the child for MAU handling. No parser path, private format or admission pair
changes; a regression rejects metadata selectors in this bounded x parser.

The four-mode source
`358b53af3b9bf4a4f0ce2f282a16078d0750699ae79bdb5c15da39549ce2e7db`
failed SDE 9.13.2 in `results/builds/lin_split_x_09` with exit 4. The retained
log reports a `split_parser_state.cpp:182` backend bug when the parser assigns
the reconstructed third block from `before ++ fixed G10 header ++ after`;
the parser splitting cannot extract directly into the resulting nonzero slice.
The next revision moved reconstruction into the existing third-block CRC action,
whose hash read the compact fields and fixed header directly. The parser only
extracts the distinct 11 B compact header.

That source, `ad6ef5d529048e080e76af4409a776d2b5eec0b76dbf74376d1dfee8094bbb93`,
failed `lin_split_x_10` with exit 2: the keyless `crc_split_b2_t` action combined
hash hit-path use with reconstruction constants requiring programmable action
data on the miss path. The current revision restores the third block in the
existing keyed transport table, before the hash-only CRC action. Its 64 padded
transport entries also reconstruct the block; one additional native-mode ternary
entry reconstructs without changing the original TP byte. The two keys are the
packet TP byte and size-enable result. These entries are disjoint by mode and
admit only native TP `0x80..0xbf`. No extra table, dependency level, traversal or
parser bytes are introduced. Fresh placement and model checks remain required.

Source `5ab93cad212d2c04e93c56ed97d4f7b56d1afbbc67dc52e3927c8c648d6cb622`
failed `lin_split_x_11` with exit 3 because the combined epoch/generation select
needed 64 parser match bits, exceeding the available 16+8+8 bits. Validation now
checks nonzero epoch and generation in separate serial states. The new width
regression also found the 40-bit combined length/stage/fragment/flags select;
that check now uses a 24-bit length/stage state followed by a 16-bit fragment/flags
state. Every explicit x parser selector is at most 32 bits. These are serial
checks over unchanged extracted fields, with no additional packet bytes, MAU
tables, processing stages or traversals. Actual parser allocation remains a
fresh compiler gate.

Source `bf7355c1e574c00d5a6a5955e1e8789f8462d540536d69b67b62c758d7959546`
failed `lin_split_x_12` with exit 3: the separate whole-32-bit generation check
still exhausted parser match registers. Each epoch/generation nonzero guard now
selects a packet-derived 16-bit half. A nonzero high half proceeds immediately;
only a zero high half tests the low half. Thus the full 32-bit value is rejected
exactly when both halves are zero. Focused source tests exercise every single
set bit and half-zero combinations for both fields. The new guard states extract
no packet bytes and add no control tables or traversals; parser depth remains
158 B. Whether the actual compiler allocates these shorter selectors is a fresh
gate, not a source-test result.

Source `3c6b8bf888b07923ccdffeb90cd3709c0ae533b2ec87c0026487a01e85c3ec10`
failed `lin_split_x_13` with exit 3: even the high-16 generation selector ran
out of parser match registers. The current revision removes epoch/generation
selectors from the parser. At x control entry, two separate full-32-bit equality
checks reject a scoped carrier with a zero epoch or zero work generation. The
rejection branches skip every control table and all DNP3 reconstruction. Legacy
packets retain their existing path. Each predicate uses the 8-bit split marker
and one 32-bit TEV field; the two TEV checks are not combined into a single
64-bit predicate. No table, register, packet byte or traversal is added. Static
parser depth remains 158 B. Source tests check both zero cases, all single-set-bit
values and half-zero combinations, including legacy bypass of these scoped guards.
Actual gateway allocation, stage count and full packet behavior remain compiler
and model gates.

Source `0d8821ec5010389ee856677f35aebaadc52d9df7afd276cb65a067df2b11dd75`
failed `lin_split_x_14` with exit 3 at the legacy IPv4 protocol selector
(`egress::ip`, `hdr.ip.proto`, in-buffer bits 72..79). No completed parser state
graph was emitted. The added stage checks in legacy `ip_len` and `dl` kept
TEV.stage live on that path. These legacy states now match canonical c72 again:
their length-only selectors and all unknown-packet `accept` dispositions are
unchanged from c72. Compact child0 instead enters a separate `split_dl` state,
which admits only its pinned LEN `0xff`. Packet-derived child selection still
occurs in `split_ts`, and the private tail path is unchanged. A regression checks
all nine legacy parsing states against c72, rather than sampling only known
packets. This removes the later legacy stage uses without weakening admission,
adding packet bytes, a table or a traversal. Static depth remains 158 B; actual
parser register allocation and resource fit remain unproven pending compilation.

## Output contract

x completes all DNP sizing and CRC work before T. With sizing enabled, child0 receives the24-byte
prefix, keeps its292-byte frame length, and advances the original transport
sequence once. The application header occurs only in the prefix; its four old
octets become synthetic G1V2 values1024..1027. Child1 restores its link header
and first three CRCs plus the existing G10 header, advances the transport sequence once, and appends one
G1V2 q01 point1028 after the last original object. The resulting last block is
nine user bytes, with a newly computed CRC.

With sizing disabled, child0's entire native 292 B payload and its virtual network
checksums stay unchanged. Child1 restores the native link header, first three block
CRCs and existing G10 header. It retains the original transport byte, fourth block
and last one-byte block with their original CRCs. No prefix, new object or point,
application-header move or transport-sequence advancement occurs.

The initial checkpoint `3a350f806947160debfe1a7fa622f6ce9fa5a075d14140ca7354870792d68c9a`
dropped valid size-disabled carriers. This revision admits the same validated
profile in both modes; only an unqualified/invalid scoped carrier is dropped. The
internal `split_prepared` flag identifies admission to the total reconstruction
path, separately from size enablement. The external prepared stage is written
only by the final reconstruction action.

All original application object bytes stay in their native TCP children. The
output stage becomes 128 or 129, distinguishing prepared children from raw
carriers; reserved stays `0x4c53`. Full epoch, work generation and t0q are unchanged. Final T/E must
consume this contract; x does not clear the marker to imitate legacy support.

The prepared contract uses the extracted child marker plus actual IPv4 length;
native intervals are fixed by this profile:

| Stage | IPv4 length | Native payload interval | Prepared payload length |
|---|---:|---:|---:|
| 128 | 344 B | 292 B | 292 B |
| 128 | 368 B | 292 B | 316 B |
| 129 | 137 B | 85 B | 85 B |
| 129 | 145 B | 85 B | 93 B |

E must verify these pairs and retain each transaction's selected mode. The native
and expanded stream mappings must not be mixed after a partial release. N and T
must preserve provenance and admit the corresponding native/padded profiles.

Child 0 virtual IP length 344→368 and TCP payload 292→316, expansion 24. Child 1 virtual
IP length 116→145 and payload 64→93, expansion **29** internally but 8 relative to the
native external child. Its TCP checksum explicitly includes a zero pad before
the aligned parser residual because the rebuilt payload is odd-sized. The parser
retains the omitted timestamp marker's contribution in the residual; the split
deparser adds only the eight carried timestamp bytes and prepared payload. The
emitted timestamp option still contains the full restored marker. Legacy READ
checksum tuples continue to include all twelve timestamp bytes.

Native child1 instead changes virtual IP length 116→137 and payload 64→85,
internal reconstruction delta 21 and external expansion zero. It uses a separate
one-bit-enabled checksum tuple with the original final block and its CRC plus
the same odd-payload zero pad. Native child0 has no checksum update flag because
its restored virtual packet is byte-identical to its input contract.

Default synthetic flags are0x00. Compile with `-DLIN_SPLIT_PADDING_ONLINE=1` for
the separately testable0x01 flag policy. This macro changes only the new split
construction; c72's existing READ wire images stay unchanged.

## Verification and limits

**Final checkpoint: x17 compiles, but its four-stage x gate fails.** SDE
9.13.2 (`1baf055`) returned exit 0 for frozen source
`7bb5f0dd80c2b47aaf6061127eae25bf97d6df671fd13454744c34203314eebb`.
Final p0 ingress/egress stages are 10/10; final p1 ingress/egress stages are
8/5. The source and 20-test suite remain frozen. No additional x changes or
experiments are part of this checkpoint.

The final report confirms the selector move took effect: the TCP checksum
encoder now depends on `split_first_profile`, rather than the final prefix
action, and `split_first_ready` lives through stages 2–4. Both checksum encoders
still occupy stage 4. Tail emission, the scoped unprepared-drop decision and
the compiler's required invalid-tail reset remain at stage 3. The reset and
checksum encoders retain their control-order dependency. Removing the late
first-piece selector dependency did not recover another stage; the final
placement, rather than source reasoning, decides this failed resource gate.

Artifact pins, relative to `results/builds/lin_split_x_17/`:

| Artifact | SHA-256 |
|---|---|
| `source/response_only_split_x.p4` | `7bb5f0dd80c2b47aaf6061127eae25bf97d6df671fd13454744c34203314eebb` |
| `manifest.json` | `ccd91f78bcac85f2d23f0f1f29963ac211919412fa226a14aac87bd8f240c0c6` |
| `compile.log` | `cb3eba0d4ced0520ceb44f1075f4a129e3c19df9dc81939455513adb29e51a4f` |
| `out/p1/logs/table_summary.log` | `ffc85b17e87db34bcf1c340e63a42940611bfa97a5fc842304f36734777b297a` |
| `out/p1/logs/table_dependency_graph.log` | `b151a5ccb0602310379fcb4544c27b22f6d159a6f6831e12aa157a45e2bce090` |
| `out/p1/response_only_split_x.bfa` | `65bcbdaa815d35a74d3e35440d88e8b65fcba6789e75285b9ad37cbb1179c96a` |

Disposition: retain this isolated source as an offline compile/fixture
checkpoint with an explicit resource failure. The 20 passing source/fixture
checks establish neither integrated model behavior nor receiver acceptance.
The supported two-piece implementation gate remains open; this checkpoint
must not be deployed or advertised as qualified support. No fresh hardware
qualification is claimed.

Source `31ea08b8887d9659119788f31f74b90078b3923f1ac55b32e313aa9f2609b665`
compiled successfully in `lin_split_x_15` with SDE 9.13.2. Final stage counts are
p0 ingress/egress 10/10 and p1 ingress/egress 8/6. The x four-stage resource gate
therefore **fails** despite successful compilation. This is not qualified support.

The final placement and context identify the tail dependency chain:

| Egress stage | Work |
|---|---|
| 0 | Connection size selection and profile admission |
| 1 | Tail TP change and existing G10 header restoration |
| 2 | First/third tail block CRCs over the changed data |
| 3 | Tail emission fields, final mode/checksum flags and preparation flag |
| 4 | Final unprepared drop check and compiler reset of invalidated `stail` fields |
| 5 | IPv4/TCP checksum condition encoders |

The compiler reset clears `hdr.stail.data` and `hdr.stail.crc` after the padded
action invalidates that parsed header. The reset is required by checksum lowering;
deleting it or bypassing checksum validation is not a valid stage reduction.
The final reports contain no resource overflow. The stage tail is caused by
dependencies and placement, rather than a demonstrated shortage of total PHV.

The separately authorized dependency repair now sets first-child internal
admission only after the unchanged exact profile and first-block CRC residue
check. Tail admission and its one-bit checksum mode are set in the existing
successful TP reconstruction actions, after the unchanged tail profile. A
TP-table `NoAction` cannot set admission or reach the CRC/final tagging actions;
the scoped carrier drops. All 64 admitted TP values and both size modes have
construction entries, including wraparound. The final external prepared stage
still follows all required reconstruction and CRC work.

The padded tail TP action also copies the last original byte to
`hdr.slast.original` before invalidating the parsed native tail. The final CRC
hashes this saved byte; the final emission action neither reads nor invalidates
the native tail. Native mode retains the original tail and its CRC unchanged.
This moves the compiler's required invalid-header reset earlier without
bypassing it. Parser source, every table definition/entry, register state,
carrier bytes and traversal are unchanged from x15.

The repair was regression-tested before editing: the added admission and
saved-byte checks failed on x15. After the action/control changes, all 19 source
and construction tests pass. They enumerate the complete admitted TP/flags/app
control combinations in both size modes, reject profile-field mismatches, and
compare all 16 archived images under both padding-flag policies. An additional
last-byte sweep checks all 256 original values against independently framed
native 85 B and padded 93 B tails, including the compiler's old-field zeroing.
These are source/fixture equivalence checks, not model execution. The repaired
source `8025157cb3b6b1baf370731104c5654b0be59a43d7951abe1e9aeb067c1fe4e8`
compiled in `lin_split_x_16` with final stage counts 10/10 and 8/5. It removed
one x stage but still **fails** the four-stage gate.

The x16 dependency report records an `IXBAR_READ` edge from
`prefix_split_first_t` to the TCP checksum-condition encoder. The first-piece
checksum flag lives through stages 3–4; both checksum encoders are placed at
stage 4. The native-tail reset remains at stage 3 and also precedes the
encoders, so the flag is a demonstrated late dependency, not a proven sole
cause of the fifth stage.

The final bounded probe moves only `split_first_ready = conn_ok` into the
successful first-profile action and removes its later constant write from the
padded prefix action. The connection mode is already stable there. Exact
profile and CRC checks still precede the write; native mode copies zero, and
rejected inputs retain zero. The keyless final prefix action remains guaranteed
on every admitted size-enabled path; its external prepared tag, bytes and CRCs
are unchanged. An exact normalized source comparison against x16 permits only
these two line changes. All 20 tests pass, including all 64 TP values in both
modes, profile/CRC misses, native/padded image parity and final-tagging source
equivalence. The final x17 compile above retains the five-stage resource
failure; integrated model and receiver qualification remain unestablished.

Run `python3 -m unittest lin.test_split_x -v` for source isolation, the fixed
parser budget, all16 archived vectors under both flag policies, transport wrap,
full byte/CRC parity with the planner, size-disabled native reconstruction and
incremental TCP checksum checks for both native and padded tails. The four mode
combinations are construction tests; integrated T/E timing, mapping and receiver
qualification remain separate gates.

The source/test lane cannot prove MAU placement, PHV fit or the four-stage
egress gate. SDE9.13.2 compilation and a model that supplies the explicit private
carrier are required. Any overflow/stage increase is a failed design. No extra
traversal, packet generator, hardware operation or broader READ admission is
introduced by this lane.

## Unmet integration gate

The concurrent N ownership checkpoint does not produce this compact carrier.
Its private work-return envelope adds 28 B; the revised fixed-field compaction
must be integrated and compiler-checked for that envelope separately. An N producer
that validates and compacts safely without another traversal remains unresolved.
Therefore an x compile or byte-construction pass cannot close the two-piece
end-to-end gate. Canonical N/T/E remain unchanged in this candidate.
