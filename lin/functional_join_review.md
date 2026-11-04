# Functional READ join: latest source interface review

This review inspects source only. It makes no P4, shared-helper, compiler,
model, endpoint, hardware or runtime-package changes. The only written file is
this note. Functionality comes before stage reduction; physical compiler limits
and actual behavioral failures remain gates.

## Pinned inputs and scope

| Component | Source | SHA-256 |
|---|---|---|
| N full-first, active | `p4/response_only_split_n_functional.p4` | `a6c84aac653b9b432b250a4959f4e0e7d1d7299cce7d6ec991571e343c37612b` |
| E identity barriers, active | `p4/response_only_split_e_functional.p4` | `cb3c028cfedb3bf5eb07326c600060e854c7ba9cdd0d6f568fbd6e7ce8a6af58` |
| N5a, historical comparison | `p4/response_only_split_n_functional.p4` inside immutable `../checkpoint_43.tar.gz` | `5a62253338d991fae0c8fa7d8c895363016ba6d127ea90e097d5d0504afa93c1` |
| E8ce, historical comparison | `p4/response_only_split_e_functional.p4` inside the same archive | `8cecee09d1a7d3c161e4884bc3e9bccfb091ea805effcb439750b86ccd7f79cb` |
| T502fc | `p4/response_only_split_t_bound.p4` | `502fc3fb45b24ceac73b9cb5e6af4bb8ebe8437d26fcde6113011cbf54bf5f4a` |
| x05aca | `p4/response_only_split_x_padding_focus.p4` | `05aca90ca890b2a2b2f546c89010230cd86eec84c0fbd1933b8e7ed36175dd41` |

The archive manifest records archive SHA-256
`e202d03965b6975d50a7567b9476bca5c8bab6438f333c45d05c7cadf9e475d5`.
Its hash and historical member bytes were checked directly. N and E changed
during this review; the final review includes the active full-first N and E
identity-barrier sources above, verified by fresh hashes. The detailed original
interface trace retains N5a/E8ce line references. The following delta review
states exactly what changed in the active sources.

Result: no contradictory field layout, child code, tag placement, TCP virtual
length, or E8 return format was found among the four active interfaces. The
historical N5a complete-first validation gap is addressed in the active source.
That is a source finding: compiler acceptance, lowered checksums, initialized
state, public-path delivery and genuine TCP progress remain separate gates.

## Latest N/E delta review

N full-first now routes both its public first-frame path at lines 270 and private
first-frame path at lines 155 through extraction of all remaining data and CRCs.
The first payload is exactly `10 + 18 + 14*18 + 12 = 292` bytes: link header,
first full block, fourteen remaining full blocks, and the ten-data-byte final
block with its CRC. The public path reaches `split_public_first_network` at lines 204
and then `finish`; the private path reaches `finish` at lines 203. Every extracted
block is subtracted from the genuine TCP checksum, and `finish` at lines 302 records
`tc.get()`. The split-first row of `crc_t` at lines 376 uses `crc_head_first`, so it
no longer substitutes the shallow TCP acceptance residue.

The remaining CRC blocks are checked by `split_first_crc0_t` through
`split_first_crc3_t` at lines 503-522, selected by the existing work stage 0-3.
The batches cover block indices 0-3, 4-7, 8-11, and 12-13 plus the final short
block; the fourth slot of the last batch is the explicit success residue.
`split_first_crc_guard` at lines 523-524 also fixes the supported interior object
headers. Its failure sets `m.badh`; each existing work continuation passes
through the CRC/network guards before advancing. The changed private abort
condition at lines 787 also rejects kind 255 rather than letting failed work continue.
No new work stage or traversal was added by this source delta.

The N deparser at lines 830/832 emits the full stack and final short block in the
same wire position formerly occupied by the unparsed remainder. It changes
neither the final TEV nor its child code. Final first 292 B and virtual tail 64 B
hand-offs remain stages 34/35, with the same epoch, full Ntag, private proof
removal, and virtual TCP checksum rules. In particular, the new validation
must not be joined with N5a's shorter header structure or deparser.

E cb3c028c differs from E8ce only by two identity-hash declarations and three
RHS expressions: `capture_normalization_ack` at lines 1008 captures the wire ACK
through `Hash<bit<32>>(IDENTITY)`, and `split_proof_first`/`split_proof_both`
at lines 1454-1455 capture `m.p` through the same-width identity operation. There is
no new event, field, parser admission, table key/priority, register access,
accounting decision or return hop. These operations express a compiler
capture barrier; their actual lowering still needs the fresh compiler/model
gates. They do not replace the E8 proof/epoch/ownership conditions below.

## N to x: exact compact carrier

N5a `emit_split_child`/`emit_split_tail` at lines 652-655 produce:

`epoch32 | wgen32=epoch | Ntag32 | kind 11 | stage34/35 | magic 4c53`.

This is the same 16-byte TEV order declared by T. N's `expected_cell` becomes
TEV `t0q`; no extra tag, origin or CRC-proof header remains in the final x
carrier. The epoch in response `wgen` is nonzero and satisfies x's explicit
zero-wgen rejection. It is not treated as the request identity by T or E.

N's compact network headers at lines 101-103,117 and final emissions at lines 754-758 match
x's declarations at lines 2165-2169 and extraction at lines 2195-2221:

| Header | Carried bytes | Omitted validated constants |
|---|---:|---|
| Ethernet | 12 | EtherType0800 |
| IPv4 | 18 | Version/IHL45, protocol06 |
| TCP | 13 | Ports20000->54321, offset/reserved80, urgent0000 |
| Timestamp | 8 | Marker0101080a |
| Total | 51 | Fifteen bytes restored by x |

The N macro `LIN_SPLIT_MASTER_PORT` defaults to 54321; x uses that same macro
when joined. N's `split_public_constants` at lines 439-441 checks these constants
before entering the compact work domain. MACs, addresses, sequence/ACK, flags,
window, checksum and timestamp values remain variable and carried.

| Child | Raw stage | N-to-x payload | Virtual IPv4 length | Virtual TCP length |
|---|---:|---:|---:|---:|
| First | 34 /0x22 | 292 | 344 | 324 |
| Tail | 35 /0x23 | 64 | 116 | 96 |

These are exactly x's admitted stage/length pairs at lines 2187-2209. Old raw
stages 32/33 are explicitly rejected by x and must not replace34/35 during the
join.

For the tail, N removes the 10-byte link header, first three CRCs totaling 6 B,
and the 5-byte existing G10V2 object header:85-21=64B. It retains the genuine
native checksum during private work, restores those 21 B in its verification
tuple at lines 160-171, and computes the new virtual TCP checksum only at final
kind 11/code35 at lines 747-752. That checksum uses TCP length 96 and the carried 64 B,
including its odd-field alignment. This agrees with x's virtual-packet
residual contract; it is not a checksum over the physical compact 51 B header.

x subtracts the incoming checksum before its residual deposit at lines 2214-2216.
The omitted timestamp marker stays in that residual; the split checksum
branches add only the carried timestamp value/echo at lines 2483-2505. Tail output
uses a virtual-length delta of21 for native 85 B or29 for prepared 93 B. First
output uses delta24 for prepared 316 B, while native 292 B retains the original
image. This is source-algebra agreement, not evidence that the compiler/model
has executed these exact checksum paths correctly.

Historically, N5a reached `finish_shallow` after the first CRC block at lines 154/234.
x still inspects only its supported prefix and first-block CRC. The active
full-first N revision supplies the complete-frame source validation described
above; x is not a substitute for it. N5a remains an incomplete historical
reference and must not be selected for the functional join.

## x to T to E: prepared identity and four configurations

x's preparation actions at lines 2325-2366 publish kind 11, stages 128/129 and unchanged
magic/epoch/Ntag. x emits ordinary restored Ethernet, IPv4, TCP and timestamp
headers at lines 2507, followed by its constructed DNP3 bytes. It does not emit the
compact network headers to E.

T's parser at lines 1478-1500 admits prepared stages 128/129 only with kind 11 and
magic 4c53. Request-tag binding at lines 1748-1785 compares response `t0q` with the
full stored tag; incoming response `wgen` is not compared. Its 14-byte opaque
Ethernet extraction at lines 1560 checks no EtherType and then preserves the payload.
No protocol reconstruction is done by T.

T's immediate split export at lines 1912-1914 and held export at lines 2055-2059 produce
`kind=e3, child128/129, magic 4c53, epoch=current, t0q=Ntag, wgen=T generation`.
E's provenance at lines 632 names that identical byte 8 field `aux`. Its scoped
admission at lines 766-832 and tag staging at lines 927-934 agree. E uses `aux` for request
identity; response T-generation zero is valid when timing is off.

| Arm | x actual TCP lengths | T enabled | E native/output per-child lengths |
|---|---|---:|---|
| Off | 292,85 | 0 | 292/292,85/85 |
| Timing only | 292,85 | 1 | 292/292,85/85 |
| Size only | 316,93 | 0 | 292/316,85/93 |
| Combined | 316,93 | 1 | 292/316,85/93 |

E admits the corresponding IP lengths 344/368 and 137/145 at lines 777-781 and selects
these exact native/output profiles at lines 945-954. First grant compares actual
image mode with E policy at lines 1213-1225; later context retains that mode.
Control-plane rows must agree at x and E. N's READ classification/ownership
must remain enabled in all arms; removing N's READ rows is not the size-off arm.

With T disabled, `tin_verdict` at lines 2110-2111 still emits scoped e3 through the
dedicated split export. The ordinary stage 128 request ACK instead passes as
kind 10 with reserved 0; E's ordinary lifetime path accepts kind 10. With timing
on, T uses the existing one genuine-ACK+D threshold, not per-child D. No new
timing policy is required by this join.

When timing is off, T does not retain a tail that arrives before its first
piece. E rejects a tail without an active first identity before frontier
updates. An arrival-order test must record that disposition and exercise
genuine retransmission/progress; this source review cannot claim that two
one-shot injections in reverse order both reach the master.

## N request and genuine request ACK to T

N5a first admits a full READ through its existing E5/E6 request normalization.
Its fresh committed path is rechecked at lines 647-651, then `committed_full_read`
at lines 300 publishes kind 9/stage 128/reserved 0 with the Ntag in `wgen` and zero
`t0q`. Its duplicate action at lines 660 publishes kind 16/stage 128 with the same
nonzero `wgen`. These match T's request storage/duplicate comparison at lines 1748-1783.

N's matching ACK action at lines 661-662 emits kind 10/stage 128/reserved 0 with Ntag in
`t0q`. It matches T's ACK binding. T trusts N's qualification of the genuine
TCP ACK; its opaque parser cannot replace N/E checks of wire ACK, TCP interval,
epoch, work ownership or request descriptor.

Keep N's committed-read recheck in the integrated prefix: simply forwarding
every private E6 as new kind 9 would let stale work rebind T. The first and tail
response tag must remain immutable from this admission through all work passes.

## Completion E8: exact N/E counterpart

N5a at lines 657-659 replaces its existing phase2 return with E8 on dev48, with egress
enabled. Its 28 B envelope is:

`epoch32 | workgen32 | expectedOwner32 | e8/code37/4c53 | Ntag32 |
genuineWireACK32 | normalizedEpoch32`.

N's TEV16 plus `t0`4 plus `origin`8 maps exactly to E's `prov`16 plus
`sync{request_tag,wire_ack,normalized_epoch}`12 at lines 623/632 and790. The native
TCP ACK behind it is an empty timestamp ACK (IP52), matching E's dedicated
E8 parser at lines 790-813. E expects full active request identity and current
lifetime before account synchronization at lines 1098-1131/1173-1176.

E's return action at lines 1056/1604 changes only event phase to3, code37 and reserved 0.
It retains all 28 B fields and emits `prov,sync,eth,...` at lines 1656. N's dev48 parser
at lines 127-133 recognizes phase3/code37/reserved 0, reads the remaining 12 B as its
`t0` and `origin`, then performs the expected-work, owner 19, epoch, nonzero-tag
and normalized-epoch checks at lines 457-458/720-725 before owner 5 publication.

The existing port48 loop supplies the return. No extra traversal or proxy ACK
is introduced. N owners17/18/19 describe input pieces seen, not E release;
genuine E proof 131 and exact native S+377 completion remain necessary before
the E8 request. Tag equality by itself must not replace that proof.

## Mechanical join boundaries

The following in-memory join was inspected without writing a P4 file:

| Segment | Inclusive source lines | Exclusive end marker |
|---|---:|---|
| Active N full-first | 1-838 | `/* Generated isolated E protected reconnect candidate. */` |
| Active E cb3c028c | 580-1666 | `/* Generated isolated T reconnect candidate. */` |
| T502fc | 1340-2267 | `/* ==== pipe-1 egress:` |
| x05aca | 2114-2513 | `Pipeline(n_IgParser()` |
| Bindings from x | 2514-2516 | EOF |

There is one `core.p4` include, one `tna.p4` include, one p0, one p1 and one
Switch. No duplicate top-level header/struct/parser/control names were found
after comments were removed. x reuses T's single `t_tev_t` and `t_ethernet_t`.
The unused T empty-egress declarations are unique and are not pipeline-bound.
Conditional x constant alternatives are mutually exclusive preprocessor arms,
not duplicate definitions in one active configuration.

Use the exact marker strings and retain each segment's leading pragmas and
type declarations. E/T/x's standalone canonical sibling implementations must
not be included. This mechanical check was repeated for active N a6c84aac and
E cb3c028c; the old N5a endpoint was 765 and the old E8ce endpoint 1664. The
active boundaries above apply to the frozen source hashes in this note.

## Unrun gates remain unrun

Required next evidence is fresh compilation of the actual joined source with
SDE9.13.2 and its real initialization, followed by public native-packet model
cases, exact first/tail output checks, partial/final ACK translation, next READ,
replay, reverse order with retransmission, reset/reconnect and all four arms.
The new N deparser checksum expressions and every residual/parity path need
actual compiler/model evidence; source agreement does not establish lowering.

Retained T component diagnostics do not prove N/x/E or receiver delivery.
Receiver acceptance of exact candidate bytes and real isolated end-to-end TCP
progress remain separate. Missing-tail ownership, the existing 3,000 ms master
deadline, delayed ACK/window/loss behavior and stale E6/E8 require integrated
tests. There is no new autonomous T deadline. No stage reduction, extra
traversal, ACK/CONFIRM proxy, hardware action or new timing policy is proposed.
