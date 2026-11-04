# Parser budget audit: N ingress and E/x egress

## Finding

The retained evidence demonstrates a 160-byte **egress** maximum. It does
not establish a 160-byte ingress maximum. Rejecting full 292-byte validation
in N on that assumption is unsupported. Conversely, no retained build
qualifies a complete 292-byte N parser, so its fit must remain unverified.

This is a read-only audit of retained files. Only this note was written;
no P4, tests, initialization or other notes were changed. No SSH, compiler,
model, endpoint or hardware execution was performed.

## What the actual compiler evidence proves

The retained builds use `p4c 9.13.2 (SHA: 1baf055)`, binary SHA-256
`787631a6498d593be3d9dd4ca1c69f93e3e0ec5b11562859789275d550059c14`.
The explicit maximum-depth errors found in the retained `compile.log` files
are:

| Build | Source parser | Actual diagnostic |
|---|---|---|
| `lin_sbo_checkpoint_01`, log line 103 | `r_EgParser` | 169 B exceeds 160 B |
| `lin_split_e_guarded_01`, log line 109 | `r_EgParser` | 170 B exceeds 160 B |
| `lin_split_e_guarded_02`, log line 109 | `r_EgParser` | 170 B exceeds 160 B |
| `lin_split_x_00`, log line 103 | `x_EgParser` | 178 B exceeds 160 B |
| `lin_split_x_01`, log line 103 | `x_EgParser` | 178 B exceeds 160 B |

These are named egress parsers. None is an N ingress diagnostic. No reviewed
N source sets a maximum parse-depth annotation, and the retained
`evidence/compiler_pragmas_01.txt` help does not contain a maximum-depth
entry. Neither absence supplies the missing ingress hardware/compiler bound.
The installed SDK's target parser specification or an actual bounded ingress
compile is still needed to establish that bound.

The root separately queried the installed SDK's primary include files and
compiler help. `tofino1_base.p4:108-121` defines the ingress intrinsic header
as 64 bits: resubmit 1, padding 1, version 2, padding 3, port 9 and timestamp
48. `tofino1_specs.p4:57` defines `PORT_METADATA_SIZE = 32w64`, another
8 bytes. Thus the source's intrinsic extraction plus port-metadata advance
is 8 + 8 = 16 bytes, consistent with the compiled offsets below. The root's
actual `bf-p4c --help` query exposed `--parser-inline-opt`,
`--parser-timing-reports` and `--parser-bandwidth-opt`, but no ingress depth
flag; its installed-file search found no parser-spec file. This is attributed
SDK evidence supplied by the root, not a local SDK/SSH query performed by
this reviewer. It establishes the prefix, not an ingress maximum.

Successful compact18 provides direct evidence for the different prefixes:

- `results/builds/lin_sbo_compact_18/out/p0/response_only_sbo_compact_view.bfa:982`
  begins the N ingress parser. At 986 it has `hdr_len_adj: 16`; all three
  `$entry_point.start` branches at 998, 1004 and 1015 shift 16 bytes before
  the public Ethernet or private envelope.
- The same BFA at 3668 begins E egress. It has `hdr_len_adj: 27` at 3672
  and start shifts of 27 bytes at 3688 and 3696. The p1 x resource rows also
  start with 27 bytes. These are actual target-generated offsets, not a
  guessed substitution of an ingress intrinsic width.
- The p0 parser resource object starts at
  `out/p0/logs/resources.json:45942`; its first ingress start shift is 16
  at 45987. Reading its compiled ingress transition DAG and summing `shifts`
  yields a maximum cursor advance of 159 bytes for this legacy N program.
  The p1 x DAG yields 158 bytes. These describe the compiled programs, not
  the maximum byte depth supported by ingress hardware.
- The parser resource object also reports `nStates: 256`. That is a
  separate parser-state field; it is not a byte-extraction limit. The parser
  characterization's longest path in states is likewise not a byte cap.

The p0 resource SHA-256 is
`1a2a4be8798beb2fe94303e6a1ed52b95ab717c7e1475cf2ac1c64653871da31`;
p1 is
`23bc22626916465671b5a5ea91ddfee281170e78c85cc034ef70f1ff47e6978d`.
The compact18 source SHA is
`4cf216e0518d97f3edf26f5abe4d06a26df0b39482409f2e4a1b4159ecbeb5cf`.

## Public and private N paths

The old full-public-tail prerequisite source is
`p4/response_only_split_n_compact.p4`, SHA-256
`bac8b25c95608568162df55c1767d2b259ad95ad9698b60569472d88984f7734`.
Its public path at 130-138 and 189-192 extracts the original Ethernet,
IPv4, TCP/timestamps, link header and all five native data blocks. It reaches
`finish`, which computes the complete TCP checksum result. Its cursor
requirement is:

```text
16 ingress prefix + 14 Ethernet + 20 IPv4 + 32 TCP/options + 85 payload = 167 B
```

The public prefix created by `native_prefix` is synthetic metadata; it is
not another 16 bytes extracted from the public packet. Private returns do
extract their wire envelope. The old native work layout contains 16 bytes
of envelope/generation/expected/event, 4 bytes of t0 and 8 bytes of origin,
for 28 bytes before Ethernet. Its private split first/tail paths at 187-188
remain shallow and reach `finish_shallow`, rather than validating the whole
292/85-byte payload.

The actual tail06 build for that exact source failed by 600-second timeout,
exit 124. Its `out/p0/logs/parser.log` is zero bytes. Its 1,169-byte PHV log
ends at the first allocation attempt, with no completed allocation, parser
or MAU result. This absence of a 167 B depth error does not prove parser fit,
and the timeout does not prove a PHV overflow or identify its cause.

The newer functional checkpoint inspected here is
`p4/response_only_split_n_functional.p4`, SHA-256
`5a62253338d991fae0c8fa7d8c895363016ba6d127ea90e097d5d0504afa93c1`.
This is a source checkpoint, not a qualified compiler result. Its public
first path at 234 and private first path at 153-154 still extract only the
link header plus the first 18-byte block. Public tail at 235, 173-177
extracts the header and first three blocks; remaining tail bytes are
extracted by its private tail path at 155-172.

This functional private carrier contains 16 bytes of envelope fields,
4 bytes of t0 and 6 bytes of CRC proof, followed by compact Ethernet/IP/TCP
and timestamps: `12 + 18 + 13 + 8 = 51` bytes. The following arithmetic is
useful for planning, but is not a compiler-fit claim:

| Path | Required cursor extent, including demonstrated 16 B ingress prefix |
|---|---:|
| Current shallow public first: network 66 + link/first block 28 | 110 B |
| Current shallow compact-private first: work 26 + network 51 + prefix 28 | 121 B |
| Current public tail prefix: network 66 + header/three blocks 64 | 146 B |
| Current complete compact-private tail: work 26 + network 51 + payload 64 | 157 B |
| Complete original public first: network 66 + payload 292 | 374 B |
| Complete original first on old native work: work 28 + network 66 + payload 292 | 402 B |
| Complete original first on current compact work: work 26 + network 51 + payload 292 | 385 B |

The numbers are path-specific. A compact carrier's virtual IP length is not
the physical parser cursor. Neither its omitted bytes nor headers created
from verified constants should be counted as newly extracted wire bytes.
Additional lookahead or compiler-split state constraints can still affect
the actual target result.

## Complete 292-byte validation and PHV

The native first frame contains a 10-byte link header followed by fifteen
18-byte data/CRC blocks and one 12-byte final data/CRC block:
`10 + 15*18 + 12 = 292`. Current first-piece parsing sees one of those
blocks and leaves the remaining 264 bytes opaque. A valid first CRC and
profile prefix therefore do not establish the whole frame or genuine TCP
checksum.

Nothing in the reviewed source requires adding another traversal merely to
request a deeper ingress parse on an existing public/work pass. However,
whether the complete 374/385/402-byte layouts fit this target is unverified:
no retained compiler report demonstrates them, and the ingress maximum was
not found in the retained SDK material. It would be equally unsupported to
claim either that full ingress validation fits or that it cannot fit because
x egress is capped at 160 bytes.

Parser cursor depth, extraction scheduling/state resources, PHV allocation
and MAU/hash placement are distinct gates. Preserving a whole first frame as
deparsed headers can increase live PHV independently of its cursor extent.
All remaining block CRCs, original bytes and full TCP checksum still require
proof; reducing parser depth cannot justify dropping those checks. The old
N/tail PHV-allocation timeouts do not establish the reason for failure or a
fundamental capacity limit. No PHV or stage saving follows from this audit.

The smallest evidence gap to close is the actual ingress specification and a
bounded full-first parser/validation result on an existing traversal, with
its source hash, complete parser and PHV reports, resource ceilings and
behavioral checks retained. Until then, label full-first validation as
unimplemented/unqualified for the inspected checkpoints, and label the
ingress maximum as unverified.
