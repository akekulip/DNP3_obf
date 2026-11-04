# Linux40 compatibility proposal for the genuine-kernel gate

This is a source and retained-packet proposal. No N/E, driver, support helper,
shared packet builder or historical probe binding was changed. No compiler,
SDK model, endpoint namespace, hardware or commit was run in this lane.

## Input and exact replacement artifacts

The requested frozen N a8f55 and E d2f8 sources are retained at
`results/builds/lin_n_functional_13/source/response_only_split_n_functional.p4`
and `results/builds/lin_e_functional_16/source/response_only_split_e_functional.p4`.
E advanced concurrently to 8f3a during preparation. The module therefore reads
the immutable requested inputs, rather than editing or rebasing the E owner's
work. Its handshake sections are unchanged in current 8f3a.

`evidence/linux_synack_source_01/sections.json` records each exact before/after
section, target parser and raw input SHA-256. `n_parser.patch` and
`e_parser.patch` contain the corresponding reviewable diffs. These are proposed
replacements, not applied P4 changes. `report.json` records source/input hashes
and complete observed packet bytes; `test_report.json` and `unittest.log` retain
the source/software test command and result. Apply only the reviewed sections
after the N/E owners freeze their current candidate; preserve other edits.

The observed server SYN-ACK in `evidence/linux_handshake_probe_01` has IPv4
total 60, TCP header 40, flags 0x12 and complete options
`020405b40402080a790904e0385181c701030300`: MSS1460, SACK/timestamp ordering and
window scale0. Its timestamp echo matches the actual client SYN, which already
matches the supported master40/MSS1460/WS7 profile. The same frame is observed
on both private-veth captures. This was a genuine Linux exchange without P4.

The legacy44 vector comes from actual `received[9]` of the historical
`ack_compact_gate_02/.../model_repeat_ack_compact_01/repeat_results.json`
`SYNACK` case. It is an SDK-observed SEL751-profile fixture, not a fresh relay
capture. Its observed bytes match that historical expected frame. No new
observation is built from an expected packet.

## Minimal N and E changes

N adds an exact `(offset10,reserved0,urgent0,flags18)` branch to `read_tcp`.
The existing IPv4 length60, version/IHL/protocol and fragment guards remain.
Five new states extract/subtract `mss,hs0,hs1,hs2,oa` exactly once and check
MSS1460, prefix `0402080a` and trailer `01030300`. Only after those checks do
they set packet_kind2, deposit the TCP checksum residual and call the existing
`finish_handshake`. Timestamp value/echo bytes remain variable and unchanged.
The original client and SEL44 states are unchanged.

E changes only offset10's dispatch to distinguish flags18 from the existing
client path. Seven new states serially check length60, reserved0/urgent0,
MSS1460 and the same two option words. They reuse `mss,tso,oa`; `ob` stays
invalid. Existing non-server offset10 behavior and offset11 SEL44 behavior
remain unchanged. Each new select is at most32 bits, but parser register
allocation and PHV fit still require actual compilation.

Both deparsers, every MAU table/action/register, checksum tuple, connection
direction, provenance, genuine ACK/SYN ownership and epoch rule are unchanged.
No new state-admission shortcut, synthetic ACK, header rewrite, option
normalization, timestamp equality promise or extra traversal is proposed.
Malformed profiles remain outside the existing handshake success path. Actual
reject/disposition and state mutation must still be tested in the target.

## Kernel/public gate changes owned by the leader

`handshake_profile()` already recognizes the exact Linux40 layout. The current
`source_tcp_requirements()` intentionally qualifies only SEL44 and returns
`[44]`. Its extension must verify the complete added N/E chains, their exact
dispatch guards and reachability, while retaining the old client/SEL checks.
Only then return `[40,44]` with Linux40 explicitly source-qualified. Merely
finding offset10 or accepting all40-byte SYN-ACKs is insufficient.

The reviewed helper's actual SHA-256 is
`8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72`.
The kernel driver's `FROZEN_IMPORTS` still names old helper
`3b5a0addac1302c154d7b390d3be727341d6bd8323205284e25ce8d9a2d3cc90`.
The leader must update that pin after reviewing the retained exact-integer
readback repair. Keep the historical handshake probe's old bindings intact.
Do not change `read_policy_expect.py` globally: retain its44-byte builder and
add a separate Linux40 public-model vector with actual source/port binding.

For these observed MSS1460/masterWS7/serverWS0 settings, no extra connection
semantics are proposed. Other scales, option orders, MSS values, ECN flags or
IP/TCP shapes remain unsupported. Actual P4 state admission, public byte-exact
handshake forwarding, stale/wrong ACK ownership negatives and genuine kernel
progress still require their existing gates. Parser compatibility alone proves
none of those results.

## Local checks and reproduction

From `source/lin`: `python3 -B -m unittest test_linux_synack_compat -v`.
All13 tests pass in0.117 seconds. They independently validate full IP/TCP
checksums, observed Linux40 and legacy44 option bytes, exact source-only parser
changes, unchanged legacy paths, checksum subtraction coverage, variable/wrap
timestamps and source guard failure. Structural mutations have their checksums
recomputed by a separate bytewise implementation before rejection tests;
checks include bad MSS/options/WS, flags, reserved/urgent, fragmentation,
offset/length mismatch, IPv4 options, payload, truncation and corrupt checksums.
The option-emission check is software byte accounting, not executed P4.

From `source`, `python3 -B lin/linux_synack_compat.py` prints the same read-only
proposal report. `--output NEW_DIRECTORY` writes a new artifact directory and
refuses an existing one. Python3.8 grammar passes; no external dependencies.
The source pins intentionally reject changed inputs instead of relabelling this
frozen review. The next evidence required is actual compilation and model/
kernel execution of the leader's integrated candidate, without relaxing its
3000ms deadlines or expected packet checks.
