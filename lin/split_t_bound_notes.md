# Private T request-binding checkpoint

This checkpoint derives only the T portion from the frozen
`response_only_two_piece.p4` source (SHA-256
`340885b1ddb808c3646b9089cebcdb11a7bc05ff9200dc3b1abc5614efabebc1`).
N, E and x remain unchanged in this standalone file. It is not a full-path
candidate and is not part of the qualifying 17-driver gate.

## Private handoff contract

| Event | kind | stage | reserved | wgen | t0q |
|---|---:|---:|---:|---|---|
| Committed full READ request | 9 | 128 | 0 | Immutable N request tag | Original timing value |
| Duplicate full READ request | 16 | 128 | 0 | Same N tag | Original timing value |
| Genuine full READ relay ACK | 10 | 128 | 0 | Original provenance | Same N tag |
| Prepared split response | 11 | 128/129 | 0x4c53 | Original provenance | Same N tag |
| Released/replayed split response | 0xe3 | 128/129 | 0x4c53 | T generation | Same N tag |

The genuine request wire ACK must be consumed by original E normalization and
commit before N repurposes request `wgen`. T cannot verify that upstream work.
Ordinary requests, ACKs and single-piece responses keep their stage-0 paths.
The existing 134-byte full READ can use a tagged full READ request/ACK while
its response continues through the stage-0 path.

One additional 32-bit `request_tag_reg`, initially zero, stores a valid new
tagged request. Ordinary new requests, OPERATE, valid OPEN/RESET and exhausted
request admission clear it. Duplicate requests compare the stored tag without
rewriting it. Prepared responses and tagged ACKs compare their `t0q` before
child admission or ACK holding. The comparison does not replace the existing
epoch and bounded T-generation checks.

Parser rejection leaves `bound_ok` zero, so a partially parsed invalid marker
cannot enter register work. Nonzero tags are checked in the existing MAU
`lifetime_access` table, before any lifecycle or generation write. Zero-tag
rows select its existing no-register rejection action. This avoids the
32-bit parser match-register overflow observed in the first compiled attempt,
without adding a table or stage dependency. A split retained record uses role **16**, child
128/129 and a full TEV behind the existing eight-byte ladder. This is disjoint
from compact SBO's role 15/child 128. The standalone source does not implement
that compact SBO parser; its merge remains separate work.

The second compile failed on the held-format parser select: child, kind,
stage and marker together needed 40 match bits, while the reported registers
provided 32. The repair checks the child in `parse_ladder`, then checks the
matching kind/stage in child-specific states and the 16-bit marker in a shared
following state. No guard is omitted. The second failed compile remains
failed evidence; serial checks still need compiler and model qualification.

The first child can release without the second. Both use the original genuine
ACK-commit clock plus D; tagged ACK `t0q` is an identity, never a timestamp.
The second child waits for its predecessor without restarting D. Final export
preserves N identity and scoped marker for N/E to validate. The source adds no
traversal and changes no existing register declaration; resource placement
still requires an actual SDE 9.13.2 compile.

## Validation boundaries and known blockers

`lin/test_split_t_bound.py` checks source tables and private encodings. These
are static checks, not compiler placement, packet delivery or model timing
evidence. `driver_split_t_bound.py` is a separate compiled-model diagnostic:
it requires a matching compiler/model binding, sends actual private requests
to write the tag bank, and records BFRT state plus observed T ingress actions.
It tests stale tags/epochs/generations, malformed scopes, legacy stage-0 table
parity, both child arrival orders, replay, the four D settings, disabled timing
and generation exhaustion. It does not set the tag bank to manufacture an
admission result. Initialization writes and their readbacks are explicit.
OPEN, RESET and sealed-lifetime reopen cases explicitly exercise the original
signed epoch guard, which produced a clear-on-write warning in the failed
first compile. The warning is not dismissed as harmless without these model
cases. The failed first compile remains failed evidence.

The unchanged E parser rejects reserved 0x4c53. Consequently, this diagnostic
can qualify T admission/release actions and retained wrappers, but **cannot
claim master-port delivery of a prepared response or correct E stream commit**.
The driver does not weaken E to create an output witness. Receiver acceptance,
TCP sequence/ACK/window translation and genuine end-to-end TCP progress remain
outside its claim.

N reported that its private committed E6-to-T request shortcut currently runs
before fresh N ownership/epoch validation. A delayed old E6 could therefore
be emitted as a new kind-9 request. T currently trusts that event as a fresh
upstream admission and would allocate/rebind it. This checkpoint rejects old
responses after a newer **correctly admitted** request, but does not resolve
stale upstream request admission. N must reject stale/reordered E6 before
emitting kind 9, or the request-admission contract must be redesigned. Keep
that fixture as an explicit failed/pending full-path gate.

The model reflector is a software stand-in for loopback. Its scheduling and
the model clock do not establish hardware timing, recirculation capacity or
MAC acceptance of every private wrapper. No hardware traffic or deployment
is authorized or performed by this lane. Compiler/model failures must remain
failed gates in the root report; no source-only result qualifies this file.

## Root diagnostic follow-up

The 502fc3 compiler run exited 0 but failed the resource gate: p1 ingress
used 10 stages, above the limit of 8. Its separate model diagnostic is
therefore exploratory, not an accepted candidate. The first run stopped at
the late-final first-return assertion. Its raw SDK records show the valid
late child released on its first held return; the driver had also selected
earlier rejected adversarial child-1 records. Unsigned timestamp subtraction
misclassified those pre-ACK records as later eligible returns.

The repaired driver retains a model-log offset immediately before the valid
late child's admission and evaluates the unchanged first-return assertion
within that recorded phase. It retains those raw records before asserting.
The failed first run remains in results/models/lin_T_binding_diagnostic_01.
A fresh second run is required; no pass is inferred from this diagnosis.
