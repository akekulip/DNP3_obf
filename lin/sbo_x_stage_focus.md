# Focused read-only review: compact14 x-egress stages

Reviewed the retained compact14 source and actual SDE reports. No P4, tests,
configuration, compiler artifacts or packet fixtures were edited or executed.
Only this review note was written. No split-READ design is included.

## Pinned evidence

All paths below are relative to this isolated source workspace.

| Artifact | SHA-256 |
|---|---|
| `results/builds/lin_sbo_compact_14/source/response_only_sbo_compact_view.p4` | `acb7a821691fbcb53bad2845d8b375e91f0f0708cdb40aa450ef082b261a191f` |
| `results/builds/lin_sbo_compact_14/manifest.json` | `b0f198e4ce9d323c497539a5f8bf686f64852727c60235fdec4b93aa94e99fa3` |
| `results/builds/lin_sbo_compact_14/out/p1/context.json` | `94d15b308742cbebbb697b529f9d806ed4f709ec21cef2c66989afe0896df892` |
| `results/builds/lin_sbo_compact_14/out/p1/logs/phv.json` | `51cbc3f3791acd97a445785dbcc4079d1aff8578538cf6dad7c14ab0d9db7eb7` |
| `results/builds/lin_sbo_compact_14/out/p1/logs/table_placement_6.log` | `a7aedf84707dea40d7358c4aa3a93e787f34b73fd5148ce9bb1d7000c3501e27` |

The actual x allocation uses six stages against the unchanged ceiling of four.
The manifest records successful SDE 9.13.2 compilation; success does not make
this resource gate pass.

## What occupies the extra stages

The actual p1 context and table summary show:

| Stage | x-egress work |
|---:|---|
| 0 | Connection admission, native CRC residues/status lookups, READ transport lookup. |
| 1 | SBO sequence/tail CRC, shape and CRC verdicts; READ CRC preparation/profile. |
| 2 | `ctl_pad_t` builds the complete SBO dual-view carrier; READ prefix actions. |
| 3 | Compiler resets for invalidated `dl`/`tso`; native `hdr.ip` checksum-selection encoder. |
| 4 | `hdr.tcp` checksum-selection encoder. |
| 5 | Compact `hdr.cip` checksum-selection encoder. |

The last two advances are specifically PHV allocation dependencies. The actual
placement log at 5743 says the IP-to-TCP action dependency advances placement
from stage 3 to 4; at 5899 the TCP-to-CIP dependency advances from 4 to 5.
This is not a new CRC calculation in either of those stages.

The actual PHV report explains those dependencies:

| Generated checksum-selection flags | Container and bits |
|---|---|
| IP original / updated0 | 86, bits 4 / 5 |
| TCP updated2, the compact SBO alternative | 86, bit 6 |
| CIP original | 86, bit 7 |
| TCP original / updated0 / updated1 | 119, bits 1 / 2 / 3 |
| CIP updated0 | 119, bit 4 |

Separate generated tables therefore write shared containers. All three
encoders have source-dependency minimum stage 3 in `table_summary.log`; their
actual placement is 3/4/5. Removing an earlier CRC lookup would not directly
address these measured allocation conflicts.

## Smallest first experiment

Move only the existing compact IPv4 checksum assignment at source line 2523
outside the `if (hdr.u_start.isValid())` block, immediately after that block.
Keep its exact `ip_compact.update(...)` operand tuple and independent extern.
Keep the TCP update inside its existing guard and leave all other code alone.

This removes an unnecessary choice between original and recomputed compact
IPv4 checksums at the source level. The compact header is always newly built
and already requires the recomputed result whenever emitted. Unlike an
incremental checksum replacement, this experiment retains full recomputation
and adds no checksum arithmetic, lookup, table or validation assumption.

The source proof on frozen compact14 is bounded and direct:

- `x_EgParser` at 2296 never extracts `cip` or `u_start`; both start invalid.
- Both headers become valid only in `ctl_eligible` at 2351, through its
  `cip.setValid()` and `u_start.setValid()` calls. Each has exactly one such
  call in x. Neither is subsequently invalidated in x or its deparser.
  Thus their validity conditions coincide on every x output path.
- For a compact output, the assignment runs with exactly the same operands
  as before. The original native IP checksum remains saved separately in
  `checks.ip` at 2378. Native/prepared DNP3 views and checksums are untouched.
- For READ, bypass, disabled sizing, unsupported shape or failed CRC, `cip`
  remains invalid. Computing its unused checksum does not emit that header.
  Its checksum result is not a logical input to any other x checksum tuple;
  the only x assignments are initialization at 2385 and the final update.
  Its extern is independent of all TCP and ordinary IPv4 checksum externs.
- All reconstruction still finishes in x before T. No E commitment/replay
  choice, register operation, connection admission, length, framing or CRC
  policy moves.

Fresh read-only source assertions verified these extraction, validity and
checksum-consumer facts. This review did not mutate a candidate or run a new
compiler or model.

## What the next evidence must establish

The root owns the surgical candidate edit and fresh compiler/test run. Check
that the actual CIP original-versus-updated encoder disappears or simplifies,
and inspect fresh PHV packing and both remaining checksum encoders. The
IP-to-TCP conflict is independently present in compact14; removing the CIP
condition does not logically guarantee that it disappears. The compiler may
repack those flags, but that is a hypothesis until its retained reports exist.

If x still uses five stages, that is a failed four-stage gate. The next bounded
question would be separation of the remaining IP/TCP generated flag containers,
using actual fresh placement rather than moving framing or E state decisions.
Do not repeat full-copy/parser-depth or prepared-only replay designs to address
this checksum-selection problem.

Required follow-up is unchanged compact wire bytes/checksums and native
fallback for both existing READ profiles and SBO, all four configurations,
malformed/CRC fixtures and final E replay/commit cases. Existing source tests
alone cannot prove model behavior or placement. No stage saving, model pass or
hardware qualification is claimed by this note.
