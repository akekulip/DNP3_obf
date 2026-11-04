# Bounded E checksum/alias dependency checkpoint

This checkpoint addresses the last extra E stage for the single-child SBO
candidate. It does not change split READ support, final stream commitment, the
native/prepared decision, private carrier layout or physical deployment.

## Retained evidence and limits

The actual compact14 build uses source
`acb7a821691fbcb53bad2845d8b375e91f0f0708cdb40aa450ef082b261a191f`.
SDE 9.13.2 exits0, but its final stage counts are p0 I/E10/11 and
p1 I/E8/6. E therefore exceeds its10-stage ceiling. The final context and
dependency graph under `results/builds/lin_sbo_compact_14/out/p0/` are the
placement evidence; dependency lower bounds are not final stage placement.

Root subsequently reports actual compact16 at10/11,8/4. Its successful x-only
changes are retained. This E edit has not yet been compiled or run in the
Tofino model. No receiver or hardware qualification is claimed.

## Why E still had11 stages

Actual compact14 E placements, using zero-based stage indices:

| Operation | Stage |
|---|---:|
| `fwd_prep_t` | 5 |
| `classify_fwd`, `img_wend_t` | 7 |
| `finish_forward_sequence_t`, `read_pad_t`, `ctl_released_t`, `classify_rev` | 8 |
| `window_t`, `deparser_flags_t`, both compact selectors | 9 |
| Four invalidated-header checksum reset tables, IP/TCP checksum condition encoding | 10 |

In the actual c72 context at
`results/builds/c72/compile_local/out/p0/context.json`, checksum reset/encoding
finishes at9. Compact14 adds two late dependencies:

- `read_pad`/`ctl_released`/`classify_rev` produce `changed`, then
  `deparser_flags_t` at9 produces TCP checksum enable bits, then encoding is10.
- The compact selectors at9 invalidate logical aliases named by checksum
  lists; generated invalidated-field reset tables follow at10.

The graph explicitly includes `deparser_flags_t -- IXBAR_READ -->` TCP
condition encoding, and selector `-- ACTION_READ -->` invalidated-field reset
edges. Moving the flag table before the selector was already tried and is
already present in compact14. Repeating that move alone cannot remove these
two tails.

## Logical alias consumers

Line numbers in this table refer to frozen compact14 source, before this edit.
These aliases are for checking/classification; the physical `u_*` headers
already contain both prebuilt wire views.

| Alias | Final control consumer |
|---|---|
| `cd2` | `second_link_crc_t`, called1376; hash definition975 |
| `ctfirst` | CRC/sequence verdict1389; profile/sequence checks1376 |
| `cb0` | block CRC verdict1388 |
| `dl` | `fwd_prep_t`1399–1401, whose key includes `dl.len`1218 |
| `prov` | Distinct from the four aliases: `envelope_result`1395, or fallback kind check1419 |

`ina_img_t`1391 also reads `dl.len`. After `fwd_prep_t`, forward/reverse
classifiers, sequence finishing, `img_wend`, read/SBO release marking and window
translation use metadata/TCP fields rather than these four DNP3 aliases.
Physical view selection must still follow the final classifier decision.

Retiring aliases only inside the mapper branch would miss lifetime failure
and unbound fallback paths. This checkpoint instead keeps one common cleanup
call outside the branches. Whether the compiler can place this independent
call earlier is pending. No control split or new entry-latched bit was added.

## Implemented bounded change

Frozen candidate SHA-256:
`feb21cf7f6c40452cc3c433c6c01f0998b2e6164bfde9be58a9626858a3fb8c7`.
Frozen test SHA-256:
`f194fb4e9976bd106070f37484725afd41fe64945a2d47f8425ef73e827698bf`.

- E parser initializes `checksum_plain`, `checksum_compact_n` and
  `checksum_compact_p` to0. Compact provenance admission sets compact-native
  checksum selection to1.
- `out_commit` and `out_replay`, the only E actions setting `pad=1`, select
  compact-prepared checksum processing through `compact_p=compact` and
  `compact_n=0`. Their existing assignments remain intact.
- All13 actions setting `changed=1` also set
  `checksum_plain = compact ^ 1w1`. This preserves ordinary incremental
  checksums while excluding compact carriers from that checksum tuple. Existing
  `changed` assignments and classifier action selection remain unchanged.
- The late flag action/table/call are removed. Deparser predicates remain
  single-bit tests; no compound predicate or conditional emit was introduced.
- `retire_compact_aliases_t` keys only on `compact`. Its compact1 action
  invalidates exactly `dl`, `cb0`, `cd2`, `ctfirst`; default `NoAction` preserves
  ordinary traffic. Its single common call replaces the old flag-table call.
- Final native/prepared selectors retain all physical `u_*`, IP and provenance
  operations. Only their four duplicated logical-alias invalidations move to
  the common cleanup.
- The unreachable E `tcp_ctl` checksum branch/instance and its now-orphaned
  E metadata bit are removed. The x-side `tcp_ctl` remains unchanged.

The removed E branch was unreachable in the current parser/control: only
`compact_alias` can make `cd2` valid, ordinary provenance paths cannot reach
that state, and E never creates `cd2` or changes `compact`. Old flag-table
compact rows always selected `ctl=0`; ordinary reachable packets have
`cd2.valid=false`. This is a source reachability result, not an assumption
that receivers ignore protocol bytes. Ordinary unexpected IP112/LEN21 input
continues to be tested against canonical admission/disposition.

## Verification performed

The new producer/cleanup tests fail before the P4 edit: flags are not initialized
at their producers and the late global flag table remains. The separate
ordinary-`cd2` reachability proof already passes before removal.

Fresh `python -m unittest lin.test_sbo_pre_t -q` runs33 tests:31 successful
checks and the same two historical diagnostic expected failures. Those two
remain failed rejected designs, not passing behavior gates.
`python -m py_compile lin/test_sbo_pre_t.py` also succeeds.

The new checks execute relevant P4 assignments for482 sequences: ordinary and
compact parsing, no verdict, each of15 `changed`/`pad` producing actions, and
every pair of those actions. They compare all reachable checksum-enable
results with the actual frozen14 flag rows, including fallback defaults.
They also compare old/new selector validity composition for both views and
all16 subsets of logical-alias validity. Existing tests still reconstruct
byte-exact native49/prepared60 images for transport sequences and statuses.

Additional source comparison confirms all retained E table keys, row order,
actions/default declarations are unchanged. Every retained action differs
only by the enumerated checksum writes or selector alias removal. E apply
order is byte-identical after substituting the cleanup call for the old flag
call. Outside E parser/control/deparser and the explicitly authorized orphan
metadata field, source matches actual16 after comments/whitespace are removed;
root's newer explanatory x comments remain present.

## Pending acceptance

Root owns the fresh SDE build, final resource comparison, model integration
and receiver gates. The compiler may still place cleanup or checksum encoding
too late, or reject PHV/action constraints. No stage saving follows from these
source tests alone. If placement still exceeds10, inspect that actual result
before considering a control split; preserve the original entry predicate
because `isn_access` can change `life_bad` during the mapper body.

Earlier failures remain relevant: compound metadata deparser predicates and
conditional emits were rejected; full prepared-only parsing exceeded160B;
prepared-only nongrant handling did not preserve native forwarding. This
checkpoint reuses the qualified private-carrier structure and both prebuilt
views rather than reopening those approaches.
