# Independent source review: compact17 E checksum flags and alias retirement

This review covers compact17 only. No P4, test or initialization files were
changed. The existing source-test suite was run; this reviewer ran no compiler
or model. Only this note was written. Later retirement-placement experiments
need their own review and cannot inherit this result automatically.

## Identity and conclusion

Compared the current P4 while its raw SHA-256 was
`feb21cf7f6c40452cc3c433c6c01f0998b2e6164bfde9be58a9626858a3fb8c7`
against frozen compact16 at
`results/builds/lin_sbo_compact_16/source/response_only_sbo_compact_view.p4`,
SHA-256 `3bd34f64d5bfead090152355e60f3cad0ad043ec685fab9922c5af399d6641d0`.

No source-level correctness blocker found in this bounded delta. It preserves
the old reachable checksum choices, remaining checksum operands, physical
view selection and state/classifier decisions. This is not a model or
receiver-equivalence result.

The root subsequently reported actual compact17 compilation exit 0, with E
still at 11 stages against the ceiling of 10 and x at four. The common alias
retirement stayed at stage 9 and compiler-generated resets at stage 10.
Therefore compact17 remains a **failed resource gate**. That result was
reported from the root's actual compile; its compact17 snapshot/reports were
not yet present locally when this review note was written. A read attempt for
that missing snapshot failed before performing any artifact checks. The
source comparisons below used the repeatedly hash-verified live compact17
source and the retained compact16 source, not an invented compact17 artifact.

## Checksum flag coverage

Parser initialization at source 767-774 sets all three surviving checksum
flags to zero. `compact_provenance` at 778-782 sets compact mode and native
compact checksum selection together. The parser has no other compact-mode
writer. Thus ordinary early accept/reject paths retain the old no-update
selection, while compact parse prefixes retain the old native compact
selection until a prepared-view verdict occurs.

Every producer of `changed=1` or `pad=1` is covered. Independent assignment
inventory found only parser zero-initialization and these 15 producer actions:

- `ctl_released` and `read_eligible`.
- `out_commit`, `out_replay`, `out_translate`, `out_zero`, `out_stale`,
  `out_reset_front_rd`, and all four `out_zero_img_*` actions.
- `rev_translate`, `rev_withhold_zero`, `rev_withhold_open`.

The 13 changed producers add only `checksum_plain = compact XOR 1`. The two
pad producers clear native compact selection and set prepared compact
selection to `compact`. No later producer resets `changed` or `pad` to zero.
Starting from parser initialization, these preserve the reachable invariant:

```text
checksum_plain     = changed AND NOT compact
checksum_compact_n = compact AND NOT pad
checksum_compact_p = compact AND pad
```

That is the old final formatter's selection on reachable header states. It
also covers a path that skips every mapper action, and multiple producers
executing on the same packet. Source tests execute zero, one and two producer
sequences for both formats, starting from the actual parser assignments.

## Why the ordinary control checksum branch is dead

The only E parser state that makes `cd2` valid is `compact_alias` at 808,
which assigns the prepared alias from `u_pdl2`. Ordinary provenance parsing
cannot reach that state. E itself never extracts, assigns or validates `cd2`.
Compact mode is never cleared later. Consequently, ordinary packets cannot
have valid `cd2`; compact packets always chose one of the compact checksum
branches regardless of alias validity. The old `checksum_ctl` branch is
therefore unreachable, rather than a removed native-response capability.

The remaining update tuples are exactly unchanged for `ip_new`, `tcp_plain`,
`tcp_compact_n` and `tcp_compact_p`. No DNP3 bytes, CRC constants, checksum
residual terms or byte parity changed. The ordinary native SBO/READ paths keep
their old plain checksum logic whenever an original changed producer runs.

## Alias retirement and fallback paths

`retire_compact_aliases_t` at 980-982 invalidates exactly `dl`, `cb0`, `cd2`
and `ctfirst` when compact mode is true; its default is `NoAction`.
The call at 1409 is at the common end of the E apply block, outside lifecycle,
connection and classifier branches. The two physical-view selectors remain
after it and still depend on the original late `pad` verdict.

This preserves these source cases:

- **Commit/replay:** the original classifier and its priority are unchanged.
  Only the original commit/replay actions select prepared compact checksum
  bytes; stream expansion is not committed from connection enablement alone.
- **Native non-grant/stale/zero/reset:** original classifier outputs remain
  intact. Compact native selection stays active and original native IP
  length/checksum restoration remains in `select_compact_native`.
- **Unknown connection or lifecycle fallback:** common retirement still runs
  even when mapper actions do not. The same compact selector then runs as in
  compact16, with the parser-seeded native checksum unless an original pad
  producer ran. Drop decisions are unchanged.
- **Ordinary READ/native traffic:** compact mode stays zero, so retirement
  does nothing and the original logical headers and checksum behavior remain.
- **Parser failure/partial compact parse:** the mode/flag initialization and
  common retirement compose to the same selections/invalidations as before.
  This is a source-prefix equivalence argument. It does not establish safe
  receiver behavior for truncated carriers or claim new parser-error handling.

Retirement followed by either selector produces exactly the old selector's
header validity result for every combination of the four alias validity bits.
It does not invalidate physical `u_*` views, IP/TCP headers, provenance or
metadata itself. No logical alias is used by a remaining compact checksum
tuple. Ordinary checksums still read their aliases because ordinary retirement
is a no-op.

## Independent checks and verification limits

Fresh `python -B -m unittest lin.test_sbo_pre_t -q` completed in 4.135 seconds:
33 tests, 31 successful and two documented historical expected failures.
Those expected failures retain rejected diagnostic designs; they are not
passing behavior gates.

Additional read-only assertions against the pinned compact17 bytes confirmed:

- All 27 E RegisterAction bodies are exact against compact16.
- Every surviving E table is byte-identical, including classifier rows,
  defaults, register-access tables and priorities. Only the checksum formatter
  table is replaced by the compact-only retirement table.
- The entire E apply block is exact after replacing its one final formatter
  call with the retirement call. Register access and classification order did
  not change.
- Each changed existing action preserves all original assignments after the
  new checksum flag assignments or moved alias invalidations are removed.
- The E parser is exact after removing the new checksum flag assignments.
- The existing tests' compact14 E reference is applicable: compact14
  and frozen compact16 E control/deparser regions are identical.
- N and T controls are exact. The only non-E x differences are comments.

Relevant existing source checks are
`test_checksum_flags_do_not_depend_on_compact_view_invalidation` at 453,
`test_e_checksum_flags_execute_at_original_producers` at 628, and
`test_e_ordinary_cd2_checksum_branch_is_unreachable` at 674 in
`lin/test_sbo_pre_t.py`. They check common-path retirement, selector
composition, producer assignments and conservative ordinary parser reachability.
They interpret source; they do not execute target registers, parser errors,
actual packet release or TCP progress. Those model/receiver gates remain
required independently of this review and the failed resource result.
