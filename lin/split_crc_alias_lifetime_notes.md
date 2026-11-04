# One-pair PHV lifetime-alias experiment

Status: source/software checks passed; no SDK compile or model result for this new probe is recorded here. The production N source is unchanged. This is a separate legality and byte experiment, not a claim that N fits or that its protocol path works.

## Reason for this bounded experiment

Root reported the unchanged N18 standard build timed out at 600.036 s and its separate official `--quick-phv-alloc` diagnostic timed out at 240.005 s. Neither completed PHV allocation or reported an explicit overflow. Those outcomes remain failed compilation gates; this probe does not replace them.

The actual c901 shared-CRC tiny build completed under SDE 9.13.2 in 7.292 s. Its ingress packet fields place 1,576 of the 2,016 raw-block bits in tagalong and 440 in normal PHV; the four CRC views use 576 normal bits. This demonstrates coexistence in that small program, without establishing full-N capacity. It also makes a broad MAU mux over all raw blocks unattractive: those new MAU reads would remove their parser/deparser-only eligibility.

The new hypothesis is narrower: an early, non-emitted CRC input word and a later-only metadata value can share one 32-bit location if the write is forced to follow the early read. A successful tiny experiment would establish only that specific target behavior. It would not establish a useful allocation reduction or a safe full-N alias.

## Exact source delta

The probe derives from `p4/probes/split_crc_shared_lookahead.p4`, SHA-256 `c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043`.

- Rename only `view0` to `split_crc_view0`, matching the intended N field name.
- Add one 32-bit metadata field, `m.split_probe_start`, without parser initialization.
- Add exactly `@pa_alias("ingress", "hdr.split_crc_view0.w0", "m.split_probe_start")`.
- Add one late table keyed by the existing phase and all four computed CRC results. Its four admitted rows write a distinct 32-bit action parameter to the metadata field.
- Append that field to the diagnostic header, after the existing 16-bit raw checksum.

No original parser state, extraction, `tc.subtract`, CRC action/table, raw guard, or native deparser emission changes after the explicit rename. No existing raw/header field gains a MAU consumer to generate the late value. No state bank, additional pass, forced container class, or full-N edit is introduced.

The CRC result keys force the late table to depend on the early hash computations. The later diagnostic assignment depends on the metadata write. The aliased view word has no late read and is never emitted. The source declares `raw_guard` before the late table, but admission safety still comes from the unchanged drop guard; the experiment does not rely on the guard creating a separate hardware dependency.

## Installed SDK guidance

`evidence/compiler_pragmas_01.txt`, SHA-256 `4ce425ff1b1e593429c6fff66cb46c7535dfce3027c588a944860904a40b9fd0`, lines 632-652 documents `pa_alias`. It permits at most one packet/intrinsic field among same-width alias members, merges their constraints, and warns that the compiler does not perform additional correctness checks.

This pair contains one packet field and one metadata field, both 32 bits. No `mocha`, `dark`, or `tagalong` assignment is forced. Actual SDK acceptance, warning review, allocation inspection and byte execution are still required.

## Input and output contract

Inputs stay identical to the compiled c901 diagnostic:

- Port 64: the native 292-byte first frame, using phase 0.
- Port 48: one phase byte 0-3, then the same native frame.
- Other private phase values retain the existing reject branch.

Output remains on port 9 with egress bypass. Its bytes are:

`raw checksum (2 B) | late value (4 B, big-endian) | optional input phase (1 B) | unchanged native frame (292 B)`

| Phase | Required late value |
|---|---|
| 0 | `5a36c9e1` |
| 1 | `a5c9361e` |
| 2 | `17e84bd2` |
| 3 | `e817b42d` |

Each late value differs from its original early word in every retained fixture. These phase-selected constants test overwrite/readback; they do not implement N's native-interval computation. The first two bytes remain a relative diagnostic checksum, without a new absolute-checksum qualification claim.

The frozen shared-CRC SDK driver expects a two-byte prefix and pins the old source, so it must not be run unchanged against this probe. `check_output` in the new focused test module supplies a pure six-byte-prefix oracle for a separately reviewed adapter. It rejects wrong late values, phase/native changes, lengths and cross-visit checksum changes.

## Software verification actually run

New tests were run first without the probe: six failed/errored because it did not exist, while the independent byte-oracle and unchanged-reference checks passed. After implementation, the first run found a Windows default-encoding error reading the UTF-8 SDK guidance. That read now explicitly uses UTF-8.

Final Windows Python 3.12.14 run:

`python -m unittest lin.test_split_crc_alias_lifetime -v`

Eight tests passed in 1.447 s. They check the exact permitted delta; SDK alias shape; dependency and consumer order; all 32 fixtures and four CRC phases; native cursor, subtraction and byte preservation; every raw-block data/CRC corruption in every fixture; tail CRC corruptions; all 292 shorter lengths; private reject syntax; and negative mutations of the output oracle. Phase 0 is checked in public and private input forms.

`py_compile` and Python 3.8 grammar parsing also passed. Python 3.8 runtime execution was not performed locally. These are source/software interpretations, not P4 execution evidence.

## Target gates still open

1. Compile this exact source under SDE 9.13.2. Reject pragma-ignore warnings or actual target failures; inspect the resulting alias fields/containers and warnings rather than assuming the annotation took effect.
2. Execute valid fixtures across all five public/private visits. Require the exact six-byte prefix, correct late value, unchanged input suffix, consistent relative raw checksum and no extra output/traversal.
3. Exercise all original CRC/anchor corruptions, invalid phases and truncations. Do not omit a failed case to obtain a passing report.
4. Keep the prior c901 SDK failure visible: shared-CRC case 381 (`truncated-291`, public phase 0) produced output despite an expected drop. The separate underflow investigation is unresolved here. Software rejection expectations do not close that target failure.
5. Only after target evidence should a separate full-N alias be considered. Full-N lifetime consumers, scheduler ordering, merged constraints, state behavior and allocation remain unqualified.

Root's existing build interface accepts this command from the isolated source root; it has not been executed by this agent:

```text
python3 scripts/build.py p4/probes/split_crc_alias_lifetime.p4 results/builds/lin_split_crc_alias_lifetime_probe_01 --compiler /home/philip/bf-sde-9.13.2/install/bin/bf-p4c --timeout 300 --event-logger
```

## Frozen identities

| File | SHA-256 |
|---|---|
| New probe | `056bb00669e6e894c7de1ce04109a58a10b1e8d3c9997d8e2a764779ef6b8ae8` |
| New focused test | `029301e882835e67c19a77fb62681595038d9730af5de28708b919c9e7ef017b` |
| Unchanged full N18 | `ae9b8b534c117d05cb1252f0b1a184921187f3888cb59f4f85b997717b9a7d6a` |

Only the new probe, its focused test and this note were written. No SSH, compiler/model execution, hardware traffic, dependency installation or commits were performed by this agent.
