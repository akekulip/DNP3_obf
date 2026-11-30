# Matched ADD/SPLIT review candidate: SDK model results

November 29, 2026. The first candidate below fixes three defects that the review found in the hardware-qualified source (`p4/matched_integrity/response_only.p4`, SHA-256 `f3a16d8a…`). It has run only in the Tofino SDK model. It has not run on the switch, and it does not replace the qualified build.

`scripts/matched_integrity/build_review_fixes.py` generates the candidate from the sealed source. Its SHA-256 is `4564476b69d44ad37ed0894d163de35651d002d7062fb4993f248db28ccacd1c`, and `tests/analysis/test_matched_integrity.py` pins that hash.

| Fix | Defect in the sealed source | Change |
| --- | --- | --- |
| `generation_wrap` | `gen_admit` and `gen_bump` stopped at 0xffff, and REQUEST and OPERATE were then dropped | The counter wraps inside 1–0xfffe. Every use is an XOR-equality test, so nothing depends on it growing |
| `tail_crc_check` | The final block's CRC was recomputed without checking the relay's CRC, so a corrupted tail was re-signed | `t_Ingress` checks the tail CRC first. On a mismatch the reply is forwarded unrewritten and the master rejects it |
| `every_sequence` | Only replies at application sequence 0–4 were admitted, and the ADD/SPLIT choice was drawn once per sequence slot | One admission row per relay, matching FIR and FIN. The decision register keeps {application control byte, choice} per relay, so a retransmission reuses its choice and a new reply draws again |

## Compile

The candidate compiles with SDK 9.13.2 (`compile/manifest.json`). Stage use is unchanged at 10/12 in pipe 0 and 12/5 in pipe 1. In pipe 1 the mean per-stage SRAM use fell from 5.94% to 4.90%, and TCAM rose from 10.07% to 11.81%, because the two admission tables became ternary (`compile/p*/mau.resources.log`).

## SDK model runs

`scripts/matched_integrity/model/run_long_session.sh` packages a source with the harness packager, using the sealed build's own profile template. It then runs `long_session_witness.py` in the private SDK model with timing enabled.

Each READ checks:
- the held ACK and the full compiled gap;
- that both IP and TCP checksums are valid;
- the wire pattern, and that the decision register matches the wire and is keyed to that reply.

The relay replies are the captured native replies, re-encoded with each READ's application sequence.

| Run | Source | Checks | Result |
| --- | --- | --- | --- |
| SEL-751A, 20 READs, generation preset 0xfffb | candidate | 362 of 362 | All 20 READs rewritten across sequences 0–15 and the sequence wrap; admissions cross the generation wrap; both patterns drawn |
| SEL-787, 20 READs, generation preset 0xfffb | candidate | 362 of 362 | Same |
| SEL-751A, 8 READs, corrupted tail at READ 6 | candidate | 154 of 154 | READ 6 forwarded byte for byte with its bad CRC; the other seven rewritten |
| SEL-751A, 20 READs, generation preset 0xfffb | sealed | fails at READ 2 | The request is dropped when the generation reaches 0xffff (the defect `generation_wrap` fixes) |
| SEL-751A, 3 READs, corrupted tail at READ 1 | sealed | fails at READ 1 | A 134 B reply whose block CRC fails at byte 118 leaves as a 167 B ADD frame with valid CRCs (the defect `tail_crc_check` fixes) |

On the SEL-751A, READ 0 and READ 16 share application sequence 0 and drew SPLIT and ADD, so the choice is no longer fixed per sequence. Reports, session logs and consoles are in `model/`. The compile manifest and the sealed-build reports name lab home directories.

## Matched object layout (candidate `519a6d58…`)

Equal sizes did not hide the relay, because the object headers differ: G30V4 0–20 on the SEL-751A and 0–22 on the SEL-787. Philip chose to close this on the single Tofino at the outstation. A fourth fix, `matched_object_layout`, makes the SEL-751A recipes take the SEL-787 layout exactly:
- the G30V4 range becomes 0–22 for ADD and 0–21 for SPLIT, with point 22 in the continuation frame, as on the SEL-787;
- the switch adds points 21–22 with value 0;
- the SEL-751A's padding becomes the SEL-787's.

Frame sizes stay 167 B and 154 + 20 B. The master receives the added points and the padding and ignores points it did not configure. There is no second switch and no restoring step.

The full candidate SHA-256 is `519a6d580daecded9f74227de0888a820c73115c7b5ffe6ee6f4df433b3782bf`. Its compile resources equal those of `4564476b…` (`layout_compile/`). In every model run below, the relay replies carried a nonzero analog value unique to each READ and point, so the SEL-787's genuine points 21–22 were nonzero.

Every READ was checked for:
- the timing and register checks above;
- an object layout equal to the SEL-787's for that action;
- every genuine point exactly once with its original bytes;
- extra points only as padding at index 1024 and above, or as the SEL-751A's added G30V4 21–22 with value 0.

| Run | Checks | Result |
| --- | --- | --- |
| SEL-751A, 20 READs across both wraps | 462 of 462 | 10 ADD and 10 SPLIT; every layout equal to the SEL-787's for that action; all genuine values delivered unchanged |
| SEL-787, 20 READs across both wraps | 462 of 462 | 12 ADD and 8 SPLIT; same checks |
| SEL-751A, 8 READs, corrupted tail at READ 6 | 189 of 189 | READ 6 forwarded unchanged with its bad CRC; the other seven pass the layout and value checks |

The layout no longer names the relay, but the measurements still can. Analog values are plaintext and device-specific. In the 29 Nov native captures, SEL-787 points 21–22 read 10 and 60. The SEL-751A's added points read 0, and its genuine points 18–20 read 0.

## Not done

- **Not yet built:** a timeout for held ACKs and replies; TCP timestamp and IP ID normalization; removal of dead code. The timing release stays as designed: the ACK leaves when the reply is in, and the reply follows after D.
- **Hardware:** neither candidate has run on the switch. The installers in `results/matched_add_split_20261129/evidence/runner/` and the SDK certificate step read the decision register as one byte per sequence slot. A hardware proof of the matched layout needs them updated for the pair register, plus Philip's go.
