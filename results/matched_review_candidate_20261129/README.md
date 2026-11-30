# Matched ADD/SPLIT review candidate: SDK model results

November 29, 2026. This candidate fixes three defects that the review found in the hardware-qualified source (`p4/matched_integrity/response_only.p4`, SHA-256 `f3a16d8a…`). It has run only in the Tofino SDK model. It has not run on the switch, and it does not replace the qualified build.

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

## Not done

- **No hardware run.** The installers in `results/matched_add_split_20261129/evidence/runner/` read the decision register as one byte per sequence slot, so they need updating before this candidate can be installed.
- **Not yet built:** a timeout for held ACKs and replies; timing anchored to the request, including command replies; TCP timestamp and IP ID normalization; removal of dead code.
- **Not addressed by any fix:** the READ object ranges still name the relay (G30V4 0–20 vs 0–22, and different padding counts). Equal sizes cannot hide that. Closing it needs a policy choice, for example equal object ranges across relays, which Philip has to make together with the choice about padding points at index 1024 and above.
