# Matched ADD/SPLIT hardware qualification

November 29, 2026

The same sealed Tofino-1 image passed on the SEL-751A and SEL-787. Each protected arm used one TCP connection for five integrity READs followed by five SELECT/OPERATE pairs. The switch applied sizing and a 5 ms timing policy to READ replies. The command exchanges retained their original DNP3 content and lengths. The two relay profiles ran one at a time.

| Relay | NOMAD off | NOMAD on: ADD | NOMAD on: SPLIT | ACK to first READ reply, NOMAD on | SELECT/OPERATE pairs, off / on |
| --- | --- | --- | --- | --- | --- |
| SEL-751A | 134 B, 5/5 | 167 B, 3/5 | 154 B + 20 B, 2/5 | 5.001 ms median (4.999–5.042) | 5/5 / 5/5 |
| SEL-787 | 140 B, 5/5 | 167 B, 3/5 | 154 B + 20 B, 2/5 | 5.001 ms median (4.957–5.003) | 5/5 / 5/5 |

Both protected frame patterns appeared on both devices. The two five-READ samples had 100% frequency-weighted frame-pattern overlap. This is a descriptive result for this workload. A larger, independent sample would be needed to estimate the device-level distributions or classifier effectiveness.

All four captures used full snap length, both directions and no capture filter. The audit found zero kernel drops and zero retransmitted payload segments. Every response passed link CRC and transport reassembly checks. All command replies reported success for G12V1 points 1 and 3. Their request and reply link frames were 45 B and 49 B. The ASIC decision cache agreed with the decoded READs. The switch program, ports, and capture settings were restored after each protected arm.

The timing measurement above is the master-observed interval from the standalone TCP ACK to the first READ reply. The summary also records request-to-ACK and request-to-complete-reply intervals. Native mixed transactions were interleaved. The protected arm scheduled all five READs before the command pairs.

## Build and scope

- Source SHA-256 `f3a16d8aea86d5dcea456f9936fdd31f2584387a2ee4b7bf590d0688a3b7e278`.
- SDE 9.13.2. Ingress/egress stage use was 10/12 in pipe 0 and 12/5 in pipe 1. Both populated 12-stage paths consume the full stage allocation for that path.
- Compiler mean per-stage SRAM / map RAM / TCAM use was 15.31% / 5.90% / 23.26% in pipe 0 and 5.94% / 2.78% / 10.07% in pipe 1.
- The protected READ layouts were G1V2 and G10V2 status blocks plus G30V4 analog inputs. In a split reply, the two DNP3 link frames shared one TCP segment in this workload.
- The hardware test covers the two integrity layouts, successful command delivery and a single active protected connection. Concurrent profiles, broader master compatibility and PRT remain outside this evidence.
- The exact sealed package passed 240 SDK checks for each relay profile before switch installation.

The [machine-readable summary](summary.json) identifies the captures by SHA-256 and records packet numbers. Raw unfiltered captures, SDK receipts and the sealed build are retained in the private Gambit project workspace.
