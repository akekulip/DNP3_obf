# Matched ADD/SPLIT with checksum validation and bounded holds

Hardware run: 29 November 2026. This is one physical Tofino at the outstation. The relay enters on port 64, the master receives forwarded traffic on port 9, and port 10 sends a passive ingress copy to Vision. The relays ran sequentially. The switch returned to its reference program and configuration after each arm; all four restoration receipts report success.

## Exact image and SDK gate

- Generated source: `p4/matched_integrity/safety_candidate.p4`, SHA-256 `d581b215233b7b9847b3bcff1d03b6f9da50ad37b0db23cc46acab5251287a31`. Generate it with `python3 -B scripts/matched_integrity/build_safety.py OUTPUT.p4` from the committed sealed source. The compiler package is archived at `management/switch_167.tar.xz` (SHA-256 `52854160fbd68cb5ef4b6fcc8336acd8411f5338ee6613eaeef7b8e12128ac78`); `management/exact_image/` contains the manifest, input profile and supported profile.
- Intel SDE 9.13.2 compiled the image with exit code 0. Stage use: pipe 0 ingress 10 / egress 12; pipe 1 ingress 12 / egress 5. The compiled artifact hashes and source identity are in `management/qualification.json` and `management/stage.json`. The five full reference-configuration snapshots are preserved byte-exactly in `management/reference_snapshots.tar.xz` (SHA-256 `e3346f5029a2962eaafcce3c33cb2f8f034efc082b579848cc438ef360568987`); extract it from the result root to inspect the original `management/production_before.json` and four `production_after.json` paths.
- The exact-image SDK model passed 520/520 checks for each NOMAD-off relay arm, 613/613 for each NOMAD-on arm, and 613/613 for the SEL-751A mirror-disabled control. The additional invalid-checksum and hold-expiry tests passed 107/107 for each relay. Their reports are `management/sdk_*.json`. A malformed incoming TCP checksum was never accepted as a valid rewritten READ. With a missing counterpart, held ACK and response packets committed after about 100 ms in the model; normal valid READs then recovered. These faults were injected in the SDK, not the live relay campaign.
- `management/qualification_dry_run.json` records the exact hardware argv. The run gate requires passing reports for both faults and all five normal sessions.

## Hardware workload and captures

Each of four arms used one TCP connection, two batches of five integrity READs, and one G12V1 SELECT/OPERATE pair at points 1 and 3 after each READ. The same two-second READ cadence and same capture-enabled image were used in both modes. The eight `off|both/{sel751|sel787}/evidence/{integrity,witness}.pcap` files are full, unfiltered captures. All eight report zero kernel drops. Each arm has 10 accepted READs and 10 successful command pairs. `audit.json` pairs master and ingress transactions, validates DNP3/FT3 framing and CRCs, and compares every genuine point's value and flags.

| Mode | Relay | READ actions | READ link frame bytes | Median request-to-ACK | Median ACK-to-first-reply | Median request-to-complete |
| --- | --- | --- | --- | ---: | ---: | ---: |
| Off | SEL-751A | 10 native | 134 | 0.506 ms | 1.962 ms | 3.159 ms |
| Off | SEL-787 | 10 native | 140 | 0.477 ms | 1.410 ms | 2.468 ms |
| On | SEL-751A | 6 ADD, 4 SPLIT | ADD 167; SPLIT 154 + 20 | 3.365 ms | 5.015 ms | 8.381 ms |
| On | SEL-787 | 4 ADD, 6 SPLIT | ADD 167; SPLIT 154 + 20 | 5.194 ms | 5.011 ms | 10.213 ms |

ADD carries 138 application bytes in one link frame. SPLIT carries 127 + 7 application-fragment bytes in two link frames, sent in one TCP segment. `comparison.json` confirms that the complete object layout is equal across relays *for each observed action* and both actions occurred on both relays. Independently rerunning `scripts/matched_integrity/bench/audit_witness.py` on the eight PCAPs reproduced all four audits and the paired comparison. All four restoration receipts in `management/*/restore.json` report success.

## Scope and limits

This build recognizes the two tested integrity-READ reply layouts and matched command profile; other replies are outside this result. SELECT and OPERATE retain their native reply bytes and timing. The switch adds G1V2 and G10V2 at index 1024; for the SEL-751A it also inserts zero-valued G30V4 points 21 and 22 to match the SEL-787 layout. The custom master accepted the test workload, but effects on a production master's database, alarms or historian were not tested. Plaintext measurement values, addresses, request-to-ACK and command timing, TCP timestamps and IP IDs may still distinguish the relays. Ten READs per arm show both actions and their observed counts; they do not establish equal action probabilities or device indistinguishability. The hold timeout and bad-checksum behavior were proved in the SDK model, while the hardware run exercised ordinary valid traffic.
