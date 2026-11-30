# One-Tofino metadata and hold qualification, 30 November 2026

This is a **hardware** run of P4 source SHA-256 `7ac58866e589418eece08228a47448541f19689b4a4d588731cc74aa41428b5d` on one Tofino at the outstation. The relay enters port 64, the master receives on port 9, and port 10 is an ingress capture copy only. The master and both relays were unchanged. The candidate derives from the matched-layout safety image and adds protected-flow IPv4 atomic ID normalization plus a 300 ms fallback for held ACK/reply expiry. It retains the existing matched ADD/SPLIT response recipes and 5 ms ACK-to-READ-reply gap. This is **not** a general device-indistinguishability or production-master plug-and-play result.

## Exact campaign

Each relay ran NOMAD off and on, sequentially. Each arm used one TCP connection, two batches of five integrity READs, and a G12V1 SELECT/OPERATE pair at points 1 and 3 after each READ, at the common two-second transaction cadence. Both capture interfaces ran full, unfiltered `tcpdump` with snaplen zero; the eight original PCAPs and capture receipts are under `off/` and `both/` in this directory. The master and passive ingress copies are separate PCAPs. All eight capture receipts report zero kernel drops and no interface drops. The four `audit.json` files bind capture hashes, decode every DNP3 link frame and CRC, pair all 30 transactions, and compare genuine point indices, values, and flags to ingress. `comparison.json` checks both relays; `transport_identifiers.json` independently decodes the full master PCAPs. The exact SDK reports, compiler manifest, install/readback receipts, and restore receipts are retained here. The full compiled switch image and complete before/after BFRT snapshots remain on Gambit; `full_workspace_hashes.json` records their SHA-256 values. All four snapshot comparisons changed only counters or port statistics.

| Relay / mode | READ frame pattern | SELECT/OPERATE | Median READ request→ACK | Median ACK→first reply | Median request→complete |
| --- | --- | --- | ---: | ---: | ---: |
| SEL-751A off | 10 × 134 B | 10/10 pairs succeeded | 0.507 ms | 1.966 ms | 3.222 ms |
| SEL-787 off | 10 × 140 B | 10/10 pairs succeeded | 0.468 ms | 1.454 ms | 2.298 ms |
| SEL-751A on | 5 × 167 B ADD; 5 × 154 + 20 B SPLIT | 10/10 pairs succeeded | 7.711 ms | 5.015 ms | 12.725 ms |
| SEL-787 on | 4 × 167 B ADD; 6 × 154 + 20 B SPLIT | 10/10 pairs succeeded | 2.782 ms | 5.017 ms | 7.796 ms |

All 80 SELECT/OPERATE replies have success status for both control points. Successful replies do not establish physical feedback or PRT. The protected ACK→first READ intervals span 5.000–5.037 ms across both relays. The 300 ms fallback was exercised by SDK fault injection, not by healthy hardware traffic.

The master-side PCAPs contain 63 relay-origin TCP packets in each arm. All protected packets have IPv4 ID zero and DF set; the off arms retain native IPv4 IDs and flags. TCP timestamp residues modulo 30 remain distinct (14 on the SEL-751A, 0 on the SEL-787), and source IP addresses are relay-specific. Protected request→ACK and command timing still differ substantially. Thus the ID change closes one metadata leak, not the broader timing or plaintext leak.

**Receiver limitation:** The current ADD/SPLIT image still inserts synthetic points. The independent [OpenDNP3 replay](../matched_master_replay_20261129/README.md) accepted the earlier protected captures but exposed those points to the application callback. This campaign does not prove that an unconfigured production master silently ignores them. A no-synthetic-point qualifier rewrite passed only an [offline master replay](../representation_master_20261130/README.md); it is not in this Tofino image.

The qualification-only command and exact source/artifact pins are in `management/qualification.json` and `results/matched_metadata_candidate_20261129/evidence/build/`. The one-Tofino runner is `scripts/matched_integrity/bench/protected_run.py`. The run returned exit code 0, all four `management/*/restore.json` receipts report `ok: true`, and the restored BFRT snapshots pass `compare_config()` with only volatile counters changed. Full Gambit workspace: `~/Projects/DNP3/results/matched_metadata_hardware_20261130`.
