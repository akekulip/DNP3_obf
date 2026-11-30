# No-synthetic-point representation replay, 30 November 2026

This is an **offline receiver experiment**, not a Tofino result. For each relay, the script takes eight native integrity READ replies from the full one-Tofino master PCAP in `results/matched_safety_hardware_20261129/off/`. Mask bits 0–2 choose whether the existing G1V2, G10V2, and G30V4 range headers use 16-bit start/stop indices instead of their native 8-bit fields. Each chosen change adds two application bytes. No object instance, point index, value, or quality byte is added or changed. Every output frame is rebuilt with valid FT3 CRCs and replayed into a local OpenDNP3 master that issues the captured READ. The per-mask JSON files contain the bound capture hash, sizes, task outcomes, delivered point comparisons, replay edits, and stack error counters.

| Relay | Eight mask outcomes | Application bytes across masks | Link bytes across masks | Extra points |
| --- | ---: | --- | --- | ---: |
| SEL-751A | 8/8 accepted | 109, 111, 113, 115 | 134, 136, 140, 142 | 0 |
| SEL-787 | 8/8 accepted | 113, 115, 117, 119 | 140, 142, 144, 146 | 0 |

All 16 replays delivered every original point and value exactly, with zero OpenDNP3 link and transport error counters. Replays adjust only application sequence and CRC bytes needed to answer successive scans. The source is `scripts/analysis/representation_master_replay.py`, with the strict qualifier recoder in `scripts/analysis/representation_padding_probe.py`.

This demonstrates one standards-encoded way to vary response lengths without synthetic measurements. It does **not** establish a useful privacy distribution: uniform choice over all eight masks leaves different size distributions. It also does not establish Tofino resource fit, configured master database behavior, or plaintext device indistinguishability. A DNP3 parser still sees the genuine point ranges and values. The next hardware gate is a compiled qualifier rewrite with live-value and receiver checks, not a claim from this replay.
