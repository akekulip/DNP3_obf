# P4 dataplane

## Current lab implementation · November 30, 2026

The current [matched metadata source](matched_integrity/metadata_candidate.p4), SHA-256 `7ac58866e589418eece08228a47448541f19689b4a4d588731cc74aa41428b5d`, is the one-Tofino image used in the [30 November hardware campaign](../results/matched_metadata_hardware_20261130/README.md). Generate it with `../scripts/matched_integrity/build_metadata.py` from the sealed matched source. It preserves the incoming TCP-checksum check and genuine point bytes, bounds held ACK/reply fallback at 300 ms, and sets DF with IPv4 ID zero on protected atomic relay packets. The master receives responses directly from this one switch at the outstation. The eight full unfiltered PCAPs, SDK reports, compiled image and switch-restoration receipts are in the result record. The image recognizes two captured integrity READ layouts and still inserts synthetic points; production-master acceptance and device-model indistinguishability have not been established.

## Previous safety image · November 29, 2026

The preceding [matched integrity source](matched_integrity/safety_candidate.p4) runs in two pipelines on one Intel Tofino-1 at the outstation. It recognizes the two tested integrity READ layouts, validates the original TCP checksum before rewriting, preserves genuine point bytes, and bounds held ACKs and replies to about 100 ms. It uses a configured 5 ms ACK-to-first-READ-response gap in the hardware run. SELECT and OPERATE keep native replies and timing. Generate this exact source from the sealed `matched_integrity/response_only.p4` with `../scripts/matched_integrity/build_safety.py`; the output must be named `response_only.p4` when compiling with the pinned SDE profile. The earlier source remains a reproducible historical image.

The exact compiler manifest, artifact hashes, SDK fault and workload reports, full hardware captures and limits are in [the hardware record](../results/matched_safety_hardware_20261129/README.md). This is a fixed integrity-READ profile. It does not hide plaintext values or validate the synthetic points on a production master.

The rest of this file describes the earlier fixed-target line. Its editable source is `response_only.p4`, which targets an Intel Tofino-1 switch (TNA architecture) and
compiles with `bf-p4c` from SDE 9.13.2. The switch sits inline between a DNP3 master and one outstation (tested on a
SEL-751 relay). It hides two features of the outstation's responses from an on-path observer: their size, by padding
READ responses to a fixed size per class and reframing SELECT/OPERATE responses, and their timing, by releasing every
response a configured gap D after the response-ready ACK. The endpoints are not modified.

`profile_template.json` holds the supported endpoint and encoding data that source is built against. Its last
candidate build and source SHA-256 are named in `HANDOVER.md`.

## Pipeline layout

The program uses both pipes of the switch (`Switch(p0, p1)` at the end of the file).

| Pipe | Part | Controls | Role |
|---|---|---|---|
| p0 ingress | N | `n_IgParser`, `n_Ingress` | Request and connection lifecycle: TCP ACK normalization, the per-connection epoch, client and server sequence banks, owner state, and one work cell (`n_ExpectedWorkRecord`) that admits one unit of work at a time by generation and phase. A frame that finds the cell held is retried through the recirculation port within a fixed budget (`busy_t`); SYN, SYN-ACK and replay frames are dropped instead |
| p0 egress | E | `r_EgParser`, `r_Egress` | Response eligibility, sequence and ACK mapping between the native and padded streams, and the SELECT/OPERATE response images |
| p1 ingress | T | `t_IngressParser`, `t_Ingress` | Timing (`response_ready_ack_d_no_j_v3`): the relay's ACK is committed when the response is ready, and the response leaves after the configured gap D. ACKs and responses are held in queues 6/4, with blockers in queues 7/5, and released by packet-generator timer events |
| p1 egress | x | `x_EgParser`, `x_Egress` | READ padding: the prefix for the two READ classes (mixed and integrity) and the IPv4 and TCP checksum updates |

Device ports are compile-time constants: the master on dev9, the relay on dev64, front-panel loops on dev48, dev180
and dev182 (MAC loopback set by the installer), and internal recirculation on dev68 (pipe 0) and dev196 (pipe 1).
`scripts/hardware/build_ports.py` checks the compiled constants and port roles. The relay cable must sit in the cage
that maps to dev64.

## Runtime settings

The four evaluation arms (off, timing only, size only, timing and size) use one binary. Timing is set at runtime by
its gap, budget and enabled flag (`scripts/hardware/t_config.py`). Padding is set by the installer's `--pad-enable`
on the E connection row.

## Build

```bash
python3 scripts/build.py p4/response_only.p4 results/builds/<label>/compile_local \
    --compiler "$SDE_INSTALL/bin/bf-p4c"
```

`build.py` runs `bf-p4c --target tofino --arch tna -g` and writes a manifest with the compiler version, the SHA-256 of
every artifact, and stage use per pipe. It never loads or configures a device. `scripts/profile.py` packages the
source with its profile. The model gate (`scripts/model/`, 17 drivers on the SDE tofino-model) qualifies a build before
any hardware use.
