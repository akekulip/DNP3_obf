# Architecture correction for Dr. Lin

This brief distinguishes the pinned c72 implementation from the intended offline candidate. No switch deployment or new hardware qualification is represented here.

## What the current code actually does

Physical pipeline numbering does not give the order in which a protected response is processed. The P4 binds N ingress and E egress to physical pipe 0; T ingress and x egress belong to physical pipe 1. A supported response follows **N → x → T → E** through the configured internal handoffs.

```mermaid
flowchart LR
    IN[Native response] --> N["N · pipe 0 ingress<br/>connection, request and epoch admission"]
    N --> X["x · pipe 1 egress<br/>READ object padding and framing"]
    X --> T["T · pipe 1 ingress<br/>genuine ACK commitment and D threshold"]
    T --> E["E · pipe 0 egress<br/>stream mapping and final release"]
    E --> OUT[Master]
```

This is the response path, not a complete diagram of every ACK, blocker, retry and teardown traversal. Those paths remain part of the implementation and resource cost.

| Response | Sizing in c72 | What remains to change |
|---|---|---|
| Supported mixed/integrity READ | x constructs the padded DNP3 representation before T | Preserve the existing byte images and ordering |
| Guarded SELECT/OPERATE | E reframes the native 49-byte response as 60 bytes after T | Move preparation to x while preserving E's actual commit/replay decision |
| Two-piece large READ | Not supported by the canonical one-child profile | Add persistent two-child ownership, preparation, release and stream mapping |

Consequently, “move sizing before timing” is a specific correction for control-response construction and the new split-response path. It is already true for the supported READ padding. Moving physical pipe labels alone would not implement the requested change.

E's eligibility is mutable transaction state, not merely a connection's padding-enable bit. An early padder must not forward an expanded control image if final E would have forwarded a native nongrant image without committing its expansion. The offline candidate must preserve that distinction and keep commitment at final release; it is not qualified by moving the CRC calculation alone.

## Protocol units and the padding procedure

```mermaid
flowchart LR
    P["Native TCP pieces"] --> U["Decode one application fragment<br/>object headers, typed points and framing"]
    U --> S["Choose a legal construction<br/>existing group/variation types first"]
    S --> R["Serialize prepared pieces<br/>transport, link lengths, CRCs and IP/TCP lengths"]
    R --> H["Apply one response threshold<br/>H = genuine ACK commitment + D"]
    H --> O["Release in native-child order<br/>then commit stream mapping"]
```

The units have dependencies. Measurement bytes, point indices, object qualifiers, application controls, transport sequence and CRC boundaries cannot be shuffled independently. READ padding may add declared synthetic static points under an approved fixture policy. SELECT/OPERATE responses must preserve their command response octets; their existing size adjustment uses reframing rather than invented measurements or commands.

The offline planner inventories the complete application fragment before searching. The requested increase is an encoded-byte increase: an object header, a transport or link header, and a newly crossed 16-byte CRC boundary all affect reachability. A point width alone is not the optimization weight.

The bounded search first considers the existing group/variation types, with legal qualifiers and index ranges. It may extend a current object only when its semantics and range permit that; otherwise it adds a separate object header of an existing type. Another approved type is considered only if no existing-type construction reaches the exact requested target. “Unreachable” and “unsupported” are distinct results. A broader software catalogue is not a claim of broader P4 support.

## The split READ that must be qualified

The archived native response contains complete DNP3 link frames of 292 and 85 bytes in two existing TCP pieces. It carries **one application fragment**, including a counter point whose octets continue across the link-frame boundary. This is a valid positive continuation case; it is different from a TCP cut inside an incomplete link frame.

The frozen candidate construction is `[292,85] → [316,93]` TCP payload bytes, with prepared DNP3 link frames `[24,292,93]`. The application header occurs once. Native application bytes stay in their original input TCP child, and both children gain declared padding. The historical 377→401 prefix-only construction remains a diagnostic, not acceptance of this 377→409 design.

One genuine ACK commitment establishes `H = ACK commitment + D` for the response. Child 0 can release after H once it is prepared. Child 1 can release after H once it is prepared and child 0 has released. D is not restarted for child 1, and the switch must not wait for the whole response before releasing a ready first piece. No proxy TCP ACK or application CONFIRM is introduced.

This distinction matters empirically. The archived software capture has a median 41.149376 ms gap between its two native pieces. In every matched pair, a client ACK covering the first piece appears before the second piece. The causal mechanism remains unconfirmed. A late second piece therefore remains visible in **completion** timing, even if the first piece follows the configured ACK-to-release threshold.

## Evidence and remaining qualification

Baseline source: `p4/response_only.p4`, SHA-256 `97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`.

Code anchors in that pinned source:

- Pipe bindings: lines 2254–2256.
- N-to-T handoff port and event routing: lines 82, 230 and 496.
- x's two exact READ profiles and prefix construction: lines 2185–2221; x emits the rebuilt headers at lines 2249–2251.
- E's control response reconstruction: `ctl_eligible` at line 1150, applied at line 1276 after the output decision.
- T's held-packet export and response completion logic: lines 1866–1874 and 1903–1925. The current single-child completion state cannot simply be reused as two-child completion.

The source defines the profile as “one TCP child; whole input only” in `p4/profile_template.json:4`. The archived complete-fragment and native-capture sources are retained under `evidence/archive/`. The fresh sequence/ACK gap derivation is in `evidence/analysis/archived_gap.json` and can be reproduced by `python3 lin/analyze_archived_gap.py`.

Connection-start recovery, independent control-response wrap/recovery qualification and window/keepalive behavior remain known c72 limitations. They must be carried into the candidate report rather than cleared by a structural padding check. Compilation, resource limits, two-child model behavior and genuine TCP progress remain separate acceptance gates. Receiver acceptance of the new prepared image is also a required gate, not a consequence of choosing reserved indices.
