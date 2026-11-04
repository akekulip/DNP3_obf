# Ingress packet-length legality probe

`p4/probes/ingress_packet_length.p4` is a new standalone TNA program for one
narrow question: can the installed SDE 9.13.2 compiler implement the ingress
packet-length method when its result controls a real admission decision?
It does not modify N, E or the frozen shared-CRC probe. No compiler/model
or network execution was performed by this task.

The ingress parser extracts only its intrinsic header, skips port metadata,
and stores `pkt.length()` in a 32-bit metadata field. Ingress drops unless
that field is exactly 292. The normal output is port 9 with egress bypass;
no native header or payload byte is extracted, created or rewritten. There
is one pipeline and no ownership state, recirculation or protocol processing.
The control comparison and drop effect keep the result live, rather than
testing an unused method call that an optimizer might erase.

The 292 constant expresses the intended native input size. It does not
establish what the target method counts. If compilation succeeds, intrinsic,
port-metadata and FCS accounting still require an actual model observation;
an all-drop model result is not evidence of correct length semantics.

## Why this is separate

The actual shared-CRC SDK02 report has SHA-256
`55290fadf1b66a1a3ba24ecd41b04f848b23af2afcfb0e8ae88aed0157e0043b`.
It records 380 passing cases, a failure at case 381 and six unrun cases.
The failed case is `policy0-sample0-truncated-291-p64-0`: 291 native bytes
were sent, the model ingress log contains those bytes plus four zeros,
and an output with two diagnostic bytes plus the exact 291-byte input was
captured despite the expected drop. This is a failed component gate.

The retained raw log at offsets 16307398–16353164 shows the parser extracting
tail CRC `0x9300`: its missing final native byte was supplied by the first
zero FCS byte. The phase-0 CRC/anchor checks then pass because that phase
does not validate the tail CRC. The existing parser-error condition is
present in the compiled context, but extraction of 292 bytes did not reach
beyond the model's 295-byte buffer. That condition alone cannot establish
that 292 original native bytes existed.

The installed TNA ABI retained in compiler frontend IR exposes no ingress
packet-length intrinsic field; its egress intrinsic has `pkt_length`. The
coordinator checked installed `core.p4`, which declares the packet-length
method with a warning that some architectures may not implement it. A
declaration is not evidence that this compiler/target implements the call.
The [P4 specification](https://p4lang.github.io/p4-spec/docs/P4-16-v1.2.2.pdf)
also explicitly permits this limitation for targets that start processing
before the full packet has arrived. The current upstream
[Tofino TNA base header](https://raw.githubusercontent.com/p4lang/p4c/main/backends/tofino/bf-p4c/p4include/tofino1_base.p4)
shows the same ingress/egress field distinction; it is supplemental evidence,
not a substitute for the installed SDE compiler run.

## Fresh checks and required next evidence

`python -B -m unittest lin.test_ingress_packet_length`: **3 source-contract
tests passed**. They check the live parser-to-admission dependency, native
payload preservation and absence of state or an extra pipeline. The initial
test run failed before the new P4 source was added. These checks do not
execute or emulate the target method.

The coordinator owns the fresh SDE 9.13.2 compile and its original artifacts.
An unsupported-call diagnostic is a useful failed legality result; do not
replace it with a fabricated length field or remove the comparison. If
unsupported, the next design needs actual egress length validation before
any authority that depends on native completeness is mutated. For the tiny
stateless CRC diagnostic, its existing same-pass egress could perform that
guard. This would not establish that a guard after N ownership mutation is
safe. Native length, output diagnostic growth and the target's FCS accounting
must remain distinct and be verified from actual egress intrinsic dumps.
No expected drops, packet inputs or absolute checksum claims are relaxed.
