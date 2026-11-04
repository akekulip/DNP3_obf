# Isolated software receiver gate

Run on Linux with the retained unchanged `full_read_gate` OpenDNP3 endpoint:

```
python3 -B lin/software_receiver_gate.py run --binary /path/to/full_read_gate --output evidence/receiver_01 --reads 4
```

The runner records its parent network namespace identity before `unshare` and
requires the child identity to differ. It rejects any child namespace with an
interface other than loopback. It does not inspect the host PID 1 namespace,
which a user namespace may not have permission to read.
The outstation listens only on 127.0.0.1:20000 and the proxy on 127.0.0.1:20001.
It runs native and prepared integrity READs against the large software fixture.
No SELECT/OPERATE is issued.

The fixed streaming transform emits its 316-byte first piece as soon as the
original 292-byte complete frame has arrived. It does not wait for the second
frame. The second 85-byte frame becomes 93 bytes. All original application bytes
remain in their input child. An unexpected continuation after partial output
causes a connection failure; it cannot silently revert to native bypass.
These lengths describe complete-frame transform/send chunks. This runner does
not measure how the kernel segments those chunks on either TCP connection.

The master binary is unchanged. Verification compares its recorded original
point values/flags and task/IIN outcomes against a fresh native run. It checks
the five synthetic G1V2 indices 1024–1028 explicitly. If they are delivered,
the result reports delivery rather than claiming the master ignores them.

This is a software receiver gate with two kernel TCP connections. Its successful
completion cannot prove P4 native/output sequence mapping, ACK translation,
ACK+D release scheduling, or P4 progress under delayed/lost ACKs and zero
windows. Those gates remain separate and must not be filled from this result.
The binary hash alone does not establish its source identity; the retained
build manifest must be checked separately by the integration owner.

The local unit tests exercise stream cuts, CRC rejection, transport wrap,
single-fragment preservation, early first-child output and bad continuations.
They are framing tests, not receiver observations. Fresh execution outputs are
written only by the runner; no receiver result is assumed here.

An ordinary timeout/error signals cancellation and shuts down both proxy
directions. Receive loops use bounded 200 ms socket waits and check cancellation;
they do not rely on cross-thread close interrupting a Windows receive. The
socket owner closes its sockets after joining the transfer threads.
Namespace-guard tests verify
that missing/unchanged parent identities and extra interfaces are rejected
before changing link state. Real socket-pair tests check cancellation of two
blocked production receive loops, including a case where shutdown cannot wake
them. The failed first namespace run and the first full local unit run's
Windows cancellation failure remain separate;
this fix does not retroactively turn it into a successful receiver test.
