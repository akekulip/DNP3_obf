# Shared CRC-lookahead SDK diagnostic

This is a parser/compiler diagnostic for the frozen tiny probe, not full N,
TCP, stream-state, timing or hardware qualification. No P4 or shared helpers
were changed by this driver task. No SDK/model or network run was performed
by this task; the coordinator owns the actual isolated run.

## Frozen input and build requirements

Probe: `p4/probes/split_crc_shared_lookahead.p4`, SHA-256
`c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043`.
The coordinator reported actual SDE 9.13.2 probe02 compilation success
(exit 0, 7.292 s, p0 ingress 3 stages). The driver independently requires
`scripts/build.verify_evidence` on the original package, matching source
closure, successful original compiler manifest/artifacts, SDE 9.13.2 and
the single p0 pipeline before sending any input. It does not create or
substitute compiler evidence.

The original READ fixtures are loaded through the pinned existing loader:

- Policy 0: `aa98ed4c8bdea04128b7ea53a03ca2ab3f8f6d0c9c2859bcff1faab161feed71`.
- Policy 1: `05670be4433cfc833e3ceef2127f3fd44c83ead3123a6e45143d2f0f51072054`.

All 32 policy/sample positions are tested; this does not mean 32 distinct
native byte strings. Negative SDK cases use only `policy0-sample0`, whose
292-byte first frame has SHA-256
`f33c3c6f9a4b41232f23bf9bd7cf212d15fdf8c0d1e98ef07af41d80c19d1c61`.

## Exact SDK matrix

Each five-visit group uses public port 64 (implicit phase 0), then private
port 48 with explicit phase bytes 0, 1, 2 and 3. Port 9 is capture only.

| Input construction | Cases |
|---|---:|
| All 32 positive fixtures, five visits each | 160 |
| One data-byte corruption in each of 14 raw blocks, five visits | 70 |
| One CRC-byte corruption in each of 14 raw blocks, five visits | 70 |
| Tail data corruption and tail CRC corruption, five visits each | 10 |
| Three malformed raw anchors with their affected CRC repaired, five visits | 15 |
| Twelve selected truncation boundaries, five visits | 60 |
| Invalid private phase bytes 4 and 255 | 2 |
| **Total** | **387** |

There are 272 expected admissions and 115 expected drops. A block corruption
must drop only when that block belongs to the selected CRC phase. Tail CRC
validation belongs to phase 3. The three raw anchors must fail independently
of the selected CRC phase even with valid repaired CRCs. The truncation
lengths are 14, 27, 28, 45, 46, 99, 100, 171, 172, 279, 280 and 291 native
bytes. This SDK matrix is not all-fixture negative coverage or exhaustive
cut coverage. The separately retained source oracle covers those broader
parser input cases without being target execution evidence.

The tiny probe checks selected raw blocks and anchors; it does not qualify
link-header CRC or the first data-block CRC merely by extracting those bytes.

## Runtime boundary and assertions

The driver requires Linux, a real network namespace different from the
externally supplied parent namespace, exactly loopback plus the six veths
for ports 9/48/64, and loopback BFRT. It rejects PORT_MAP, port-loop overrides,
MODEL_NO_PORTMAP and hardware authorization. It verifies the original
compiler configuration, its exact agent-free private derivation, port map,
actual SDK executable identities, actual process command lines and their
network namespaces. Duplicate or extra SDK processes fail the check.

The only permitted MODEL_EXTRA is the literal `--pkt-log-len 4096`.
The actual model command must contain its original `--pkt-log-len 256`
followed by this exact override. This changes dump visibility only. Every
case still requires one actual ingress record with its full input bytes
(or those bytes followed by the already documented four zero FCS log bytes).
For inputs shorter than 64 bytes, the additional bounded form is the complete
sent input followed only by zeros to exactly 64 bytes. The report records
sent length, logged length, suffix length and the matched form separately.
It does not describe a sent 14-byte truncation as a sent 64-byte input.
Nonzero suffix bytes, other padding lengths and excess bytes are rejected.
A still-truncated dump fails; matching a 256-byte prefix is insufficient.

Every admitted case must produce exactly one raw capture on port 9:
two diagnostic bytes, the unchanged private phase byte when applicable,
then the original input frame bytes. Other output ports, extra frames,
emitted lookahead views, missing output, modified native bytes or changed
length fail. Every expected drop must have no output. The same native bytes
must yield the same observed two diagnostic bytes across phases/public input.
That last check is relative consistency, not absolute checksum qualification.

The installed SDK Checksum documentation is retained as a hashed excerpt
when available. Its initial accumulator and negative-zero representation
are not independently established here. The report therefore always states
`absolute_checksum_qualified: false`; actual observations cannot change this
flag or become the expected absolute checksum. A successful run has status
`passed-diagnostic-only`, scoped to the byte and guard assertions above.

The driver exclusively creates `crc_shared_model.json` and
`crc_shared_raw_frames.jsonl`. It records input/capture bytes, expected
disposition, raw diagnostics, model-log offsets, actual ingress records,
source/driver/helper/fixture/build/config/executable hashes, and raw-capture
and model-log hashes. A failure stops the matrix and retains the failed
case/report; unrun cases remain unqualified. Existing outputs are rejected.

## Launch contract

Run from the validation source tree, with the complete verified probe
package already present. Capture the parent namespace outside the launcher.
The coordinator must use the externally frozen driver hash, not trust a
self-reported hash in place of that pin.

```bash
probe_parent_netns=$(readlink /proc/self/ns/net)
env -u PORT_MAP -u MODEL_INT_PORT_LOOP -u MODEL_NO_PORTMAP -u DEFENSE4_HW_AUTHORIZED \
  MODEL_EXTRA='--pkt-log-len 4096' \
  scripts/model/launch_model.sh \
    -p results/lin_runs/validation/lin_split_crc_shared_probe_02_package/compile_local/out \
    -o results/lin_runs/validation/evidence/lin_crc_shared_model_01 \
    -P '9 48 64' -d lin/model_crc_shared_probe.py -- \
    --sdk-run \
    --build results/lin_runs/validation/lin_split_crc_shared_probe_02_package \
    --parent-netns "$probe_parent_netns" \
    --driver-sha256 FROZEN_DRIVER_SHA256
```

Use a fresh output directory for every attempt. No reflector, loopback
model port, physical interface, physical relay or switch deployment is used.

## Fresh local verification and remaining gates

`python -B -m unittest lin.test_model_crc_shared_probe`: **11 tests passed**.
These are local pure/source tests, including the independent DNP3 CRC and
raw-anchor oracle over every full matrix input, output-byte and diagnostic
consistency rejection cases, full-ingress attribution, namespace/process
guards, config derivation and mocked build rejection. The files parse with
Python 3.8 grammar. The offline CLI reports exactly 387 cases and no model
execution. A test-first process-inventory check exposed and then corrected
a Counter(dict) comparison that rejected a valid pair of SDK processes.

The optional combined run of the earlier 10-test driver revision with
`lin.test_split_crc_shared` had 17 passes
and one retained historical full-N pin failure: that test expects N SHA
`286613c8046506e0caaa903e038324a781748d272e03146e0033edac70fce0d7`,
whereas concurrent authorized N work produced
`03deee11230013cd5c3299e629dd5edad21bb08e7141f59a7c8898784a43eabb`.
Neither that test nor N was edited to mask the mismatch. The tiny probe
remains pinned at c90163ec above. This failure is separate from the 10-test
driver result and is not an actual SDK packet result.

The coordinator reports the first actual SDK attempt passed cases 1–325
then failed case 326's ingress-attribution check:
`policy0-sample0-truncated-14-p64-0` sent 14 bytes and the model logged that
exact prefix plus 50 zero bytes, for 64 bytes total. Its expected drop and
actual absence of output agreed. This is coordinator-quoted evidence at
this edit; the original driver/report and actual evidence pins remain with
the coordinator and have not been independently retrieved by this task.
The attempt is not an all-pass matrix result. The matcher repair was tested
first against the former driver and failed as expected, then passed with
the bounded 64-byte rule. Long-input byte identity was not relaxed. The
387 inputs, expected dispositions and frozen P4 remain unchanged.

Remaining: the coordinator's fresh, private SDK rerun of all 387 cases, with
the original artifacts and actual full-input logs retained. Absolute
checksum semantics, complete N, TCP, stream state, timing and hardware
remain outside this diagnostic even if all packet assertions pass.
