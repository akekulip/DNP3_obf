# Match the software endpoint to the admitted source-0 profile

The approved archived two-piece P4 profile uses response link control 0x44,
destination 1 and source 0. The original software fixture uses outstation
address 10. Actual SDK15_03 passed the original 108 cases and correctly rejected
its first genuine source-10 frame after a valid first-block CRC. That failed
report and all four genuine fixture cases remain retained. P4 source 234ad715,
probe dbf461c7 and all N/x/T/E carrier contracts remain unchanged.

## Exact endpoint configuration

Prepare a separate source/build with only these two C++ changes:

```diff
-        config.link.LocalAddr = 10; config.link.RemoteAddr = 1; config.link.KeepAliveTimeout = TimeDuration::Max();
+        config.link.LocalAddr = 0; config.link.RemoteAddr = 1; config.link.KeepAliveTimeout = TimeDuration::Max();
-    config.link.LocalAddr = 1; config.link.RemoteAddr = 10; config.link.KeepAliveTimeout = TimeDuration::Max();
+    config.link.LocalAddr = 1; config.link.RemoteAddr = 0; config.link.KeepAliveTimeout = TimeDuration::Max();
```

Retained `FullReadGate.cpp` SHA-256:
`352310bfbcb54831b36119b84369dcd836f122d1afcd938cfb6b4021a710c5f1`.
Configured source:
`d3ca01a354e8550a841a1f8d5c89ed5263176e795dbc43de691ee094cdafeaae`.
Every other C++ byte is unchanged, including recording, point data, IIN
handling, timeout and response acceptance. This matches the link-address
configuration; it does not relax padding acceptance or claim that additional
indices are ignored. Original source, binary, library and evidence are preserved.

## Retained build inputs and real commands

The retrieved `evidence/archive/source0_build_inputs/retrieval.json` SHA-256 is
`2295a9faafb2d17399b7693161cda972fb9aed4b797d0537a7a94d24afd5c932`.
Its hash-pinned CMake, cache, flags, link command, header and original manifest
are checked before preparation. The original CMake target is simply
`add_executable(full_read_gate FullReadGate.cpp)` linked privately to
`opendnp3`. The helper derives the compiler, flags and include path from the
actual generated make inputs, and the link settings from actual `link.txt`.
It reuses the unchanged retained library rather than rebuilding OpenDNP3.

Original library SHA-256:
`b7fe21bdbe57896da3b658cd18ca8a7d6fd57d43bb19953efb0c0ba3ea5380bd`.
Adjacent unchanged handler header:
`e1070d8de2e60fac3eb6e4e640eeed9bf857531f819732ac680f54407923d2d2`.
Original binary:
`34d0ebbec5eaf6b2c6700b1312fea801f3ad7c6cfa5e12f39d528a4b6f3fe87f`.
OpenDNP3 commit is `4648fcb898456d1cb70b5baecc38cc256c859c2e`.

From a new isolated output directory, the two real commands are:

```bash
/usr/bin/c++ -O3 -DNDEBUG -I/tmp/claude-1002/full_read_build_01/source/cpp/lib/include -c FullReadGate.cpp -o FullReadGate.cpp.o
/usr/bin/c++ -O3 -DNDEBUG FullReadGate.cpp.o -o full_read_gate -Wl,-rpath,/tmp/claude-1002/full_read_build_01/build/cpp/lib /tmp/claude-1002/full_read_build_01/build/cpp/lib/libopendnp3.so
```

The leader can run them through the frozen helper:

```bash
python3 -B lin/prepare_source0_receiver.py --output /home/philip/Projects/DNP3/results/builds/lin_receiver_source0_01 --build
```

Without `--build`, preparation never invokes a compiler; without `--output`,
it only prints preflight metadata. An existing output directory is refused.
The source, header, exact diff, commands, input hashes and actual compile/link
logs are bound in `configuration_manifest.json`. A successful build also
records compiler, object and binary hashes. The original library/binary hashes
are checked before and after compilation. The helper starts no endpoints.
Frozen helper SHA-256:
`ac78a1802e36eba076ace2ccae28e86bdb71d13812aa2c36d523da1dd691abb4`.

## Explicit configured-endpoint provenance

The existing receiver default path is unchanged. A configured binary must use
`--endpoint-configuration` so its source is not labelled as the original
archive. The optional manifest is verified before any namespace/endpoint
execution and again by the isolated child: prepared-only or failed builds,
changed source/header/patch, wrong binary/object, changed compiler/library,
changed input identities and changed logs are rejected.

```bash
python3 -B lin/software_receiver_gate.py run --binary /home/philip/Projects/DNP3/results/builds/lin_receiver_source0_01/full_read_gate --output /home/philip/Projects/DNP3/evidence/receiver_source0_01 --reads 4 --endpoint-configuration /home/philip/Projects/DNP3/results/builds/lin_receiver_source0_01/configuration_manifest.json
```

The child receives the absolute manifest path. Run and verification records
contain its identity, and endpoint_source_sha256 is the configured d3ca01 hash.
No proxy, parsing, point, IIN or receiver-acceptance code was changed. The
master-visible synthetic indices must still be reported explicitly.

After the actual native/prepared software run, retain the genuine source-0
292/85 native chunks and accepted point-0 316/93 chunks as a new fixture. Then
rerun the original 108 SDK cases plus its four additional cases. Only actual
SDK output may feed the captured receiver path. Source-10 packets are never
rewritten into source-0 observations; expected bytes are never used as capture.

## Verification and remaining evidence

Eight new focused checks cover exact two-line source conservation, retained
build commands, preparation without compilation/overwrite, rejection of
prepared-only builds, tampered identities, wrong binary/object, early stop
before namespaces/endpoints and configured-provenance forwarding. The new
behavior tests failed before implementation. With the existing 20 default
receiver/catalogue tests and historical-driver rejection, 29 tests pass in
1.114 seconds. Changed files parse under Python 3.8 grammar.

The leader's actual configured build and four-read source-0 receiver run now
pass. Snapshot46 preserves the new binary
`7136bc6dcb7d77d07895eaf156fbdb1823216f9f1624c8bbf02e53cd6954f1a5`,
configuration manifest
`2a9d49a2a6c96631d1520c0672acbde895dfead22a233381cc552a3fc6944a53`,
source d3ca01 and unchanged library b7fe21. The receiver reports successful
native/prepared completion, original point/flag preservation and visible
synthetic indices 1024–1028. It does not ignore those indices. This proves the
software construction's receiver acceptance. The subsequent actual X-output
receiver results for both point policies also pass, as recorded below.

Positive capture-loader tests now bind to fresh current-driver all-pass SDK
reports; historical reports are not relabelled or forced through the failed
source-10 report. This lane ran only local preparation/unit checks, no compiler,
endpoints, SDK model, SSH, hardware or commits. Root ran the Linux operations.

## New genuine source-0 SDK input fixture

`lin/fixtures/receiver_source0_01_native.json` is a new fixture; the original
source-10 `receiver_02_native.json` remains unchanged. Its SHA-256 is
`ae59acb093d96a10cf7d34d9e8e9eb5f6710885d7d16e1b5344e64a1c456c680`.
Native 292/85 and accepted prepared 316/93 chunks are copied directly from the
first actual source-0 proxy fragment. The fixture pins both logs, run,
verification and configured build manifest. The loader checks adjacent actual
source/header/patch/object/binary/log hashes and their run/verification bindings.
The independent point-0 constructor must exactly match actual accepted prepared
bytes. Both flag policies have now also been captured successfully from SDK.

The optional SDK input adds exactly four source-0 cases to the original 108.
All original 108 carrier/expected bytes retain their pinned digests. P4 and
carrier stage markers are unchanged; there is no source-10 normalization.
Use an absolute path because the SDK launcher changes working directory:

```bash
python3 -B lin/model_read_padding.py --functional --point-octet 0 --receiver-fixture /home/philip/Projects/DNP3/lin/fixtures/receiver_source0_01_native.json --preflight
```

Both policy preflights report 112 cases and model_execution:false. Driver
SHA-256 is `73868cec8c582f50a23336a0d15f5cf2d39f159551fe338e9f1c47d804e1086f`.
Two new regressions require actual source/binary/configuration/accepted-byte
binding and reject changed build/binary/source/log files. They failed before
implementation. The full 57 core checks pass in 9.987 seconds; another 29
selected default/configuration/historical-driver checks pass in 1.278 seconds.
Python 3.8 grammar passes. The leader's fresh SDK15_04(point0) and16_02(point1)
now pass all 112 cases each, with no model error lines. Actual captured
receiver execution for both point policies also passes. Their proxy chunks
are byte-exact with SDK
observations, original point values/flags remain unchanged and five synthetic
indices remain visible. Positive capture tests were rebound only after these
actual reports arrived. The same regression now checks both receiver policies,
and all 24 module tests pass in 2.659 seconds. These results establish component
padding and unchanged OpenDNP3 receiver acceptance; they do not establish
integrated N/x/T/E timing, TCP sequence mapping or hardware qualification. See
`lin/receiver_capture_input_notes.md` for complete report/raw/receiver hashes.
No P4, driver, fixture, gate or helper changes were needed for test rebinding.
