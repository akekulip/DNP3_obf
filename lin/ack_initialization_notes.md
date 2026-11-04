# ACK-bank reduction: offline initialization comparison

## Scope and current evidence

`verify_ack_initialization.py` compares the actual c72 installer configuration
with the exact ACK-bank-reduction build, using each tree's real
`scripts/hardware/bringup_composite.py` and its dependencies. The candidate
must use the adapted scripts in its isolated validation copy. The verifier
does not rewrite or alias a register, copy a reference readback map into the
candidate, edit a build, recompile, or contact a switch.

The recorded Linux matrix **passes**: all 32 real CLI dry-runs and 16 paired
comparisons succeed, with unchanged recorded inputs. Independent review of
the retained snapshots, complete byte values, CLI logs and their hashes
confirms that result. Seven focused local tests, CLI help and Python 3.8
syntax checks also pass; those checks are distinct from the real-artifact
matrix.

Pinned sources:

| Role | Build source SHA-256 |
|---|---|
|c72 reference|`97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`|
|ACK-reduction candidate|`8118721fb5c23ebfc73a7bb5430e62805f2854e47b7b814236a3eca151c732d8`|

## Comparison and acceptance

The fixed matrix has four arms: off (`pad=0,T=0`), timing-only (`0,1`),
size-only (`1,0`) and combined (`1,1`). Each arm uses D = 5, 10, 15 and 20 ms.
Every arm/D pair is evaluated against both builds: 32 build cases and 16
paired comparisons. D is supplied as nanoseconds via the real `--t-gap`
option even when timing is disabled. TCP source port is 54321; remaining
endpoint, blocker-budget and configuration values are the installer's
existing defaults.

Each build/case runs in a fresh Python process. It imports the entrypoint
from that case's root, invokes its actual `configure`, `parse`, port reader,
plan builder and offline name/schema checks, then captures:

- The entire ordered configuration plan, including every packet-buffer byte,
  key, data list, mask, action, priority, queue/port setting and timing metadata.
- The installer's optional packet-generator-enable plan, for comparison only.
- The actual selected `T_REGISTER_INIT` reset/readback map and the compiled
  BFRT register schemas/inventory.
- The source hashes of imported project helpers and the exact CLI arguments.

Bytes are retained as full hexadecimal values. JSON object key order is
canonicalized for comparison; operation order and key/data list order remain
significant. Booleans, integers and strings remain distinct. The comparison
does not use `installer.show` as its byte oracle: that renderer abbreviates
the token buffer to its length and octets 4–5.

A second fresh process executes the real `bringup_composite.py` CLI with
those arguments and its default dry-run behavior. It must pass its source/
artifact profile binding, required artifact hashes, mirror guard, port and
parameter checks, and actual compiled/shared-schema name checks, then print
`DRY-RUN: nothing written`. Its rendered operation sequence must match the
captured plan's rendering. No `--apply` or `--enable-pktgen` is passed.

The reference and candidate full plans, optional-enable plans, ports and
timing contract must match exactly. The only permitted reset/readback and
compiled-register inventory removal is
`p1.t_Ingress.ack_commit_gen_reg`, whose reference reset expectation must be
`0xffffffff`. Every surviving reset/readback value must be unchanged. The
candidate's actual T reset/readback inventory must equal its actual compiled
T register inventory; a fabricated alias or stale deleted-bank entry fails.
Full BFRT register schema records are retained, but this gate compares their
inventory names rather than asserting equality of compiler-assigned IDs or
performing another placement/layout audit. The independent evidence review
additionally finds exact JSON equality of all 25 surviving register schemas
in this execution, including their recorded IDs.

`T_REGISTER_INIT` contains expectations checked against compiled reset state;
the installer does not issue register-reset writes in its ordered plan.
This gate therefore distinguishes configuration operations from reset/
readback inventory. It reports no physical register read or write.

Before and after the matrix, the verifier hashes both trees' script files,
build source/inputs/supported-profile/compile manifest, all artifact paths
named by the selected profile, and the four actual SDE fixed-function schema
files. Any change fails the gate. Each build's profile verifier also requires
the SDE 9.13.2 successful compile/artifact binding. No schemas are fabricated
or replaced with a permissive stand-in.

## Isolation and invocation

The public `run` command refuses non-Linux execution and requires a new,
exclusive output directory. It launches `unshare -rn`; every worker verifies
that its network namespace differs from the original and contains only `lo`,
loopback addresses and loopback routes. There is no host-network fallback.
It clears `DEFENSE4_HW_AUTHORIZED`, Python path overrides and dynamic-loader
overrides for every child. Worker imports reject a loaded physical
`switch`, `bfrt_grpc` or `grpc` module. The real CLI's fixed argument list
excludes `--apply`, and authorization remains absent in that process.

Run from `/home/philip/Projects/DNP3`, using the confirmed installed
SDE schema directory under `/home/philip/bf-sde-9.13.2/install`. The installer's
historical `/home/decps/Downloads/` default is absent on this host; the command
therefore supplies the actual directory explicitly.

```bash
python3 -B -m unittest discover -s lin -p 'test_verify_ack_initialization.py' -v
env -u DEFENSE4_HW_AUTHORIZED python3 -B lin/verify_ack_initialization.py run \
  --reference-root /home/philip/Projects/DNP3 \
  --reference-build results/builds/c72 \
  --candidate-root results/lin_runs/validation/ack_compact_gate_02 \
  --candidate-build results/lin_runs/validation/ack_compact_gate_02/results/builds/ack_compact \
  --fixed-schema-dir /home/philip/bf-sde-9.13.2/install/share/bf_rt_shared \
  --output results/lin_runs/validation/ack_initialization_01
```

Subprocesses have 45-second deadlines. The outer 600-second deadline kills
the private process group on timeout and records failure. A subsequent run
must use a fresh output suffix; previous evidence is preserved.

## Retained output and local checks

The result directory retains the executed `runner.py`, outer command/exit
record, namespace record, source/artifact/schema hashes before and after,
all worker snapshots, separate import and real-CLI console logs with command/
output hashes, 16 comparison records and the overall `verification.json`.
The overall result passes only after all 32 CLI cases and all 16 comparisons
pass and inputs remain unchanged. A failed subprocess, missing artifact or
schema, unrecognized inventory, timeout or mismatched value remains a failed
gate. The script does not silently skip an arm or delay.

| New verifier file | SHA-256 |
|---|---|
|`lin/verify_ack_initialization.py`|`e698235a8dd7f61321d87e27f009949bf23e0c50e80435fdadcd2cc02587bd4c`|
|`lin/test_verify_ack_initialization.py`|`0fdfc3a71c240c7ddde8d233240dca3b1a819246989ba508f88316e6801e3398`|

The seven focused tests include a changed token-buffer byte outside the
abbreviated console display, reordered operations, changed priority/data
types including bool-versus-int, altered live reset values, a stale removed
bank, an added alias, changed enable plans/ports, unsafe namespace/platform
refusal, and removal of inherited hardware authorization. They use small
explicit test records; they do not simulate successful real-artifact checks.

## Recorded result and independent review

The completed run is retained at `evidence/ack_initialization_01/`. Its outer
command uses the paths above, exits 0, records cleared authorization, and
retains the exact frozen verifier. The private network namespace is
`net:[4026532703]`, distinct from host `net:[4026531840]`; the retained records
contain only `lo`, loopback addresses and loopback routes.

Independent review verifies the hashes of all 32 snapshots and 64 separate
import/CLI logs. All CLI commands invoke the correct tree's actual
`bringup_composite.py`, pass the recorded compiled-artifact expectations and
real SDE schema path, and omit `--apply` and `--enable-pktgen`. Every CLI log
ends with `DRY-RUN: nothing written`, reports successful name/register checks,
and contains no refusal or daemon-identity/live-apply path. Its displayed
operations match the corresponding full-plan snapshot.

The following findings are reproduced directly from the retained JSON,
without relying on the overall PASS field:

- All 16 reference/candidate pairs have exactly equal full ordered plans,
  optional-enable plans, ports and timing contracts. Off and timing-only
  have 31 operations; size-only and combined have 32. Every full token-buffer
  value is 60 bytes, all zero except ethertype `0800` at octets 4–5.
- All arm settings agree with the requested padding/timing flags. D values
  5/10/15/20 ms convert to `19534/39065/58596/78127` T units under the shared
  rounding rule. The retained blocker budget is 240000 in every case. The
  full plan includes both these encoded values and their nanosecond metadata.
- The only compiled register inventory change is removal of
  `p1.t_Ingress.ack_commit_gen_reg`: 26 registers become 25. Its reference
  reset/readback expectation is `0xffffffff`. All 25 surviving complete BFRT
  register schemas are equal, and no replacement alias appears.
- The T reset/readback map changes from seven entries to six. The surviving
  `ack_commit_at_reg`, `ack_done_reg`, `cur_epoch_reg`, `gen_alloc_reg` and
  `resp_done_reg` expectations remain zero; `child_seen0_reg` remains
  `0xffffffff`. No surviving expectation changes.
- Both before/after input manifests are byte-identical, each recording 211
  files per role. The independent local review rehashes 195 available
  reference files and checks 193 candidate source hashes against the retained
  gate-02 source manifest. Remote build/schema files absent from the local
  snapshot are supported by the recorded Linux hashes and CLI checks; they
  are not described as freshly rehashed or revalidated locally.

The reference readback source hash is
`08ada1897a9ea8c9ea064c255025fc74293a02442e9c7362332b744945ce7fb7`;
the candidate's actual selected source hash is
`78ba7c30b4170b5005057e534cb55d967ea4106a05d000a5a04a4f5c28a3cb87`.
Reconstructing the candidate text from the retained reference by deleting
only `ack_commit_gen_reg=0xffffffff, ` reproduces that candidate hash.
The 68-file hardware-helper inventories otherwise match exactly. Both use
the same entrypoint source hash
`37ead3cad6577e43c2747daa90a27670f96cf03589123536961124f2f68e0ee7`.
The comparison therefore uses the candidate's genuine reduced readback map,
without adding a renamed/aliased bank or silently borrowing the reference map.

These hashes identify the observed evidence. Paths are relative to
`evidence/ack_initialization_01/`.

| Artifact | SHA-256 |
|---|---|
|`runner.py`|`e698235a8dd7f61321d87e27f009949bf23e0c50e80435fdadcd2cc02587bd4c`|
|`run.json`|`6456a061086ae2b0341772c09bac3f149a06bf540a1f7dab0207a8c8c0fdaec6`|
|`verification.json`|`ea6456da50b0604585d3de7b8296e7fd15a0a41aa295da78b79395eceb496249`|
|`namespace.json`|`5176026247dd75550003c3b93d99cf250dd7e69ff9ac2f7a0b3b37819d46c51b`|
|`input_sha256_before.json`|`185d37279fab1abbf805c37f86adc8b663ebf08e7540e193e600b13afdfe9535`|
|`input_sha256_after.json`|`185d37279fab1abbf805c37f86adc8b663ebf08e7540e193e600b13afdfe9535`|
|`console.log`|`bf5e0eb6821f268a622504bcdb2712760353f039a56ccaf74b83be5755e5be4f`|
|`combined_D20_comparison.json`|`c08f34e41d5ed729b32d214130d52d8794458dc1f9086a7a1381310322f4c8bf`|

A read-only replay of the core stored-plan/hash checks, without importing
the verifier or contacting an endpoint, is:

```bash
python3 -B - <<'PY'
import hashlib
import json
from pathlib import Path
p = Path('evidence/ack_initialization_01')
read = lambda n: json.loads((p / n).read_text())
sha = lambda n: hashlib.sha256((p / n).read_bytes()).hexdigest()
exact = lambda v: json.dumps(v, sort_keys=True, separators=(',', ':')).encode()
report = read('verification.json')
assert read('input_sha256_before.json') == read('input_sha256_after.json')
cases = {}
for case in report['cases']:
    assert sha(case['snapshot']) == case['snapshot_sha256']
    for key in ('import_command', 'cli_command'):
        command = case[key]
        assert command['exit_code'] == 0
        assert sha(command['output']) == command['output_sha256']
    cases[case['arm'], case['delay_ms'], case['role']] = read(case['snapshot'])
assert len(cases) == 32
removed = 'p1.t_Ingress.ack_commit_gen_reg'
for arm in ('off', 'timing_only', 'size_only', 'combined'):
    for delay in (5, 10, 15, 20):
        a, b = (cases[arm, delay, role] for role in ('reference', 'candidate'))
        for key in ('plan', 'optional_enable_plan', 'ports', 'timing_contract'):
            assert exact(a[key]) == exact(b[key])
        assert a['register_init_readback'][removed] == 0xffffffff
        assert exact({k: v for k, v in a['register_init_readback'].items()
                      if k != removed}) == exact(b['register_init_readback'])
        assert set(a['compiled_registers']) - set(b['compiled_registers']) == {removed}
        assert exact({k: v for k, v in a['compiled_registers'].items()
                      if k != removed}) == exact(b['compiled_registers'])
print('32 case hashes and 16 complete plan/register comparisons PASS')
PY
```

This result establishes offline configuration and schema parity only. It does
not qualify physical installation/readback, port state, hardware behavior,
model behavior or receiver acceptance. The separate broader 17-driver ACK
model gate was still running at this review; this report does not claim its
completion or replace compiler/model qualification.
