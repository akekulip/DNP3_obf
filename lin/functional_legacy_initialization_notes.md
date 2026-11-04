# Functional legacy gate: constructor initialization

Status: implemented and locally tested with a fake SDK/BFRT. No compiler, model,
BFRT endpoint, raw socket or physical interface was used for this change. Actual
qualification of the candidate remains pending.

## Scope and ordering

`scripts/model/model_driver.py` initializes exact source/schema constructors only
for the functional profile `lin-two-child-read-377-to-409-v1` when invoked by one
of the 17 targets in `run_model.DRIVERS` through the actual closure recorder.
The older one-child path has no new writes. Focused and kernel drivers retain
their explicit initialization and are excluded from this automatic hook.

The Model constructor checks the package, compiler artifacts, source/schema
constructors, physical stage/bank audit, private configuration derivation, actual
current network namespace and exact recorder target before ClientInterface.
After binding BFRT, it writes every constructor row and reads it back through
`Model._register_read`, before enabling any ports. This bypasses the telemetry
observation adapter for startup readback. The existing
`functional_model_support.initialize_registers` requires exact field sets and
singleton per-pipe lists containing the expected source values. Each list must
have exactly one cell whose type is `int`; booleans and floats are rejected even
when Python equality would compare them equal to the expected integer.

All qualifying entry paths converge before their first traffic setup:

| Driver | First Model site |
|---|---|
| abandon | `model_abandon.py:77` |
| abort | wrapper calls `model_contention.py:121` |
| contention | `model_contention.py:121` |
| control_timing | `model_control_timing.py:48` |
| dup | `model_dup.py:88` |
| fin_busy | `model_fin_busy.py:63` |
| packets | `model_packets.py:615` |
| policy | `model_policy.py:418` |
| policy_boundary | wrapper calls `model_policy.py:418` |
| rearm | `model_rearm.py:122` |
| relay_sbo | `model_relay_sbo.py:233` |
| repeat | `model_repeat.py:188` |
| response_ready | `model_response_ready.py:1164` |
| select_lifecycle | `model_select_lifecycle.py:59` |
| smoke | `model_smoke.py:52` |
| smoke_sizeoff | wrapper calls `model_smoke.py:52` |
| two_read_robust | `model_two_read_robust.py:256` |

These are source-order findings, independently confirmed by the register-audit
reviewer. They are not an observed cold-start failure or an actual target pass.

## Evidence contract

The hook exclusively creates
`OUT/functional_constructor_initialization.json`, schema
`functional-constructor-initialization-v1`. A complete record contains:

- `complete: true`, `hardware: false`, process ID, absolute OUT and position
  `first-Model-before-port-enable-or-packets`.
- `binding`: full strict build identity (including actual resets and artifact
  hashes), private runtime/configuration evidence, closure target and recorder
  hashes, actual `/proc/self/cmdline`, program, loopback BFRT endpoint and current
  model-driver SHA.
- `binding_sha256`: SHA-256 of UTF-8 JSON for `binding`, sorted keys with compact
  separators `(',', ':')`.
- `operations`: ordered real writes and raw reads. A write records table, index,
  pipe, written fields and whether the call returned. A read records table,
  index, pipe and the raw BFRT readback. No read value is synthesized.
- `initialization`: the existing initializer's verified rows in source/schema
  order, each with table, index, pipe, written fields and actual readback.
- `constructor_log_prefix`: actual model-log basename, `size_bytes`, prefix
  `sha256`, `ingress_records: 0`, parser
  `model_log_view.rac.ingress_records`, and startup format
  `sde-timestamped-logging-start-v1`.

The prefix is read after all constructor operations and before port enablement.
It must be a unique non-symlink `model_*.log` directly within OUT, nonempty,
complete UTF-8 lines and at most 16 MiB. Its first line must be the retained SDE
format's timestamped `Setting logging fn`; every line must have an SDE timestamp.
The real ingress parser must find no ingress records. A separate exact structured
`Begin packet processing` check covers the startup marker whose pipe field is
`-`, which the ingress parser does not recognize. Absent, ambiguous, partial or
unrecognized logs fail; there is no fabricated empty prefix or timing fallback.

An independent summary must rederive identity, constructors and complete ordered
operations; hash the retained log's first `size_bytes`; reparse that prefix and
require no prior ingress/packet start. The producer's count and position string
alone are insufficient. The independent summary owner also binds the constructor
file SHA into `launch_command.json` after the driver exits. The dependency
recorder records executed helper sources but does not itself pin this JSON file.

After one successful initialization, the in-process cache requires the same
binding and unchanged record SHA for a subsequent Model. It performs no second
reset or readback: fixtures may intentionally advance banks during a scenario.
Existing evidence without the successful in-process cache, changed bindings,
tampering or failed initialization cannot restart within the same OUT. Failure
retains `complete: false`, partial operations and the exception.

## Invocation and identity

Root must regenerate the strict package/helper closure after this helper change.
The launcher environment must retain the original namespace. The run-model owner
is adding functional-only capture before unshare and a matching launch-record
pin. Until that integration is present, an explicit export provides the input:

```sh
export LIN_PARENT_NETNS="$(readlink /proc/self/ns/net)"
python3 scripts/model/run_model.py BUILD smoke 1
```

Use a fresh attempt/OUT for every run. The existing launcher creates the private
SDK namespace; this hook additionally verifies the resulting actual interfaces
through `socket.if_nameindex`, exact private model binding and loopback endpoint.
Do not use this hook against hardware or a manually supplied BFRT endpoint.

Raw-byte source hashes:

| File | SHA-256 |
|---|---|
| Original `scripts/model/model_driver.py` | `8c6eed38df6c3470adc79d8b0d5499f4bf4c19b44b86f74c8587da253a9cf115` |
| Updated `scripts/model/model_driver.py` | `57b80b149895ca3ab4ce7c8f75389223db2d538594ef4eaf24b75130965eee60` |
| Original `lin/functional_model_support.py` | `3b5a0addac1302c154d7b390d3be727341d6bd8323205284e25ce8d9a2d3cc90` |
| Updated `lin/functional_model_support.py` | `8d939e227a7c853d46957ed5585be04fe703dc81a83dc44902d442780bcfda72` |
| `lin/test_functional_legacy_initialization.py` | `ebd0bb79ea6c0691e7cc021f99a5599b23d404a493d5345b6af9671ad03a39ee` |

Removing only the new startup-helper block and the two constructor hook lines
reproduces the original model-driver hash exactly. No P4, kernel harness, existing
driver scenario, classifier expectation or packet assertion was edited here.

## Local verification and remaining gate

```sh
python -X utf8 -B -m unittest lin.test_functional_legacy_initialization lin.test_functional_legacy_gate lin.test_model_functional_read -v
```

The fresh run passed 49 local tests: 13 startup-hook tests, 20 existing functional
legacy gate tests and 16 focused functional tests. The new tests cover all 17
dispatch targets, closure/endpoint guards before connection, exact constructor
write/readback ordering, no second reset after evolved state, stale/tampered and
failed evidence, model-log prefix rejection cases and Python 3.8 syntax.

The additional strictness tests were run before changing the shared initializer:
the boolean and float cases failed, including the first-Model path that should
stop before port enablement. The sole helper change requires an exact one-cell
list and `type(cell) is int` before comparison. Tests reject boolean/float cells,
wrong integers, empty/extra/nested cells, tuples, scalars, strings, None, missing,
wrong and extra fields. Valid integer readbacks 0, 1, 4 and 0xffffffff pass. The
first-Model tests retain incomplete evidence and never call enable_ports on
malformed readback. Reversing only this predicate restores the original shared
helper SHA above; initialization dispatch and the legacy one-child path were not
changed for this correction.

These tests use mocks and source fixtures. Actual SDK readback shape, model-log
startup compatibility and the candidate's 17-driver execution still require the
root-owned private run. A missing or different actual log format remains a failed
gate requiring inspection; these tests do not grant target qualification.
