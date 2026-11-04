# Exclusive functional candidate packaging

`package_functional.py` packages a supplied joined source. It does not compose P4,
modify the one-child template, deploy a switch, run a model, or qualify behavior.
The reference is c72 (`97812585d64146dd5de65b8fd42d19c1471e2c5d80da85dacaae68b4083d887e`).
No candidate package or compiler evidence was generated during implementation of
this helper. The component manifest is supplied by the owner of the joined P4.

## Source and profile contract

Creation requires a new output directory, an explicit source, and a component
manifest. Inputs are validated before output creation. Existing
`scripts/profile.py` performs exclusive source packaging; the helper then
replaces the inherited one-child declaration with its own fixed candidate
profile. No existing helper is changed.

The manifest schema is `lin-functional-components-v1`, and its `profile_id` is
`lin-two-child-read-377-to-409-v1`. Required fields are:

| Field | Contract |
|---|---|
| `source_path` | Portable ROOT-relative `.p4` path naming the supplied source. |
| `source_sha256` | SHA-256 of exact source bytes, including prelude and bindings. |
| `component_sha256` | Exactly N, E, T and x section hashes. |
| `component_files` | Exactly N, E, T and x records, each with portable `path` and exact full-file `sha256`. |

Sections start at the canonical N/E/T markers and x's `/* ==== pipe-1 egress:`
marker. They end immediately before the next marker; x ends before the newline
preceding `Pipeline`. Text section hashing uses UTF-8 with universal newline
normalization, matching the existing profile's role slicing on the ASCII P4
sources. The full source and component-file hashes preserve exact byte identity.
Each declared section must match both the joined source and its original
component file. Duplicate JSON keys, unknown profile IDs, missing/extra roles,
bad hashes and escaping/nonportable paths are rejected. Descriptive top-level
manifest metadata may be retained; it cannot change the fixed profile.

The new profile declares two T children and exactly these padding constructions:

| Input | Output | Scope |
|---|---|---|
| READ 91 B | 141 B | Legacy byte-exact image. |
| READ 134 B | 158 B | Legacy byte-exact image. |
| READ 377 B | 409 B | Children `[292,85]` to `[316,93]`; frames `[24,292,93]`; one application fragment/header. |
| SELECT/OPERATE 49 B | 60 B | Legacy framing remains after T in this candidate. |

The profile preserves all four configurations and the original clock/D fields.
It states unsupported TCP cuts inside link frames and confirmation-dependent
fragment series. It does not promise completion at D or a switch deadline; the
existing master retains its 3,000 ms deadline. A package declares intended
support; actual receiver/model/transport behavior remains a required gate.

## Closure and verification

The original profile/build/template/vector closure is retained. Additional pins
cover this helper, the component manifest and complete component files, the
functional preflight/driver and construction helpers, both split fixture sets,
current Python helpers under model/hardware/checks, and model JSON observation
maps. Changing a pinned observation map fails verification. No hardware helper is
executed by packaging. The closure digest is recomputed after profile replacement.
The manifest is also copied into the exclusive output and compared byte for byte.

Later canonical source edits cannot replace the packaged snapshot: the existing
`p4/response_only.p4` closure entry continues to refer to the output snapshot.
Changes to pinned component files, helpers or fixtures invalidate verification;
freeze those inputs before building. Repackage into a new directory when they
change. Verification recomputes the complete expected closure, so removing a
closure entry and recomputing only its digest cannot conceal a missing pin.

Run the new strict verifier before the model gate. The unchanged generic profile
verifier checks original packaging invariants but does not enforce this helper's
entire new profile. `functional_model_support.verify_build` additionally requires
real compiler artifacts and the two-child profile fields supplied here. A passing
source-package verification alone is not a passing compiled-build preflight.
The existing `scripts/model/model_profile.resolve` still explicitly requires one
child. No alias or bypass is added to make its legacy drivers accept this new
profile. Run the dedicated functional preflight/driver; legacy regression
qualification for the joined candidate remains its own required work.

Creation leaves artifact pins empty and the candidate unqualified. Optional
`--compile` delegates to the existing compiler helper, and `--record-artifacts`
delegates to the original evidence verifier/retainer. Only successful SDE 9.13.2
compilation of the exact source can add artifact hashes. The profile is not
automatically promoted after compilation. No placeholder compiler artifacts are
created. `artifact_pin_state_valid=true` also covers an honestly empty,
uncompiled state; it is not a compiler-success claim.

From the isolated validation ROOT:

```text
python3 lin/package_functional.py <fresh-build> --source p4/response_only_lin_functional.p4 --components lin/functional_components.json
python3 lin/package_functional.py <fresh-build> --verify
python3 lin/package_functional.py <fresh-build> --record-artifacts
```

The last command is for an existing verified `compile_local` result. Alternatively,
add `--compile --event-logger` to creation. No compile/model command was run in
this implementation lane.

## Local verification

The tests use temporary miniature workspaces and explicitly synthetic, uncompiled
P4 to exercise packaging identity. They cover exclusive creation, fixed profile
geometry, malformed manifests, duplicate keys, whole-source/section/component
tampering, target drift, profile tampering, omitted closure entries, retained
snapshot behavior and rejection of fabricated compile manifests without artifact
pins. CLI creation/verification and Python 3.8 grammar are checked. Actual SDE
Python 3.8 execution, the forthcoming joined-source package, compilation, model,
receiver and genuine TCP progression remain separate evidence.

The observation-map regression fails with the earlier Python-only model closure.
After adding model JSON files, all 14 package checks pass in the root verification
record `evidence/functional_package_source_03/`. The failed regression is retained
separately under `evidence/functional_package_source_02_red/`.
