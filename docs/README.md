# Where the Lin-lane work lives

The Lin lane covers Dr. Lin's padding procedure, the b12 candidate and its SEL-751 qualification. Since 4 Nov
everything is inside this repository; the sibling folders `DNP3-lin-offline`, `DNP3-lin-offline-validation` and
`DNP3-lin-hwprep` are retired.

| What | Where |
|---|---|
| b12 P4 source (ran on hardware, SHA-256 `d9de3e95…`) | `p4/response_only_b12.p4`; derivation output `lin/lean/lean_b12.p4` |
| b12 profile and observation map | `p4/profile_boundary.json`, `lin/lean/action_observations_b12.json` |
| Canonical build (unchanged) | `p4/response_only.p4` is still c72 |
| Lane tools (planner, derivation, audits) and their tests | `lin/` |
| Lane experimental P4 variants and probes | `p4/response_only_*.p4`, `p4/probes/` |
| b12 build and 17-driver model gate | `results/builds/b12/`, `results/models/b12/` |
| c72 model gate on the merged code (17/17, in place, `model_gate_passed`) | `results/models/c72/` (attempts 02–04), record `results/lin_runs/c72_inplace_gate_20261104/` |
| SEL-787 first contact and separate-ACK result | `results/hardware/native/sel787_first_contact_20261104_01/` and `_02/` |
| Hardware qualification evidence | `results/hardware/campaigns/lin_b12_qual_20261104_0{2,3}/`, `results/hardware/blocks/lin_b12_qual_*`, `results/hardware/native/b12_native_20261104_01/` |
| Results write-up | `docs/HW_RESULTS_b12_20261104.md`; summary JSON `evidence/hw_qualification_b12_20261104.json` |
| Run state, fix log, offline run report | `docs/RUN_STATE.md`, `docs/FIX_LOG.md`, `docs/RUN_REPORT_20261103.md` |
| How the hardware package was assembled | `docs/HARDWARE_PACKAGE_b12.md` |
| Gate workspaces, snapshots (local only, git-ignored, about 62 GB) | `results/lin_runs/validation/` |
| Lane experimental builds and model runs (local only, git-ignored) | `results/builds/{lean,lin}_*`, `results/models/{lean,lin}_*`, `results/candidates/` |
| Native two-relay CLRT and Formby's two analyses | `results/hardware/native/clrt_two_relays_20261104_01/README.md` |
| PRT plan (deferred) and relay DNP3 maps | `docs/PRT_PLAN.md`, `results/hardware/native/relay_maps_20261104_01/` |
| Defended-run plan for both relays (runtime device profiles, b13) | `docs/DEFENDED_TWO_RELAY_PLAN.md`; native READ sizes in `results/hardware/native/read_workload_sizes_20261104_01/` |
