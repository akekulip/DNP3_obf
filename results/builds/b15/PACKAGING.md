# b15 package history

b15 = b13 (`2fcc678c...`) plus one rule in E (p0 egress): IPv4 DF is set on every relay-to-master packet (m.dir == 1)
and the deparser's full IP checksum recompute runs on those packets. It targets the F2 residual of the b13 evaluation
(SEL-751 DF 0, SEL-787 DF 1; docs/HW_RESULTS_b13_eval_20261105.md). Candidate only: results/analysis/stage_cut/
current_build.json still names b13; hardware needs Philip's go.

1. 6 Nov 2026: `python3 scripts/devices/derive_b15_df_probe.py p4/response_only_b15.p4` (source `6703c14e...`), then
   `python3 scripts/profile.py --source p4/response_only_b15.p4 --compile results/builds/b15` (SDE 9.13.2 bf-p4c) and
   `python3 scripts/profile.py results/builds/b15 --verify` (all four checks true). Template, closure and profile are
   b13's (p4/profile_template.json unchanged).
2. Compile probe of the same source (results/builds/b15_probe_df): p0 stages 10/9 and 32-bit PHV 64 as b13; all PHV
   containers 122 -> 123, logical tables 94 -> 95, gateways 49 -> 50; SRAM, TCAM, stateful ALUs unchanged; p1 identical.
3. Model gate attempt results/lin_runs/b15_gate_20261106_01 (17 drivers, b13's runner order): REFUSED before any
   driver ran. `scripts/model/run_model.py` -> `telemetry_from_log.verified_observations` (telemetry_from_log.py:61):
   "model observation semantics need review for a different canonical source". `scripts/model/action_observations.json`
   pins source_sha256 to b13 (2fcc678c...); only "functional" profiles may carry their own package-pinned map
   (observations_path). Re-pinning the map to b15 would invalidate b13's passed gate (closure file). Philip decides:
   re-pin and rerun b13's and b15's gates, or extend the per-package map to this profile. No results/models/b15 exists.
