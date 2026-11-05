# b13 package history

1. 4 Nov 2026 (8e1031d3a): `python3 scripts/profile.py --source p4/response_only_b13.p4 --compile results/builds/b13`
   (SDK 9.13.2 bf-p4c). Package files then: response_only.inputs.json 12d140987ef48fdc...,
   template 60214f43... (b12's).
2. 4 Nov 2026, before the admissible model gate: the template declares the SEL-787 integrity shape, the compile is kept.
   ```
   python3 scripts/devices/derive_b13.py --template      # read_shapes.full_sel787 (template -> ee6db798...)
   mv results/builds/b13 results/builds/b13.prepack
   python3 scripts/profile.py results/builds/b13 --source p4/response_only.p4     # package only
   mv results/builds/b13.prepack/compile_local results/builds/b13/
   python3 scripts/profile.py results/builds/b13 --record-artifacts                # re-pins the same compile
   python3 scripts/profile.py results/builds/b13 --verify                          # all four checks true
   ```
   - compile_local: all 108 files byte-identical before and after (sha256 lists compared).
   - response_only.p4 unchanged (2fcc678c...); supported_profile.json unchanged.
   - response_only.inputs.json differs only in read_shapes.full_sel787, package_files["p4/profile_template.json"]
     (60214f43... -> ee6db798...) and package_sha256 (7a935538... -> 4e5278c7...).
3. Model gate on this package: results/lin_runs/b13_gate_20261104_04 (+ control_timing attempt 03), summary
   model_summary_v3.json (model_gate_passed). Attempts *_b13_01 of abandon, abort, contention, control_timing and dup
   ran on package 1 and are superseded by their *_02 attempts.
