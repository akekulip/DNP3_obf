# control_timing attempt 02: launch failure, no case ran

- Observed: `FAIL: bf_switchd gRPC (50052) never came up`, exit 3
  (session.log here; also results/lin_runs/b13_gate_20261104_04/control_timing.console.log, git-ignored). No results
  file, no dependency_closure.json.
- Mechanism: scripts/model/launch_model.sh:67-68 waits ${WAIT:-15} s for port 50052. bf_drivers.log here first logs at
  23:52:04 and reports "initialized 1 devices" at 23:52:14, 9 s and 19 s after the model log started (23:51:55).
  Attempt 01 of the same driver on the same compiled program: 3 s and 12 s (23:31:49 -> 23:31:52 -> 23:32:01), and it
  passed 417/417. Both show the same two tcu_* register errors, so those are not the difference.
- Not a program result: the driver never connected. One rerun as attempt 03 with the launcher unchanged.
RESOLVED: model_control_timing_b13_03 (same driver, compiled program and package; launcher unchanged; 417/417, exit 0; results/lin_runs/b13_gate_20261104_04/control_timing_03.console.log)
