"""Qualify the capture-enabled SDK build or run the authorized one-Tofino campaign."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import socket
import sys

from qualify import FROZEN_DEPS, GAP_NS, GAP_TICKS, HERE, MODES, READS, RELAYS, ROOT, qualify, read, sha


BASE_PORT = 60103
MASTER_NIC = "enp59s0f0np0"
WITNESS_NIC = "enp59s0f1np1"
BENCH_PORTS = {9, 10, 64}
INSTALLER_PINS = {
    "modes_installer.py": "25b01b791604178328306b2d6ede00c3a30095738fe40fa8c28f96c0120bd67c",
    "matched_installer.py": "3c682e5ed8a30c8013d062bea1c9e832e5ee87343a377bddcba4eed4003d4bbc",
}
WITNESS_RECEIPT = {
    "session": 101, "direction": "INGRESS", "ingress_port": 64, "capture_port": 10,
    "max_packet_len": 16384, "enabled": True, "from_hardware": True,
}
FRESH = {slot: {"app": 0, "choice": 0} for slot in ("0", "8")}
MAX_GAP_ERROR_MS = 0.1


def options(plan, remote, relay_ip, port, mode):
    out, _, expected = plan
    enabled = str(int(mode == "both"))
    args = ["python3", "-B", f"{remote}/scripts/hardware/matched_installer.py",
            "--experiment-mode", mode, "--diag-mirror", "on", "--build-out", out, *expected,
            "--master-ip", "192.168.10.1", "--master-port", str(port), "--relay-ip", relay_ip,
            "--read-src", "0x0100", "--read-dst", "0", "--t-gap", str(GAP_NS), "--t-budget", "240000",
            "--t-enabled", enabled, "--k", "2", "--pad-enable", enabled, "--block-burst", "64"]
    for queue in ("ack", "resp", "ack-blk", "resp-blk"):
        args += [f"--shape-{queue}-pps", "59570"]
    return args


def check_install(receipt, register, mode):
    enabled = mode == "both"
    if (receipt["decision_register"] != register or receipt["decision_pipe"] != 1
            or receipt["timing_enabled"] != int(enabled) or receipt["fwd_enable"] != int(enabled)
            or receipt["mode"] != mode or receipt["p1_size_row_present"] is not enabled
            or receipt["gap_ticks"] != GAP_TICKS
            or receipt["fresh_decision_slots"] != FRESH or receipt["witness_mirror"] != WITNESS_RECEIPT):
        raise ValueError("Expected fresh ASIC state, exact mode and ingress-only witness")


def check_decisions(readback, register, relay, mode, last_read):
    expected = {slot: value.copy() for slot, value in FRESH.items()}
    if mode == "both":
        slot = "0" if relay == "sel751" else "8"
        expected[slot] = {"app": last_read["app_control"], "choice": {"ADD": 2, "SPLIT": 3}[last_read["action"]]}
    if (readback["decision_register"] != register or readback["pipe"] != 1
            or readback["slots"] != expected):
        raise ValueError("Final ASIC register state disagrees with the capture")


def require_protected_gap(result, relay):
    reads = [row for row in result["transactions"] if row["function"] == "READ"]
    if not reads or any(abs(row["ack_to_first_ms"] - GAP_NS / 1_000_000) > MAX_GAP_ERROR_MS
                        for row in reads):
        raise ValueError(f"{relay}: protected READ outside the configured ACK-to-first-reply gap")


def require_action_coverage(comparison):
    if not comparison["full_action_coverage"]:
        raise ValueError(f"Protected ADD/SPLIT coverage missing: {comparison['missing_actions']}")


def enabled_ports(snapshot):
    return {row["key"]["$DEV_PORT"]["value"]: {field: row["data"].get(field) for field in
            ("$SPEED", "$FEC", "$AUTO_NEGOTIATION")} for row in snapshot["tables"]["$PORT"]["entries"]
            if row["data"].get("$PORT_ENABLE") is True}


def require_active_ports(snapshot):
    enabled = set(enabled_ports(snapshot))
    if not BENCH_PORTS <= enabled:
        raise ValueError(f"Snapshot lacks enabled bench ports {sorted(BENCH_PORTS - enabled)}")


def stage(args, identity, staging, bench):
    log = staging / "prepare.log"
    original = bench.switch_state()
    # Vision has no forwarding role at the witness interface.
    for relay in RELAYS:
        route = json.loads(bench.ssh(log, bench.VISION, "ip", "-j", "route", "get", bench.RELAYS[relay]).stdout)
        if len(route) != 1 or route[0]["dev"] != MASTER_NIC or route[0]["prefsrc"] != "192.168.10.1":
            raise ValueError(f"Unexpected master route for {relay}")
    witness = json.loads(bench.ssh(log, bench.VISION, "ip", "-j", "address", "show", "dev", WITNESS_NIC).stdout)
    if len(witness) != 1 or "master" in witness[0] or any(
            ip["family"] == "inet" or ip.get("scope") == "global" for ip in witness[0].get("addr_info", [])):
        raise ValueError("Witness interface is not a passive capture interface")

    remote = bench.ssh(log, bench.SWITCH, "mktemp", "-d", "/tmp/matched_witness_switch.XXXXXXXX").stdout.strip()
    bench.ssh(log, bench.SWITCH, "mkdir", f"{remote}/scripts")
    bench.scp(args.repo / "scripts/hardware", args.repo / "scripts/model", f"{bench.SWITCH}:{remote}/scripts/")
    toolkit = f"{remote}/scripts/hardware"
    support = [FROZEN_DEPS / "mixed_hardware_installer.py",
               HERE / "modes_installer.py", HERE / "matched_installer.py"]
    bench.scp(*support, f"{bench.SWITCH}:{toolkit}/")
    expected_pins = {path.name: sha(path) for path in support}
    teardown = args.repo / "scripts/hardware/bringup_teardown.py"
    expected_pins[teardown.name] = sha(teardown)
    checks = bench.ssh(log, bench.SWITCH, "sha256sum", *(f"{toolkit}/{name}" for name in expected_pins)).stdout.splitlines()
    if [row.split()[0] for row in checks] != list(expected_pins.values()):
        raise ValueError("Installer changed in transfer")
    out, conf, flags = bench.stage_target(args.build, 167, remote, identity, log)
    # Verify staged source and all compiled artifacts before any program swap.
    artifacts = {f"{out}/{filename}": digest for filename, digest in identity["pins"].items()}
    artifacts.update({f"{out}/profile/response_only.p4": identity["source_sha256"],
                      f"{out}/profile/compile_local/manifest.json": identity["manifest_sha256"],
                      f"{out}/response_only.inputs.json": identity["inputs_sha256"]})
    observed = bench.ssh(log, bench.SWITCH, "sha256sum", *artifacts).stdout.splitlines()
    if [row.split()[0] for row in observed] != list(artifacts.values()):
        raise ValueError("Compiled artifact changed in transfer")
    flags = [*flags, "--expect", f"p0/context.json={identity['pins']['p0/context.json']}",
             "--expect", f"p1/context.json={identity['pins']['p1/context.json']}"]
    snapshot = f"{remote}/production_before.json"
    bench.ssh(log, bench.SWITCH, "python3", f"{bench.AUX}/live_snapshot.py", original["program"], snapshot)
    bench.scp(f"{bench.SWITCH}:{snapshot}", staging / "production_before.json")
    require_active_ports(read(staging / "production_before.json"))
    bench.atomic_json(staging / "stage.json", {"switch": bench.SWITCH, "vision": bench.VISION,
                     "original": original, "switch_staging": remote, "capture_nics": [MASTER_NIC, WITNESS_NIC],
                     "installer_sha256": expected_pins, **identity})
    return original, remote, (out, conf, flags)


def restore(log, remote, original, bench):
    bench.ssh(log, bench.SWITCH, "bash", f"{bench.AUX}/switch_swap.sh",
              f"{remote}/restored.log", bench.PRODUCTION_LAUNCH)
    bench.ssh(log, bench.SWITCH, "python3", f"{bench.AUX}/restore_ports.py", original["program"],
              f"{remote}/production_before.json", "--apply", "--wait", "35")
    bench.ssh(log, bench.SWITCH, "python3", f"{bench.AUX}/switch_slot.py", "relay")
    after = bench.switch_state()
    if any(original[k] != after[k] for k in ("program", "conf")):
        raise RuntimeError("Reference program or configuration differs after restoration")
    after_remote = f"{remote}/{log.parent.name}_ports_after.json"
    bench.ssh(log, bench.SWITCH, "python3", f"{bench.AUX}/live_snapshot.py", after["program"], after_remote)
    after_local = log.parent / "production_after.json"
    bench.scp(f"{bench.SWITCH}:{after_remote}", after_local)
    from reconcile_baseline import compare_config
    compare_config(read(log.parent.parent / "production_before.json"), read(after_local))
    for ip in bench.RELAYS.values():
        bench.ssh(log, bench.VISION, "ping", "-c", "2", "-W", "1", "-I", MASTER_NIC, ip)
    return after


def run_arm(args, mode, relay, port, staging, original, remote, plan, owner, bench):
    from acquire import capture_relay

    tag = f"{mode}_{relay}"
    record = staging / tag
    record.mkdir()
    log = record / "run.log"
    flags = options(plan, remote, bench.RELAYS[relay], port, mode)
    manifest, receipt = (f"{remote}/{tag}_{name}.json" for name in ("install", "mode"))
    touched = install_started = capture_started = False
    cleanup, safe = True, False
    ownership = {"campaign_dir": str(record), "step_id": tag}
    bench.atomic_json(owner, dict(ownership, active=True, unsafe_restoration=False))
    try:
        bench.ssh(log, bench.SWITCH, *flags)
        touched = True
        bench.ssh(log, bench.SWITCH, "bash", f"{bench.AUX}/switch_swap.sh", f"{remote}/{tag}_candidate.log",
                  f"{remote}/scripts/hardware/launch_composite.sh", plan[1], bench.SDE)
        ports = bench.ssh(log, bench.SWITCH, "python3", f"{bench.AUX}/restore_ports.py", "response_only",
                          f"{remote}/production_before.json", "--apply", "--wait", "35")
        reported = set(ports.stdout.splitlines())
        if any(not any(line.startswith(f"dp{port} enable=True up=True ") for line in reported)
               for port in BENCH_PORTS):
            raise RuntimeError("Required ports 9, 10 and 64 did not read back link-up")
        install_started = True
        enable = ["--enable-pktgen"] if mode == "both" else []
        bench.ssh(log, bench.SWITCH, "env", "DEFENSE4_HW_AUTHORIZED=1", *flags, "--apply", *enable,
                  "--manifest-out", manifest, "--mode-receipt", receipt)
        bench.scp(f"{bench.SWITCH}:{manifest}", record / "install.json")
        bench.scp(f"{bench.SWITCH}:{receipt}", record / "mode_readback.json")
        check_install(read(record / "mode_readback.json"), args.decision_register, mode)
        capture_started = True
        capture = capture_relay(args.output, mode, relay, port, FROZEN_DEPS)
        bench.atomic_json(record / "capture.json", capture)
        readback = bench.ssh(log, bench.SWITCH, "python3", "-B",
                            f"{remote}/scripts/hardware/matched_installer.py", "--read-decisions",
                            args.decision_register)
        decisions = json.loads(readback.stdout.splitlines()[-1])
        bench.atomic_json(record / "decision_readback.json", decisions)
    finally:
        try:
            try:
                if install_started:
                    cleanup = False
                    if bench.ssh(log, bench.SWITCH, "test", "-f", manifest, check=False).returncode == 0:
                        undone = bench.ssh(log, bench.SWITCH, "env", "DEFENSE4_HW_AUTHORIZED=1", "python3",
                                           f"{remote}/scripts/hardware/bringup_teardown.py", "--manifest", manifest,
                                           "--apply", check=False)
                        cleanup = undone.returncode == 0 and "UNDONE and read back" in undone.stdout
                    bench.atomic_json(record / "teardown.json", {"ok": cleanup})
            finally:
                after = restore(log, remote, original, bench) if touched else bench.switch_state()
                offloads = args.output / mode / relay / "evidence/capture_offloads.json"
                capture_ok = not capture_started or (offloads.is_file() and read(offloads)["restore_ok"] is True)
                safe = (cleanup and capture_ok and all(original[k] == after[k] for k in ("program", "conf")))
                bench.atomic_json(record / "restore.json", {"ok": safe, "before": original, "after": after,
                                  "teardown_ok": cleanup, "offload_restore_ok": capture_ok})
        finally:
            bench.atomic_json(owner, dict(ownership, active=False, unsafe_restoration=not safe))
    if not safe:
        raise RuntimeError("Restoration did not pass")
    return decisions


def audit_arm(output, relay, mode, port, decisions, register):
    from audit_witness import audit

    folder = output / mode / relay
    evidence = folder / "evidence"
    result = audit(evidence / "integrity.pcap", evidence / "witness.pcap", relay, mode, READS, master_port=port)
    if mode == "both":
        require_protected_gap(result, relay)
    (folder / "audit.json").write_text(json.dumps(result, indent=2) + "\n")
    last = next(row for row in reversed(result["transactions"]) if row["function"] == "READ")
    check_decisions(decisions, register, relay, mode, last)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--model-evidence", type=Path, nargs=4, required=True,
                   metavar=("OFF_751", "OFF_787", "BOTH_751", "BOTH_787"))
    p.add_argument("--mirror-control", type=Path, required=True, help="Same-image SEL-751A SDK control with ingress mirror session disabled")
    p.add_argument("--safety-evidence", type=Path, nargs=2, required=True, metavar=("SAFETY_751", "SAFETY_787"))
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--first-port", type=int, default=BASE_PORT)
    p.add_argument("--repo", type=Path, default=Path.home() / "Projects/DNP3-primitives")
    p.add_argument("--apply", action="store_true", help="Run the approved physical campaign")
    args = p.parse_args()
    ordered = [(relay, mode) for mode in MODES for relay in RELAYS]
    if not 1024 <= args.first_port <= 65536 - len(ordered):
        p.error("Expected four valid unused ports")
    identity = qualify(args.build, [(relay, mode, path) for (relay, mode), path in zip(ordered, args.model_evidence)], args.mirror_control, args.safety_evidence)
    plan = [{"relay": relay, "mode": mode, "master_port": args.first_port + i}
            for i, (relay, mode) in enumerate(ordered)]
    installer_hashes = {name: sha(HERE / name) for name in INSTALLER_PINS}
    if installer_hashes != INSTALLER_PINS:
        raise ValueError("Installer files differ from the reviewed version")
    sys.path[:0] = [str(FROZEN_DEPS), str(ROOT / "scripts/checks")]
    import run_combined as bench
    from audit_witness import compare

    if not args.apply:
        run = ["env", "DEFENSE4_HW_AUTHORIZED=1", sys.executable, "-B", str(Path(__file__).resolve()),
               *sys.argv[1:], "--apply"]
        print(json.dumps({"qualified": True, "hardware": False, "image": identity,
                          "installer_sha256": installer_hashes, "arms": plan,
                          "apply_argv": shlex.join(run)}, indent=2))
        return
    if socket.gethostname().split(".")[0] != "gambit" or os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1":
        p.error("Physical execution requires authorized Gambit context")

    args.decision_register = identity["decision_register"]
    staging = args.output / "management"
    qualification = {"image": identity, "arms": plan}
    audits = {}
    if args.output.exists():
        from reconcile_baseline import reconcile
        first = plan[0]
        if read(staging / "qualification.json") != qualification:
            raise ValueError("Existing output is for a different qualification")
        audits["off", "sel751"] = reconcile(args, first, staging, bench)
        plan = plan[1:]
        stage_dir = staging / "resumed_stage"
        stage_dir.mkdir()
    else:
        stage_dir = staging
        staging.mkdir(parents=True)
        bench.atomic_json(staging / "qualification.json", qualification)
        for entry in identity["evidence"]:
            shutil.copyfile(entry["report"], staging / f"sdk_{entry['mode']}_{entry['relay']}.json")
        shutil.copyfile(args.mirror_control, staging / "sdk_mirror_disabled.json")
        for entry in identity["safety_evidence"]:
            shutil.copyfile(entry["report"], staging / f"sdk_safety_{entry['relay']}.json")
    with bench.testbed_guard(args.output, {"evidence_kind": "hardware"}, {"kind": "block"}) as owner:
        original, remote, staged = stage(args, identity, stage_dir, bench)
        for arm in plan:
            mode, relay, port = arm["mode"], arm["relay"], arm["master_port"]
            decisions = run_arm(args, mode, relay, port, staging, original, remote, staged, owner, bench)
            audits[mode, relay] = audit_arm(args.output, relay, mode, port, decisions, args.decision_register)
    comparison = compare(audits["both", "sel751"], audits["both", "sel787"])
    require_action_coverage(comparison)
    views = []
    for (mode, relay), audit in audits.items():
        path = args.output / mode / relay / "audit.json"
        views.append({"relay": relay, "mode": mode, "audit_sha256": sha(path),
                      "action_counts": audit["action_counts"], "capture_sha256": audit["capture_sha256"],
                      "read_timing_ms": audit["read_timing_ms"]})
    result = {"hardware": True, "source_sha256": identity["source_sha256"], "views": views, **comparison}
    bench.atomic_json(args.output / "comparison.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    def terminate(sig, _):
        signal.signal(sig, signal.SIG_IGN)
        sys.exit(128 + sig)
    signal.signal(signal.SIGTERM, terminate)
    main()
