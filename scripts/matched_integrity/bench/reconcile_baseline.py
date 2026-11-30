"""Reconcile the completed SEL-751A off arm after its missing teardown script."""
from pathlib import Path

from protected_run import (
    MASTER_NIC, audit_arm, check_install, enabled_ports, read, sha,
)


VOLATILE = {"$PORT_STAT", "ig_port", "log_tbl_counter", "tf1.log_tbl_counter",
            "tbl_dbg_counter"}
VOLATILE_COUNTER_PREFIXES = (
    "counter.", "tm.counter.", "tf1.tm.counter.",
)


def compare_config(before, after):
    if (before["program"] != after["program"] or not before["read_only"] or
            not after["read_only"] or before["errors"] or after["errors"] or
            before["tables"].keys() != after["tables"].keys() or
            enabled_ports(before) != enabled_ports(after)):
        raise ValueError("Restored reference snapshot is incomplete or different")
    changed = {name for name, table in before["tables"].items() if table != after["tables"][name]}
    unexpected = changed - VOLATILE
    if any(not name.startswith(VOLATILE_COUNTER_PREFIXES) for name in unexpected):
        raise ValueError(f"Reference configuration changed in {sorted(unexpected)}")
    return sorted(changed)


def reconcile(args, arm, staging, bench):
    """Keep the original failure receipt. Clear ownership only after fresh checks."""
    from acquire import read_evidence
    from capture_observation import parse_ethtool_features
    from evaluation_campaign import locked

    root = Path.home() / ".local/state/dnp3-evaluation/tofino1-testbed"
    arm_dir = staging / "off_sel751"
    state = root / "ownership.json"
    marker = arm_dir / "reconciliation.json"
    if (arm["relay"], arm["mode"]) != ("sel751", "off"):
        raise ValueError("Only the completed SEL-751A baseline can be recovered this way")
    for path in (staging / "off_sel787", staging / "both_sel751", staging / "both_sel787"):
        if path.exists():
            raise ValueError(f"Another hardware arm already ran: {path}")
    with locked(root, "active.lock", blocking=False):
        expected = {"campaign_dir": str(arm_dir), "step_id": "off_sel751",
                    "active": False, "unsafe_restoration": True}
        if read(state) != expected or marker.exists():
            raise ValueError("Ownership does not match the interrupted baseline")
        restore = read(arm_dir / "restore.json")
        recorded_stage = read(staging / "stage.json")
        original = restore["before"]
        if (restore["ok"] is not False or restore["teardown_ok"] is not False
                or restore["offload_restore_ok"] is not True or original != recorded_stage["original"]
                or "aux/bringup_teardown.py': [Errno 2] No such file" not in (arm_dir / "run.log").read_text()):
            raise ValueError("Restoration failure is not the expected missing teardown script")
        before = read(staging / "production_before.json")
        compare_config(before, read(arm_dir / "production_after.json"))
        check_install(read(arm_dir / "mode_readback.json"), args.decision_register, "off")
        evidence = args.output / "off/sel751/evidence"
        if read_evidence(evidence, "off", "sel751", arm["master_port"]) != read(arm_dir / "capture.json"):
            raise ValueError("Retained baseline capture receipt changed")
        audit = audit_arm(args.output, "sel751", "off", arm["master_port"],
                          read(arm_dir / "decision_readback.json"), args.decision_register)

        log = arm_dir / "reconciliation.log"
        observed = bench.switch_state()
        if observed != restore["after"] or any(original[k] != observed[k] for k in ("program", "conf")):
            raise ValueError("Reference program changed since restoration")
        remote = recorded_stage["switch_staging"] + "/reconciliation_snapshot.json"
        bench.ssh(log, bench.SWITCH, "python3", f"{bench.AUX}/live_snapshot.py", observed["program"], remote)
        snapshot = arm_dir / "reconciliation_snapshot.json"
        bench.scp(f"{bench.SWITCH}:{remote}", snapshot)
        volatile_changes = compare_config(before, read(snapshot))
        offloads = read(evidence / "capture_offloads.json")
        for report in offloads["interfaces"].values():
            interface = report["interface"]
            raw = bench.ssh(log, bench.VISION, "ethtool", "-k", interface).stdout
            if parse_ethtool_features(raw) != report["before"]["features"]:
                raise ValueError(f"Offload state changed on {interface}")
        for ip in bench.RELAYS.values():
            bench.ssh(log, bench.VISION, "ping", "-c", "2", "-W", "1", "-I", MASTER_NIC, ip)
        bench.atomic_json(marker, {"ok": True, "original_failure": "Teardown script path missing",
                         "reference": observed, "snapshot_sha256": sha(snapshot),
                         "prior_restore_sha256": sha(arm_dir / "restore.json"),
                         "volatile_tables_changed": volatile_changes,
                         "audit_sha256": sha(evidence.parent / "audit.json")}, exclusive=True)
        bench.atomic_json(state, {**expected, "unsafe_restoration": False,
                                  "reconciliation": str(marker), "reconciliation_sha256": sha(marker)})
    return audit
