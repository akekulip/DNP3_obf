"""Exercise image, evidence and guarded runner checks without the physical bench."""
import copy
import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

import protected_run as runner
import qualify


def test_plan_uses_one_receiver_and_ingress_mirror():
    for mode in qualify.MODES:
        argv = runner.options(("/out", "/conf", []), "/temp", "192.168.10.7", 60103, mode)
        flags = {key: value for key, value in zip(argv, argv[1:]) if key.startswith("--")}
        assert flags["--diag-mirror"] == "on"
        assert flags["--pad-enable"] == flags["--t-enabled"] == str(int(mode == "both"))
        assert flags["--t-gap"] == "5000000"


@pytest.mark.parametrize("mode", qualify.MODES)
def test_install_rejects_wrong_mirror_or_nonzero_state(mode):
    enabled = mode == "both"
    receipt = dict(decision_register=qualify.DECISION_REGISTER, decision_pipe=1, mode=mode,
                   timing_enabled=int(enabled), fwd_enable=int(enabled), p1_size_row_present=enabled,
                   gap_ticks=qualify.GAP_TICKS,
                   fresh_decision_slots=copy.deepcopy(runner.FRESH), witness_mirror=runner.WITNESS_RECEIPT)
    runner.check_install(receipt, qualify.DECISION_REGISTER, mode)
    for update in ({"decision_pipe": 0}, {"witness_mirror": {**runner.WITNESS_RECEIPT, "capture_port": 9}},
                   {"fresh_decision_slots": {"0": {"app": 0, "choice": 0}}},
                   {"timing_enabled": int(not enabled)}):
        with pytest.raises(ValueError, match="fresh ASIC"):
            runner.check_install({**receipt, **update}, qualify.DECISION_REGISTER, mode)


def test_final_readback_matches_capture():
    slots = {"0": {"app": 203, "choice": 3}, "8": {"app": 0, "choice": 0}}
    receipt = dict(decision_register=qualify.DECISION_REGISTER, pipe=1, slots=slots)
    row = {"action": "SPLIT", "app_control": 203}
    runner.check_decisions(receipt, qualify.DECISION_REGISTER, "sel751", "both", row)
    with pytest.raises(ValueError, match="disagrees with the capture"):
        runner.check_decisions(receipt, qualify.DECISION_REGISTER, "sel751", "both", {**row, "action": "ADD"})
    with pytest.raises(ValueError, match="disagrees with the capture"):
        runner.check_decisions(receipt, qualify.DECISION_REGISTER, "sel751", "off", row)


def test_protected_timing_and_action_coverage_are_acceptance_gates():
    good = {"transactions": [{"function": "READ", "ack_to_first_ms": 5.015},
                             {"function": "SELECT", "ack_to_first_ms": 1.2}]}
    runner.require_protected_gap(good, "sel751")
    bad = copy.deepcopy(good)
    bad["transactions"][0]["ack_to_first_ms"] = 5.12
    with pytest.raises(ValueError, match="protected READ outside"):
        runner.require_protected_gap(bad, "sel751")
    with pytest.raises(ValueError, match="protected READ outside"):
        runner.require_protected_gap({"transactions": []}, "sel751")
    runner.require_action_coverage({"full_action_coverage": True})
    with pytest.raises(ValueError, match="coverage missing"):
        runner.require_action_coverage({"full_action_coverage": False,
                                        "missing_actions": {"sel787": ["SPLIT"]}})


def test_sdk_binding_rejects_hash_and_failed_checks():
    rel = "sel751"
    identity = dict(source_sha256="a", manifest_sha256="b", inputs_sha256="c",
                    decision_register=qualify.DECISION_REGISTER,
                    pins={name: "digest" for name in qualify.REQUIRED_ARTIFACTS})
    native = qualify.EVIDENCE / f"hardware/native/{rel}/evidence/observations.json"
    meta = dict(relay=rel, mode="both", hardware=False, configured_gap_ns=qualify.GAP_NS, reads=10,
                capture_witness={**qualify.WITNESS, "enabled": True}, source_sha256="a",
                binding={"compile_manifest_sha256": "b", "schema": "private-model-config-v1"},
                distinct_values=True, inputs_sha256="c", decision_register=qualify.DECISION_REGISTER,
                driver_sha256=qualify.sha(qualify.DRIVER), native_observations_sha256=qualify.sha(native),
                command_profile_receipt_sha256=qualify.sha(qualify.EVIDENCE / f"management/{rel}/install.json"),
                compiler_artifact_sha256=identity["pins"])
    cases = [{"name": "example", "ok": True}]
    report = dict(meta=meta, cases=cases, summary={"passed": 1, "total": 1, "failed": []})
    assert qualify.check_binding(report, identity, rel, "both", mirror=True) == {"example": cases[0]}
    errors = [
        {**report, "meta": {**meta, "source_sha256": "wrong"}},
        {**report, "meta": {**meta, "compiler_artifact_sha256": {}}},
        {**report, "cases": []},
        {**report, "cases": [{"name": "example", "ok": False}]},
    ]
    for invalid in errors:
        with pytest.raises(ValueError, match="SDK evidence"):
            qualify.check_binding(invalid, identity, rel, "both", mirror=True)


def test_gate_requires_all_four_reports(tmp_path):
    report = tmp_path / "missing.json"
    with patch.object(qualify, "build_identity", return_value={}):
        with pytest.raises(ValueError, match="ordered off and both"):
            qualify.qualify(tmp_path, [], report, [])
        pairs = [(relay, mode, report) for mode in qualify.MODES for relay in qualify.RELAYS]
        with pytest.raises(FileNotFoundError):
            qualify.qualify(tmp_path, pairs, report, [report, report])


def test_dry_run_prints_command_without_creating_output(tmp_path, capsys):
    output = tmp_path / "output"
    args = ["protected_run.py", "--build", str(tmp_path), "--model-evidence", "a", "b", "c", "d",
            "--mirror-control", "e", "--safety-evidence", "f", "g", "--output", str(output)]
    with patch.object(sys, "argv", args), patch.object(runner, "qualify", return_value={"source_sha256": "example"}):
        runner.main()
    report = json.loads(capsys.readouterr().out)
    assert report["qualified"] and not report["hardware"]
    assert report["apply_argv"].endswith("--apply")
    assert not output.exists()
    assert [a["mode"] for a in report["arms"]] == ["off", "off", "both", "both"]


def test_failed_install_preflight_does_not_swap_program(tmp_path):
    import acquire

    def write(path, value):
        path.write_text(json.dumps(value))

    state = {"program": "reference", "conf": "reference.conf"}
    bench = SimpleNamespace(ssh=Mock(side_effect=RuntimeError("bad preflight")), switch_state=lambda: state,
                            atomic_json=write, SWITCH="bench", RELAYS={"sel751": "relay"})
    owner = tmp_path / "owner.json"
    args = SimpleNamespace(output=tmp_path, decision_register=qualify.DECISION_REGISTER)
    with patch.object(acquire, "capture_relay") as capture:
        with pytest.raises(RuntimeError, match="bad preflight"):
            runner.run_arm(args, "off", "sel751", 60103, tmp_path, state, "/temp", ("/out", "/conf", []), owner, bench)
        capture.assert_not_called()
    assert bench.ssh.call_count == 1
    assert json.loads(owner.read_text())["unsafe_restoration"] is False
    assert json.loads((tmp_path / "off_sel751/restore.json").read_text())["ok"]

def test_snapshot_requires_all_three_ports():
    entries = [{"key": {"$DEV_PORT": {"value": port}}, "data": {"$PORT_ENABLE": True}}
               for port in runner.BENCH_PORTS]
    runner.require_active_ports({"tables": {"$PORT": {"entries": entries}}})
    entries[0]["data"]["$PORT_ENABLE"] = False
    with pytest.raises(ValueError, match="enabled bench ports"):
        runner.require_active_ports({"tables": {"$PORT": {"entries": entries}}})


def test_restoration_reconciliation_rejects_configuration_changes():
    from reconcile_baseline import compare_config

    before = {
        "program": "case4_response_path",
        "read_only": True,
        "errors": {},
        "tables": {"$PORT": {"entries": []}, "counter.dpg": {"entries": [0]},
                   "forwarding": {"entries": [1]}},
    }
    after = copy.deepcopy(before)
    after["tables"]["counter.dpg"]["entries"][0] = 2
    assert compare_config(before, after) == ["counter.dpg"]
    after["tables"]["forwarding"]["entries"][0] = 3
    with pytest.raises(ValueError, match="forwarding"):
        compare_config(before, after)


def test_sdk_safety_gate_rejects_missing_or_tampered_fault_evidence():
    required = (
        "ACK expiry and invalid-checksum READ fixture",
        "ACK expiry and invalid-checksum READ pipeline deadline",
        "ACK expiry and invalid-checksum READ no admitted response",
        "ACK expiry and invalid-checksum READ checksum failure neither repaired nor rewritten",
        "ACK expiry and invalid-checksum READ unchanged decision",
        "valid reply after ACK expiry IP/TCP checksums",
        "reply expiry without standalone ACK pipeline deadline",
        "reply expiry without standalone ACK no standalone ACK committed",
        "READ 2 response IP/TCP checksums",
    )
    checks = {name: {"observed": None} for name in required}
    checks[required[0]]["observed"] = [True, False]
    normal = {"outcome": "single"}
    report = {"sdk_cases": [normal], "safety_cases": {
        "ack_timeout_bad_checksum": {"age_ns": 101_000_000},
        "valid_after_ack_timeout": {},
        "response_timeout": {"age_ns": 104_000_000},
        "normal_recovery": normal,
    }}
    identity = {"hold_ns": 100_000_000}
    with patch.object(qualify, "check_binding", return_value=checks):
        assert qualify.check_safety(report, identity, "sel751")["ack_age_ns"] == 101_000_000
        with pytest.raises(ValueError, match="Missing checksum"):
            qualify.check_safety({**report, "safety_cases": {}}, identity, "sel751")
        with pytest.raises(ValueError, match="Hold expiry"):
            bad = copy.deepcopy(report)
            bad["safety_cases"]["response_timeout"]["age_ns"] = 99_000_000
            qualify.check_safety(bad, identity, "sel751")
        with pytest.raises(ValueError, match="Bad TCP checksum"):
            checks[required[0]]["observed"] = [True, True]
            qualify.check_safety(report, identity, "sel751")
