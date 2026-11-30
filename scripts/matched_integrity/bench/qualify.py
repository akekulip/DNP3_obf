"""Bind an exact single-Tofino image and its SDK observations to the bench gate."""
import hashlib
import json
from pathlib import Path
import re
import sys

import ingress_witness


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EVIDENCE = ROOT / "results/matched_add_split_20261129/evidence"
FROZEN_DEPS = EVIDENCE / "runner/frozen_deps"
DRIVER = HERE.parent / "model/bench_session_witness.py"
RELAYS = ("sel751", "sel787")
MODES = ("off", "both")
GAP_NS = 5_000_000
GAP_TICKS = 19_534
READS = 10
REQUIRED_ARTIFACTS = {
    "bfrt.json", "response_only.conf", "p0/tofino.bin", "p1/tofino.bin",
    "p0/context.json", "p1/context.json", "p1/response_only.bfa",
}
SHAPES = {"single": (167,), "split": (154, 20)}
DECISION_REGISTER = "p1.x_Egress.matched_decisions"
WITNESS = {"relay_port": 64, "copy_port": 10, "session": 101}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_bytes())


def resolve_artifact(root, filename):
    path = root / filename
    if Path(filename).is_absolute() or ".." in Path(filename).parts or root.resolve() not in path.resolve().parents:
        raise ValueError(f"Artifact path leaves output tree: {filename}")
    return path


def build_identity(build):
    sys.path.insert(0, str(HERE.parent))
    import build_metadata
    import build_safety

    sealed = (ROOT / "p4/matched_integrity/response_only.p4").read_text()
    allowed = {build_safety.derive(sealed).encode(), build_metadata.derive(sealed).encode()}
    actual_source = (build / "response_only.p4").read_bytes()
    if actual_source not in allowed:
        raise ValueError("Build differs from the exact safety or guarded metadata candidate")
    metadata_variant = actual_source == build_metadata.derive(sealed).encode()
    hold_ns = build_metadata.HOLD_NS if metadata_variant else build_safety.HOLD_NS

    manifest_file = build / "compile_local/manifest.json"
    inputs_file = build / "response_only.inputs.json"
    manifest, inputs = read(manifest_file), read(inputs_file)
    digest = sha(build / "response_only.p4")
    profile = inputs["supported_profile"]
    policy = inputs["matched_integrity"]
    pins = profile["candidate"]["artifact_sha256"]["compile_local"]
    if (manifest["exit_code"] != 0 or not re.match(r"^p4c\s+9\.13\.2(\s|$)", manifest["compiler"])
            or len({digest, manifest["source_sha256"], inputs["source_sha256"],
                    profile["candidate"]["source_sha256"]}) != 1
            or read(build / "supported_profile.json") != profile
            or policy["decision_register"] != DECISION_REGISTER
            or policy["link_shapes"] != [[167], [154, 20]]
            or inputs["read_images"] != {"134": 167, "140": 167}
            or pins != {**manifest["artifact_sha256"], "response_only.p4pp": pins.get("response_only.p4pp")}
            or not (REQUIRED_ARTIFACTS | {"response_only.p4pp"}) <= pins.keys()):
        raise ValueError("Compiler manifest or profile differs from the qualified build contract")
    out = build / "compile_local/out"
    for filename, expected in pins.items():
        if sha(resolve_artifact(out, filename)) != expected:
            raise ValueError(f"Compiler artifact hash mismatch: {filename}")
    for name in ("p0", "p1"):
        stages = manifest["resources"]["pipes"][name]["stages"]
        if not all(type(stages[d]) is int and 0 <= stages[d] <= 12 for d in ("ingress", "egress")):
            raise ValueError(f"Tofino-1 stage limit exceeded in {name}")
    tables = [row for row in read(out / "bfrt.json")["tables"] if row["name"] == DECISION_REGISTER]
    if len(tables) != 1 or tables[0]["table_type"] != "Register" or tables[0]["size"] != 16:
        raise ValueError("Compiled image lacks the expected decision register")
    return {"source_sha256": digest, "base_source_sha256": ingress_witness.BASE_SHA256,
            "metadata_variant": metadata_variant, "hold_ns": hold_ns,
            "manifest_sha256": sha(manifest_file), "inputs_sha256": sha(inputs_file),
            "decision_register": DECISION_REGISTER, "pins": pins,
            "stages": {name: manifest["resources"]["pipes"][name]["stages"] for name in ("p0", "p1")}}


def check_binding(report, identity, relay, mode, mirror):
    meta = report["meta"]
    cases = report["cases"]
    native = EVIDENCE / f"hardware/native/{relay}/evidence/observations.json"
    command_profile = EVIDENCE / f"management/{relay}/install.json"
    if (meta["relay"] != relay or meta["mode"] != mode or meta["hardware"] is not False
            or meta["configured_gap_ns"] != GAP_NS or meta["reads"] != READS
            or meta["capture_witness"] != {**WITNESS, "enabled": mirror}
            or meta["source_sha256"] != identity["source_sha256"]
            or meta["binding"]["compile_manifest_sha256"] != identity["manifest_sha256"]
            or meta["inputs_sha256"] != identity["inputs_sha256"]
            or meta["decision_register"] != identity["decision_register"]
            or meta.get("hold_ns", 100_000_000) != identity.get("hold_ns", 100_000_000)
            or meta.get("atomic_id_zero", False) != (identity.get("metadata_variant", False) and mode == "both")
            or meta["driver_sha256"] != sha(DRIVER)
            or meta["native_observations_sha256"] != sha(native)
            or meta["command_profile_receipt_sha256"] != sha(command_profile)
            or meta["binding"]["schema"] != "private-model-config-v1"
            or meta["distinct_values"] is not True
            or not all(meta["compiler_artifact_sha256"].get(name) == identity["pins"][name]
                       for name in REQUIRED_ARTIFACTS)
            or not cases
            or report["summary"] != {"passed": len(cases), "total": len(cases), "failed": []}
            or any(case["ok"] is not True for case in cases)):
        raise ValueError(f"Missing passing exact-image SDK evidence for {relay}/{mode}")
    return {case["name"]: case for case in cases}


def packet_payload(frame_hex):
    frame = bytes.fromhex(frame_hex)
    if frame[12:14] != b"\x08\x00" or frame[23] != 6:
        raise ValueError("SDK witness did not contain Ethernet/IPv4/TCP")
    tcp = 14 + 4 * (frame[14] & 15)
    payload = tcp + 4 * (frame[tcp + 12] >> 4)
    return frame[payload:14 + int.from_bytes(frame[16:18], "big")]


def check_egress(checks, label, data):
    row = checks[label + " exact Ethernet/IP/TCP/data"]
    if row["expected_frame"] != row["received_frame"] or packet_payload(row["received_frame"]) != data:
        raise ValueError(f"SDK master output differs from the recorded bytes for {label}")


def check_witness(report, checks, mirror):
    records = report["witness_cases"]
    expected_copies = {}
    total = 0
    for row in records:
        label = row["label"]
        receipt = checks[label + " ingress witness byte-exact"]
        expected, observed = receipt["expected"], receipt["observed"]
        if (label in expected_copies or receipt["dev_port"] != WITNESS["copy_port"]
                or expected != observed or len(observed) != row["observed_frames"]
                or len(expected) != row["expected_frames"] or (observed and not mirror)):
            raise ValueError(f"SDK mirror evidence disagrees for {label}")
        expected_copies[label] = [packet_payload(frame) for frame in observed]
        total += len(observed)
    if total != (2 + 6 * READS if mirror else 0) or expected_copies.get("session settled") != []:
        raise ValueError("SDK ingress witness did not account for the complete relay stream")
    return expected_copies


def check_workload(report, checks, relay, mode, mirror):
    from audit_witness import check_read, command_points, framed

    native, commands = report["sdk_cases"], report["command_cases"]
    outcomes = {case["outcome"] for case in native}
    if (len(native) != READS or len(commands) != 2 * READS
            or outcomes != ({"single", "split"} if mode == "both" else {"native"})):
        raise ValueError("SDK did not complete the required mixed sequence-wrap session")
    if (checks["timing configuration readback"]["observed"] != int(mode == "both")
            or checks["gap configuration readback"]["observed"] != GAP_TICKS):
        raise ValueError("Wrong installed timing mode in the SDK")
    copies = check_witness(report, checks, mirror)
    departures = []
    for i, case in enumerate(native):
        label = f"READ {i}"
        control = 0xC0 | ((3 * i) & 15)
        before, after = [bytes.fromhex(case[key]) for key in ("relay_wire_hex", "response_wire_hex")]
        original_frames = framed(before, label, True)
        output_frames = framed(after, label, True)
        row = check_read(original_frames, output_frames, relay, mode, label)
        if (case["read"] != i or case["app_ctrl"] != control
                or original_frames[0][2][0] != control or case["link_bytes"] != row["link_bytes"]):
            raise ValueError(f"Wrong SDK application sequence or response size for {label}")
        if mode == "both":
            forced = i < 2
            expected = ("single", "split")[i] if forced else {"ADD": "single", "SPLIT": "split"}[row["action"]]
            if (case["forced_sdk_only"] is not forced or case["outcome"] != expected
                    or row["link_bytes"] != list(SHAPES[expected])
                    or case["slot"] != (0 if relay == "sel751" else 8)
                    or case["decision"] != {"single": 2, "split": 3}[expected]):
                raise ValueError(f"Wrong SDK decision or link pattern for {label}")
            public = checks[label + " public departures"]["frames"]
            if [port for port, _ in public] != [9, 9] or [packet_payload(raw) for _, raw in public] != [b"", after]:
                raise ValueError(f"SDK master egress disagrees with the READ case for {label}")
            departures.append((before, public))
            point = checks[label + " genuine ACK commit and full compiled gap"]["point"]
            if point["master_frames"] != ["ack", "response"] or point["lane"] != {"ACK_COMMIT": 1, "RESP_RELEASE": 1}:
                raise ValueError(f"SDK timing trace lacks one genuine ACK and one reply for {label}")
            if copies[label + " relay ACK and READ reply"] != ([b"", before] if mirror else []):
                raise ValueError(f"SDK witness bytes differ from relay input for {label}")
        else:
            if copies[label + " relay reply"] != ([before] if mirror else []):
                raise ValueError(f"SDK witness bytes differ from relay input for {label}")
            check_egress(checks, label + " relay reply", after)
        for offset, (operation, function) in enumerate((("SELECT", 3), ("OPERATE", 4)), 1):
            txn = commands[2 * i + offset - 1]
            command_label = f"{operation} {i}"
            expected_seq = (3 * i + offset) & 15
            request, reply = [bytes.fromhex(txn[key]) for key in ("request_wire_hex", "response_wire_hex")]
            request_frames, reply_frames = framed(request, command_label, False), framed(reply, command_label, True)
            app, response = request_frames[0][2], reply_frames[0][2]
            if (txn["read"] != i or txn["operation"] != operation or txn["function"] != function
                    or txn["app_sequence"] != expected_seq or len(request_frames) != 1 or len(reply_frames) != 1
                    or [len(request), len(reply)] != [45, 49]
                    or app[:2] != bytes((0xC0 | expected_seq, function))
                    or response[:2] != bytes((0xC0 | expected_seq, 0x81)) or app[2:] != response[4:]
                    or copies[command_label + " relay reply"] != ([reply] if mirror else [])):
                raise ValueError(f"Invalid SDK command exchange for {command_label}")
            command_points(response[4:], command_label)
            check_egress(checks, command_label + " relay reply", reply)
    return departures


def check_safety(report, identity, relay):
    checks = check_binding(report, identity, relay, "both", mirror=True)
    required = {
        "ACK expiry and invalid-checksum READ fixture",
        "ACK expiry and invalid-checksum READ pipeline deadline",
        "ACK expiry and invalid-checksum READ no admitted response",
        "ACK expiry and invalid-checksum READ checksum failure neither repaired nor rewritten",
        "ACK expiry and invalid-checksum READ unchanged decision",
        "valid reply after ACK expiry IP/TCP checksums",
        "reply expiry without standalone ACK pipeline deadline",
        "reply expiry without standalone ACK no standalone ACK committed",
        "READ 2 response IP/TCP checksums",
    }
    missing = required - set(checks)
    cases = report.get("safety_cases", {})
    if missing or set(cases) != {"ack_timeout_bad_checksum", "valid_after_ack_timeout",
                                "response_timeout", "normal_recovery"}:
        raise ValueError(f"Missing checksum or expiry SDK checks for {relay}: {sorted(missing)}")
    for label in ("ack_timeout_bad_checksum", "response_timeout"):
        age = cases[label]["age_ns"]
        if not identity["hold_ns"] <= age < 2 * identity["hold_ns"]:
            raise ValueError(f"Hold expiry outside the compiled deadline for {relay}/{label}")
    if (checks["ACK expiry and invalid-checksum READ fixture"]["observed"] != [True, False]
            or checks["ACK expiry and invalid-checksum READ no admitted response"]["observed"] is not None):
        raise ValueError(f"Bad TCP checksum was admitted for {relay}")
    if len(report["sdk_cases"]) != 1 or report["sdk_cases"][0] != cases["normal_recovery"]:
        raise ValueError(f"Fresh READ recovery is absent for {relay}")
    return {"relay": relay, "report": None, "ack_age_ns": cases["ack_timeout_bad_checksum"]["age_ns"],
            "response_age_ns": cases["response_timeout"]["age_ns"]}


def qualify(build, reports, control, safety):
    identity = build_identity(build)
    if [(relay, mode) for relay, mode, _ in reports] != [(r, m) for m in MODES for r in RELAYS]:
        raise ValueError("Expected ordered off and both SDK results for each relay")
    evidence, protected = [], {}
    for relay, mode, path in reports:
        report = read(path)
        checks = check_binding(report, identity, relay, mode, mirror=True)
        responses = check_workload(report, checks, relay, mode, mirror=True)
        if mode == "both":
            protected[relay] = responses
        evidence.append({"relay": relay, "mode": mode, "report": str(path), "sha256": sha(path)})
    control_relay = "sel751"
    report = read(control)
    checks = check_binding(report, identity, control_relay, "both", mirror=False)
    responses = check_workload(report, checks, control_relay, "both", mirror=False)
    if protected[control_relay][:2] != responses[:2]:
        raise ValueError("Mirror changed the exact master-facing ADD or SPLIT wire image")
    if len(safety) != len(RELAYS):
        raise ValueError("Expected two SDK checksum and expiry reports")
    faults = []
    for relay, path in zip(RELAYS, safety):
        finding = check_safety(read(path), identity, relay)
        faults.append({**finding, "report": str(path), "sha256": sha(path)})
    return {**identity, "evidence": evidence, "safety_evidence": faults,
            "mirror_disabled_control": {"relay": control_relay, "mode": "both", "report": str(control), "sha256": sha(control)}}
