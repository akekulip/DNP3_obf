"""Artifact-bound private SDK adapter for the one-pair lifetime-alias probe.

The full original 387-case matrix is retained. Source preflight and unit mocks
are not SDK evidence; a partial alias result cannot override a failed case.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import traceback


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "p4/probes/split_crc_alias_lifetime.p4"
SOURCE_SHA256 = "056bb00669e6e894c7de1ce04109a58a10b1e8d3c9997d8e2a764779ef6b8ae8"
RUNTIME_PATH = ROOT / "lin/model_crc_shared_probe.py"
RUNTIME_SHA256 = "f965578f82197cc92a8c9211d9920bfac0fe7ea96d076f26c3a61725712847b7"
PORTS = (9, 48, 64)
LATE_VALUES = (0x5A36C9E1, 0xA5C9361E, 0x17E84BD2, 0xE817B42D)
_ACTIVE_DRIVER_HASH = None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_sources(expected_driver_hash=None):
    expected_driver_hash = expected_driver_hash or _ACTIVE_DRIVER_HASH
    driver_hash = sha(Path(__file__).read_bytes())
    if expected_driver_hash is not None and driver_hash != expected_driver_hash:
        raise ValueError("adapter differs from externally frozen driver hash")
    if sha(SOURCE.read_bytes()) != SOURCE_SHA256:
        raise ValueError("frozen alias source differs")
    if sha(RUNTIME_PATH.read_bytes()) != RUNTIME_SHA256:
        raise ValueError("frozen shared runtime helper differs")
    return dict(driver_sha256=driver_hash, source_sha256=SOURCE_SHA256,
                runtime_helper_sha256=RUNTIME_SHA256)


def load_file(name, filename):
    spec = importlib.util.spec_from_file_location(name, filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Verify code identities before importing the frozen runtime helper.
verify_sources()
runtime = load_file("_crc_alias_private_runtime", RUNTIME_PATH)
original_case_matrix = runtime.case_matrix
_original_verify_helpers = runtime.verify_helpers
# Only this private module instance receives the candidate identity parameters.
runtime.SOURCE = SOURCE
runtime.SOURCE_SHA256 = SOURCE_SHA256


def verify_all():
    verify_sources()
    helpers = _original_verify_helpers()
    helpers["lin/model_crc_shared_probe.py"] = RUNTIME_SHA256
    return helpers


def case_matrix():
    return original_case_matrix()


def preflight():
    helpers = verify_all()
    cases = case_matrix()
    if len(cases) != 387 or cases[380]["name"] != "policy0-sample0-truncated-291-p64-0":
        raise ValueError("original full matrix identity/order differs")
    return dict(schema="crc-alias-model-diagnostic-v1", status="offline-preflight-only",
                model_execution=False, hardware=False, full_n_qualified=False,
                absolute_checksum_qualified=False, source_sha256=SOURCE_SHA256,
                driver_sha256=sha(Path(__file__).read_bytes()), runtime_helper_sha256=RUNTIME_SHA256,
                helper_sha256=helpers, fixture_sha256=runtime.fixtures.FIXTURE_SHA256,
                cases=len(cases), planned_case_count=len(cases), case_exclusions=[],
                case_kinds=dict(Counter(case["kind"] for case in cases)),
                expected_drops=sum(case["drop"] for case in cases),
                expected_admissions=sum(not case["drop"] for case in cases),
                positive_fixture_count=32, positive_visits_per_fixture=5,
                lifetime_alias_core_expected=325, diagnostic_prefix_bytes=6,
                late_values_hex=["%08x" % value for value in LATE_VALUES], ports=list(PORTS),
                known_target_failure=dict(source_sha256="c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043",
                                          case=cases[380]["name"], original_case_number=381,
                                          disposition="retained in full matrix; not presumed resolved"),
                scope="full tiny-probe matrix plus alias late-value readback; no full N, TCP, stream-state, timing or hardware qualification")


def check_frame(native, phase, private, frame, raw_sum=None):
    expected_input = (bytes([phase]) if private else b"") + native
    if len(frame) != 6 + len(expected_input) or frame[6:] != expected_input:
        raise AssertionError("phase/native bytes, output length, or emitted views differ")
    if int.from_bytes(frame[2:6], "big") != LATE_VALUES[phase]:
        raise AssertionError("late alias value differs")
    if raw_sum is not None and frame[:2] != raw_sum:
        raise AssertionError("raw checksum differs across visits")
    return frame[:2]


def check_output(case, captured, sums):
    if set(captured) != set(PORTS) or captured[48] or captured[64]:
        raise AssertionError("unexpected capture port or private/public output")
    if case["drop"]:
        if captured[9]:
            raise AssertionError("expected drop has actual output")
        return dict(expected_drop_observed=True, lifetime_alias_value_checked=False,
                    absolute_checksum_qualified=False)
    if len(captured[9]) != 1:
        raise AssertionError("admitted case requires exactly one raw output")
    frame = captured[9][0]
    key = sha(case["native"])
    existing = sums.get(key)
    expected_sum = bytes.fromhex(existing["raw_checksum_hex"]) if existing is not None else None
    checksum = check_frame(case["native"], case["phase"], case["port"] == 48, frame, expected_sum)
    group = sums.setdefault(key, dict(raw_checksum_hex=checksum.hex(), visits=[]))
    group["visits"].append(dict(case=case["name"], port=case["port"], phase=case["phase"]))
    return dict(native_and_phase_bytes_preserved=True, raw_checksum_hex=checksum.hex(),
                late_value_hex=frame[2:6].hex(), lifetime_alias_value_checked=True,
                diagnostic_prefix_bytes=6, absolute_checksum_qualified=False)


def summarize(report):
    cases = case_matrix()
    rows = report.get("cases", [])
    names = [row["name"] for row in rows]
    if len(rows) > len(cases) or names != [case["name"] for case in cases[:len(rows)]]:
        raise AssertionError("recorded cases are not the original matrix prefix")
    core = {case["name"] for case in cases if case["kind"] not in ("truncated", "invalid-phase")}
    passed = {row["name"] for row in rows if row.get("passed") is True}
    full_pass = report.get("passed") is True and len(rows) == len(cases) and len(passed) == len(cases)
    return dict(passed=full_pass, full_matrix_passed=full_pass,
                status="passed-full-alias-probe-matrix-only" if full_pass else "failed-full-matrix",
                planned_case_count=len(cases), executed_case_count=len(rows),
                passed_case_count=len(passed), failed_cases=[row["name"] for row in rows if row.get("passed") is not True],
                unrun_case_count=len(cases) - len(rows), unrun_cases=[case["name"] for case in cases[len(rows):]],
                lifetime_alias_core_expected=len(core), lifetime_alias_core_passed_count=len(core & passed),
                lifetime_alias_core_passed=core <= passed, full_n_qualified=False,
                absolute_checksum_qualified=False, hardware=False)


# Reuse the frozen loop and every namespace/process/build/configuration check.
# Its __file__ and strict verify_runtime function are deliberately left intact.
runtime.verify_helpers = verify_all
runtime.preflight = preflight
runtime.case_matrix = case_matrix
runtime.check_output = check_output


def run_sdk(build, parent, driver_hash):
    global _ACTIVE_DRIVER_HASH
    if not isinstance(driver_hash, str) or len(driver_hash) != 64:
        raise ValueError("requires externally frozen adapter SHA-256")
    verify_sources(driver_hash)
    output = Path(os.environ["OUT"]).resolve()
    destination = output / "crc_alias_model.json"
    if destination.exists():
        raise ValueError("exclusive alias report already exists")
    report = dict(schema="crc-alias-model-diagnostic-v1", model_execution=False, passed=False, cases=[])
    with destination.open("x", encoding="utf-8") as stream:
        _ACTIVE_DRIVER_HASH = driver_hash
        try:
            # The helper checks its own frozen hash; the adapter is checked above
            # and again by verify_all at the original loop's identity checkpoints.
            report = runtime.run_sdk(build, parent, RUNTIME_SHA256)
            verify_sources(driver_hash)
            report.update(summarize(report))
        except Exception as error:
            report.update(status="failed-full-matrix", passed=False, full_matrix_passed=False,
                          error=type(error).__name__ + ": " + str(error), traceback=traceback.format_exc())
            try:
                report.update(summarize(report))
            except Exception:
                report["matrix_prefix_verified"] = False
            report.update(lifetime_alias_core_passed=False, alias_core_blocked_by_adapter_error=True)
        finally:
            try:
                report.update(adapter_driver_sha256=driver_hash, runtime_helper_sha256=RUNTIME_SHA256,
                              full_n_qualified=False, hardware=False, absolute_checksum_qualified=False)
                report["shared_runtime_artifact_sha256"] = {
                    name: sha((output / name).read_bytes()) for name in ("crc_shared_model.json", "crc_shared_raw_frames.jsonl")
                    if (output / name).is_file()}
                stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
            finally:
                _ACTIVE_DRIVER_HASH = None
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--sdk-run", action="store_true")
    parser.add_argument("--build", type=Path)
    parser.add_argument("--parent-netns")
    parser.add_argument("--driver-sha256")
    args = parser.parse_args(argv)
    if args.sdk_run and not all((args.build, args.parent_netns, args.driver_sha256)):
        parser.error("--sdk-run requires --build, --parent-netns and externally frozen --driver-sha256")
    result = run_sdk(args.build, args.parent_netns, args.driver_sha256) if args.sdk_run else preflight()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if args.preflight or result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
