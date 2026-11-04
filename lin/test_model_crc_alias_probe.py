"""Unit contracts for the alias SDK adapter; mocks are not model evidence."""
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_crc_alias_probe as adapter
from test_split_crc_alias_lifetime import check_output as reference_check_output


def admitted_output(case, checksum=b"\x12\x34"):
    frame = checksum + adapter.LATE_VALUES[case["phase"]].to_bytes(4, "big") + case["input"]
    return {9: [frame], 48: [], 64: []}


class AliasSDKAdapterContracts(unittest.TestCase):
    def test_frozen_sources_and_private_runtime_parameterization(self):
        identities = adapter.verify_sources()
        self.assertEqual(identities["source_sha256"],
                         "056bb00669e6e894c7de1ce04109a58a10b1e8d3c9997d8e2a764779ef6b8ae8")
        self.assertEqual(identities["runtime_helper_sha256"],
                         "f965578f82197cc92a8c9211d9920bfac0fe7ea96d076f26c3a61725712847b7")
        self.assertEqual(adapter.runtime.SOURCE, adapter.SOURCE)
        self.assertEqual(adapter.runtime.SOURCE_SHA256, adapter.SOURCE_SHA256)
        regular = importlib.import_module("model_crc_shared_probe")
        self.assertIsNot(regular, adapter.runtime)
        self.assertEqual(regular.SOURCE_SHA256,
                         "c90163ec1fce5c82451f7836df632d41defb0394b94a9b2e44d98bc5751df043")
        for name in ("verify_runtime", "verify_build", "private_namespace", "verify_processes", "run_sdk"):
            self.assertEqual(Path(getattr(adapter.runtime, name).__code__.co_filename).resolve(),
                             adapter.RUNTIME_PATH.resolve())

    def test_full_original_matrix_and_known_case_order_are_not_filtered(self):
        cases = adapter.case_matrix()
        self.assertEqual(cases, adapter.original_case_matrix())
        self.assertEqual(len(cases), 387)
        self.assertEqual(sum(case["kind"] == "truncated" for case in cases), 60)
        self.assertEqual(cases[380]["name"], "policy0-sample0-truncated-291-p64-0")
        self.assertEqual(cases[-1]["name"], "policy0-sample0-invalid-phase-255")

    def test_preflight_reports_only_expectations_and_the_open_truncation_gate(self):
        report = adapter.preflight()
        self.assertFalse(report["model_execution"])
        self.assertFalse(report["hardware"])
        self.assertFalse(report["full_n_qualified"])
        self.assertFalse(report["absolute_checksum_qualified"])
        self.assertEqual(report["planned_case_count"], 387)
        self.assertEqual(report["case_kinds"]["truncated"], 60)
        self.assertEqual(report["case_exclusions"], [])
        self.assertEqual(report["lifetime_alias_core_expected"], 325)
        self.assertEqual(report["known_target_failure"]["case"],
                         "policy0-sample0-truncated-291-p64-0")
        self.assertEqual(report["diagnostic_prefix_bytes"], 6)

    def test_all_five_positive_visits_check_late_value_checksum_and_native_bytes(self):
        sums, visits = {}, {}
        positives = [case for case in adapter.case_matrix() if case["kind"] == "native"]
        self.assertEqual(len(positives), 160)
        for case in positives:
            checksum = hashlib.sha256(case["native"]).digest()[:2]
            row = adapter.check_output(case, admitted_output(case, checksum), sums)
            self.assertTrue(row["native_and_phase_bytes_preserved"])
            self.assertTrue(row["lifetime_alias_value_checked"])
            self.assertEqual(row["late_value_hex"], "%08x" % adapter.LATE_VALUES[case["phase"]])
            self.assertFalse(row["absolute_checksum_qualified"])
            visits.setdefault(case["fixture"], []).append((case["port"], case["phase"]))
        self.assertEqual(len(visits), 32)
        for phases in visits.values():
            self.assertEqual(phases, [(64, 0), (48, 0), (48, 1), (48, 2), (48, 3)])

    def test_independent_frame_oracle_matches_frozen_pure_oracle(self):
        for case in adapter.case_matrix():
            if case["drop"]:
                continue
            frame = admitted_output(case)[9][0]
            args = (case["native"], case["phase"], case["port"] == 48, frame, b"\x12\x34")
            self.assertEqual(adapter.check_frame(*args), reference_check_output(*args))
            for offset in (0, 2, 5, 6, len(frame) - 1):
                changed = bytearray(frame)
                changed[offset] ^= 1
                args = (case["native"], case["phase"], case["port"] == 48, bytes(changed), b"\x12\x34")
                with self.assertRaises(AssertionError):
                    adapter.check_frame(*args)
                with self.assertRaises(AssertionError):
                    reference_check_output(*args)

    def test_runtime_does_not_import_test_modules(self):
        source = Path(adapter.__file__).read_text()
        self.assertNotIn("test_split", source)
        self.assertNotIn("load_file(\"_crc_alias_output_oracle\"", source)

    def test_crc_anchor_phase_and_truncation_drops_remain_strict(self):
        kinds = set()
        for case in adapter.case_matrix():
            if case["kind"] == "native":
                continue
            kinds.add(case["kind"])
            if case["drop"]:
                self.assertTrue(adapter.check_output(case, {9: [], 48: [], 64: []}, {})["expected_drop_observed"])
                with self.assertRaises(AssertionError):
                    adapter.check_output(case, admitted_output(dict(case, phase=0)), {})
            else:
                self.assertTrue(adapter.check_output(case, admitted_output(case), {})["lifetime_alias_value_checked"])
        self.assertEqual(kinds, {"block-data", "block-crc", "tail-data", "tail-crc", "raw-anchor", "truncated", "invalid-phase"})

    def test_wrong_output_ports_values_payload_lengths_and_duplicate_frames_fail(self):
        case = adapter.case_matrix()[2]
        good = admitted_output(case)
        frame = good[9][0]
        malformed = []
        for offset in (2, 5, 6, 7, len(frame) - 1):
            changed = bytearray(frame)
            changed[offset] ^= 1
            malformed.append({9: [bytes(changed)], 48: [], 64: []})
        malformed += [{9: [frame[:-1]], 48: [], 64: []}, {9: [frame + b"\0"], 48: [], 64: []},
                      {9: [], 48: [], 64: []}, {9: [frame, frame], 48: [], 64: []},
                      {9: [frame], 48: [frame], 64: []}, {9: [frame], 48: [], 64: [frame]},
                      {9: [frame], 48: [], 64: [], 1: []}]
        for captured in malformed:
            with self.assertRaises(AssertionError):
                adapter.check_output(case, captured, {})

    def test_cross_phase_raw_checksum_changes_cannot_be_hidden_by_late_value(self):
        cases, sums = adapter.case_matrix(), {}
        adapter.check_output(cases[0], admitted_output(cases[0]), sums)
        with self.assertRaises(AssertionError):
            adapter.check_output(cases[1], admitted_output(cases[1], b"\x12\x35"), sums)

    def test_known_381_failure_keeps_full_gate_failed_and_six_cases_unrun(self):
        cases = adapter.case_matrix()
        rows = [dict(name=case["name"], passed=index < 380) for index, case in enumerate(cases[:381])]
        summary = adapter.summarize(dict(passed=False, cases=rows))
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["full_matrix_passed"])
        self.assertTrue(summary["lifetime_alias_core_passed"])
        self.assertEqual(summary["lifetime_alias_core_passed_count"], 325)
        self.assertEqual(summary["executed_case_count"], 381)
        self.assertEqual(summary["unrun_case_count"], 6)
        self.assertEqual(summary["failed_cases"], [cases[380]["name"]])
        self.assertFalse(summary["full_n_qualified"])

    def test_partial_or_reordered_observations_cannot_claim_full_pass(self):
        cases = adapter.case_matrix()
        for rows in ([dict(name=case["name"], passed=True) for case in cases[:160]],
                     [dict(name=cases[1]["name"], passed=True)]):
            if rows[0]["name"] != cases[0]["name"]:
                with self.assertRaises(AssertionError):
                    adapter.summarize(dict(passed=True, cases=rows))
            else:
                result = adapter.summarize(dict(passed=True, cases=rows))
                self.assertFalse(result["passed"])
                self.assertFalse(result["lifetime_alias_core_passed"])
        result = adapter.summarize(dict(passed=True, cases=[dict(name=case["name"], passed=True) for case in cases]))
        self.assertTrue(result["full_matrix_passed"])
        self.assertFalse(result["full_n_qualified"])

    def test_adapter_or_helper_drift_is_rejected_before_sdk_delegation(self):
        with patch.object(adapter.runtime, "run_sdk") as run:
            for digest in (None, "", "0" * 64):
                with self.assertRaises(ValueError):
                    adapter.run_sdk(Path("unused"), "net:[1]", digest)
            run.assert_not_called()
        with patch.object(adapter, "RUNTIME_SHA256", "0" * 64):
            with self.assertRaises(ValueError):
                adapter.verify_sources()

    def test_original_namespace_guards_are_reused_without_relaxation(self):
        env = dict(MODEL_GRPC="127.0.0.1:50052", DEV_PORTS="9 48 64", MODEL_EXTRA="--pkt-log-len 4096")
        interfaces = {"lo"}.union("veth%d" % (2 * port + offset) for port in adapter.PORTS for offset in (0, 1))
        adapter.runtime.private_namespace("net:[1]", env, "net:[2]", interfaces, "linux")
        for overrides in (dict(MODEL_GRPC="0.0.0.0:50052"), dict(MODEL_EXTRA=""), dict(DEFENSE4_HW_AUTHORIZED="1")):
            changed = dict(env)
            changed.update(overrides)
            with self.assertRaises(ValueError):
                adapter.runtime.private_namespace("net:[1]", changed, "net:[2]", interfaces, "linux")
        with self.assertRaises(ValueError):
            adapter.runtime.private_namespace("net:[1]", env, "net:[1]", interfaces, "linux")

    def test_runtime_loop_reuses_frozen_helper_but_adapter_hash_is_checked(self):
        cases = adapter.case_matrix()
        fake = dict(passed=False, cases=[dict(name=case["name"], passed=index < 380)
                                       for index, case in enumerate(cases[:381])])
        digest = hashlib.sha256(Path(adapter.__file__).read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            with patch.dict(os.environ, OUT=temporary):
                with patch.object(adapter.runtime, "run_sdk", return_value=fake) as run:
                    result = adapter.run_sdk(Path("build"), "net:[1]", digest)
            run.assert_called_once_with(Path("build"), "net:[1]", adapter.RUNTIME_SHA256)
            report = json.loads((Path(temporary) / "crc_alias_model.json").read_text())
            self.assertEqual(report, result)
            self.assertEqual(report["adapter_driver_sha256"], digest)
            self.assertFalse(report["passed"])
            self.assertTrue(report["lifetime_alias_core_passed"])
            self.assertEqual(report["status"], "failed-full-matrix")

    def test_post_run_identity_failure_cannot_qualify_the_alias_core(self):
        cases = adapter.case_matrix()
        fake = dict(passed=False, cases=[dict(name=case["name"], passed=True) for case in cases[:325]])
        digest = hashlib.sha256(Path(adapter.__file__).read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            with patch.dict(os.environ, OUT=temporary):
                with patch.object(adapter.runtime, "run_sdk", return_value=fake):
                    with patch.object(adapter, "verify_sources", side_effect=[{}, ValueError("identity changed")]):
                        report = adapter.run_sdk(Path("build"), "net:[1]", digest)
        self.assertFalse(report["passed"])
        self.assertFalse(report["lifetime_alias_core_passed"])
        self.assertTrue(report["alias_core_blocked_by_adapter_error"])
        self.assertIn("identity changed", report["error"])
        self.assertIsNone(adapter._ACTIVE_DRIVER_HASH)


if __name__ == "__main__":
    unittest.main()
