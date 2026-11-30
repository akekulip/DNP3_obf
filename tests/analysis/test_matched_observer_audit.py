"""Evidence-binding checks for the matched hardware observer report."""

import json
from pathlib import Path
import shutil
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/analysis"))
import matched_observer_audit as observer  # noqa: E402


HARDWARE = ROOT / "results/matched_safety_hardware_20261129"
REPLAYS = ROOT / "results/matched_master_replay_20261129"


def test_empirical_frame_patterns_and_plaintext_values():
    report = observer.evaluate(HARDWARE, REPLAYS)
    assert report["empirical_frame_pattern_total_variation"] == pytest.approx(0.2)
    assert report["empirical_best_single_read_size_accuracy_balanced"] == pytest.approx(0.6)
    assert report["plaintext_values_separate_all_observed_reads"]
    assert report["shared_g30v4_21_22_values"] == []
    assert report["explicit_range_master"]["requested"] == "G1V2 point 0 only"
    assert report["explicit_range_master"]["by_relay"] == {
        "sel751": {"accepted_reads": 10, "added_point_callbacks": 46},
        "sel787": {"accepted_reads": 10, "added_point_callbacks": 24},
    }


def test_changed_hardware_audit_is_rejected(tmp_path):
    hardware = tmp_path / "hardware"
    hardware.mkdir()
    shutil.copyfile(HARDWARE / "comparison.json", hardware / "comparison.json")
    for relay in observer.RELAYS:
        target = hardware / "both" / relay
        target.mkdir(parents=True)
        shutil.copyfile(HARDWARE / "both" / relay / "audit.json", target / "audit.json")
    path = hardware / "both/sel751/audit.json"
    report = json.loads(path.read_text())
    report["transactions"][0]["req_to_ack_ms"] += 1
    path.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="hardware audit hash"):
        observer.evaluate(hardware, REPLAYS)


def test_replay_pairing_error_is_rejected(tmp_path):
    for relay in observer.RELAYS:
        shutil.copyfile(REPLAYS / f"matched_master_both_{relay}.json",
                        tmp_path / f"matched_master_both_{relay}.json")
        shutil.copyfile(REPLAYS / f"explicit_both_{relay}.json",
                        tmp_path / f"explicit_both_{relay}.json")
    path = tmp_path / "matched_master_both_sel787.json"
    report = json.loads(path.read_text())
    report["reads"][0]["capture_reply_packets"] = [999]
    path.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="replay pairing"):
        observer.evaluate(HARDWARE, tmp_path)


def test_explicit_master_callback_failure_is_rejected(tmp_path):
    for relay in observer.RELAYS:
        for prefix in ("matched_master", "explicit"):
            name = f"{prefix}_both_{relay}.json"
            shutil.copyfile(REPLAYS / name, tmp_path / name)
    path = tmp_path / "explicit_both_sel751.json"
    report = json.loads(path.read_text())
    report["reads"][0]["added_indices_delivered"] = False
    path.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="explicit-range replay pairing"):
        observer.evaluate(HARDWARE, tmp_path)
