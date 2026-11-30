#!/usr/bin/env python3
"""Measure what a passive observer can distinguish in the retained hardware READs.

These are descriptive, one-connection-per-arm measurements. No classifier is
trained on the test replies and no confidence claim is made from ten READs.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from statistics import median


RELAYS = ("sel751", "sel787")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def total_variation(left, right):
    """Empirical TV between two distributions of hashable frame patterns."""
    a, b = Counter(left), Counter(right)
    if not left or not right:
        raise ValueError("each relay needs at least one observed READ")
    return sum(abs(a[key] / len(left) - b[key] / len(right))
               for key in a.keys() | b.keys()) / 2


def evaluate(hardware, replays):
    comparison = json.loads((hardware / "comparison.json").read_text())
    if not comparison["hardware"] or not comparison["full_action_coverage"]:
        raise ValueError("hardware comparison lacks both actions")
    views = {(row["mode"], row["relay"]): row for row in comparison["views"]}
    runs = {}
    explicit_master = {}
    for relay in RELAYS:
        audit_path = hardware / "both" / relay / "audit.json"
        replay_path = replays / f"matched_master_both_{relay}.json"
        if sha256(audit_path) != views["both", relay]["audit_sha256"]:
            raise ValueError(f"{relay}: hardware audit hash differs from comparison")
        audit = json.loads(audit_path.read_text())
        observed = json.loads(replay_path.read_text())
        if (not observed["run_ok"] or observed["source_capture_sha256"]
                != audit["capture_sha256"]["master"]):
            raise ValueError(f"{relay}: replay did not pass against this capture")
        reads = [row for row in audit["transactions"] if row["function"] == "READ"]
        if len(reads) != observed["replayed_reads"] or len(reads) != len(observed["reads"]):
            raise ValueError(f"{relay}: replay and hardware READ counts differ")
        for row, returned in zip(reads, observed["reads"]):
            if (row["reply_packets"] != returned["capture_reply_packets"]
                    or row["action"] != returned["action"] or not returned["ok"]):
                raise ValueError(f"{relay}: replay pairing or acceptance differs")
        explicit = json.loads((replays / f"explicit_both_{relay}.json").read_text())
        if (explicit.get("request_policy") != "explicit" or not explicit["run_ok"]
                or explicit["source_capture_sha256"] != audit["capture_sha256"]["master"]
                or explicit["replayed_reads"] != len(reads)
                or explicit["accepted_reads"] != len(reads)
                or len(explicit["reads"]) != len(reads)
                or any(explicit["stack_error_counters"].values())):
            raise ValueError(f"{relay}: explicit-range master replay did not pass")
        for row, returned in zip(reads, explicit["reads"]):
            if (row["reply_packets"] != returned["capture_reply_packets"]
                    or row["action"] != returned["action"] or not returned["ok"]
                    or not returned["added_indices_delivered"]):
                raise ValueError(f"{relay}: explicit-range replay pairing or callback differs")
        explicit_master[relay] = {"accepted_reads": explicit["accepted_reads"],
                                  "added_point_callbacks": explicit["added_point_callbacks"]}
        runs[relay] = (reads, observed["reads"], audit["transactions"])

    frame_patterns = {relay: [tuple(row["link_bytes"]) for row in runs[relay][0]]
                      for relay in RELAYS}
    tv = total_variation(*(frame_patterns[relay] for relay in RELAYS))
    values = {relay: [tuple(tuple(pair) for pair in row["analog_g30v4_21_22"])
                      for row in runs[relay][1]] for relay in RELAYS}
    overlap = sorted(set(values[RELAYS[0]]) & set(values[RELAYS[1]]))
    timing = {}
    for function in ("READ", "SELECT", "OPERATE"):
        timing[function] = {}
        for relay in RELAYS:
            selected = [row for row in runs[relay][2] if row["function"] == function]
            if len(selected) != len(runs[relay][0]):
                raise ValueError(f"{relay}: {function} count differs from READ count")
            timing[function][relay] = {field: {"min": min(row[field] for row in selected),
                                               "median": median(row[field] for row in selected),
                                               "max": max(row[field] for row in selected)}
                                       for field in ("req_to_ack_ms", "ack_to_first_ms", "req_to_complete_ms")}
    return {
        "schema": "matched-observer-audit-v1",
        "scope": "one protected TCP connection and ten READs per relay; descriptive only",
        "frame_patterns": {relay: [{"link_frames": list(pattern), "count": count}
                                   for pattern, count in sorted(Counter(frame_patterns[relay]).items())]
                           for relay in RELAYS},
        "empirical_frame_pattern_total_variation": tv,
        "empirical_best_single_read_size_accuracy_balanced": (1 + tv) / 2,
        "g30v4_21_22_values": {relay: [{"values": [list(pair) for pair in pattern], "count": count}
                                        for pattern, count in sorted(Counter(values[relay]).items())]
                                for relay in RELAYS},
        "shared_g30v4_21_22_values": [[list(pair) for pair in pattern] for pattern in overlap],
        "plaintext_values_separate_all_observed_reads": not overlap,
        "explicit_range_master": {"requested": "G1V2 point 0 only", "by_relay": explicit_master},
        "protected_timing_ms": timing,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[2] / "results"
    parser.add_argument("--hardware", type=Path, default=root / "matched_safety_hardware_20261129")
    parser.add_argument("--replays", type=Path, default=root / "matched_master_replay_20261129")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.hardware, args.replays)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in (
        "empirical_frame_pattern_total_variation", "empirical_best_single_read_size_accuracy_balanced",
        "plaintext_values_separate_all_observed_reads")}))


if __name__ == "__main__":
    main()
