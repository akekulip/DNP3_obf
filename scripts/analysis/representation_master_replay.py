#!/usr/bin/env python3
"""Check eight no-synthetic-point encodings with a replay-configured OpenDNP3 master.

Each bit of the mask widens the range qualifier of one existing G1V2,
G10V2, or G30V4 object. It changes no point index, value, flag, or object
count. The input bytes come from the one-Tofino native hardware capture.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/hardware/active_harness"))

from dnp3_codec import parse_frame
from wire_builders import build_frame

import matched_master_replay as captured
import opendnp3_wrap_check as replay
from representation_padding_probe import recode_mask


def evaluate(root, relay):
    folder = root / "off" / relay
    audit = json.loads((folder / "audit.json").read_text())
    pcap = folder / "evidence/integrity.pcap"
    if audit["relay"] != relay or audit["mode"] != "off" or (
            hashlib.sha256(pcap.read_bytes()).hexdigest() != audit["capture_sha256"]["master"]):
        raise ValueError("native capture is not bound to the hardware audit")
    reads = [row for row in audit["transactions"] if row["function"] == "READ"]
    if len(reads) < 8:
        raise ValueError("need eight native READs for the qualifier masks")
    wires, requests, expected, sizes = [], [], [], []
    for mask, row in enumerate(reads[:8]):
        original = captured.captured_wire(pcap, row["reply_packets"])
        frame, rest = parse_frame(original)
        if rest or frame is None:
            raise ValueError(f"native READ {mask} is not one complete frame")
        original_app = frame.user_data[1:]
        changed_app = recode_mask(original_app, mask)
        wire = build_frame(frame.user_data[:1] + changed_app, dst=frame.destination,
                           src=frame.source, ctrl=frame.control)
        problems, native_points = replay.codec_view(original_app.hex())
        changed_problems, changed_points = replay.codec_view(changed_app.hex())
        def content(objects):
            return [(obj["group"], obj["variation"], obj["points"]) for obj in objects]

        if problems or changed_problems or content(native_points) != content(changed_points):
            raise ValueError(f"mask {mask}: point identities or bytes changed")
        decoded, trailing = parse_frame(wire)
        if trailing or decoded is None or decoded.user_data[1:] != changed_app:
            raise ValueError(f"mask {mask}: FT3 decode or CRC failed")
        wires.append(wire)
        expected.append(changed_points)
        request = replay.application_fragment(captured.captured_wire(pcap, [row["request_packet"]]))
        requests.append(replay.scan_headers(request.hex()))
        sizes.append({"mask": mask, "native_application_bytes": len(original_app),
                      "reencoded_application_bytes": len(changed_app),
                      "native_link_bytes": len(original), "reencoded_link_bytes": len(wire)})
    server = replay.ReplayOutstation(wires, control=False)
    server.start()
    first = parse_frame(wires[0])[0]
    master = replay.Master(server.port, first.destination, first.source)
    outcomes = []
    try:
        for mask, (specs, points) in enumerate(zip(requests, expected)):
            observed = master.read(specs)
            sent = server.records[-1] if len(server.records) == mask + 1 else {}
            ok = (observed["completion"] == "SUCCESS" and observed["observed"] == points
                  and not observed["warnings"] and
                  all(change["field"] in ("app_ctrl", "block_crc")
                      for change in sent.get("byte_changes", [])))
            outcomes.append({"mask": mask, "ok": ok, "completion": observed["completion"],
                             "native_points_delivered_exactly": observed["observed"] == points,
                             "byte_changes_for_replay": sent.get("byte_changes", [])})
        counters = master.stats()
    finally:
        master.close()
        server.join(5)
    run_ok = (all(row["ok"] for row in outcomes) and len(server.records) == 8
              and not any(counters.values()) and not server.unexpected and not server.errors)
    return {"schema": "representation-master-replay-v1", "relay": relay,
            "native_capture_sha256": audit["capture_sha256"]["master"],
            "masks": sizes, "reads": outcomes, "stack_error_counters": counters,
            "unexpected_requests": server.unexpected, "server_errors": server.errors,
            "run_ok": run_ok}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relay", choices=("sel751", "sel787"), required=True)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2]
                        / "results/matched_safety_hardware_20261129")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.root, args.relay)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(args.relay, sum(row["ok"] for row in result["reads"]), "/8", result["run_ok"])
    return 0 if result["run_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
