#!/usr/bin/env python3
"""Replay one arm's retained hardware READ replies to an OpenDNP3 test master.

The local replay outstation sends the DNP3 link bytes captured at the master. Only
the application sequence nibble and its CRC may change to match the live scan.
This tests protocol acceptance and SOE callbacks, not an operator's point database.
Run one arm per process because the pinned pydnp3 build has shutdown lifetime bugs.
"""

import argparse
import hashlib
import json
from pathlib import Path

from scapy.all import PcapReader, TCP

import opendnp3_wrap_check as replay


def captured_wire(pcap, packet_numbers):
    wanted = set(packet_numbers)
    found = {}
    with PcapReader(str(pcap)) as packets:
        for number, packet in enumerate(packets, 1):
            if number in wanted:
                if TCP not in packet:
                    raise ValueError(f"capture packet {number} has no TCP layer")
                found[number] = bytes(packet[TCP].payload)
    if set(found) != wanted:
        raise ValueError(f"missing capture packets {sorted(wanted - set(found))}")
    return b"".join(found[number] for number in packet_numbers)


def arm(root, relay, mode, request_policy="captured"):
    if request_policy not in ("captured", "explicit"):
        raise ValueError(f"unknown request policy: {request_policy}")
    folder = root / mode / relay
    audit = json.loads((folder / "audit.json").read_text())
    pcap = folder / "evidence" / "integrity.pcap"
    if hashlib.sha256(pcap.read_bytes()).hexdigest() != audit["capture_sha256"]["master"]:
        raise ValueError("capture hash differs from the hardware audit")
    if audit["relay"] != relay or audit["mode"] != mode:
        raise ValueError("audit does not describe the selected arm")
    rows = [row for row in audit["transactions"] if row["function"] == "READ"]
    wires = [captured_wire(pcap, row["reply_packets"]) for row in rows]
    request_apps = [replay.application_fragment(captured_wire(pcap, [row["request_packet"]]))
                    for row in rows]
    expected = []
    for wire in wires:
        problems, points = replay.codec_view(replay.application_fragment(wire).hex())
        if problems:
            raise ValueError(f"independent decoder rejected retained response: {problems}")
        expected.append(points)

    first = replay.dnp3_codec.parse_frame(wires[0])[0]
    server = replay.ReplayOutstation(wires, control=False)
    server.start()
    master = replay.Master(server.port, first.destination, first.source)
    results = []
    try:
        for row, request, points in zip(rows, request_apps, expected):
            specs = (replay.scan_headers(request.hex()) if request_policy == "captured"
                     else [("range8", 1, 2, 0, 0)])
            observed = master.read(specs)
            sent = server.records[-1] if len(server.records) == len(results) + 1 else {}
            live = bytes.fromhex(sent.get("live_request_app_hex", ""))
            request_match = (len(live) >= 2 and
                             (len(live) == len(request) and live[1:] == request[1:]
                              if request_policy == "captured"
                              else replay.scan_headers(live.hex()) == specs))
            delivered = observed["observed"] == points
            added = {(p["group"], p["variation"], p["index"]) for p in row["added_points"]}
            callback_indices = {(obj["group"], obj["variation"], index)
                                for obj in observed["observed"] for index, _ in obj["points"]}
            analog_21_22 = [[index, value] for obj in observed["observed"]
                            if (obj["group"], obj["variation"]) == (30, 4)
                            for index, value in obj["points"] if index in (21, 22)]
            extra_delivered = added <= callback_indices
            limited_changes = all(change["field"] in ("app_ctrl", "block_crc")
                                  for change in sent.get("byte_changes", []))
            ok = (observed["completion"] == "SUCCESS" and delivered and request_match
                  and extra_delivered and limited_changes and not observed["warnings"])
            results.append({"action": row["action"], "capture_request_packet": row["request_packet"],
                            "capture_reply_packets": row["reply_packets"], "completion": observed["completion"],
                            "request_match": request_match, "values_match": delivered,
                            "added_indices": sorted([list(p) for p in added]),
                            "added_indices_delivered": extra_delivered,
                            "analog_g30v4_21_22": analog_21_22,
                            "warnings": observed["warnings"], "ok": ok,
                            "app_seq_or_crc_changes": sent.get("byte_changes", [])})
        counters = master.stats()
    finally:
        master.close()
        server.join(5)
    run_ok = (all(row["ok"] for row in results) and not any(counters.values())
              and not server.unexpected and not server.errors and len(server.records) == len(rows))
    return {"schema": "matched-master-replay-v1", "relay": relay, "mode": mode,
            "request_policy": request_policy,
            "source_capture": str(pcap.relative_to(root)),
            "source_capture_sha256": audit["capture_sha256"]["master"],
            "replayed_reads": len(results), "accepted_reads": sum(row["ok"] for row in results),
            "added_point_callbacks": sum(len(row["added_indices"]) for row in results
                                         if row["added_indices_delivered"]),
            "stack_error_counters": counters, "unexpected_requests": server.unexpected,
            "server_errors": server.errors, "run_ok": run_ok, "reads": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2]
                        / "results/matched_safety_hardware_20261129")
    parser.add_argument("--relay", choices=("sel751", "sel787"), required=True)
    parser.add_argument("--mode", choices=("off", "both"), required=True)
    parser.add_argument("--request-policy", choices=("captured", "explicit"), default="captured")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = arm(args.root, args.relay, args.mode, args.request_policy)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in ("relay", "mode", "replayed_reads", "accepted_reads",
                                                    "added_point_callbacks", "run_ok")}))
    return 0 if result["run_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
