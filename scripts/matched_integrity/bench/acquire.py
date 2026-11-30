"""Gambit callback for one relay arm and its two Vision captures."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess

from matched_probe import (
    BATCH_COUNT, BATCH_SIZE, CADENCE_S, FROZEN, HERE, INTERFACES, MODES, READ_COUNT,
    PROTECTED_ACTIONS, capture_argv, check_stats, inspect_pcap, legacy, parse_stats, sequence_triplets,
)
from capture_observation import MANAGED_OFFLOADS, receive_aggregation_failures


FROZEN_WORK = FROZEN
FILES = ("integrity_probe.py", "capture.py", "capture_observation.py", "read_requests.py", "dnp3_codec.py")
OPTIONS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=7"]
VISION = "decps@10.10.54.19"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, document):
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def ssh(*command):
    return subprocess.run(["ssh", *OPTIONS, VISION, shlex.join(command)], check=True,
                          stdout=subprocess.PIPE, text=True, timeout=180).stdout.strip()


def read_evidence(directory, mode, relay, master_port):
    observations_path = directory / "observations.json"
    observations = read_json(observations_path)
    if (observations["ok"] is not True or observations["socket_teardown_complete"] is not True
            or (observations["mode"], observations["relay"], observations["master_port"]) != (mode, relay, master_port)
            or (observations["batch_count"], observations["batch_size"], observations["cadence_s"]) !=
               (BATCH_COUNT, BATCH_SIZE, CADENCE_S)
            or len(observations["rows"]) != READ_COUNT or len(observations["command_pairs"]) != READ_COUNT):
        raise ValueError("Incomplete mixed READ/SELECT/OPERATE workload")
    for index, ((read_seq, select_seq, operate_seq), row, pair) in enumerate(zip(
            sequence_triplets(), observations["rows"], observations["command_pairs"])):
        lengths = tuple(row["frame_lengths"])
        action = (PROTECTED_ACTIONS.get(lengths) if mode == "both" else
                  "NATIVE" if lengths == (legacy.native_lengths(relay)[1],) else None)
        if (action is None or row["action"] != action or row["status"] != "accepted"
                or row["app_sequence"] != read_seq or row["request_hex"] != legacy.integrity_read_frame(read_seq).hex()
                or row["attempt"] != index + 1 or row["batch"] != index // BATCH_SIZE + 1
                or row["schedule_offset_s"] != index * CADENCE_S
                or not 0 <= row["actual_start_offset_s"] - row["schedule_offset_s"] <= 0.1
                or [(command["operation"], command["app_seq"], command["ok"]) for command in pair] !=
                   [("SELECT", select_seq, True), ("OPERATE", operate_seq, True)]):
            raise ValueError("Workload receipt differs from the common cadence or request schedule")

    offloads = read_json(directory / "capture_offloads.json")
    if offloads["restore_ok"] is not True or set(offloads["interfaces"]) != set(INTERFACES):
        raise ValueError("Incomplete per-interface offload restoration")
    captures = {}
    for name, interface in INTERFACES.items():
        offload = offloads["interfaces"][name]
        if (offload != read_json(directory / f"{name}_offloads.json") or offload["interface"] != interface
                or offload["restore_ok"] is not True or receive_aggregation_failures(offload["during"]["features"])
                or any(offload["before"]["features"].get(key) != offload["after"]["features"].get(key)
                       for key in MANAGED_OFFLOADS)):
            raise ValueError(f"Capture offloads or restoration mismatch on {interface}")

        pcap = directory / f"{name}.pcap"
        row = read_json(pcap.with_suffix(".pcap.json"))
        count, digest = inspect_pcap(pcap)
        stats = parse_stats(pcap.with_suffix(".pcap.stderr").read_text(encoding="utf-8", errors="replace"))
        if (row["ok"] is not True or row["tcpdump_exit"] != 0 or row["workload_exit"] != 0 or row["errors"]
                or row["interface"] != interface or row["tcpdump_argv"] != capture_argv(interface)
                or row["sha256"] != digest or row["packet_count"] != count or row["tcpdump_stats"] != stats):
            raise ValueError(f"Unfiltered capture command or evidence mismatch on {interface}")
        check_stats(stats, count, row["interface_counters_before"], row["interface_counters_after"])
        captures[name] = {"pcap": str(pcap), "sha256": digest, "packets": count}

    return {"observations": str(observations_path), "pcap": captures["integrity"]["pcap"],
            "witness_pcap": captures["witness"]["pcap"], "captures": captures,
            "outcomes": [r["action"] for r in observations["rows"]],
            "frame_lengths": [r["frame_lengths"] for r in observations["rows"]]}


def capture_relay(output_root, mode, relay, master_port, deps=None):
    """The calling runner owns the testbed lock, active pipeline, and restoration."""
    if socket.gethostname().split(".")[0] != "gambit" or os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1":
        raise ValueError("Requires the authorized Gambit hardware context")
    if mode not in MODES or relay not in legacy.RELAY_IPS or not 1024 <= master_port <= 65535:
        raise ValueError("Unknown relay, mode or master port")
    source = Path(deps) if deps is not None else FROZEN_WORK
    files = [source / name for name in FILES] + [HERE / "matched_probe.py"]
    pins = {path.name: sha(path) for path in files}
    if any(pins[name] != sha(FROZEN_WORK / name) for name in FILES):
        raise ValueError("Vision capture dependencies differ from the repository's archived sources")

    destination = Path(output_root) / mode / relay
    destination.mkdir(parents=True, exist_ok=False)
    remote = ssh("mktemp", "-d", "/tmp/matched_integrity_vision.XXXXXXXX")
    command = ["sudo", "-n", "/usr/bin/python3", "-B", f"{remote}/matched_probe.py", "--apply",
               "--mode", mode, "--relay", relay, "--master-port", str(master_port),
               "--output-dir", f"{remote}/evidence"]
    write_json(destination / "capture_run.json", {
        "mode": mode, "relay": relay, "master_port": master_port,
        "vision_dir": remote, "vision_argv": command, "staged_sha256": pins,
    })
    subprocess.run(["scp", "-q", *OPTIONS, *map(str, files), f"{VISION}:{remote}/"], check=True, timeout=180)
    hashes = ssh("sha256sum", *(f"{remote}/{name}" for name in pins)).splitlines()
    if [line.split()[0] for line in hashes] != list(pins.values()):
        raise ValueError("Vision capture sources differ from Gambit")
    try:
        ssh(*command)
    finally:
        # Preserve partial raw evidence and offload receipts even if the workload fails.
        if ssh("sh", "-c", 'if test -d "$1"; then echo present; fi', "capture", f"{remote}/evidence") == "present":
            subprocess.run(["scp", "-qr", *OPTIONS, f"{VISION}:{remote}/evidence", str(destination)],
                           check=True, timeout=180)
    return read_evidence(destination / "evidence", mode, relay, master_port)
