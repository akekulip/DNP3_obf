#!/usr/bin/env python3
"""Capture an entire authorized READ workload on Vision's physical data interface."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import time


def wait_for_capture(capture, log_path):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if capture.poll() is not None:
            raise RuntimeError("tcpdump exited before capture was ready")
        if b"listening on " in log_path.read_bytes():
            return
        time.sleep(0.05)
    raise RuntimeError("tcpdump did not report readiness within 10 seconds")


def stop_capture(capture):
    if capture.poll() is not None:
        raise RuntimeError("tcpdump exited before capture was stopped")
    capture.send_signal(signal.SIGINT)
    try:
        return capture.wait(timeout=10)
    except subprocess.TimeoutExpired as error:
        capture.kill()
        capture.wait()
        raise RuntimeError("tcpdump did not flush after SIGINT") from error


def run_workload(command, capture):
    with subprocess.Popen(command) as workload:
        try:
            while True:
                if capture.poll() is not None:
                    raise RuntimeError("tcpdump stopped during the workload")
                try:
                    return workload.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if workload.poll() is None:
                workload.terminate()
                try:
                    workload.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    workload.kill()
                    workload.wait()


def inspect_pcap(path):
    digest = hashlib.sha256()
    count = 0
    with path.open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24:
            raise RuntimeError("missing pcap file header")
        magic = header[:4]
        if magic in (bytes.fromhex("d4 c3 b2 a1"), bytes.fromhex("4d 3c b2 a1")):
            record = struct.Struct("<IIII")
        elif magic in (bytes.fromhex("a1 b2 c3 d4"), bytes.fromhex("a1 b2 3c 4d")):
            record = struct.Struct(">IIII")
        else:
            raise RuntimeError("unrecognized pcap file header")
        digest.update(header)
        while packet_header := stream.read(record.size):
            if len(packet_header) != record.size:
                raise RuntimeError("incomplete pcap record header")
            _, _, captured, original = record.unpack(packet_header)
            if captured != original:
                raise RuntimeError("pcap contains a snaplen-truncated packet")
            packet = stream.read(captured)
            if len(packet) != captured:
                raise RuntimeError("incomplete pcap packet record")
            digest.update(packet_header)
            digest.update(packet)
            count += 1
    return count, digest.hexdigest()


def capture_workload(interface, output, command, tail_seconds):
    log_path = output.with_suffix(output.suffix + ".stderr")
    report_path = output.with_suffix(output.suffix + ".json")
    tcpdump = [
        "tcpdump", "--immediate-mode", "-i", interface, "-Q", "inout",
        "-s", "0", "-U", "-n", "-w", "-",
    ]
    result = {"pcap": str(output), "tcpdump_argv": tcpdump, "tail_seconds": tail_seconds, "errors": []}
    for path in (output, log_path, report_path):
        if path.exists():
            raise FileExistsError(path)

    with output.open("xb") as packet_file, log_path.open("xb") as log, report_path.open("x", encoding="utf-8") as report:
        try:
            with subprocess.Popen(
                tcpdump, stdout=packet_file, stderr=log,
                env={**os.environ, "LC_ALL": "C"}, start_new_session=True,
            ) as capture:
                try:
                    wait_for_capture(capture, log_path)
                    result["workload_exit"] = run_workload(command, capture)
                    if result["workload_exit"]:
                        result["errors"].append("workload exited with %s" % result["workload_exit"])
                    time.sleep(tail_seconds)
                finally:
                    try:
                        result["tcpdump_exit"] = stop_capture(capture)
                        if result["tcpdump_exit"]:
                            result["errors"].append("tcpdump exited with %s" % result["tcpdump_exit"])
                    except RuntimeError as error:
                        result["errors"].append(str(error))
        except (OSError, RuntimeError, KeyboardInterrupt) as error:
            result["errors"].append(str(error) or type(error).__name__)

        try:
            count, digest = inspect_pcap(output)
            result.update(packet_count=count, sha256=digest)
            stats = re.findall(r"^(\d+) packets? (captured|received by filter|dropped by kernel|dropped by interface)$",
                               log_path.read_text(encoding="utf-8", errors="replace"), re.MULTILINE)
            result["tcpdump_stats"] = {label: int(value) for value, label in stats}
            if count == 0 or result["tcpdump_stats"].get("captured") != count:
                result["errors"].append("pcap packet count is zero or differs from tcpdump statistics")
            if (result["tcpdump_stats"].get("dropped by kernel") != 0
                    or result["tcpdump_stats"].get("dropped by interface", 0) != 0):
                result["errors"].append("tcpdump reported drops or omitted kernel drop statistics")
        except (OSError, RuntimeError) as error:
            result["errors"].append(str(error))
        result["ok"] = not result["errors"]
        json.dump(result, report, indent=2)
        report.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True, help="physical master data interface on Vision")
    parser.add_argument("--output", required=True, type=Path, help="new pcap path in an existing evidence directory")
    parser.add_argument("--tail-seconds", type=float, default=1, help="additional capture time after workload exit")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="workload and arguments following --")
    args = parser.parse_args()
    if len(args.command) < 2 or args.command[0] != "--":
        parser.error("specify the workload after --")
    if not math.isfinite(args.tail_seconds) or args.tail_seconds < 0:
        parser.error("--tail-seconds must be finite and nonnegative")
    try:
        result = capture_workload(args.interface, args.output, args.command[1:], args.tail_seconds)
    except OSError as error:
        parser.exit(1, f"{error}\n")
    if not result["ok"]:
        parser.exit(1, "\n".join(result["errors"]) + "\n")


if __name__ == "__main__":
    main()
