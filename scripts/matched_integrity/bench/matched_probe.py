"""Acquire one guarded mixed session and its two unfiltered Vision captures."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
FROZEN = HERE
if not (HERE / "integrity_probe.py").is_file():
    FROZEN = HERE.parents[2] / "results/matched_add_split_20261129/evidence/runner/frozen_deps"
    sys.path.insert(0, str(FROZEN))

from capture import inspect_pcap, stop_capture, wait_for_capture
from capture_observation import offload_capture_context
import integrity_probe as legacy


MASTER_INTERFACE = legacy.PARENT
WITNESS_INTERFACE = "enp59s0f1np1"
INTERFACES = {"integrity": MASTER_INTERFACE, "witness": WITNESS_INTERFACE}
MODES = ("off", "both")
PROTECTED_ACTIONS = {(167,): "ADD", (154, 20): "SPLIT"}
COUNTERS = ("rx_dropped", "rx_missed_errors", "rx_errors")
BATCH_SIZE = 5
BATCH_COUNT = 2
READ_COUNT = BATCH_SIZE * BATCH_COUNT
CADENCE_S = 2
SBO_GUARD = Path("/home/decps/sel751_guarded_20261024/active_harness")


def capture_argv(interface):
    return ["tcpdump", "--immediate-mode", "-i", interface, "-Q", "inout",
            "-s", "0", "-U", "-n", "-w", "-"]


def validate_reply(application, lengths, relay, mode):
    if mode == "off":
        return {**legacy.validate_integrity(application, lengths, relay, "baseline"), "action": "NATIVE"}
    action = PROTECTED_ACTIONS.get(tuple(lengths))
    if mode != "both" or action is None:
        raise ValueError("Expected the protected ADD or SPLIT frame sizes")
    parsed = legacy.parse_application_response(application)
    if parsed.problems or parsed.iin & legacy.IIN_ERROR_MASK:
        raise ValueError("Invalid protected READ response or internal indications")
    split = action == "SPLIT"
    expected = [(1, 2, 0, tuple(range(16))), (10, 2, 0, tuple(range(32))),
                (30, 4, 0, tuple(range(22 if split else 23))),
                (1, 2, 1, (1024,)), (10, 2, 1, (1024,))]
    expected.append((30, 4, 0, (22,)) if split else (30, 4, 1, (1024,)))
    if [legacy.point_layout(obj) for obj in parsed.objects] != expected:
        raise ValueError("Unexpected protected object ranges, qualifiers, or block order")
    for obj in parsed.objects:
        group = obj["group"]
        for point in obj["points"]:
            if point["index"] >= 1024:
                pad = "0000" if group == 30 else "01"
                if point["raw_hex"] != pad:
                    raise ValueError("Unexpected protected reserved-index padding value")
            if relay == "sel751" and group == 30 and point["index"] in (21, 22):
                if point["raw_hex"] != "0000":
                    raise ValueError("Unexpected SEL-751A analog layout equalization value")
    return {"action": action, "objects_as_received": parsed.objects}


def sequence_triplets():
    return tuple(tuple((3 * attempt + offset) % 16 for offset in range(3)) for attempt in range(READ_COUNT))


def probe(args):
    sys.path.append(str(SBO_GUARD))
    from sbo_driver import one_sbo
    from session import Session

    rows, commands = [], []
    failure = None
    finished = False
    source = (legacy.MASTER_IP, args.master_port)
    try:
        with Session(legacy.RELAY_IPS[args.relay], legacy.RELAY_PORT, source_address=source) as session:
            start = time.monotonic()
            for index, (read_seq, select_seq, operate_seq) in enumerate(sequence_triplets()):
                deadline = start + index * CADENCE_S
                delay = deadline - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                actual_start = time.monotonic()
                if actual_start - deadline > 0.1:
                    raise ValueError("Unable to maintain the common 2 s transaction cadence")
                request = legacy.integrity_read_frame(read_seq)
                row = dict(attempt=index + 1, batch=index // BATCH_SIZE + 1, app_sequence=read_seq,
                           request_hex=request.hex(), schedule_offset_s=index * CADENCE_S,
                           actual_start_offset_s=actual_start - start)
                rows.append(row)
                frames, application, elapsed = legacy.receive_response(session.sock, request, read_seq)
                lengths = [frame.total for frame in frames]
                row.update(response_hex="".join(frame.wire.hex() for frame in frames), frame_lengths=lengths,
                           application_hex=application.hex(), application_bytes=len(application),
                           iin=int.from_bytes(application[2:4], "little"), socket_completion_ms=elapsed)
                row.update(validate_reply(application, lengths, args.relay, args.mode), status="accepted")
                selected, operated = one_sbo(session, select_seq, operate_seq, [1, 3], 3000, False)
                commands.append([selected.as_dict(), operated.as_dict()])
                if not (selected.ok and operated.ok):
                    raise ValueError("SELECT or OPERATE failed on the READ connection")
            session.sock.shutdown(socket.SHUT_WR)
            session.sock.settimeout(0.75)
            finished = session.sock.recv(1) == b""
    except (ValueError, legacy.TransportError, OSError, EOFError) as error:
        failure = str(error)
    ok = failure is None and finished and len(rows) == len(commands) == READ_COUNT
    report = dict(ok=ok, relay=args.relay, master_port=args.master_port, mode=args.mode, polls=READ_COUNT,
                  batch_size=BATCH_SIZE, batch_count=BATCH_COUNT, cadence_s=CADENCE_S,
                  socket_teardown_complete=finished, failure=failure, rows=rows, command_pairs=commands)
    (args.output_dir / "observations.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if ok else 1


def interface_counters(interface):
    base = Path("/sys/class/net") / interface / "statistics"
    return {name: int((base / name).read_text()) for name in COUNTERS}


def parse_stats(log):
    matches = re.findall(r"^(\d+) packets? (captured|received by filter|dropped by kernel|dropped by interface)$",
                         log, re.MULTILINE)
    stats = {label: int(value) for value, label in matches}
    required = {"captured", "received by filter", "dropped by kernel"}
    if len(stats) != len(matches) or not required <= stats.keys():
        raise ValueError("tcpdump did not provide complete, unambiguous capture statistics")
    return stats


def check_stats(stats, packet_count, before, after):
    if packet_count <= 0 or stats["captured"] != packet_count:
        raise ValueError("Empty capture or pcap packet count differs from tcpdump statistics")
    if stats["dropped by kernel"] or stats.get("dropped by interface", 0):
        raise ValueError("tcpdump reported capture drops")
    if set(before) != set(COUNTERS) or set(after) != set(COUNTERS) or any(
            type(before[key]) is not int or type(after[key]) is not int or before[key] < 0
            or before[key] != after[key] for key in COUNTERS):
        raise ValueError("Missing interface counters or receive drops/errors changed during capture")


def run_captured_workload(command, captures):
    with subprocess.Popen(command) as workload:
        try:
            while True:
                if any(capture.poll() is not None for capture in captures.values()):
                    raise RuntimeError("tcpdump exited while the workload was active")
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


def capture_pair(directory, command):
    reports = {}
    paths = {}
    for name, interface in INTERFACES.items():
        pcap = directory / (name + ".pcap")
        paths[name] = pcap, pcap.with_suffix(".pcap.stderr"), pcap.with_suffix(".pcap.json")
        reports[name] = dict(interface=interface, tcpdump_argv=capture_argv(interface),
                             tail_seconds=1, errors=[])
    captures = {}
    workload_exit = None
    run_error = None
    with ExitStack() as stack:
        try:
            for name, report in reports.items():
                pcap, log, _ = paths[name]
                report["interface_counters_before"] = interface_counters(report["interface"])
                packet_file = stack.enter_context(pcap.open("xb"))
                log_file = stack.enter_context(log.open("xb"))
                captures[name] = subprocess.Popen(report["tcpdump_argv"], stdout=packet_file, stderr=log_file,
                                                  env={**os.environ, "LC_ALL": "C"}, start_new_session=True)
            for name, capture in captures.items():
                wait_for_capture(capture, paths[name][1])
            workload_exit = run_captured_workload(command, captures)
            if workload_exit:
                run_error = f"Workload exited with status {workload_exit}"
            time.sleep(1)
        except (OSError, RuntimeError, KeyboardInterrupt) as error:
            run_error = str(error) or type(error).__name__
        finally:
            for name, capture in captures.items():
                report = reports[name]
                try:
                    status = stop_capture(capture)
                    report["tcpdump_exit"] = status
                    if status:
                        report["errors"].append(f"tcpdump exited with status {status}")
                except RuntimeError as error:
                    report["errors"].append(str(error))
    for name, report in reports.items():
        pcap, log, receipt = paths[name]
        report["workload_exit"] = workload_exit
        if run_error:
            report["errors"].append(run_error)
        try:
            report["packet_count"], report["sha256"] = inspect_pcap(pcap)
            report["tcpdump_stats"] = parse_stats(log.read_text(encoding="utf-8", errors="replace"))
            report["interface_counters_after"] = interface_counters(report["interface"])
            check_stats(report["tcpdump_stats"], report["packet_count"], report["interface_counters_before"],
                        report["interface_counters_after"])
        except (OSError, RuntimeError, ValueError) as error:
            report["errors"].append(str(error))
        report["ok"] = not report["errors"]
        receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return reports


def preflight(relay):
    route = subprocess.check_output(["ip", "-j", "route", "get", legacy.RELAY_IPS[relay]], text=True)
    routes = json.loads(route)
    if (len(routes) != 1 or routes[0].get("dev") != MASTER_INTERFACE
            or routes[0].get("prefsrc") != legacy.MASTER_IP):
        raise ValueError("Unexpected physical master interface or source address")
    witness = json.loads(subprocess.check_output(["ip", "-j", "addr", "show", "dev", WITNESS_INTERFACE], text=True))
    if (len(witness) != 1 or witness[0].get("master")
            or not {"UP", "LOWER_UP"} <= set(witness[0].get("flags", []))
            or any(row.get("family") != "inet6" or row.get("scope") != "link"
                   for row in witness[0].get("addr_info", []))):
        raise ValueError("The capture-only witness interface is down, routed, or attached to a bridge")
    established = subprocess.check_output(["ss", "-Htn", "state", "established", "dport", "=",
                                           f":{legacy.RELAY_PORT}"], text=True)
    if any(f"{ip}:{legacy.RELAY_PORT}" in established for ip in legacy.RELAY_IPS.values()):
        raise ValueError("Another relay connection is active")
    return {"master_route": routes[0], "witness_interface": witness[0]}


def run_vision(args):
    args.output_dir.mkdir()
    attempted = []
    command = [sys.executable, "-B", str(Path(__file__).resolve()), *sys.argv[1:], "--probe-child"]
    try:
        topology_check = preflight(args.relay)
        (args.output_dir / "capture_interfaces.json").write_text(json.dumps(topology_check, indent=2) + "\n")
        os.environ["DEFENSE4_HW_AUTHORIZED"] = "1"
        with ExitStack() as offloads:
            for name, interface in INTERFACES.items():
                attempted.append(name)
                offloads.enter_context(offload_capture_context(args.output_dir, interface,
                                                              evidence_name=f"{name}_offloads.json"))
            reports = capture_pair(args.output_dir, command)
    finally:
        receipts = {}
        for name in INTERFACES:
            path = args.output_dir / f"{name}_offloads.json"
            if path.is_file():
                receipts[name] = json.loads(path.read_bytes())
        restore_ok = set(receipts) == set(attempted) and all(
            item.get("restore_ok") is True for item in receipts.values())
        (args.output_dir / "capture_offloads.json").write_text(json.dumps(
            {"restore_ok": restore_ok, "interfaces_attempted": attempted, "interfaces": receipts}, indent=2) + "\n")
    if not restore_ok or any(not row["ok"] for row in reports.values()):
        raise RuntimeError(f"Capture or receive-offload restore failed: {reports}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--relay", choices=legacy.RELAY_IPS, required=True)
    parser.add_argument("--master-port", type=int, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--probe-child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (not args.apply or socket.gethostname().split(".")[0] != "vision" or os.geteuid() != 0
            or not 1024 <= args.master_port <= 65535):
        parser.error("Expected the authorized Vision capture context and valid master port")
    if args.probe_child:
        if os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1":
            parser.error("Missing parent capture context")
        return probe(args)
    return run_vision(args)


if __name__ == "__main__":
    def terminate(signum, _):
        raise KeyboardInterrupt(f"Capture process interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, terminate)
    sys.exit(main())
