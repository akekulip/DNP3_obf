"""Run the four qualified mixed READ arms and retain the unfiltered Vision captures."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import socket
import subprocess
import sys

from capture_observation import PARENT
from verify_pcap import verify
from run_native import FILES, OPTIONS, SWITCH, VISION, atomic_json, switch_state, testbed_guard


WORK = Path(__file__).resolve().parent
AUX = "/home/decps/Philip_repo/dnp3-defense4/response_only_composite/aux"
PRODUCTION_LAUNCH = "/home/decps/Philip_repo/logs/bringup_20261005/launch_case4_response_path.sh"
SDE = "/home/decps/Downloads/bf-sde-9.13.2"
PCIE = "0000:04:00.0"
RELAYS = {"sel751": "192.168.10.7", "sel787": "192.168.10.8"}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def ssh(log, host, *argv, check=True):
    result = subprocess.run(["ssh", *OPTIONS, host, shlex.join(map(str, argv))],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
    with log.open("a", encoding="utf-8") as stream:
        stream.write(shlex.join(map(str, argv)) + "\n" + result.stdout + f"\nExit {result.returncode}\n")
    if check:
        result.check_returncode()
    return result


def scp(*paths):
    subprocess.run(["scp", "-qr", *OPTIONS, *map(str, paths)], check=True, timeout=180)


def qualify(repo, vectors, builds, model_runs, model_prefix, destination):
    command = [sys.executable, "-B", str(WORK / "mixed_hardware_gate.py"),
               "--model-repo", str(repo), "--vectors", str(vectors)]
    for n, build in builds.items():
        command += [f"--build-{n}", str(build)]
        for relay in RELAYS:
            command += ["--run", str(n), relay, str(model_runs / f"{model_prefix}_{n}_{relay}")]
    with destination.open("x") as stream:
        subprocess.run(command, stdout=stream, check=True, timeout=180)
    return json.loads(destination.read_text())["candidates"]


def stage_target(build, target, remote, pin, log):
    image = build / "compile_local" / "out"
    stage = log.parent / f"switch_{target}"
    stage.mkdir()
    # Copy exact files without modifying the qualified out/ directory.
    shutil.copytree(str(image), str(stage / "out"))
    out = stage / "out"
    profile = out / "profile"
    (profile / "compile_local").mkdir(parents=True)
    for name in ("response_only.p4", "response_only.inputs.json", "supported_profile.json"):
        shutil.copyfile(build / name, profile / name)
    shutil.copyfile(build / "compile_local" / "manifest.json", profile / "compile_local" / "manifest.json")
    shutil.copyfile(build / "response_only.inputs.json", out / "response_only.inputs.json")
    if digest(out / "response_only.inputs.json") != pin["inputs_sha256"]:
        raise ValueError("Mismatched installer options")
    scp(stage, f"{SWITCH}:{remote}/")
    remote_out = f"{remote}/{stage.name}/out"
    conf = f"{remote}/response_{target}.conf"
    ssh(log, SWITCH, "python3", f"{remote}/scripts/hardware/make_conf.py", remote_out,
        "--remote-dir", remote_out, "--pcie", PCIE, "-o", conf)
    expected = []
    selected = ("bfrt.json", "p0/tofino.bin", "p1/tofino.bin", "p1/response_only.bfa")
    for name in selected:
        expected += ["--expect", f"{name}={pin['pins'][name]}"]
    expected += ["--expect", f"response_only.inputs.json={pin['inputs_sha256']}",
                 "--expect-source-sha256", pin["source_sha256"]]
    return remote_out, conf, expected


def arm(directory, remote, vision, original, plan, target, relay, port, *,
        installer_name="mixed_hardware_installer.py", capture_arguments=None, verifier=verify):
    directory.mkdir()
    log = directory / "run.log"
    out, conf, expected = plan
    snapshot = f"{remote}/production_before.json"
    manifest = f"{remote}/install_{target}_{relay}.json"
    toolkit = f"{remote}/scripts/hardware"
    installer = ["python3", "-B", f"{toolkit}/{installer_name}",
                 "--build-out", out, *expected, "--master-ip", "192.168.10.1", "--master-port", port,
                 "--relay-ip", RELAYS[relay], "--read-src", "0x0100", "--read-dst", "0",
                 "--t-gap", "5000000", "--t-budget", "240000", "--t-enabled", "1", "--k", "2",
                 "--pad-enable", "1", "--block-burst", "64"]
    for queue in ("ack", "resp", "ack-blk", "resp-blk"):
        installer += [f"--shape-{queue}-pps", "59570"]
    switch_touched = False
    install_started = False
    capture_started = False
    restored = True
    try:
        ssh(log, SWITCH, *installer)
        switch_touched = True
        restored = False
        ssh(log, SWITCH, "bash", f"{AUX}/switch_swap.sh", f"{remote}/candidate_{target}_{relay}.log",
            f"{toolkit}/launch_composite.sh", conf, SDE)
        ssh(log, SWITCH, "python3", f"{AUX}/restore_ports.py", "response_only", snapshot, "--apply", "--wait", "35")
        install_started = True
        ssh(log, SWITCH, "env", "DEFENSE4_HW_AUTHORIZED=1", *installer, "--apply", "--enable-pktgen", "--manifest-out", manifest)
        capture_started = True
        if capture_arguments is None:
            capture_arguments = [f"{vision}/vision_native.py", "--apply", "--relay", relay,
                                 "--master-port", port, "--repeats", "5", "--target-frame-bytes", target]
        ssh(log, VISION, "sudo", "-n", "/usr/bin/python3", "-B", *capture_arguments)
    finally:
        capture_restored = not capture_started
        try:
            try:
                if install_started and ssh(log, SWITCH, "test", "-f", manifest, check=False).returncode == 0:
                    ssh(log, SWITCH, "env", "DEFENSE4_HW_AUTHORIZED=1", "python3", f"{toolkit}/bringup_teardown.py",
                        "--manifest", manifest, "--apply", check=False)
            finally:
                if switch_touched:
                    ssh(log, SWITCH, "bash", f"{AUX}/switch_swap.sh", f"{remote}/restored_{target}_{relay}.log",
                        PRODUCTION_LAUNCH)
                    ssh(log, SWITCH, "python3", f"{AUX}/restore_ports.py", original["program"], snapshot,
                        "--apply", "--wait", "35")
                    ssh(log, SWITCH, "python3", f"{AUX}/switch_slot.py", "relay")
                    final = switch_state()
                    for address in RELAYS.values():
                        ssh(log, VISION, "ping", "-c", "2", "-W", "1", "-I", PARENT, address)
                    restored = all(original[name] == final[name] for name in ("program", "conf"))
        finally:
            try:
                if capture_started:
                    scp(f"{VISION}:{vision}/evidence", directory)
                    offloads = directory / "evidence" / "capture_offloads.json"
                    capture_restored = offloads.exists() and json.loads(offloads.read_text())["restore_ok"]
            finally:
                restored = restored and capture_restored
                atomic_json(directory / "restore.json", {"ok": restored})
    if not restored:
        raise RuntimeError("Could not verify restoration after the physical arm")
    verification = verifier(directory / "evidence", target)
    atomic_json(directory / "verified.json", verification)
    if not verification["ok"]:
        raise RuntimeError(f"Capture verification failed for {target} B on {relay}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--builds", type=Path, required=True)
    parser.add_argument("--model-runs", type=Path, required=True)
    parser.add_argument("--model-prefix", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if socket.gethostname().split(".")[0] != "gambit" or os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1":
        raise SystemExit("Requires the authorized Gambit hardware-run context")
    out = args.output.resolve()
    out.mkdir()
    builds = {n: args.builds / str(n) for n in (186, 292)}
    pins = qualify(args.repo, args.vectors, builds, args.model_runs, args.model_prefix, out / "qualification.json")
    log = out / "prepare.log"
    with testbed_guard(out, {"evidence_kind": "hardware"}, {"kind": "block"}) as ownership:
        original = switch_state()
        remote = ssh(log, SWITCH, "mktemp", "-d", "/tmp/mixed_read_switch.XXXXXXXX").stdout.strip()
        ssh(log, SWITCH, "mkdir", f"{remote}/scripts")
        scp(args.repo / "scripts" / "hardware", args.repo / "scripts" / "model", f"{SWITCH}:{remote}/scripts/")
        scp(WORK / "mixed_hardware_installer.py", f"{SWITCH}:{remote}/scripts/hardware/")
        plans = {target: stage_target(build, target, remote, pins[str(target)], log)
                 for target, build in builds.items()}
        ssh(log, SWITCH, "python3", f"{AUX}/live_snapshot.py", original["program"], f"{remote}/production_before.json")
        port = 59390
        for target, plan in plans.items():
            for relay in RELAYS:
                port += 1
                vision = ssh(log, VISION, "mktemp", "-d", "/tmp/mixed_read_vision.XXXXXXXX").stdout.strip()
                scp(*(WORK / name for name in FILES), f"{VISION}:{vision}/")
                remote_hashes = ssh(log, VISION, "sha256sum", *(f"{vision}/{name}" for name in FILES)).stdout
                if [line.split()[0] for line in remote_hashes.splitlines()] != [digest(WORK / name) for name in FILES]:
                    raise ValueError("Vision workload file hashes differ")
                directory = out / f"{target}_{relay}"
                owner = {"campaign_dir": str(directory), "step_id": directory.name}
                atomic_json(ownership, dict(owner, active=True, unsafe_restoration=False))
                try:
                    arm(directory, remote, vision, original, plan, target, relay, port)
                finally:
                    restoration = directory / "restore.json"
                    safe = restoration.exists() and json.loads(restoration.read_text())["ok"]
                    atomic_json(ownership, dict(owner, active=False, unsafe_restoration=not safe))


if __name__ == "__main__":
    def terminate(signum, frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    main()
