"""Gambit capture callback for one already-configured physical relay arm."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FROZEN_WORK = Path("/tmp/integrity_read_hw_20261121.BQHNkzb6")
FILES = ("integrity_probe.py","capture.py","capture_observation.py","read_requests.py","dnp3_codec.py")
OPTIONS = ["-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=7"]
VISION = "decps@10.10.54.19"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ssh(*command):
    return subprocess.run(["ssh",*OPTIONS,VISION,shlex.join(command)], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()


def capture_relay(output_root, arm, relay, master_port, deps=None, *, with_commands=False):
    """Caller owns testbed_guard, selected program/slot/tuple and its restoration."""
    if socket.gethostname().split(".")[0] != "gambit" or os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1":
        raise ValueError("Requires the authorized Gambit hardware context")
    if arm not in ("native","protected") or relay not in ("sel751","sel787") or not 1024 <= master_port <= 65535:
        raise ValueError("Unknown relay, mode or master port")
    source = Path(deps) if deps else FROZEN_WORK
    files = [source/name for name in FILES] + [HERE/"matched_probe.py"]
    pins = {path.name:sha(path) for path in files}
    destination = Path(output_root)/arm/relay
    destination.mkdir(parents=True, exist_ok=False)
    remote = ssh("mktemp","-d","/tmp/matched_integrity_vision.XXXXXXXX")
    manifest = {"arm":arm,"relay":relay,"master_port":master_port,
                "vision_dir":remote,"staged_sha256":pins}
    (destination/"capture_run.json").write_text(json.dumps(manifest,indent=2)+"\n")
    subprocess.run(["scp","-q",*OPTIONS,*map(str,files),f"{VISION}:{remote}/"],check=True)
    hashes = ssh("sha256sum",*(f"{remote}/{name}" for name in pins)).splitlines()
    if [line.split()[0] for line in hashes] != list(pins.values()):
        raise ValueError("Vision capture source differs from Gambit")
    try:
        command = ["sudo","-n","/usr/bin/python3","-B",f"{remote}/matched_probe.py","--apply",
                   "--arm",arm,"--relay",relay,"--master-port",str(master_port),"--output-dir",f"{remote}/evidence"]
        if with_commands:
            command.append("--with-commands")
        ssh(*command)
    finally:
        # A failed probe can still have a usable raw capture and a reason for rejection.
        if ssh("sh","-c",'if test -d "$1"; then echo present; fi',"capture",f"{remote}/evidence") == "present":
            subprocess.run(["scp","-qr",*OPTIONS,f"{VISION}:{remote}/evidence",str(destination)],check=True)
    directory = destination/"evidence"
    observations = json.loads((directory/"observations.json").read_bytes())
    capture = json.loads((directory/"integrity.pcap.json").read_bytes())
    offloads = json.loads((directory/"capture_offloads.json").read_bytes())
    args = capture["tcpdump_argv"]
    if (not observations["ok"] or len(observations["rows"]) != 5 or not capture["ok"] or
            not offloads["restore_ok"] or capture["sha256"] != sha(directory/"integrity.pcap") or
            args[args.index("-s")+1] != "0" or args[args.index("-Q")+1] != "inout" or args[-2:] != ["-w","-"]):
        raise ValueError("Incomplete five-READ capture, truncation/filter, or offload restoration failure")
    return {"observations": str(directory/"observations.json"), "pcap":str(directory/"integrity.pcap"),
            "sha256":capture["sha256"], "packets":capture["packet_count"],
            "outcomes":[r["policy_outcome"] for r in observations["rows"]],
            "frame_lengths":[r["frame_lengths"] for r in observations["rows"]]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--arm", required=True, choices=("native","protected"))
    p.add_argument("--relay", required=True, choices=("sel751","sel787"))
    p.add_argument("--master-port", required=True, type=int)
    p.add_argument("--deps", type=Path, default=FROZEN_WORK)
    p.add_argument("--with-commands", action="store_true")
    p.add_argument("--under-existing-guard", action="store_true",
                   help="Invoked by the guarded switch owner for a preconfigured relay arm")
    args = p.parse_args()
    if not args.under_existing_guard and args.arm == "protected":
        p.error("Use the installer's guarded callback for protected captures")
    if args.under_existing_guard:
        result = capture_relay(args.output,args.arm,args.relay,args.master_port,args.deps,with_commands=args.with_commands)
    else:
        if socket.gethostname().split(".")[0] != "gambit" or os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1":
            p.error("Expected authorized Gambit hardware context")
        sys.path.insert(0,str(args.deps))
        from run_native import atomic_json, switch_state, testbed_guard
        args.output.mkdir(parents=True,exist_ok=True)
        with testbed_guard(args.output,{"evidence_kind":"hardware"},{"kind":"block"}) as owner:
            before = switch_state()
            dest = args.output/args.arm/args.relay
            receipt = {"campaign_dir":str(dest),"step_id":args.relay}
            atomic_json(owner,dict(receipt,active=True,unsafe_restoration=False))
            restored = False
            try:
                result=capture_relay(args.output,args.arm,args.relay,args.master_port,args.deps,with_commands=args.with_commands)
            finally:
                try:
                    after = switch_state()
                    offload = dest/"evidence/capture_offloads.json"
                    restored = bool(before == after and offload.exists() and json.loads(offload.read_bytes())["restore_ok"])
                    if dest.is_dir():
                        atomic_json(dest/"restore.json",dict(ok=restored,before=before,after=after))
                finally:
                    atomic_json(owner,dict(receipt,active=False,unsafe_restoration=not restored))
            if not restored:
                raise ValueError("Reference program or capture offloads did not restore")
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
