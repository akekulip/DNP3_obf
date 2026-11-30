"""Qualify the compiled SDK image, then acquire five protected integrity READs per relay."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sys
import tempfile

from acquire import FROZEN_WORK, HERE, capture_relay
from qualified import qualify, read, sha


RELAYS = ("sel751","sel787")
BASE_PORT = 60103


def qualify_timing(paths, candidate, with_commands=False):
    if len(paths) != len(RELAYS):
        raise ValueError("Expected one timing report per relay")
    for relay, path in zip(RELAYS, paths):
        report = read(path)
        meta = report["meta"]
        if (meta["relay"] != relay or meta["hardware"] is not False or meta["configured_gap_ns"] != 5000000
                or meta["source_sha256"] != candidate["source_sha256"]
                or meta["binding"]["compile_manifest_sha256"] != candidate["manifest_sha256"]
                or meta["inputs_sha256"] != candidate["inputs_sha256"]
                or any(meta["compiler_artifact_sha256"].get(name) != digest
                       for name, digest in candidate["pins"].items())
                or report["summary"] != {"passed":len(report["cases"]),"total":len(report["cases"]),"failed":[]}
                or not report["cases"] or any(check["ok"] is not True for check in report["cases"])
                or {tuple(case["link_bytes"]) for case in report["sdk_cases"]} != {(167,), (154,20)}
                or len(report["sdk_cases"]) != 5):
            raise ValueError(f"Expected passing, exact-image 5 ms SDK evidence for {relay}")
        if with_commands:
            exchanges = report.get("command_exchanges", [])
            expected = [("SELECT" if sequence % 2 else "OPERATE", sequence) for sequence in range(5, 15)]
            if (report.get("command_model_cadence") != "read5_sbo5" or report.get("same_tcp_connection") is not True
                    or [(e["operation"].upper(), e["sequence"]) for e in exchanges] != expected
                    or any(len(bytes.fromhex(e["request_hex"])) != 45 or len(bytes.fromhex(e["reply_hex"])) != 49
                           for e in exchanges)):
                raise ValueError(f"Mixed hardware run requires five verified command pairs on the timed READ session for {relay}")


def stage(args, candidate, staging, log, bench):
    original = bench.switch_state()
    remote = bench.ssh(log,bench.SWITCH,"mktemp","-d","/tmp/matched_integrity_switch.XXXXXXXX").stdout.strip()
    bench.ssh(log,bench.SWITCH,"mkdir",f"{remote}/scripts")
    bench.scp(args.repo/"scripts/hardware",args.repo/"scripts/model",f"{bench.SWITCH}:{remote}/scripts/")
    modes = args.modes_installer
    if sha(modes) != "fd6c2c87e8f35f97ecbd821aa3a257509e77b098dd56deacf831b78963747b00":
        raise ValueError("Unexpected ASIC mode verifier")
    support = [args.deps/"mixed_hardware_installer.py", modes, HERE/"matched_installer.py"]
    toolkit = f"{remote}/scripts/hardware"
    bench.scp(*support,f"{bench.SWITCH}:{toolkit}/")
    checks = bench.ssh(log,bench.SWITCH,"sha256sum",*(f"{toolkit}/{p.name}" for p in support)).stdout.splitlines()
    if [r.split()[0] for r in checks] != [sha(p) for p in support]:
        raise ValueError("Installer changed in transfer")
    plan = bench.stage_target(args.build,167,remote,candidate,log)
    bench.ssh(log,bench.SWITCH,"python3",f"{bench.AUX}/live_snapshot.py",original["program"],
              f"{remote}/production_before.json")
    bench.scp(f"{bench.SWITCH}:{remote}/production_before.json",staging/"production_before.json")
    bench.atomic_json(staging/"stage.json",{"original":original,"switch_staging":remote,
        "source_sha256":candidate["source_sha256"],"certificate_sha256":sha(args.certificate),
        "installer_sha256":sha(support[-1]),"timing_enabled":args.timing_evidence is not None,
        "mixed_commands":args.with_commands,
        "timing_evidence_sha256":[sha(path) for path in args.timing_evidence] if args.timing_evidence else None})
    return original,remote,plan


def restore(log, remote, original, bench):
    bench.ssh(log,bench.SWITCH,"bash",f"{bench.AUX}/switch_swap.sh",f"{remote}/restored.log",bench.PRODUCTION_LAUNCH)
    bench.ssh(log,bench.SWITCH,"python3",f"{bench.AUX}/restore_ports.py",original["program"],
              f"{remote}/production_before.json","--apply","--wait","35")
    bench.ssh(log,bench.SWITCH,"python3",f"{bench.AUX}/switch_slot.py","relay")
    after = bench.switch_state()
    if any(original[k] != after[k] for k in ("program","conf")):
        raise RuntimeError("Reference program or configuration differs after restoration")
    for ip in bench.RELAYS.values():
        bench.ssh(log,bench.VISION,"ping","-c","2","-W","1","-I",bench.PARENT,ip)
    return after


def options(plan,remote,bench,relay,port,timed=False):
    out, _, expected = plan
    args = ["python3","-B",f"{remote}/scripts/hardware/matched_installer.py",
            "--experiment-mode","both" if timed else "sizing","--build-out",out,*expected,
            "--master-ip","192.168.10.1","--master-port",str(port),"--relay-ip",bench.RELAYS[relay],
            "--read-src","0x0100","--read-dst","0","--t-gap","5000000","--t-budget","240000",
            "--t-enabled",str(int(timed)),"--k","2","--pad-enable","1","--block-burst","64"]
    for q in ("ack","resp","ack-blk","resp-blk"):
        args += ["--shape-"+q+"-pps","59570"]
    return args


def run_arm(args,relay,port,staging,original,remote,plan,owner,bench):
    record = staging/relay
    record.mkdir()
    log = record/"run.log"
    out = args.output/"protected"/relay
    timed = args.timing_evidence is not None
    flags = options(plan,remote,bench,relay,port,timed)
    manifest = f"{remote}/install_{relay}.json"
    receipt = f"{remote}/mode_{relay}.json"
    touched, install_started, capture_started = False,False,False
    cleanup, safe = True,False
    ownership = {"campaign_dir":str(record),"step_id":relay}
    bench.atomic_json(owner,dict(ownership,active=True,unsafe_restoration=False))
    try:
        bench.ssh(log,bench.SWITCH,*flags)
        touched=True
        bench.ssh(log,bench.SWITCH,"bash",f"{bench.AUX}/switch_swap.sh",f"{remote}/candidate_{relay}.log",
                  f"{remote}/scripts/hardware/launch_composite.sh",plan[1],bench.SDE)
        bench.ssh(log,bench.SWITCH,"python3",f"{bench.AUX}/restore_ports.py","response_only",
                  f"{remote}/production_before.json","--apply","--wait","35")
        install_started=True
        bench.ssh(log,bench.SWITCH,"env","DEFENSE4_HW_AUTHORIZED=1",*flags,"--apply","--enable-pktgen",
                  "--manifest-out",manifest,"--mode-receipt",receipt)
        bench.scp(f"{bench.SWITCH}:{manifest}",record/"install.json")
        bench.scp(f"{bench.SWITCH}:{receipt}",record/"mode_readback.json")
        observed = read(record/"mode_readback.json")
        if (observed["decision_register"] != args.decision_register or
            observed["timing_enabled"] != int(timed) or not observed["p1_size_row_present"] or
            len(observed["fresh_decision_slots"]) != 16):
            raise ValueError("Selected mode and fresh cache not confirmed on ASIC")
        capture_started=True
        data=capture_relay(args.output,"protected",relay,port,args.deps,with_commands=args.with_commands)
        bench.atomic_json(record/"capture.json",data)
        readback = bench.ssh(log,bench.SWITCH,"python3","-B",f"{remote}/scripts/hardware/matched_installer.py",
                             "--read-decisions",args.decision_register,check=False)
        if readback.returncode == 0 and readback.stdout.strip():
            try:
                decisions = json.loads(readback.stdout.splitlines()[-1])
            except json.JSONDecodeError:
                decisions = None
            if decisions is not None:
                bench.atomic_json(record/"decision_readback.json",decisions)
    finally:
        try:
            try:
                if install_started:
                    exists = bench.ssh(log,bench.SWITCH,"test","-f",manifest,check=False).returncode
                    cleanup=False
                    if exists==0:
                        undone=bench.ssh(log,bench.SWITCH,"env","DEFENSE4_HW_AUTHORIZED=1","python3",
                            f"{remote}/scripts/hardware/bringup_teardown.py","--manifest",manifest,"--apply",check=False)
                        cleanup=(undone.returncode==0 and "UNDONE and read back" in undone.stdout)
                    bench.atomic_json(record/"teardown.json",{"manifest_status":exists,"ok":cleanup})
            finally:
                after=restore(log,remote,original,bench) if touched else bench.switch_state()
                off=out/"evidence/capture_offloads.json"
                capture_ok=not capture_started or (off.is_file() and read(off)["restore_ok"])
                safe=cleanup and capture_ok and all(original[k]==after[k] for k in ("program","conf"))
                bench.atomic_json(record/"restore.json",{"ok":safe,"before":original,"after":after,
                    "teardown_ok":cleanup,"offload_restore_ok":capture_ok})
        finally:
            bench.atomic_json(owner,dict(ownership,active=False,unsafe_restoration=not safe))
    if not safe:
        raise RuntimeError("Restoration did not pass")
    print(json.dumps({"relay":relay,"capture":data,"restored":safe}),flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--certificate",type=Path,required=True)
    p.add_argument("--output",type=Path,help="Enable physical acquisition in this run root")
    p.add_argument("--deps",type=Path,default=FROZEN_WORK)
    p.add_argument("--repo",type=Path,default=Path.home()/"Projects/DNP3-primitives")
    p.add_argument("--modes-installer",type=Path,default=Path("/tmp/nomad_4mode_20261128.1JMm7Y36/modes_installer.py"))
    p.add_argument("--first-port",type=int,default=BASE_PORT)
    p.add_argument("--relay",choices=RELAYS,action="append")
    p.add_argument("--timing-evidence",type=Path,nargs=2,metavar=("SEL751","SEL787"),
                   help="Exact-image SDK reports for the 5 ms mode")
    p.add_argument("--with-commands",action="store_true",help="Qualify the READ and SBO command flow on one connection")
    args=p.parse_args()
    candidate=qualify(args.build,args.certificate)
    if args.with_commands and not args.timing_evidence:
        p.error("Mixed hardware acquisition needs both timed SDK reports")
    if args.timing_evidence:
        qualify_timing(args.timing_evidence,candidate,args.with_commands)
    args.decision_register=read(args.build/"response_only.inputs.json")["matched_integrity"]["decision_register"]
    if args.output is None:
        print(json.dumps(candidate))
        return
    relays=args.relay or RELAYS
    if (socket.gethostname().split(".")[0]!="gambit" or os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1" or
            not 1024<=args.first_port<=65534 or len(relays)!=len(set(relays))):
        p.error("Expected authorized Gambit hardware context, valid ports and distinct relays")
    if any((args.output/"protected"/relay).exists() for relay in relays):
        p.error("Protected destination already exists")
    sys.path.insert(0,str(args.deps))
    import run_combined as bench
    args.output.mkdir(exist_ok=True,parents=True)
    staging=Path(tempfile.mkdtemp(prefix="protected_management_",dir=args.output))
    shutil.copyfile(args.certificate,staging/"qualification.json")
    if args.timing_evidence:
        for relay, report in zip(RELAYS,args.timing_evidence):
            shutil.copyfile(report,staging/f"timing_evidence_{relay}.json")
    with bench.testbed_guard(args.output,{"evidence_kind":"hardware"},{"kind":"block"}) as owner:
        original,remote,plan=stage(args,candidate,staging,staging/"prepare.log",bench)
        for relay in relays:
            run_arm(args,relay,args.first_port+RELAYS.index(relay),staging,original,remote,plan,owner,bench)


if __name__ == "__main__":
    def terminate(sig,_):
        signal.signal(sig,signal.SIG_IGN)
        sys.exit(128+sig)
    signal.signal(signal.SIGTERM,terminate)
    main()
