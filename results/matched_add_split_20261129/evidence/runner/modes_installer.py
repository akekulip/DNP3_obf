"""Install and confirm the two independent experiment controls on a fresh Random-extern image."""
import argparse
import ipaddress
import json
from pathlib import Path
import sys


MODES = {"off": (0, 0), "sizing": (1, 0), "timing": (0, 1), "both": (1, 1)}
PAD = "p1.x_Egress.p1_conn"
FWD = "p0.r_Egress.conn"
PARAMS = "p1.t_Ingress.params"
DECISIONS = "p1.x_Egress.read_decisions"
PORT = 9
ALL = 0xffff


def mode_plan(ops, mode):
    """Inspect the actual staged hardware operations before applying them."""
    size, timed = MODES[mode]
    pad = [o for o in ops if o.get("table") == PAD and o["action"] == "x_Egress.p1_pad_ok"]
    fwd = [o for o in ops if o.get("table") == FWD and o["action"] == "r_Egress.fwd_conn"]
    timing = [o for o in ops if o.get("table") == PARAMS and o["kind"] == "default"]
    if (len(pad) != size or len(fwd) != 1 or dict(fwd[0]["data"])["enable"] != size
            or len(timing) != 1 or dict(timing[0]["data"])["enabled"] != timed):
        raise ValueError("BFRT plan does not implement selected mode " + mode)
    return ops


def split_sessions(args, ports):
    if (args.diag_mirror != "absent" or ports.get("clone_session") != 7 or ports.get("pktgen_return") != 196
            or args.relay_ip not in ("192.168.10.7", "192.168.10.8")
            or (args.master_ip, args.master_dev, args.relay_dev, args.relay_port, args.read_src, args.read_dst)
            != ("192.168.10.1", PORT, 64, 20000, 0x0100, 0)):
        return [], ["Unexpected READ flow or mirror port"]
    if not args.pad_enable:
        return [], []
    # These are the two sessions from the tested mixed installer.
    return [dict(kind="mirror", table="$mirror.cfg", pipe=ALL, key=[("$sid", sid, None)], action="$normal",
                 label="tcp_split_" + direction.lower(),
                 data=[("$direction", direction), ("$ucast_egress_port", 196), ("$ucast_egress_port_valid", True),
                       ("$session_enable", True), ("$max_pkt_len", 16384)])
            for sid, direction in ((105, "EGRESS"), (106, "INGRESS"))], []


def confirm(sw, args):
    size, timed = MODES[args.experiment_mode]
    key = [("hdr.ip.src", int(ipaddress.ip_address(args.relay_ip)), None),
           ("hdr.ip.dst", int(ipaddress.ip_address(args.master_ip)), None),
           ("hdr.tcp.sport", args.relay_port, None), ("hdr.tcp.dport", args.master_port, None)]
    supplied = sw.get(PAD, ALL, key)
    fwd = sw.must_get(FWD, ALL, key + [("eg.egress_port", PORT, None)])
    timing = sw.default_get(PARAMS, ALL)
    values = [sw.register(DECISIONS, ALL, n) for n in range(16)]
    if (bool(supplied) != bool(size) or (supplied and supplied["action_name"] != "x_Egress.p1_pad_ok")
            or fwd["action_name"] != "r_Egress.fwd_conn" or fwd["enable"] != size
            or timing["action_name"] != "t_Ingress.set_params" or timing["enabled"] != timed
            or any(not group or any(group) for group in values) or sw.sw_read & {FWD, PAD, PARAMS, DECISIONS}):
        raise ValueError("Mode or fresh decision cache failed ASIC readback")
    return {"mode": args.experiment_mode, "p1_size_row_present": bool(supplied),
            "fwd_enable": fwd["enable"], "timing_enabled": timing["enabled"], "gap_ticks": timing["gap"],
            "fresh_decision_slots": values}


def main(argv):
    import mixed_hardware_installer as mixed
    from bringup_composite import baseline_ports, build_argument, configure, installer
    ap = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    ap.add_argument("--experiment-mode", choices=MODES, required=True)
    ap.add_argument("--mode-receipt")
    optional, rest = ap.parse_known_args(argv)
    expected = MODES[optional.experiment_mode]
    out = Path(build_argument(rest))
    configure(out)
    inputs = json.loads((out / "profile" / "response_only.inputs.json").read_text())
    if (inputs["supported_profile"]["profile_version"] != "mixed-read-one-frame-v1"
            or inputs["read_images"] != {"52":73}):
        raise ValueError("Unexpected mixed READ build profile")
    names = {table["name"] for table in json.loads((out / "bfrt.json").read_text())["tables"]}
    if not {PAD,FWD,PARAMS,DECISIONS} <= names:
        raise ValueError("Incompatible Random-extern BFRT schema")
    base_plan = installer.plan

    def planned(args, ports):
        if (args.pad_enable, args.t_enabled) != expected:
            raise ValueError("Both explicit control bits must match the experiment mode")
        ops = [o for o in base_plan(args, ports) if o.get("table") not in mixed.LEGACY_COMMAND_TABLES - names]
        return mode_plan(ops, optional.experiment_mode)

    installer.plan = planned
    installer.diag_mirror_plan = split_sessions
    installer.build_ports.read = lambda directory, timing_contract=None: mixed.read_ports(
        directory, timing_contract, baseline_ports.read)
    installer.rows.RELAY_IPS = ("192.168.10.7", "192.168.10.8")
    result = installer.main(rest)
    if result not in (None, 0) or "--apply" not in rest:
        return result
    ap.add_argument("--master-ip", required=True)
    ap.add_argument("--relay-ip", required=True)
    ap.add_argument("--master-port", required=True, type=int)
    ap.add_argument("--relay-port", default=20000, type=int)
    ap.add_argument("--program", default="response_only")
    ap.add_argument("--client-id", default=120, type=int)
    observed, _ = ap.parse_known_args(argv)
    from switch import Switch
    sw = Switch(observed.program, observed.client_id)
    try:
        receipt = confirm(sw, observed)
    finally:
        sw.close()
    print("MODE ASIC READBACK " + json.dumps(receipt, sort_keys=True), flush=True)
    if optional.mode_receipt:
        Path(optional.mode_receipt).write_text(json.dumps(receipt, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
