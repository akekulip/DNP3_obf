"""BFRT plan and ASIC readback for the matched integrity build."""
import argparse
import json
from pathlib import Path
import sys

DECISION_REGISTERS = {"p1.t_Ingress.matched_decisions", "p1.x_Egress.matched_decisions"}
CONSTANTS = {"p0.n_Ingress.read_request_full_profile","p0.n_Ingress.read_response_profile"}


def decision_register(inputs, bfrt):
    meta = inputs.get("matched_integrity", {})
    selected = meta.get("decision_register")
    if (inputs["supported_profile"]["profile_version"] != "matched-integrity-v1"
            or inputs["read_images"] != {"134":167,"140":167}
            or meta.get("link_shapes") != [[167],[154,20]]
            or selected not in DECISION_REGISTERS):
        raise ValueError("Package does not bind the two integrity reply layouts")
    rows = [row for row in bfrt["tables"] if row["name"] == selected]
    if len(rows) != 1 or rows[0]["table_type"] != "Register" or rows[0]["size"] != 16:
        raise ValueError(f"BFRT does not contain the package's 16-slot decision register: {selected}")
    return selected


def main(argv):
    import modes_installer as controls
    import mixed_hardware_installer as mixed
    from bringup_composite import baseline_ports, build_argument, configure, installer
    parser = argparse.ArgumentParser(add_help=False,allow_abbrev=False)
    parser.add_argument("--experiment-mode",choices=("sizing","both"),required=True)
    parser.add_argument("--mode-receipt")
    options, rest = parser.parse_known_args(argv)
    if "--apply" in rest and not options.mode_receipt:
        parser.error("Applying the plan requires an ASIC readback file")
    out = Path(build_argument(rest))
    configure(out)
    bfrt = json.loads((out/"bfrt.json").read_bytes())
    selected = decision_register(json.loads((out/"profile/response_only.inputs.json").read_bytes()), bfrt)
    names = {t["name"] for t in bfrt["tables"]}
    if not {controls.PAD,controls.FWD,controls.PARAMS} <= names:
        raise ValueError("Missing size, timing, or random-decision table")
    base_plan = installer.plan

    def protected_plan(args, ports):
        if (args.pad_enable,args.t_enabled) != controls.MODES[options.experiment_mode] or args.diag_mirror != "absent":
            raise ValueError("Mode bits or diagnostic mirrors differ from the selected integrity profile")
        drop = (mixed.LEGACY_COMMAND_TABLES - names) | CONSTANTS
        operations = [o for o in base_plan(args,ports) if o.get("table") not in drop]
        return controls.mode_plan(operations, options.experiment_mode)

    installer.plan = protected_plan
    installer.build_ports.read = lambda directory, timing_contract=None: mixed.read_ports(
        directory, timing_contract, baseline_ports.read, {134,140}, "integrity_provenance")
    installer.rows.RELAY_IPS = ("192.168.10.7","192.168.10.8")
    result = installer.main(rest)
    if result not in (None,0) or "--apply" not in rest:
        return result
    parser.add_argument("--master-ip",required=True)
    parser.add_argument("--master-port",required=True,type=int)
    parser.add_argument("--relay-ip",required=True)
    parser.add_argument("--relay-port",default=20000,type=int)
    parser.add_argument("--program",default="response_only")
    parser.add_argument("--client-id",default=120,type=int)
    observed, _ = parser.parse_known_args(argv)
    from switch import Switch
    controls.DECISIONS = selected
    sw = Switch(observed.program,observed.client_id)
    try:
        receipt = controls.confirm(sw,observed)
    finally:
        sw.close()
    receipt["decision_register"] = selected
    Path(options.mode_receipt).write_text(json.dumps(receipt,indent=2)+"\n")
    return 0


def read_decisions(argv):
    parser = argparse.ArgumentParser(description="Read the completed batch's ASIC decision cache")
    parser.add_argument("register", choices=sorted(DECISION_REGISTERS))
    args = parser.parse_args(argv)
    from switch import Switch
    sw = Switch("response_only", 121)
    try:
        slots = [sw.register(args.register, 0xffff, index) for index in range(16)]
        if args.register in sw.sw_read or any(not values for values in slots):
            raise RuntimeError("Completed decisions require ASIC register readback")
    finally:
        sw.close()
    print(json.dumps({"decision_register": args.register, "slots": slots}))
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--read-decisions"]:
        sys.exit(read_decisions(sys.argv[2:]))
    sys.exit(main(sys.argv[1:]))
