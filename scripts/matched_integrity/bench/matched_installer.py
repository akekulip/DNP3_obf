"""Install only the certified, capture-enabled matched integrity image."""
import argparse
import json
from pathlib import Path
import sys

import modes_installer as controls


DECISION_REGISTER = "p1.x_Egress.matched_decisions"
CONSTANT_TABLES = {"p0.n_Ingress.read_request_full_profile", "p0.n_Ingress.read_response_profile"}


def decision_register(inputs, bfrt):
    meta = inputs.get("matched_integrity", {})
    if (inputs["supported_profile"]["profile_version"] != "matched-integrity-v1"
            or inputs["read_images"] != {"134": 167, "140": 167}
            or meta.get("link_shapes") != [[167], [154, 20]]
            or meta.get("decision_register") != DECISION_REGISTER or meta.get("live_payload") is not True):
        raise ValueError("Package does not bind the two integrity reply layouts")
    rows = [row for row in bfrt["tables"] if row["name"] == DECISION_REGISTER]
    if len(rows) != 1 or rows[0]["table_type"] != "Register" or rows[0]["size"] != 16:
        raise ValueError("BFRT does not contain the 16-slot matched decision register")
    fields = [entry.get("singleton", {}) for entry in rows[0]["data"]]
    expected = {f"x_Egress.matched_decisions.{field}" for field in ("app", "choice")}
    if (len(fields) != 2 or {field.get("name") for field in fields} != expected
            or any(field.get("type") != {"type": "bytes", "width": 8} for field in fields)):
        raise ValueError("BFRT register does not have the expected 8-bit app and choice fields")
    return DECISION_REGISTER


def main(argv):
    import mixed_hardware_installer as mixed
    from bringup_composite import baseline_ports, build_argument, configure, installer

    ap = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    ap.add_argument("--experiment-mode", choices=tuple(controls.MODES), required=True)
    ap.add_argument("--mode-receipt", type=Path)
    options, rest = ap.parse_known_args(argv)
    applying = "--apply" in rest
    if applying and (options.mode_receipt is None or options.mode_receipt.exists()):
        ap.error("Applying the plan requires a new ASIC readback file")

    out = Path(build_argument(rest))
    configure(out)
    bfrt = json.loads((out / "bfrt.json").read_bytes())
    selected = decision_register(json.loads((out / "profile" / "response_only.inputs.json").read_bytes()), bfrt)
    names = {table["name"] for table in bfrt["tables"]}
    if not {controls.PAD, controls.FWD, controls.PARAMS, controls.PVS} <= names:
        raise ValueError("Missing size, timing, or provenance table")
    base_plan = installer.plan

    def planned(args, ports):
        if (args.pad_enable, args.t_enabled) != controls.MODES[options.experiment_mode]:
            raise ValueError("Both control bits must match the selected integrity mode")
        if args.enable_pktgen != (applying and options.experiment_mode == "both"):
            raise ValueError("Enable the packet generator only when applying combined mode")
        drop = (mixed.LEGACY_COMMAND_TABLES - names) | CONSTANT_TABLES
        ops = [op for op in base_plan(args, ports) if op.get("table") not in drop]
        return controls.mode_plan(ops, options.experiment_mode)

    installer.plan = planned
    installer.diag_mirror_plan = controls.mirror_plan
    installer.build_ports.read = lambda directory, timing_contract=None: mixed.read_ports(
        directory, timing_contract, baseline_ports.read, {134, 140}, "integrity_provenance")
    installer.rows.RELAY_IPS = ("192.168.10.7", "192.168.10.8")
    status = installer.main(rest)
    if status not in (None, 0) or not applying:
        return status

    observed = installer.parse(rest)
    observed.experiment_mode = options.experiment_mode
    gap_ticks = dict(installer.dataplane_params_op(observed)["data"])["gap"]
    from switch import Switch

    sw = Switch(observed.program, observed.client_id)
    try:
        receipt = controls.confirm(sw, observed, selected, gap_ticks)
    finally:
        sw.close()
    with options.mode_receipt.open("x", encoding="utf-8") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return 0


def read_decisions(argv):
    parser = argparse.ArgumentParser(description="Read the two ASIC decision cells at the end of an arm")
    parser.add_argument("register", choices=(DECISION_REGISTER,))
    parser.add_argument("--program", default="response_only")
    parser.add_argument("--client-id", type=int, default=121)
    args = parser.parse_args(argv)
    from switch import Switch

    sw = Switch(args.program, args.client_id)
    try:
        slots = controls.decision_pairs(sw, args.register)
    finally:
        sw.close()
    print(json.dumps({"decision_register": args.register, "pipe": controls.DECISION_PIPE, "slots": slots}))
    return 0


if __name__ == "__main__":
    argv = sys.argv[1:]
    sys.exit(read_decisions(argv[1:]) if argv[:1] == ["--read-decisions"] else main(argv))

