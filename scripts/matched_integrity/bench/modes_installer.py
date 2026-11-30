"""Plan and verify the single-Tofino ingress witness and paired decision state."""
import ipaddress
from pathlib import Path
import re


MODES = {"off": (0, 0), "both": (1, 1)}
PAD = "p1.x_Egress.p1_conn"
FWD = "p0.r_Egress.conn"
PARAMS = "p1.t_Ingress.params"
PVS = "p0.r_EgParser.provenance_ports"
DECISION_PIPE = 1
DECISION_SLOTS = (0, 8)
MASTER_PORT = 9
RELAY_PORT = 64
COPY_PORT = 10
SESSION = 101
MAX_PKT_LEN = 16384
GAP_NS = 5_000_000
MIRROR = "$mirror.cfg"
ALL = 0xFFFF


def mirror_op(session, direction, port, label):
    return dict(kind="mirror", table=MIRROR, pipe=ALL, action="$normal", label=label,
                key=[("$sid", session, None)],
                data=[("$direction", direction), ("$ucast_egress_port", port),
                      ("$ucast_egress_port_valid", True), ("$session_enable", True),
                      ("$max_pkt_len", MAX_PKT_LEN)])


def witness_op():
    return mirror_op(SESSION, "INGRESS", COPY_PORT, "relay_ingress_capture_only")


def mirror_plan(args, ports):
    """Use the existing split sessions and one passive relay ingress copy."""
    if (args.diag_mirror != "on" or ports.get("clone_session") != 7 or ports.get("pktgen_return") != 196
            or args.relay_ip not in ("192.168.10.7", "192.168.10.8")
            or (args.master_ip, args.master_dev, args.relay_dev, args.relay_port, args.read_src, args.read_dst)
            != ("192.168.10.1", MASTER_PORT, RELAY_PORT, 20000, 0x0100, 0)):
        return [], ["Unexpected integrity flow or witness mirror mode"]

    source = (Path(args.build_out) / "response_only.p4pp").read_text()
    for symbol, value in (("n_WITNESS_RELAY_PORT", RELAY_PORT), ("n_WITNESS_SESSION", SESSION),
                          ("t_RELAY_PORT", RELAY_PORT), ("t_FORWARD_PORT", MASTER_PORT)):
        found = re.findall(r"\bconst\s+\w+\s+" + symbol + r"\s*=\s*(?:\d+w)?(\d+)\s*;", source)
        if found != [str(value)]:
            return [], [f"Compiled source does not bind {symbol} to {value}"]
    parser = re.search(r"\bparser r_EgParser\b.*?transition select\(eg\.egress_port\)\s*\{([^}]*)\}",
                       source, re.S)
    if parser is None or re.sub(r"\s+", "", parser[1]) != "provenance_ports:provenance;default:accept;":
        return [], ["Copy port must use the accepting default egress path"]
    ops = [witness_op()]
    if args.pad_enable:
        ops.extend(mirror_op(sid, direction, 196, "tcp_split_" + direction.lower())
                   for sid, direction in ((105, "EGRESS"), (106, "INGRESS")))
    return ops, []


def mode_plan(ops, mode):
    """Verify the actual staging operations before application."""
    size, timed = MODES[mode]
    pad = [op for op in ops if op.get("table") == PAD and op["action"] == "x_Egress.p1_pad_ok"]
    fwd = [op for op in ops if op.get("table") == FWD and op["action"] == "r_Egress.fwd_conn"]
    timing = [op for op in ops if op.get("table") == PARAMS and op["kind"] == "default"]
    mirrors = [op for op in ops if op["kind"] == "mirror"]
    actual_sessions = sorted(op["key"][0][1] for op in mirrors)
    expected_sessions = [7, SESSION, 105, 106] if size else [7, SESSION]
    if (len(pad) != size or len(fwd) != 1 or dict(fwd[0]["data"])["enable"] != size
            or len(timing) != 1 or dict(timing[0]["data"])["enabled"] != timed
            or timing[0]["values_ns"]["gap"] != GAP_NS
            or actual_sessions != expected_sessions or witness_op() not in mirrors):
        raise ValueError(f"BFRT plan does not implement integrity mode {mode}")

    # Ports in this runtime parser value set undergo provenance decoding. An ingress copy
    # has no provenance header and has to use the unparsed port, even in the protected arm.
    keys = [op["key"] for op in ops if op.get("table") == PVS]
    expected = [[("f1", port, 0x1FF)] for port in (MASTER_PORT, 48, RELAY_PORT)]
    if sorted(keys) != expected:
        raise ValueError("Provenance parser must select only the master, ACK lap and relay ports")
    return ops


def decision_pairs(sw, name):
    """Read both relay slots from pipe 1 and require one 8-bit hardware value per field."""
    pairs = {}
    prefix = name[3:]
    for index in DECISION_SLOTS:
        got = sw.must_get(name, DECISION_PIPE, [("$REGISTER_INDEX", index, None)])
        pair = {}
        for field in ("app", "choice"):
            value = got.get(f"{prefix}.{field}")
            if isinstance(value, list) and len(value) == 1:
                value = value[0]
            if type(value) is not int or not 0 <= value <= 255:
                raise ValueError(f"Invalid ASIC decision field {field} in pipe 1 slot {index}: {got!r}")
            pair[field] = value
        if pair["choice"] not in (0, 2, 3) or (pair["choice"] == 0) != (pair["app"] == 0):
            raise ValueError(f"Inconsistent app/choice in pipe 1 slot {index}: {pair!r}")
        if pair["choice"] and pair["app"] >> 4 != 12:
            raise ValueError(f"Unexpected application control in pipe 1 slot {index}: {pair!r}")
        pairs[str(index)] = pair
    if name in sw.sw_read:
        raise ValueError("Decision readback did not come from the ASIC")
    return pairs


def confirm(sw, args, name, gap_ticks):
    size, timed = MODES[args.experiment_mode]
    key = [("hdr.ip.src", int(ipaddress.ip_address(args.relay_ip)), None),
           ("hdr.ip.dst", int(ipaddress.ip_address(args.master_ip)), None),
           ("hdr.tcp.sport", args.relay_port, None),
           ("hdr.tcp.dport", args.master_port, None)]
    pad = sw.get(PAD, ALL, key)
    fwd = sw.must_get(FWD, ALL, key + [("eg.egress_port", MASTER_PORT, None)])
    timing = sw.default_get(PARAMS, ALL)
    pairs = decision_pairs(sw, name)
    mirror = sw.must_get(MIRROR, ALL, [("$sid", SESSION, None)])
    if ((pad is not None) != bool(size) or (pad is not None and pad["action_name"] != "x_Egress.p1_pad_ok")
            or fwd["action_name"] != "r_Egress.fwd_conn" or fwd["enable"] != size
            or timing["action_name"] != "t_Ingress.set_params" or timing["enabled"] != timed
            or timing["gap"] != gap_ticks or any(pair != {"app": 0, "choice": 0} for pair in pairs.values())
            or mirror.get("action_name") != "$normal"
            or any(mirror.get(field) != want for field, want in witness_op()["data"])
            or sw.sw_read & {FWD, PAD, PARAMS, name, MIRROR}):
        raise ValueError("Mode, witness mirror or fresh decisions failed ASIC readback")
    return {"mode": args.experiment_mode, "p1_size_row_present": pad is not None, "fwd_enable": size,
            "timing_enabled": timed, "gap_ticks": timing["gap"], "decision_register": name,
            "decision_pipe": DECISION_PIPE, "fresh_decision_slots": pairs,
            "witness_mirror": {"session": SESSION, "direction": "INGRESS", "ingress_port": RELAY_PORT,
                               "capture_port": COPY_PORT, "max_packet_len": MAX_PKT_LEN,
                               "enabled": True, "from_hardware": True}}

