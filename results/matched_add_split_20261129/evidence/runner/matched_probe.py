"""Vision-side receiver for the two matched integrity-READ shapes."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
if (HERE / "integrity_probe.py").is_file():
    sys.path.insert(0, str(HERE))
elif Path("/tmp/integrity_read_hw_20261121.BQHNkzb6/integrity_probe.py").is_file():
    sys.path.insert(0,"/tmp/integrity_read_hw_20261121.BQHNkzb6")
else:
    for ancestor in HERE.parents:
        helpers = ancestor / "integrity_read_hardware_20261121"
        if helpers.is_dir():
            sys.path.insert(0, str(helpers))
            break
import integrity_probe as legacy


GROUPS = ((1, 2), (10, 2), (30, 4))
ACTIONS = {
    "sel751": {(167,): (2, 2, 2), (154, 20): (3, 3, -1)},
    "sel787": {(167,): (1, 1, 1), (154, 20): (1, 1, -1)},
}
validate_native = legacy.validate_integrity


def range_block(group, variation, first, values):
    return bytes((group, variation, 0, first, first+len(values)-1)) + b"".join(values)


def validate_reply(application, lengths, relay, arm):
    native_size = legacy.native_lengths(relay)[1]
    if arm == "native" or lengths == [native_size]:
        result = validate_native(application, lengths, relay, "baseline")
        result.update(policy_outcome="native" if arm == "native" else "native_bypass", signed_actions=None)
        return result
    actions = ACTIONS[relay].get(tuple(lengths))
    if arm != "protected" or actions is None:
        raise ValueError("Frame lengths do not match the two qualified protected layouts")
    parsed = legacy.parse_application_response(application)
    if parsed.problems or parsed.iin & legacy.IIN_ERROR_MASK:
        raise ValueError("Invalid solicited response or IIN")
    counts = (16, 32, legacy.ANALOG_COUNTS[relay])
    head, pads, tail = [], [], []
    point_values = {}
    for gv, n, action in zip(GROUPS, counts, actions):
        full = tuple(range(n))
        head.append((*gv, 0, full if action > 0 else full[:action]))
        if action > 0:
            pads.append((*gv, 1, tuple(range(1024,1024+action))))
        else:
            tail.append((*gv, 0, full[action:]))
    actual = [legacy.point_layout(obj) for obj in parsed.objects]
    if actual != head + pads + tail:
        raise ValueError("Genuine or reserved indices, qualifiers, or block order differ from matched policy")
    for obj in parsed.objects:
        gv = obj["group"], obj["variation"]
        for p in obj["points"]:
            key = (gv,p["index"])
            if key in point_values:
                raise ValueError("Duplicate point")
            point_values[key] = bytes.fromhex(p["raw_hex"])
    original = bytearray(application[:4])
    for gv,n,action in zip(GROUPS,counts,actions):
        values = [point_values[gv,i] for i in range(n)]
        padding_value = b"\x00\x00" if gv == (30,4) else b"\x01"
        if action > 0 and any(point_values[gv,1024+i] != padding_value for i in range(action)):
            raise ValueError("Unexpected reserved padding value")
        original.extend(range_block(*gv, 0, values))
    if tail:
        i = next(i for i,a in enumerate(actions) if a < 0)
        count = -actions[i]
        encoded_tail = range_block(*GROUPS[i], counts[i]-count,
                                   [point_values[GROUPS[i], j] for j in range(counts[i]-count, counts[i])])
        if application[-len(encoded_tail):] != encoded_tail or len(encoded_tail) != 7:
            raise ValueError("The continuation must carry exactly the moved native suffix")
    result = validate_native(bytes(original), [native_size], relay, "baseline")
    result.update(policy_outcome="transformed", signed_actions=list(actions),
                  added_indices={f"G{g}V{v}": list(range(1024,1024+a))
                                 for (g,v),a in zip(GROUPS,actions) if a > 0})
    return result


def probe_with_commands(args):
    sys.path.append('/home/decps/sel751_guarded_20261024/active_harness')
    from sbo_driver import one_sbo
    from session import Session

    rows, commands = [], []
    failure = None
    finished = False
    source = (legacy.MASTER_IP, args.master_port)
    try:
        with Session(legacy.RELAY_IPS[args.relay], legacy.RELAY_PORT, source_address=source) as session:
            for sequence in range(legacy.POLLS):
                request = legacy.integrity_read_frame(sequence)
                row = dict(attempt=sequence + 1, app_sequence=sequence, request_hex=request.hex())
                rows.append(row)
                frames, application, elapsed = legacy.receive_response(session.sock, request, sequence)
                lengths = [frame.total for frame in frames]
                row.update(response_hex=''.join(frame.wire.hex() for frame in frames), frame_lengths=lengths,
                           application_hex=application.hex(), application_bytes=len(application),
                           iin=int.from_bytes(application[2:4], 'little'), socket_completion_ms=elapsed)
                row.update(validate_reply(application, lengths, args.relay, args.arm))
                if args.arm == 'protected' and row['policy_outcome'] != 'transformed':
                    raise ValueError('Protected integrity READ bypassed sizing')
                row['status'] = 'accepted'
                time.sleep(0.025)
            for attempt in range(legacy.POLLS):
                sequence = legacy.POLLS + attempt * 2
                selected, operated = one_sbo(session, sequence, sequence + 1, [1, 3], 3000, False)
                commands.append([selected.as_dict(), operated.as_dict()])
                if not (selected.ok and operated.ok):
                    raise ValueError('SELECT or OPERATE failed on the READ connection')
                if attempt + 1 < legacy.POLLS:
                    time.sleep(2)
            session.sock.shutdown(socket.SHUT_WR)
            session.sock.settimeout(0.75)
            finished = session.sock.recv(1) == b''
    except (ValueError, legacy.TransportError, OSError, EOFError) as error:
        failure = str(error)
    ok = failure is None and finished and len(rows) == len(commands) == legacy.POLLS
    report = dict(ok=ok, relay=args.relay, master_port=args.master_port, arm=args.arm, polls=legacy.POLLS,
                  socket_teardown_complete=finished, failure=failure, rows=rows, command_pairs=commands)
    (args.output_dir / 'observations.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return int(not ok)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--arm", choices=("native","protected"), required=True)
    parser.add_argument("--relay", choices=tuple(ACTIONS), required=True)
    parser.add_argument("--master-port", type=int, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--with-commands", action="store_true", help="Run five guarded SBO pairs after the READ batch")
    parser.add_argument("--probe-child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.apply or socket.gethostname().split(".")[0] != "vision" or not 1024 <= args.master_port <= 65535:
        parser.error("Expected authorized Vision capture context and valid master port")
    if args.probe_child:
        if os.environ.get("DEFENSE4_HW_AUTHORIZED") != "1":
            parser.error("Missing parent capture context")
        if args.with_commands:
            return probe_with_commands(args)
        # The archived five-request loop uses a module-level validator in this child process.
        legacy.validate_integrity = validate_reply
        return legacy.probe(args)
    route = subprocess.check_output(["ip","route","get",legacy.RELAY_IPS[args.relay]],text=True).split()
    if route[route.index("dev")+1] != legacy.PARENT or route[route.index("src")+1] != legacy.MASTER_IP:
        raise ValueError("Unexpected physical master interface or source address")
    established = subprocess.check_output(["ss","-Htn","state","established","dport","=",
                                           f":{legacy.RELAY_PORT}"],text=True)
    if any(f"{ip}:{legacy.RELAY_PORT}" in established for ip in legacy.RELAY_IPS.values()):
        raise ValueError("Another relay connection is active")
    args.output_dir.mkdir()
    os.environ["DEFENSE4_HW_AUTHORIZED"]="1"
    command = [sys.executable,"-B",str(Path(__file__).resolve()),*sys.argv[1:],"--probe-child"]
    with legacy.offload_capture_context(args.output_dir, legacy.PARENT):
        evidence = legacy.capture_workload(legacy.PARENT, args.output_dir/"integrity.pcap", command, 1)
    if not evidence["ok"]:
        raise RuntimeError(evidence["errors"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
