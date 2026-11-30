"""Audit the two raw capture views of one matched-integrity relay session."""
import argparse
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
import json
from pathlib import Path
import sys

from scapy.all import IP, TCP, PcapReader

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from audit_pcaps import AuditError, DNP3_PORT, FUNCTIONS, POINT_BYTES, check, link_frames, sha256, stats  # noqa: E402

MASTER_IP = "192.168.10.1"
RELAY_IPS = {"sel751": "192.168.10.7", "sel787": "192.168.10.8"}
READ_OBJECTS = bytes.fromhex("3c02063c03063c04063c0106")
NATIVE_COUNT = {"sel751": 21, "sel787": 23}
NATIVE_SIZES = {"sel751": 134, "sel787": 140}
ACTIONS = {(167,): "ADD", (154, 20): "SPLIT"}
TIMES = ("req_to_ack_ms", "ack_to_first_ms", "req_to_complete_ms")
SEQ_MASK = (1 << 32) - 1


@dataclass(frozen=True)
class Segment:
    number: int
    time: Decimal
    from_relay: bool
    port: int
    flags: int
    seq: int
    ack: int
    data: bytes

    @property
    def end(self):
        return (self.seq + len(self.data) + bool(self.flags & 0x02) + bool(self.flags & 0x01)) & SEQ_MASK


def capture(path, relay, master_port=None):
    """Select the specified test flow in memory. Retain original capture packet numbers."""
    ip_pair = (MASTER_IP, RELAY_IPS[relay])
    segments, ports = [], set()
    with PcapReader(str(path)) as packets:
        for count, pkt in enumerate(packets, 1):
            if IP not in pkt or (pkt[IP].src, pkt[IP].dst) not in (ip_pair, ip_pair[::-1]):
                continue
            ip = pkt[IP]
            check(ip.proto != 6 or not (ip.frag or ip.flags.MF), f"{path} #{count}: fragmented IP on the test path")
            if TCP not in ip:
                continue
            tcp = ip[TCP]
            reverse = ip.src == ip_pair[1]
            relay_port, port = (tcp.sport, tcp.dport) if reverse else (tcp.dport, tcp.sport)
            if relay_port != DNP3_PORT or (master_port is not None and port != master_port):
                continue
            ports.add(port)
            data = bytes(ip)
            offset = 4 * (ip.ihl + tcp.dataofs)
            check(offset <= ip.len <= len(data), f"{path} #{count}: truncated IP/TCP record")
            segments.append(Segment(count, pkt.time, reverse, port, int(tcp.flags), tcp.seq, tcp.ack,
                                    data[offset:ip.len]))
    check(len(ports) == 1, f"{path}: expected one matching TCP flow, found {len(ports)}")
    return segments, count


def stream(segments, where):
    """Require an intact stream in a captured direction, including the opening and closing flags."""
    check(segments and segments[0].flags & 0x02, f"{where}: SYN missing")
    end = segments[0].seq
    finished = False
    for i, s in enumerate(segments):
        at = f"{where} #{s.number}"
        check(s.seq == end, f"{at}: stream discontinuity (expected TCP sequence {end}, got {s.seq})")
        check((not i or not s.flags & 0x02) and not s.flags & 0x04, f"{at}: second SYN or connection reset")
        check(not finished or (not s.data and not s.flags & 0x01), f"{at}: data or second FIN after closing")
        end = s.end
        finished |= bool(s.flags & 0x01)
    check(finished, f"{where}: closing FIN missing")
    return segments[0]


def framed(data, where, from_relay):
    """Decode complete link frames. Refuse invalid LEN before handing bytes to the CRC decoder."""
    frames, offset = [], 0
    link_fields = bytes.fromhex("4401000000" if from_relay else "c400000100")
    while offset < len(data):
        wire = data[offset:]
        check(len(wire) >= 10 and wire[2] >= 6, f"{where}: incomplete header or empty transport")
        check(wire[3:8] == link_fields, f"{where}: wrong DNP3 link control or addresses")
        n = wire[2] - 5
        size = 10 + n + 2 * ((n + 15) // 16)
        length, user = link_frames(wire[:size], where)[0]
        frames.append((length, user[0], user[1:]))
        offset += size
    check(frames and frames[0][1] & 0x40 and frames[-1][1] & 0x80, f"{where}: missing transport FIR/FIN")
    for left, right in zip(frames, frames[1:]):
        check(not left[1] & 0x80 and not right[1] & 0x40, f"{where}: extra transport fragment")
        check((right[1] & 63) == ((left[1] + 1) & 63), f"{where}: broken transport sequence")
    return frames


def responses(segments, request_ends, where):
    """Pair response streams by the request's final TCP byte, even after the DNP3 application sequence wraps."""
    by_ack = {seq: [] for seq in request_ends}
    check(len(by_ack) == len(request_ends), f"{where}: repeated TCP request acknowledgement")
    for s in segments:
        if s.data:
            check(s.ack in by_ack and s.flags & 0x10, f"{where} #{s.number}: unpaired relay payload")
        if s.ack in by_ack and (s.data or s.flags == 0x10):
            by_ack[s.ack].append(s)
    result = []
    for seq, group in by_ack.items():
        data = [s for s in group if s.data]
        check(data, f"{where}: no reply acknowledging TCP byte {seq}")
        acks = [s for s in group if not s.data and s.number < data[0].number]
        check(len(acks) == 1, f"{where}: expected one standalone ACK before reply #{data[0].number}")
        frames = framed(b"".join(s.data for s in data), f"{where} #{data[0].number}", from_relay=True)
        result.append((acks[0], data, frames))
    return result


def requests(segments, count, where):
    found = []
    expected_functions = [name for _ in range(count) for name in ("READ", "SELECT", "OPERATE")]
    for segment in segments:
        if not segment.data:
            continue
        frames = framed(segment.data, f"{where} #{segment.number}", from_relay=False)
        ordinal = len(found)
        check(len(frames) == 1, f"{where} #{segment.number}: expected one request frame")
        app = frames[0][2]
        check(len(app) >= 2 and app[0] == (0xC0 | (ordinal & 15)), f"{where} #{segment.number}: request app control")
        name = FUNCTIONS.get(app[1])
        check(ordinal < len(expected_functions) and name == expected_functions[ordinal],
              f"{where} #{segment.number}: unexpected request {name} at index {ordinal}")
        if name == "READ":
            check(app[2:] == READ_OBJECTS, f"{where} #{segment.number}: wrong integrity poll objects")
        else:
            command_points(app[2:], f"{where} #{segment.number}")
        found.append((segment, name, app))
    check(len(found) == len(expected_functions), f"{where}: expected {len(expected_functions)} requests, saw {len(found)}")
    return found


def command_points(objects, where):
    check(len(objects) == 28 and objects[:4] == b"\x0c\x01\x17\x02",
          f"{where}: expected exactly two G12V1 indexed controls")
    check([objects[4], objects[16]] == [1, 3], f"{where}: unexpected CROB point indices")
    check([objects[15], objects[27]] == [0, 0], f"{where}: nonzero CROB status")


def read_points(app, where):
    """Decode ordered range headers and raw per-point values, including status flags."""
    check(len(app) >= 4 and app[1] == 0x81, f"{where}: not a solicited READ response")
    layout, points, pos = [], {}, 4
    while pos < len(app):
        check(len(app) - pos >= 5, f"{where}: truncated object header")
        g, v, q = app[pos:pos + 3]
        check((g, v) in POINT_BYTES and q in (0, 1), f"{where}: unsupported object G{g}V{v} qualifier {q}")
        width, index_size = POINT_BYTES[g, v], q + 1
        pos += 3
        check(len(app) - pos >= 2 * index_size, f"{where}: truncated object range")
        start = int.from_bytes(app[pos:pos + index_size], "little")
        stop = int.from_bytes(app[pos + index_size:pos + 2 * index_size], "little")
        pos += 2 * index_size
        check(start <= stop and (stop - start + 1) * width <= len(app) - pos, f"{where}: bad object range")
        layout.append((g, v, q, start, stop))
        for index in range(start, stop + 1):
            key = (g, v, index)
            check(key not in points, f"{where}: duplicate point G{g}V{v} index {index}")
            points[key] = app[pos:pos + width]
            pos += width
    return layout, points


def native_layout(relay):
    return [(1, 2, 0, 0, 15), (10, 2, 0, 0, 31), (30, 4, 0, 0, NATIVE_COUNT[relay] - 1)]


def protected_layout(action):
    layout = native_layout("sel787")
    if action == "SPLIT":
        layout[-1] = (30, 4, 0, 0, 21)
    layout += [(1, 2, 1, 1024, 1024), (10, 2, 1, 1024, 1024)]
    layout.append((30, 4, 0, 22, 22) if action == "SPLIT" else (30, 4, 1, 1024, 1024))
    return layout


def check_read(native_frames, master_frames, relay, mode, where):
    native_len = [n for n, _, _ in native_frames]
    native = b"".join(app for _, _, app in native_frames)
    master = b"".join(app for _, _, app in master_frames)
    native_headers, genuine = read_points(native, f"{where} witness")
    check(native_len == [NATIVE_SIZES[relay]] and native_headers == native_layout(relay),
          f"{where}: unexpected relay-side integrity layout")
    layout, out = read_points(master, f"{where} master")
    frame_lengths = tuple(n for n, _, _ in master_frames)
    fragment_sizes = [len(app) for _, _, app in master_frames]
    if mode == "off":
        check(master_frames == native_frames, f"{where}: NOMAD off did not preserve the DNP3 response")
        action, padding = "NATIVE", {}
    else:
        action = ACTIONS.get(frame_lengths)
        check(action is not None, f"{where}: frame lengths {frame_lengths} do not match ADD or SPLIT")
        check(layout == protected_layout(action), f"{where}: incorrect ordered object headers for {action}")
        if action == "SPLIT":
            check(fragment_sizes == [127, 7] and master_frames[1][2][:5] == b"\x1e\x04\x00\x16\x16",
                  f"{where}: G30V4 point 22 must be the only continuation object")
        padding = {(1, 2, 1024): b"\x01", (10, 2, 1024): b"\x01"}
        if action == "ADD":
            padding[30, 4, 1024] = b"\x00\x00"
        if relay == "sel751":
            padding[30, 4, 21] = padding[30, 4, 22] = b"\x00\x00"
    check(master[:4] == native[:4], f"{where}: application header or indications changed")
    check(all(out.get(key) == raw for key, raw in genuine.items()), f"{where}: genuine point missing or raw value changed")
    extra = {key: raw for key, raw in out.items() if key not in genuine}
    check(extra == padding, f"{where}: unexpected added points or padding bytes")
    return {
        "action": action,
        "witness_application_bytes": len(native),
        "witness_link_bytes": native_len,
        "application_bytes": len(master),
        "application_fragment_bytes": fragment_sizes,
        "link_bytes": list(frame_lengths),
        "layout": [list(row) for row in layout],
        "genuine_points_checked": len(genuine),
        "added_points": [dict(group=g, variation=v, index=i, raw_hex=raw.hex())
                         for (g, v, i), raw in sorted(extra.items())],
    }


def record_rows(reqs, master, ingress, relay, mode, master_path):
    records = []
    for index, ((request, function, app), at_master, at_ingress) in enumerate(zip(reqs, master, ingress)):
        ack, data, frames = at_master
        orig_ack, orig_data, orig_frames = at_ingress
        where = f"{master_path} request #{request.number}"
        check(request.number < ack.number < data[0].number, f"{where}: master request/ACK/reply out of order")
        check(index + 1 == len(reqs) or data[-1].number < reqs[index + 1][0].number,
              f"{where}: next request overlaps the response")
        check(index == 0 or ingress[index - 1][1][-1].number < orig_ack.number,
              f"{where}: witness transactions out of order")
        check(frames[0][2][:2] == orig_frames[0][2][:2] == bytes((app[0], 0x81)),
              f"{where}: reply application sequence or function differs")
        row = {
            "function": function,
            "app_control": app[0],
            "app_sequence": app[0] & 15,
            "request_packet": request.number,
            "ack_packet": ack.number,
            "reply_packets": [s.number for s in data],
            "witness_ack_packet": orig_ack.number,
            "witness_reply_packets": [s.number for s in orig_data],
            "tcp_payload_bytes": [len(s.data) for s in data],
            "witness_tcp_payload_bytes": [len(s.data) for s in orig_data],
            "req_to_ack_ms": float((ack.time - request.time) * 1000),
            "ack_to_first_ms": float((data[0].time - ack.time) * 1000),
            "req_to_complete_ms": float((data[-1].time - request.time) * 1000),
        }
        check(all(row[key] >= 0 for key in TIMES), f"{where}: negative timing interval")
        if function == "READ":
            row.update(check_read(orig_frames, frames, relay, mode, where))
        else:
            check(frames == orig_frames and len(frames) == 1, f"{where}: command response changed")
            response = frames[0][2]
            check(response[4:] == app[2:], f"{where}: command echo changed")
            command_points(response[4:], where)
            row.update(points=[1, 3], status=[0, 0], application_bytes=len(response), link_bytes=[frames[0][0]])
        records.append(row)
    return records


def audit(master_path, witness_path, relay, mode, reads=10, master_port=None):
    hashes = {"master": sha256(master_path), "witness": sha256(witness_path)}
    check(hashes["master"] != hashes["witness"], "Master and witness captures are identical")
    master, master_count = capture(master_path, relay, master_port)
    port = master[0].port
    ingress, witness_count = capture(witness_path, relay, port)
    check(all(s.from_relay for s in ingress), f"{witness_path}: test flow includes master-to-relay frames")
    outbound = [s for s in master if not s.from_relay]
    inbound = [s for s in master if s.from_relay]
    syn = stream(outbound, f"{master_path} outbound")
    synack = stream(inbound, f"{master_path} inbound")
    ingress_synack = stream(ingress, str(witness_path))
    check(syn.flags == 0x02 and synack.flags == ingress_synack.flags == 0x12
          and synack.ack == ingress_synack.ack == syn.end and synack.seq == ingress_synack.seq
          and syn.number < synack.number, "The captures do not show the same TCP handshake")
    reqs = requests(outbound, reads, master_path)
    ends = [s.end for s, _, _ in reqs]
    on_master = responses(inbound, ends, master_path)
    on_ingress = responses(ingress, ends, witness_path)
    rows = record_rows(reqs, on_master, on_ingress, relay, mode, master_path)
    by_function = {name: [row for row in rows if row["function"] == name] for name in FUNCTIONS.values()}
    expected_reads = by_function["READ"]
    timing = {name: {key: stats([row[key] for row in group]) for key in TIMES} for name, group in by_function.items()}
    return {
        "schema": "matched-integrity-witness-v1",
        "relay": relay,
        "mode": mode,
        "master_port": port,
        "capture_sha256": hashes,
        "capture_packet_counts": {"master": master_count, "witness": witness_count},
        "read_count": len(expected_reads),
        "action_counts": dict(Counter(row["action"] for row in expected_reads)),
        "application_sequence_wraps": sum(row["app_sequence"] == 0 for row in rows[1:]),
        "read_timing_ms": timing["READ"],
        "command_timing_ms": {name: timing[name] for name in ("SELECT", "OPERATE")},
        "transactions": rows,
    }


def compare(first, second):
    reports = {r["relay"]: r for r in (first, second)}
    check(set(reports) == set(RELAY_IPS), "Expected a distinct report from each relay")
    check(first["read_count"] == second["read_count"], "Relay audits cover different READ counts")
    layouts = {}
    for relay, report in sorted(reports.items()):
        check(report["schema"] == "matched-integrity-witness-v1" and report["mode"] == "both",
              f"{relay}: expected a NOMAD-on witness audit")
        layouts[relay] = {}
        action_counts = Counter()
        for row in report["transactions"]:
            if row["function"] == "READ":
                action = row["action"]
                check(action in ACTIONS.values(), f"{relay}: wrong action {action}")
                action_counts[action] += 1
                shape = (row["link_bytes"], row["application_fragment_bytes"], row["layout"])
                check(shape == layouts[relay].setdefault(action, shape), f"{relay}: inconsistent {action} shapes")
        check(layouts[relay], f"{relay}: no READ results")
        check(dict(action_counts) == report["action_counts"] and sum(action_counts.values()) == report["read_count"],
              f"{relay}: inconsistent READ counts")
    sel751, sel787 = layouts["sel751"], layouts["sel787"]
    for action in sel751.keys() & sel787.keys():
        check(sel751[action] == sel787[action], f"{action} layout differs across relays")
    return {
        "jointly_observed_actions": sorted(sel751.keys() & sel787.keys()),
        "missing_actions": {relay: sorted(set(ACTIONS.values()) - set(seen)) for relay, seen in layouts.items()},
        "action_counts": {relay: report["action_counts"] for relay, report in reports.items()},
        "full_action_coverage": set(sel751) == set(sel787) == set(ACTIONS.values()),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--master", type=Path)
    parser.add_argument("--witness", type=Path)
    parser.add_argument("--relay", choices=sorted(RELAY_IPS))
    parser.add_argument("--mode", choices=("off", "both"))
    parser.add_argument("--master-port", type=int)
    parser.add_argument("--reads", type=int, default=10)
    parser.add_argument("--compare", nargs=2, type=Path, metavar=("SEL751_AUDIT", "SEL787_AUDIT"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.compare:
            check(not any((args.master, args.witness, args.relay, args.mode, args.master_port)),
                  "Use --compare without capture arguments")
            inputs = [json.loads(path.read_text()) for path in args.compare]
            result = compare(*inputs)
            result["audit_sha256"] = {row["relay"]: sha256(path) for row, path in zip(inputs, args.compare)}
        else:
            check(all((args.master, args.witness, args.relay, args.mode)) and args.reads > 0,
                  "Provide --master, --witness, --relay, --mode and a positive --reads")
            check(args.master_port is None or 1024 <= args.master_port <= 65535, "Invalid --master-port")
            result = audit(args.master, args.witness, args.relay, args.mode, args.reads, args.master_port)
        text = json.dumps(result, indent=2) + "\n"
        if args.output:
            args.output.write_text(text)
        else:
            print(text, end="")
    except (AuditError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"AUDIT FAILED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

