"""Infer the short READ's per-group ADD/SPLIT actions from verified DNP3 wire bytes."""

import argparse
import json
from pathlib import Path

from capture import inspect_pcap
from matrix import IIN_ERROR_MASK, parse_frame, reassemble_application
from native_probe import MASTER_IP, PORT, RELAYS
from verify_pcap import reassemble, timing, wire_check


# Group, variation, native point IDs, ADD point IDs, encoded bytes per point.
GROUPS = ((1, 2, (0, 1, 2), (16, 17), 1),
          (10, 2, (0, 1, 2), (32, 33), 1),
          (30, 1, (0, 1), (23,), 5))


def fragments(stream):
    start = offset = 0
    frames = []
    while offset < len(stream):
        frame, _ = parse_frame(stream[offset:])
        if frame is None or not frame.user_data:
            raise ValueError("Incomplete DNP3 link frame")
        frames.append(frame)
        offset += frame.total
        if frame.user_data[0] & 0x80:
            # Validate FIR/FIN and sequence continuity across the actual link frames.
            application, = reassemble_application(frames)
            yield start, offset, frames, application
            start, frames = offset, []
    if frames:
        raise ValueError("Missing final DNP3 transport segment")


def indexed_block(payload, group, variation, width):
    if len(payload) < 4 or payload[:2] != bytes((group, variation)):
        raise ValueError(f"Missing object block G{group}V{variation}")
    count_width = {0x17: 1, 0x18: 2}.get(payload[2])
    if count_width is None:
        raise ValueError("Expected an indexed DNP3 object block")
    header_size = 3 + count_width
    count = int.from_bytes(payload[3:header_size], "little")
    end = header_size + count * (1 + width)
    if len(payload) < end or count == 0:
        raise ValueError("Truncated or empty object block")
    points = [(payload[i], payload[i + 1:i + 1 + width]) for i in range(header_size, end, 1 + width)]
    return points, payload[end:]


def packet_actions(req, reply):
    _, _, request_frames, request = req
    _, _, reply_frames, application = reply
    expected_ranges = b"".join(bytes((g, v, 0, orig[0], orig[-1])) for g, v, orig, _, _ in GROUPS)
    if (len(request_frames) != 1 or len(request) < 2 or request[0] >> 4 != 12 or
            request[1:] != b"\x01" + expected_ranges or
            (request_frames[0].source, request_frames[0].destination, request_frames[0].control) != (1, 0, 0xc4)):
        raise ValueError("Request differs from the approved zero-based three-group READ")
    if (len(reply_frames) not in (1, 2) or len(application) < 4 or
            application[:2] != bytes((request[0], 0x81)) or
            int.from_bytes(application[2:4], "little") & IIN_ERROR_MASK or
            any((f.source, f.destination, f.control) != (0, 1, 0x44) for f in reply_frames)):
        raise ValueError("Invalid reply, source, destination, control or application sequence")
    first = reply_frames[0].user_data[5:]
    tail = reply_frames[1].user_data[1:] if len(reply_frames) == 2 else b""
    native = bytearray(application[:4])
    actions = {}
    for group, variation, originals, pads, width in GROUPS:
        points, first = indexed_block(first, group, variation, width)
        ids = tuple(idx for idx, _ in points)
        if ids == originals + pads:
            action = "add"
        elif ids == originals[:1]:
            action = "split"
            moved, tail = indexed_block(tail, group, variation, width)
            if tuple(idx for idx, _ in moved) != originals[1:]:
                raise ValueError("Continuation has incorrect genuine point indices")
            points.extend(moved)
        else:
            raise ValueError(f"Unexpected first-frame indices for G{group}V{variation}: {ids}")
        actions[f"g{group}v{variation}"] = action
        native.extend(bytes((group, variation, 0, originals[0], originals[-1])))
        native.extend(b"".join(value for _, value in points[:len(originals)]))
    if first or tail or (len(reply_frames) == 2) != ("split" in actions.values()):
        raise ValueError("Unexpected data after bounded groups or spurious continuation")
    return dict(policy_actions=actions, frame_lengths=[f.total for f in reply_frames],
                application_bytes_by_frame=[len(f.user_data) - 1 for f in reply_frames],
                original_application_hex=native.hex())


def fixtures(path):
    tested = {}
    layouts = json.loads(path.read_bytes())["relays"]
    if set(layouts) != set(RELAYS):
        raise ValueError("Expected fixtures for both relays")
    for relay, rows in layouts.items():
        seen = set()
        for row in rows:
            req, = fragments(bytes.fromhex(row["request_wire_hex"]))
            reply, = fragments(bytes.fromhex(row["target_wire_hex"]))
            src, = fragments(bytes.fromhex(row["native_wire_hex"]))
            result = packet_actions(req, reply)
            mask = sum((action == "add") << i for i, action in enumerate(result["policy_actions"].values()))
            if (row["mask"] != mask or mask in seen or result["policy_actions"] != row["actions"] or
                    result["original_application_hex"] != src[3].hex() or
                    result["frame_lengths"] != row["link_frame_bytes"] or
                    result["application_bytes_by_frame"] != row["application_bytes_by_frame"]):
                raise ValueError(f"{relay}/{mask}: fixture verification failed")
            seen.add(mask)
        if seen != set(range(8)):
            raise ValueError(f"{relay}: missing policy layouts")
        tested[relay] = sorted(seen)
    return {"evidence": "offline layout fixture bytes", "masks_verified": tested}


def capture(path, relay, reads):
    count, digest = inspect_pcap(path)
    records, _ = wire_check.parse(path)
    address = RELAYS[relay]
    outgoing = [p for p in records if (p["src"], p["dst"], p["dport"]) == (MASTER_IP, address, PORT)]
    incoming = [p for p in records if (p["src"], p["dst"], p["sport"]) == (address, MASTER_IP, PORT)]
    if len({p["sport"] for p in outgoing} | {p["dport"] for p in incoming}) != 1:
        raise ValueError("Expected one short-READ connection for selected relay")
    for packet in outgoing + incoming:
        ip_ok, tcp_ok, offloaded = wire_check.ip_tcp_checksum(packet)
        if not ip_ok or not (tcp_ok or (packet["src"] == MASTER_IP and offloaded)):
            raise ValueError(f"Checksum mismatch at record {packet['index'] + 1}")
    requests, sent, master_base, _ = reassemble(outgoing)
    replies, received, relay_base, repeated = reassemble(incoming)
    rows = []
    request_fragments = list(fragments(requests))
    reply_fragments = list(fragments(replies))
    if len(request_fragments) != len(reply_fragments):
        raise ValueError("Count of decoded READ requests and responses differs")
    for req, reply in zip(request_fragments, reply_fragments):
        result = packet_actions(req, reply)
        request_records = sent[req[0]:req[1]]
        reply_records = received[reply[0]:reply[1]]
        t = timing(request_records, reply_records, incoming,
                   (master_base + req[1]) & 0xffffffff, (relay_base + reply[0]) & 0xffffffff)
        if t["last_request_packet"] >= t["first_response_packet"]:
            raise ValueError("Reply predates matching READ")
        result.update(attempt=len(rows) + 1, request_records=sorted({p["index"] + 1 for p in request_records}),
                      response_records=sorted({p["index"] + 1 for p in reply_records}),
                      ack_to_first_response_ms=t["ack_to_first_response_ms"])
        rows.append(result)
    if len(rows) != reads:
        raise ValueError(f"Expected {reads} READs, decoded {len(rows)}")
    return dict(evidence="captured wire bytes", relay=relay, capture_sha256=digest, capture_records=count,
                retransmitted_response_segments=repeated, rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("fixtures").add_argument("path", type=Path)
    pcap = modes.add_parser("capture")
    pcap.add_argument("path", type=Path)
    pcap.add_argument("--relay", choices=RELAYS, required=True)
    pcap.add_argument("--reads", type=int, default=5)
    args = parser.parse_args()
    result = fixtures(args.path) if args.mode == "fixtures" else capture(args.path, args.relay, args.reads)
    print(json.dumps(result, indent=2))
