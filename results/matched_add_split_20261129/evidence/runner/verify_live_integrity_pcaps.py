"""Read physical PCAPs for the matched integrity policy. No network or capture-generation operations."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

policy_review = next((p for p in Path(__file__).resolve().parents if (p / "test_integrity_device_privacy.py").is_file()), None)
if policy_review is not None:
    sys.path.append(str(policy_review))
from test_integrity_device_privacy import GROUPS, PADDING_START, RELAYS, point_rows, range_block
from integrity_probe import ANALOG_COUNTS, INTEGRITY_OBJECTS, MASTER_IP, PARENT, RELAY_IPS, RELAY_PORT, native_lengths
from dnp3_codec import IIN_ERROR_MASK, TransportError
from verify_integrity import verify_teardown
from verify_random_policy import fragments, inspect_pcap, reassemble, timing, wire_check


# Signed point counts in G1V2, G10V2, G30V4 order. Derive the actual vector
# from object blocks first, then compare it with the two registered options.
OPTIONS = {"sel751": {(2, 2, 2): (167,), (3, 3, -1): (154, 20)},
           "sel787": {(1, 1, 1): (167,), (1, 1, -1): (154, 20)}}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def indices(points):
    return [i for i, value in points]


def group_blocks(application):
    blocks = {}
    for gv, qualifier, points in point_rows(application):
        key = gv, qualifier
        require(gv in GROUPS and qualifier in (0, 1) and key not in blocks and points,
                f"Unexpected, duplicate, or empty G/V block {key}")
        blocks[key] = points
    return blocks


def decode_exchange(request, reply, relay, mode):
    req_frames, req_app = request[2:]
    require(len(req_frames) == 1 and len(req_app) >= 2 and req_app[0] & 0xf0 == 0xc0 and
            req_app[1:] == bytes([1]) + INTEGRITY_OBJECTS and
            (req_frames[0].control, req_frames[0].source, req_frames[0].destination) == (0xc4, 1, 0),
            "Expected the solicited G60V2,V3,V4,V1 four-class READ")
    sequence = req_app[0] & 15
    frames, app = reply[2:]
    require(1 <= len(frames) <= 2 and len(app) >= 4 and app[:2] == bytes([req_app[0], 0x81]) and
            all((f.control, f.source, f.destination) == (0x44, 0, 1) for f in frames),
            "Unexpected response function, sequence, link direction, or frame count")
    iin = int.from_bytes(app[2:4], "little")
    require(not (iin & IIN_ERROR_MASK), f"Outstation returned IIN error bits {iin:#06x}")
    head = group_blocks(frames[0].user_data[1:])
    tail = group_blocks(app[:4] + frames[1].user_data[1:]) if len(frames) == 2 else {}
    head_order = list(head)
    original = bytearray(app[:4])
    action = []
    groups = {}
    native_counts = (16, 32, ANALOG_COUNTS[relay])
    for gv, count in zip(GROUPS, native_counts):
        key = f"G{gv[0]}V{gv[1]}"
        keep = head.pop((gv, 0), [])
        pad = head.pop((gv, 1), [])
        move = tail.pop((gv, 0), [])
        genuine = keep + move
        require(keep and indices(genuine) == list(range(count)), f"Genuine {key} indices differ from the relay layout")
        require(not (pad and move), f"One {key} block cannot select both ADD and SPLIT")
        require(indices(pad) == list(range(PADDING_START, PADDING_START + len(pad))), f"Invalid {key} padding indices")
        expected_padding = bytes((0,0)) if gv == (30,4) else bytes((1,))
        require(all(value == expected_padding for _, value in pad), f"Invalid {key} encoded padding value")
        signed = len(pad) - len(move)
        action.append(signed)
        groups[key] = {"action": "ADD" if pad else "SPLIT" if move else "native",
                       "original_count": count, "first_frame_native_indices": [0, keep[-1][0]],
                       "added_indices": indices(pad), "continued_indices": indices(move),
                       "pad_raw_values_hex": [value.hex() for _, value in pad],
                       "pads_copy_last_native_value": all(v == genuine[-1][1] for _, v in pad) if pad else None}
        original.extend(range_block(gv, genuine, width=1))
    require(not head and not tail, "Unexpected data or padding in the continuation")
    require(head_order == [(gv, 0) for gv in GROUPS] + [(gv, 1) for gv, n in zip(GROUPS,action) if n > 0],
            "Genuine and added object blocks appear out of order")
    actual = tuple(f.total for f in frames)
    signed = tuple(action)
    native_application, native_frame = native_lengths(relay)
    require(len(original) == native_application, "Unexpected reconstructed native length")
    if not any(signed):
        require(actual == (native_frame,) and bytes(original) == app, "Malformed native form or native block order")
        outcome = "native" if mode == "native" else "native_bypass"
    else:
        require(mode == "protected" and OPTIONS[relay].get(signed) == actual,
                f"Unmatched action vector or ordered frame lengths: {signed}, {actual}")
        outcome = "matched_single" if len(actual) == 1 else "matched_split"
    return {"application_sequence": sequence, "iin": iin, "policy_outcome": outcome,
            "signed_actions": action, "groups": groups, "frame_lengths": list(actual),
            "application_bytes_by_frame": [len(f.user_data) - 1 for f in frames],
            "original_application_hex": original.hex()}


def decode_command(request, reply, function):
    req_frames, req_app = request[2:]
    frames, app = reply[2:]
    require(len(req_frames) == len(frames) == 1 and len(req_app) == 30 and len(app) == 32 and
            req_frames[0].total == 45 and frames[0].total == 49 and req_app[1] == function and
            (req_frames[0].control, req_frames[0].source, req_frames[0].destination) == (0xc4, 1, 0) and
            (frames[0].control, frames[0].source, frames[0].destination) == (0x44, 0, 1) and
            app[:2] == bytes((req_app[0], 0x81)) and not int.from_bytes(app[2:4], 'little') & IIN_ERROR_MASK and
            req_app[2:6] == bytes((12, 1, 0x17, 2)) and (req_app[6], req_app[18]) == (1, 3) and
            req_app[17] == req_app[29] == 0 and app[4:] == req_app[2:],
            'Command echo does not preserve the requested G12V1 points and successful statuses')
    return {"function": function, "points": [1, 3], "frame_lengths": [45, 49]}


def receipt(path):
    return json.loads(path.read_bytes()) if path.is_file() else None


def packet_numbers(records, first, stop):
    return sorted({r["index"] + 1 for r in records[first:stop]})


def check_capture_sidecars(directory, count, digest):
    side = receipt(directory / "integrity.pcap.json")
    offloads = receipt(directory / "capture_offloads.json")
    if side is not None:
        require(side.get("ok") and side.get("sha256") == digest and side.get("packet_count") == count,
                "Capture report disagrees with the original PCAP file")
        expected = ["tcpdump", "--immediate-mode", "-i", PARENT, "-Q", "inout", "-s", "0", "-U", "-n", "-w", "-"]
        require(side.get("tcpdump_argv") == expected, "Unexpected capture command or capture filter")
        stats = side.get("tcpdump_stats", {})
        require(stats.get("captured") == count and stats.get("dropped by kernel") == 0 and
                stats.get("dropped by interface", 0) == 0, "Capture reports loss or an inconsistent record count")
    if offloads is not None:
        require(offloads.get("restore_ok") is True, "Capture offload state was not restored")
    return {"capture_sidecar_present": side is not None, "full_unfiltered_command_verified": side is not None,
            "offloads_restored": offloads["restore_ok"] if offloads is not None else None}


def stream_from_capture(packets, relay, port, n_reads):
    peer = RELAY_IPS[relay]
    by_port = defaultdict(lambda: ([], []))
    for packet in packets:
        if (packet["src"], packet["dst"], packet["dport"]) == (MASTER_IP, peer, RELAY_PORT):
            by_port[packet["sport"]][0].append(packet)
        elif (packet["src"], packet["dst"], packet["sport"]) == (peer, MASTER_IP, RELAY_PORT):
            by_port[packet["dport"]][1].append(packet)
    if port is None and len(by_port) == 1:
        port, = by_port
    if port is None:
        candidates = []
        for candidate, (sent, _) in by_port.items():
            try:
                raw, _, _, _ = reassemble(sent)
                requests = list(fragments(raw))
                if len(requests) == n_reads and all(x[3][1:] == bytes([1]) + INTEGRITY_OBJECTS for x in requests):
                    candidates.append(candidate)
            except (ValueError, TransportError):
                continue
        require(len(candidates) == 1, f"Ambiguous integrity READ stream: {candidates}")
        port, = candidates
    require(port in by_port, "Declared master port absent from the captured relay traffic")
    sent, received = by_port[port]
    for packet in sent + received:
        ip_ok, tcp_ok, offloaded = wire_check.ip_tcp_checksum(packet)
        require(len(packet["payload"]) == packet["tcp_payload_declared_len"] and ip_ok and
                (tcp_ok or (packet["src"] == MASTER_IP and offloaded)), f"Invalid IP/TCP record {packet['index'] + 1}")
    request_wire, request_owners, client_base, req_repeats = reassemble(sent)
    reply_wire, reply_owners, server_base, res_repeats = reassemble(received)
    _, errors = verify_teardown(sent, received, client_base, server_base)
    require(not errors, f"Incomplete TCP session: {errors}")
    return (port, request_wire, request_owners, reply_wire, reply_owners, client_base, server_base, received,
            {"request": req_repeats, "response": res_repeats})


def audit_arm(root, mode, relay, n_reads):
    path = root / mode / relay / "evidence/integrity.pcap"
    count, digest = inspect_pcap(path)
    capture_scope = check_capture_sidecars(path.parent, count, digest)
    observation = receipt(path.parent / "observations.json")
    if observation is not None:
        require(observation.get("ok", True) is True and observation.get("relay", relay) == relay and
                len(observation["rows"]) == n_reads, "Master record has a wrong relay, failed session or missing READs")
    packets, _ = wire_check.parse(path)
    port, req_wire, owners_req, rep_wire, owners_rep, client_base, server_base, received, repeats = stream_from_capture(
        packets, relay, observation.get("master_port") if observation is not None else None, n_reads)
    requests, replies = list(fragments(req_wire)), list(fragments(rep_wire))
    with_commands = observation is not None and 'command_pairs' in observation
    require(len(requests) == len(replies) == n_reads * (3 if with_commands else 1),
            "Expected one complete response for every scheduled request")
    order = [request[3][1] for request in requests]
    if with_commands:
        require(order in ([1] * n_reads + [3, 4] * n_reads, [1, 3, 4] * n_reads) and
                [request[3][0] & 15 for request in requests] == list(range(len(requests))),
                "The mixed capture differs from the scheduled READ and SELECT/OPERATE sequence")
    rows = []
    commands = []
    by_index = {p["index"]: p for p in packets}
    for request, reply in zip(requests, replies):
        rq = packet_numbers(owners_req, request[0], request[1])
        rp = packet_numbers(owners_rep, reply[0], reply[1])
        require(rq[-1] < rp[0], "Response predates its request")
        if request[3][1] in (3, 4):
            require(with_commands, "Unexpected command in a READ-only session")
            i, operation = divmod(len(commands), 2)
            item = decode_command(request, reply, operation + 3)
            observed = observation["command_pairs"][i][operation]
            require(observed["ok"] is True and observed["app_seq"] == request[3][0] & 15,
                    "Command capture disagrees with the master receipt")
            commands.append({"attempt": i + 1, "request_packets": rq, "response_packets": rp, **item})
            continue
        i = len(rows)
        item = decode_exchange(request, reply, relay, mode)
        intervals = timing(owners_req[request[0]:request[1]], owners_rep[reply[0]:reply[1]], received,
                           (client_base + request[1]) & 0xffffffff, (server_base + reply[0]) & 0xffffffff)
        ack_index = intervals["standalone_request_ack_packet"]
        ack = by_index.get(ack_index)
        request_time = by_index[rq[-1] - 1]["timestamp_ns"]
        final_time = by_index[rp[-1] - 1]["timestamp_ns"]
        offset = reply[0]
        by_frame = []
        for length in item["frame_lengths"]:
            by_frame.append(packet_numbers(owners_rep, offset, offset + length))
            offset += length
        if observation is not None:
            observed = observation["rows"][i]
            require(observed.get("status") == "accepted" and observed.get("request_hex") == req_wire[request[0]:request[1]].hex()
                    and observed.get("response_hex") == rep_wire[reply[0]:reply[1]].hex(), "Master receipt disagrees with bytes")
            expected = {"frame_lengths": item["frame_lengths"], "app_sequence": item["application_sequence"],
                        "original_application_hex": item["original_application_hex"], "application_hex": reply[3].hex(),
                        "iin": item["iin"], "signed_actions": (
                            item["signed_actions"] if item["signed_actions"] != [0, 0, 0] else None)}
            require(all(k not in observed or observed[k] == v for k, v in expected.items()),
                    "Master receipt disagrees with decoded response fields")
        rows.append({"attempt": i + 1, "request_packets": rq, "response_packets": rp,
                     "response_packets_by_link_frame": by_frame, "ack_packet": ack_index + 1 if ack else None,
                     "request_to_ack_ms": (ack["timestamp_ns"] - request_time) / 1e6 if ack else None,
                     "ack_to_first_response_ms": intervals["ack_to_first_response_ms"],
                     "request_to_complete_response_ms": (final_time - request_time) / 1e6, **item})
    histogram = Counter(tuple(r["frame_lengths"]) for r in rows)
    pad_groups = [g for row in rows for g in row["groups"].values() if g["added_indices"]]
    return {"pcap": path.relative_to(root).as_posix(), "capture_sha256": digest, "total_capture_records": count,
            "master_port": port, "master_receipt_verified": observation is not None, **capture_scope,
            "commands": commands, "transaction_order": order,
            "retransmissions": repeats, "action_counts": dict(Counter(r["policy_outcome"] for r in rows)),
            "padding_value_check": {"groups_with_added_points": len(pad_groups),
                                    "groups_with_verified_constant_padding": len(pad_groups),
                                    "groups_copying_the_last_genuine_value": sum(g["pads_copy_last_native_value"] for g in pad_groups)},
            "pattern_counts": [{"frame_lengths": list(k), "reads": v} for k,v in sorted(histogram.items())], "reads": rows}


def audit(root, native_only=False, n_reads=5):
    require(n_reads > 0, "Expected a positive READ count")
    modes = ("native",) if native_only else ("native", "protected")
    result = {}
    metrics = {}
    seen = set()
    for mode in modes:
        result[mode] = {}
        distributions = []
        for relay in RELAYS:
            arm = audit_arm(root, mode, relay, n_reads)
            require(arm["capture_sha256"] not in seen, "Two arms use the identical PCAP")
            seen.add(arm["capture_sha256"])
            result[mode][relay] = arm
            distributions.append(Counter(tuple(row["frame_lengths"]) for row in arm["reads"]))
        a, b = distributions
        shared = sorted(a.keys() & b.keys())
        metrics[mode] = {"shared_frame_sequences": shared, "reads_per_relay": n_reads,
                         "shared_replies_by_relay": {r: sum(d[k] for k in shared) for r,d in zip(RELAYS, distributions)},
                         "frequency_weighted_overlap": sum((a & b).values()) / n_reads}
    return {"scope": "Original capture bytes on the master-facing side. Point indices and receiver-observed values can be reconstructed; each live relay-side value would require an independent upstream measurement.",
            "groups": [f"G{g}V{v}" for g,v in GROUPS], "modes_checked": modes,
            "actual_captures": len(seen), "metrics": metrics, "arms": result}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path, help="Campaign containing native and protected relay directories")
    cli.add_argument("--native-only", action="store_true", help="Verify only the two native captures")
    cli.add_argument("--reads-per-arm", type=int, default=5)
    cli.add_argument("--output", type=Path, help="Write the audit JSON to this file; stdout by default")
    args = cli.parse_args()
    report = audit(args.root, args.native_only, args.reads_per_arm)
    content = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
