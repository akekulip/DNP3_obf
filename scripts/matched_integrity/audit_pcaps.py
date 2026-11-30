"""Recompute the 29 Nov matched ADD/SPLIT hardware numbers from the committed captures, readbacks and compiler logs.

Independent of the bench verifier: DNP3 link frames, CRCs, transport and application headers are decoded here from
raw TCP payload bytes. Every check raises AuditError (no assert), so a damaged or incomplete input fails the run.

Inputs (under --evidence, default results/matched_add_split_20261129/evidence):
  hardware/{native,protected}/{sel751,sel787}/evidence/integrity.pcap   full unfiltered master-side captures
  management/{sel751,sel787}/decision_readback.json                     ASIC decision cache after the protected arm
  build/compile/{p0,p1}/{table_summary.log,mau.resources.log}           bf-p4c placement and resource reports
and --source (default p4/matched_integrity/response_only.p4) for the x_Egress matched_slots table.

Usage: python -I scripts/matched_integrity/audit_pcaps.py [--evidence DIR] [--source P4] [--output JSON]
"""
import argparse
import hashlib
import json
import math
import re
import statistics
import sys
from collections import Counter
from pathlib import Path

from scapy.all import IP, TCP, rdpcap

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "results/matched_add_split_20261129/evidence"
SOURCE = ROOT / "p4/matched_integrity/response_only.p4"
DNP3_PORT = 20000
FUNCTIONS = {1: "READ", 3: "SELECT", 4: "OPERATE"}
ARMS, RELAYS = ("native", "protected"), ("sel751", "sel787")


class AuditError(Exception):
    pass


def check(condition, message):
    if not condition:
        raise AuditError(message)


def crc_dnp(data):
    """DNP3 link CRC (polynomial 0x3D65, reflected, complemented), as the 2 bytes that follow the data."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return (~crc & 0xFFFF).to_bytes(2, "little")


def link_frames(payload, where):
    """Split one TCP payload into whole DNP3 link frames, checking every CRC. Returns [(frame_len, user_data)]."""
    frames, i = [], 0
    while i < len(payload):
        check(len(payload) - i >= 10 and payload[i:i + 2] == b"\x05\x64", f"{where}: no link header at byte {i}")
        check(crc_dnp(payload[i:i + 8]) == payload[i + 8:i + 10], f"{where}: link header CRC")
        n = payload[i + 2] - 5
        size = 10 + n + 2 * math.ceil(n / 16)
        check(len(payload) - i >= size, f"{where}: frame of {size} B truncated")
        data, j = b"", i + 10
        while j < i + size:
            block = payload[j:min(j + 16, i + size - 2)]
            check(crc_dnp(block) == payload[j + len(block):j + len(block) + 2], f"{where}: block CRC at byte {j}")
            data, j = data + block, j + len(block) + 2
        frames.append((size, data))
        i += size
    return frames


def objects_g12v1(app, where):
    """(index, status) pairs of a G12V1 qualifier-0x17 object; app starts at the object header."""
    check(app[:3] == b"\x0c\x01\x17", f"{where}: expected G12V1 qualifier 0x17 objects")
    count = app[3]
    check(len(app) == 4 + 12 * count, f"{where}: G12V1 length")
    return [(app[4 + 12 * k], app[4 + 12 * k + 11]) for k in range(count)]


def stats(values):
    return {"min": round(min(values), 3), "median": round(statistics.median(values), 3), "max": round(max(values), 3)}


POINT_BYTES = {(1, 2): 1, (10, 2): 1, (30, 4): 2}  # G1V2, G10V2 status with flags; G30V4 16-bit analog, no flag
PADDING_FROM = 1024


def read_objects(app, where):
    """Object headers of a READ response fragment as (group, variation, qualifier, start, stop)."""
    check(app[1] == 0x81, f"{where}: not a solicited response")
    objects, i = [], 4
    while i < len(app):
        group, var, qual = app[i:i + 3]
        check((group, var) in POINT_BYTES, f"{where}: unexpected object G{group}V{var}")
        if qual == 0x00:
            start, stop, i = app[i + 3], app[i + 4], i + 5
        elif qual == 0x01:
            start, stop = int.from_bytes(app[i + 3:i + 5], "little"), int.from_bytes(app[i + 5:i + 7], "little")
            i += 7
        else:
            raise AuditError(f"{where}: unexpected qualifier {qual:#x}")
        check(stop >= start, f"{where}: empty range")
        i += (stop - start + 1) * POINT_BYTES[group, var]
        objects.append((group, var, qual, start, stop))
    check(i == len(app), f"{where}: objects overrun the fragment")
    return objects


def admission_key(pkt, payload):
    """The x_Egress matched_slots key fields, read from a relay-to-master segment."""
    options = bytes(pkt[TCP])[20:24]
    return (int.from_bytes(bytes(map(int, pkt[IP].src.split("."))), "big"), int.from_bytes(options, "big"),
            int.from_bytes(payload[0:2], "big"), payload[3], int.from_bytes(payload[4:6], "big"),
            int.from_bytes(payload[6:8], "big"), payload[2], pkt[IP].len, payload[10] >> 6, payload[11])


def read_capture(path):
    """Decode one capture into transactions (request, standalone ACK, reply frames) plus relay identifiers.

    Pairing is strict: one 4-tuple; both byte streams continuous from the handshake (a gap, overlap or
    retransmission fails); the standalone ACK acknowledges exactly the request's last byte; every reply segment
    acknowledges the request; and no master payload may appear between a request and the end of its reply."""
    packets = rdpcap(str(path))
    flows, segments, ids, relay_payload, next_seq = set(), [], {"tsval_mod30": set(), "df": set()}, set(), {}
    for number, pkt in enumerate(packets, 1):
        if IP not in pkt or TCP not in pkt:
            continue
        ip, tcp = pkt[IP], pkt[TCP]
        check(DNP3_PORT in (tcp.sport, tcp.dport), f"{path} #{number}: TCP not on port {DNP3_PORT}")
        from_relay = tcp.sport == DNP3_PORT
        flows.add((ip.src, tcp.sport, ip.dst, tcp.dport) if not from_relay else (ip.dst, tcp.dport, ip.src, tcp.sport))
        payload = bytes(tcp.payload)
        if from_relay:
            for name, value in tcp.options:
                if name == "Timestamp":
                    ids["tsval_mod30"].add(value[0] % 30)
            ids["df"].add(bool(ip.flags & 2))
            if tcp.flags & 0x12 == 0x12:
                ids["synack_ip_id"] = ip.id
            elif payload and "first_data_ip_id" not in ids:
                ids["first_data_ip_id"] = ip.id
        if tcp.flags & 0x02:
            next_seq[from_relay] = tcp.seq + 1
        else:
            check(from_relay in next_seq, f"{path} #{number}: data before the handshake")
            check(tcp.seq == next_seq[from_relay],
                  f"{path} #{number}: sequence {tcp.seq} breaks stream continuity (expected {next_seq[from_relay]})")
            next_seq[from_relay] += len(payload) + (1 if tcp.flags & 0x01 else 0)
        if payload and from_relay:
            relay_payload.add(number)
        segments.append(dict(n=number, t=float(pkt.time), relay=from_relay, flags=int(tcp.flags), seq=tcp.seq,
                             ack=tcp.ack, payload=payload, tcp_len=len(payload), ip_len=ip.len,
                             key=admission_key(pkt, payload) if from_relay and len(payload) >= 12 else None))
    check(len(flows) == 1, f"{path}: expected one TCP connection, found {len(flows)}")
    relay_ip = next(pkt[IP].src for pkt in packets if TCP in pkt and pkt[TCP].sport == DNP3_PORT)
    transactions, i = [], 0
    while i < len(segments):
        s = segments[i]
        i += 1
        if s["relay"] or not s["payload"]:
            continue
        frames = link_frames(s["payload"], f"{path} #{s['n']}")
        check(len(frames) == 1, f"{path} #{s['n']}: one request frame expected")
        tp, app = frames[0][1][0], frames[0][1][1:]
        check(tp & 0xC0 == 0xC0, f"{path} #{s['n']}: request transport not FIR|FIN")
        function = app[1]
        check(function in FUNCTIONS, f"{path} #{s['n']}: unexpected function {function}")
        tx = dict(function=FUNCTIONS[function], app_ctrl=app[0], seq=app[0] & 0x0F, request_packet=s["n"],
                  request_len=frames[0][0], t_req=s["t"], request_objects=app[2:])
        end, reply, ack = s["seq"] + s["tcp_len"], [], None
        for r in segments[i:]:
            if not r["relay"]:
                if reply and reply[-1][2] & 0x80:
                    break
                check(not r["payload"], f"{path} #{r['n']}: master data before the reply to #{s['n']} completed")
                continue
            if not r["payload"]:
                if ack is None and not reply and r["flags"] & 0x10 and not r["flags"] & 0x07:
                    check(r["ack"] == end, f"{path} #{r['n']}: ACK {r['ack']} is not the end of request #{s['n']}")
                    ack = r
                continue
            check(r["ack"] == end, f"{path} #{r['n']}: reply segment does not acknowledge request #{s['n']}")
            for size, data in link_frames(r["payload"], f"{path} #{r['n']}"):
                reply.append((r, size, data[0], data[1:]))
            if reply[-1][2] & 0x80:
                break
        check(ack is not None, f"{path}: no standalone ACK before the reply to #{s['n']}")
        check(reply and reply[-1][2] & 0x80, f"{path}: incomplete reply to #{s['n']}")
        first = reply[0]
        check(first[2] & 0x40 and first[3][1] == 0x81 and first[3][0] & 0x0F == tx["seq"],
              f"{path} #{first[0]['n']}: reply does not start the response to #{s['n']}")
        check(all(not (f[2] & 0x40) for f in reply[1:]), f"{path}: second FIR inside one reply")
        packets_used = list(dict.fromkeys(f[0]["n"] for f in reply))
        fragment = b"".join(f[3] for f in reply)
        tx.update(ack_packet=ack["n"], reply_packets=packets_used, frame_lengths=[f[1] for f in reply],
                  tcp_payload=[r["tcp_len"] for r in segments if r["n"] in packets_used],
                  ip_len=[r["ip_len"] for r in segments if r["n"] in packets_used],
                  transport_seq=[f[2] & 0x3F for f in reply], reply_app_ctrl=first[3][0],
                  iin=first[3][2:4].hex(), key=first[0]["key"],
                  req_to_ack_ms=(ack["t"] - s["t"]) * 1e3, ack_to_first_ms=(first[0]["t"] - ack["t"]) * 1e3,
                  req_to_complete_ms=(reply[-1][0]["t"] - s["t"]) * 1e3)
        if tx["function"] == "READ":
            objects = read_objects(fragment, f"{path} #{first[0]['n']}")
            tx["objects"] = [f"G{g}V{v}:{a}-{b}" for g, v, _, a, b in objects]
            tx["genuine"] = {f"G{g}V{v}": sorted({k for gg, vv, _, a, b in objects if (gg, vv) == (g, v)
                                                  for k in range(a, b + 1) if k < PADDING_FROM})
                             for g, v, _, _, _ in objects}
        else:
            requested = objects_g12v1(tx["request_objects"], f"{path} #{s['n']}")
            answered = objects_g12v1(fragment[4:], f"{path} #{first[0]['n']}")
            check([k for k, _ in answered] == [k for k, _ in requested], f"{path} #{first[0]['n']}: CROB points")
            tx.update(points=[k for k, _ in answered], crob_status=[v for _, v in answered])
        del tx["request_objects"]
        transactions.append(tx)
    in_replies = {n for tx in transactions for n in tx["reply_packets"]}
    check(relay_payload == in_replies,
          f"{path}: relay payload outside any request/reply: packets {sorted(relay_payload - in_replies)}")
    ids["tsval_mod30"] = sorted(ids["tsval_mod30"])
    ids["df"] = sorted(ids["df"])
    return relay_ip, len(packets), transactions, ids


def slot_table(source):
    """Full x_Egress matched_slots const entries: key tuple -> decision slot."""
    rows = re.findall(r"^\s*\(([^)]*)\): matched_slot\(4w(\d+)\);", source.read_text(), re.M)
    check(rows, "no matched_slots entries in the source")
    table = {}
    for key, slot in rows:
        fields = [f.strip() for f in key.split(",")]
        check(len(fields) == 10 and all(re.fullmatch(r"\d+w(0x[0-9a-f]+|\d+)", f) for f in fields),
              f"matched_slots row is not ten exact values: {key}")
        table[tuple(int(f.split("w", 1)[1], 0) for f in fields)] = int(slot)
    return table


def readback(path):
    text = path.read_text()
    check("{" in text, f"{path}: no JSON object")
    return [cell[0] for cell in json.loads(text[text.index("{"):])["slots"]]


def resources(compile_dir):
    out = {}
    for pipe in ("p0", "p1"):
        summary = (compile_dir / pipe / "table_summary.log").read_text()
        stages = {d: re.findall(rf"Number of stages for {d} table allocation: (\d+)", summary) for d in ("ingress", "egress")}
        check(all(stages.values()), f"{pipe}: no stage counts")
        lines = (compile_dir / pipe / "mau.resources.log").read_text().splitlines()
        at = next(i for i, line in enumerate(lines) if line.strip().startswith("|   Average"))
        average = lines[at]
        header = next(lines[i] for i in range(at, -1, -1) if lines[i].startswith("| Stage Number"))
        cols = [c.strip() for c in header.strip("|").split("|")]
        vals = [c.strip() for c in average.strip("|").split("|")]
        pct = {name: float(vals[cols.index(name)].rstrip("%")) for name in ("SRAM", "Map RAM", "TCAM")}
        out[pipe] = {"ingress_stages": int(stages["ingress"][-1]), "egress_stages": int(stages["egress"][-1]),
                     "mean_per_stage_pct": pct}
    return out


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def shown(path):
    """Repository-relative path when possible, so outputs carry no home directory."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


KEY_FIELDS = ("ip_src", "tcp_option_word", "link_start", "link_ctrl", "link_dst", "link_src", "link_len", "ip_len",
              "transport_fir_fin", "app_ctrl")
REWRITTEN = (6, 7, 8)  # link_len, ip_len and (SPLIT clears FIN) transport bits differ after the rewrite


def equivalence_draws(margin=0.10, alpha=0.05, power=0.80, p=0.5):
    """Draws per relay for two one-sided tests to show |p1 - p2| < margin when the true rates are equal."""
    z = statistics.NormalDist().inv_cdf
    return math.ceil((z(1 - alpha) + z(1 - (1 - power) / 2)) ** 2 * 2 * p * (1 - p) / margin ** 2)


def audit(evidence, source):
    slots, arms, native = slot_table(source), {}, {}
    inputs = {"source": sha256(source)}
    for arm in ARMS:
        for relay in RELAYS:
            pcap = evidence / "hardware" / arm / relay / "evidence/integrity.pcap"
            relay_ip, records, txs, ids = read_capture(pcap)
            inputs[str(pcap.relative_to(evidence))] = sha256(pcap)
            reads = [t for t in txs if t["function"] == "READ"]
            check(reads, f"{pcap}: no READ transactions")
            if arm == "native":
                layouts = {(tuple(t["frame_lengths"]), tuple(t["objects"])) for t in reads}
                check(len(layouts) == 1 and len(reads[0]["frame_lengths"]) == 1,
                      f"{pcap}: native READ replies are not one constant single-frame layout")
                lengths = {t["key"][6:9] for t in reads}
                check(len(lengths) == 1, f"{pcap}: native link/IP lengths or transport bits vary")
                native[relay] = dict(frames=reads[0]["frame_lengths"], genuine=reads[0]["genuine"],
                                     lengths=lengths.pop())
                for t in reads:
                    t["matches_admission_row"] = t["key"] in slots
                    check(any(k[:9] == t["key"][:9] for k in slots),
                          f"{pcap} #{t['request_packet']}: no admission row for this relay's native layout")
            else:
                path = evidence / "management" / relay / "decision_readback.json"
                cache = readback(path)
                inputs[str(path.relative_to(evidence))] = sha256(path)
                for t in reads:
                    where = f"{pcap} #{t['request_packet']}"
                    key = tuple(native[relay]["lengths"][i - 6] if i in REWRITTEN else v for i, v in enumerate(t["key"]))
                    slot = slots.get(key)
                    check(slot is not None, f"{where}: reply key {key} matches no matched_slots row")
                    t["slot"], t["decision"] = slot, cache[slot]
                    check(t["decision"] in (2, 3), f"{where}: ASIC decision {t['decision']} was never drawn")
                    # bit 0 of the saved decision selects SPLIT: exactly two link frames; ADD: exactly one
                    check(len(t["frame_lengths"]) == (2 if t["decision"] & 1 else 1),
                          f"{where}: ASIC decision {t['decision']} vs frames {t['frame_lengths']}")
                    check(t["frame_lengths"] != native[relay]["frames"], f"{where}: reply was not rewritten")
                    check(t["genuine"] == native[relay]["genuine"],
                          f"{where}: genuine point indices differ from the native reply")
                    padding = [o for o in t["objects"] if int(o.split(":")[1].split("-")[0]) >= PADDING_FROM]
                    check(padding, f"{where}: no padding objects")
            by_function = {}
            for name in FUNCTIONS.values():
                rows = [t for t in txs if t["function"] == name]
                if rows:
                    by_function[name] = {k: stats([t[k] for t in rows])
                                         for k in ("req_to_ack_ms", "ack_to_first_ms", "req_to_complete_ms")}
            starts = [t["t_req"] for t in reads]
            for t in txs:
                del t["t_req"]
                t["key"] = dict(zip(KEY_FIELDS, t["key"])) if t["key"] else None
                for key in ("req_to_ack_ms", "ack_to_first_ms", "req_to_complete_ms"):
                    t[key] = round(t[key], 3)
            arms.setdefault(arm, {})[relay] = {
                "pcap": str(pcap.relative_to(evidence)), "records": records, "relay_ip": relay_ip,
                "read_seqs": [t["seq"] for t in reads],
                "read_request_spacing_ms": stats([(b - a) * 1e3 for a, b in zip(starts, starts[1:])]),
                "read_patterns": dict(Counter("+".join(map(str, t["frame_lengths"])) for t in reads)),
                "read_object_layouts": dict(Counter(" ".join(t["objects"]) for t in reads)),
                "genuine_point_ranges": {g: f"{v[0]}-{v[-1]}" for g, v in reads[0]["genuine"].items()},
                "timing_ms": by_function, "identifiers": ids, "transactions": txs}
    compile_dir = evidence / "build/compile"
    for log in sorted(compile_dir.glob("p*/*.log")):
        inputs[str(log.relative_to(evidence))] = sha256(log)
    # Chance that two independent fair five-draw samples give equal ADD counts: sum_k C(5,k)^2 / 2^10.
    chance_equal = sum(math.comb(5, k) ** 2 for k in range(6)) / 2 ** 10
    return {"source": shown(source), "input_sha256": inputs,
            "admission_rows": [dict(zip(KEY_FIELDS, k), slot=s) for k, s in sorted(slots.items())],
            "resources": resources(compile_dir),
            "chance_equal_add_counts_5_vs_5_at_p_half": round(chance_equal, 3),
            "chance_same_order_5_draws_at_p_half": round(0.5 ** 5, 5),
            "draws_per_relay_to_show_add_rates_within_0_10": dict(
                draws=equivalence_draws(), test="two one-sided tests", alpha=0.05, power=0.8, true_rate=0.5),
            "arms": arms}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--evidence", type=Path, default=EVIDENCE)
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        result = audit(args.evidence.resolve(), args.source.resolve())
    except (AuditError, OSError, ValueError, KeyError, IndexError) as error:
        print(f"AUDIT FAILED: {error}", file=sys.stderr)
        return 1
    text = json.dumps(result, indent=1) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
