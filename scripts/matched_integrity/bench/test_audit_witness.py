"""Offline fixtures for the paired capture audit. All packets generated here are synthetic."""
from decimal import Decimal

import pytest
from scapy.all import Ether, IP, Raw, TCP, wrpcap

import audit_witness as witness
from audit_pcaps import AuditError, crc_dnp

PORT = 60662
CROB = bytes.fromhex("0c011702010101c80000000000000000030101c80000000000000000")


def frame(app, transport, relay=True):
    user = bytes((transport,)) + app
    fields = bytes.fromhex("4401000000" if relay else "c400000100")
    header = b"\x05\x64" + bytes((5 + len(user),)) + fields
    chunks = [user[i:i + 16] for i in range(0, len(user), 16)]
    return header + crc_dnp(header) + b"".join(chunk + crc_dnp(chunk) for chunk in chunks)


def obj(group, var, qualifier, first, last, ordinal, relay, mutate=False):
    index_size = qualifier + 1
    out = bytes((group, var, qualifier)) + first.to_bytes(index_size, "little") + last.to_bytes(index_size, "little")
    for i in range(first, last + 1):
        if i >= 1024 or (relay == "sel751" and group == 30 and i >= 21):
            val = b"\x00\x00" if group == 30 else b"\x01"
        elif group == 30:
            val = (100 * ordinal + i + 1).to_bytes(2, "little")
            if mutate and i == 7:
                val = b"\xde\xad"
        else:
            val = bytes((0x81 if (ordinal + i) % 2 else 0x01,))
        out += val
    return out


def read_reply(ordinal, action, relay, mutate=False):
    app = bytes((0xC0 | (ordinal & 15), 0x81, 0x80, 0))
    if action == "NATIVE":
        layout = [(1, 2, 0, 0, 15), (10, 2, 0, 0, 31), (30, 4, 0, 0, 20 if relay == "sel751" else 22)]
    else:
        layout = [(1, 2, 0, 0, 15), (10, 2, 0, 0, 31), (30, 4, 0, 0, 21 if action == "SPLIT" else 22),
                  (1, 2, 1, 1024, 1024), (10, 2, 1, 1024, 1024)]
        if action == "ADD":
            layout.append((30, 4, 1, 1024, 1024))
    app += b"".join(obj(*row, ordinal, relay, mutate=mutate) for row in layout)
    seq = (ordinal + 54) & 63
    if action == "SPLIT":
        return frame(app, 0x40 | seq) + frame(obj(30, 4, 0, 22, 22, ordinal, relay), 0x80 | ((seq + 1) & 63))
    return frame(app, 0xC0 | seq)


def make_pair(tmp_path, relay, mode, *, missing_ack=False, changed=False, crc_damage=False, add_only=False):
    master, mirrored = [], []
    master_ip, relay_ip = witness.MASTER_IP, witness.RELAY_IPS[relay]
    client, public, private = 1000, 9100, 9100

    def packet(target, timestamp, flags, seq, ack, reverse, payload=b""):
        src, dst = (relay_ip, master_ip) if reverse else (master_ip, relay_ip)
        sport, dport = (20000, PORT) if reverse else (PORT, 20000)
        pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
        if payload:
            pkt /= Raw(payload)
        pkt.time = Decimal(timestamp)
        target.append(pkt)

    # Capture includes an unrelated TCP flow.
    unrelated = Ether() / IP(src="10.1.0.1", dst="10.1.0.2") / TCP(sport=42000, dport=20000, flags="S")
    unrelated.time = Decimal("0.9")
    master.append(unrelated)
    mirrored.append(unrelated.copy())

    packet(master, "1.0", "S", client, 0, False)
    client += 1
    for target in (master, mirrored):
        packet(target, "1.01", "SA", public, client, True)
    public, private = public + 1, private + 1
    packet(master, "1.02", "A", client, public, False)

    for ordinal in range(30):
        count, function = divmod(ordinal, 3)
        control = 0xC0 | (ordinal & 15)
        request = frame(bytes((control, (1, 3, 4)[function])) + (CROB if function else witness.READ_OBJECTS),
                        control, relay=False)
        timestamp = Decimal(2 + ordinal)
        packet(master, timestamp, "PA", client, public, False, request)
        client += len(request)
        if not (missing_ack and ordinal == 0):
            packet(master, timestamp + Decimal("0.003"), "A", public, client, True)
        packet(mirrored, timestamp + Decimal("0.001"), "A", private, client, True)

        if function:
            response = native = frame(bytes((control, 0x81, 0x80, 0)) + CROB, control)
        else:
            action = "NATIVE" if mode == "off" else ("ADD" if add_only or count % 2 == 0 else "SPLIT")
            native = read_reply(ordinal, "NATIVE", relay)
            response = read_reply(ordinal, action, relay, mutate=changed and ordinal == 0)
            if crc_damage and ordinal == 0:
                response = response[:-3] + bytes((response[-3] ^ 1,)) + response[-2:]
        packet(mirrored, timestamp + Decimal("0.002"), "PA", private, client, True, native)
        private += len(native)
        # Deliberately split inside an FT3 header and reassemble by TCP, not a DNP3 boundary.
        for j, part in enumerate((response[:6], response[6:]) if ordinal == 3 else (response,)):
            packet(master, timestamp + Decimal("0.008") + Decimal("0.001") * j, "PA", public, client, True, part)
            public += len(part)
    packet(master, "33.01", "FA", client, public, False)
    client += 1
    packet(master, "33.02", "FA", public, client, True)
    packet(mirrored, "33.02", "FA", private, client, True)
    packet(master, "33.03", "A", client, public + 1, False)
    paths = [tmp_path / f"fixture-{relay}-{mode}-{side}.pcap" for side in ("master", "witness")]
    for path, packets in zip(paths, (master, mirrored)):
        wrpcap(str(path), packets)
    return paths


@pytest.mark.parametrize("relay", ["sel751", "sel787"])
@pytest.mark.parametrize("mode", ["off", "both"])
def test_session_across_sequence_wrap(tmp_path, relay, mode):
    paths = make_pair(tmp_path, relay, mode)
    audit = witness.audit(*paths, relay, mode, master_port=PORT)
    assert audit["application_sequence_wraps"] == 1
    rows = audit["transactions"]
    assert len(rows) == 30
    assert rows[16]["app_control"] == 0xC0
    assert rows[3]["ack_to_first_ms"] == 5
    assert len(rows[3]["reply_packets"]) == 2
    assert rows[3]["req_to_complete_ms"] == 9
    assert rows[5]["points"] == [1, 3]
    assert rows[5]["status"] == [0, 0]
    if mode == "both":
        assert audit["action_counts"] == {"ADD": 5, "SPLIT": 5}
        assert rows[0]["application_bytes"] == 138
        assert rows[3]["application_fragment_bytes"] == [127, 7]
        assert rows[3]["link_bytes"] == [154, 20]
        assert [p["index"] for p in rows[3]["added_points"] if p["group"] == 30] == (
            [21, 22] if relay == "sel751" else [])
    else:
        assert audit["action_counts"] == {"NATIVE": 10}
        assert rows[0]["added_points"] == []


@pytest.mark.parametrize(("option", "message"), [
    ("changed", "genuine point missing or raw value changed"),
    ("crc_damage", "block CRC"),
    ("missing_ack", "expected one standalone ACK"),
])
def test_bad_evidence_fails_closed(tmp_path, option, message):
    paths = make_pair(tmp_path, "sel787", "both", **{option: True})
    with pytest.raises(AuditError, match=message):
        witness.audit(*paths, "sel787", "both")


def test_missing_action_is_coverage_gap(tmp_path):
    first = witness.audit(*make_pair(tmp_path, "sel751", "both"), "sel751", "both")
    second = witness.audit(*make_pair(tmp_path, "sel787", "both", add_only=True), "sel787", "both")
    compared = witness.compare(first, second)
    assert not compared["full_action_coverage"]
    assert compared["jointly_observed_actions"] == ["ADD"]
    assert compared["missing_actions"] == {"sel751": [], "sel787": ["SPLIT"]}
    second = witness.audit(*make_pair(tmp_path, "sel787", "both"), "sel787", "both")
    assert witness.compare(first, second)["full_action_coverage"]

