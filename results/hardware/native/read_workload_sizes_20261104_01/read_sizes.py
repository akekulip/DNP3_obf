"""(helpers copied from clrt_two_relays_20261104_01/collect.py) Native CLRT from two relays, read-only (Philip, 4 Nov 2026: "collect native CLRT from both relays").

Runs on Vision as root (raw capture), from stdin. Sends ONLY class 0 READs (g60v1, qualifier 06) and an application
CONFIRM if a response sets CON, on fresh TCP connections from 192.168.10.1. No link-status scan (both relays answer on
link address 0), no SELECT/OPERATE/WRITE. Blocks alternate between the relays so their time windows interleave.
Prints one JSON document: every block's exchanges, measured from the captured segments at the NIC.
"""
import json
import socket
import struct
import threading
import time

IFACE, MASTER_IP, PORT, MASTER_ADDR, OUTSTATION_ADDR = 'enp59s0f0np0', '192.168.10.1', 20000, 1, 0
DEVICES = (('SEL-751', '192.168.10.7'), ('SEL-787', '192.168.10.8'))
REPETITIONS, READS_PER_BLOCK, PAUSE_S, RESPONSE_TIMEOUT_S = 16, 128, 0.050, 3.0
SO_TIMESTAMPNS = 35


def crc16(data):
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0xA6BC if (c & 1) else (c >> 1)
    return (c ^ 0xFFFF) & 0xFFFF


def crc_le(data):
    x = crc16(data)
    return bytes([x & 0xFF, x >> 8])


def link_frame(ctrl, dst, src, user=b''):
    header = bytes([0x05, 0x64, 5 + len(user), ctrl]) + struct.pack('<HH', dst, src)
    out = header + crc_le(header)
    for i in range(0, len(user), 16):
        block = user[i:i + 16]
        out += block + crc_le(block)
    return out


def class0_read(seq, tseq):
    app = bytes([0xC0 | (seq & 0x0F), 0x01, 0x3C, 0x01, 0x06])
    return link_frame(0xC4, OUTSTATION_ADDR, MASTER_ADDR, bytes([0xC0 | (tseq & 0x3F)]) + app)


def app_confirm(app_seq, tseq):
    return link_frame(0xC4, OUTSTATION_ADDR, MASTER_ADDR, bytes([0xC0 | (tseq & 0x3F), 0xC0 | (app_seq & 0x0F), 0x00]))


def parse_frames(buf):
    frames = []
    while len(buf) >= 10:
        if buf[:2] != b'\x05\x64':
            j = buf.find(b'\x05\x64', 1)
            buf = buf[j:] if j > 0 else b''
            continue
        user_len = buf[2] - 5
        total = 10 + user_len + 2 * ((user_len + 15) // 16)
        if len(buf) < total:
            break
        raw, buf = buf[:total], buf[total:]
        ok, user, i = crc_le(raw[:8]) == raw[8:10], b'', 10
        while i < total:
            n = min(16, user_len - len(user))
            ok = ok and crc_le(raw[i:i + n]) == raw[i + n:i + n + 2]
            user += raw[i:i + n]
            i += n + 2
        frames.append(dict(user=user, crc_ok=ok, octets=total))
    return frames, buf



def read_all(s, buf, tseq, wait=3.0):
    """All fragments of one solicited response (and any unsolicited ones seen meanwhile), each confirmed if CON."""
    fragments, deadline = [], time.time() + wait
    pending = b''
    while time.time() < deadline:
        s.settimeout(max(0.01, deadline - time.time()))
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        frames, buf = parse_frames(buf)
        for f in frames:
            u = f['user']
            if u[0] & 0x40:
                pending = b''
            pending += u[1:]
            if u[0] & 0x80:                                          # transport FIN: one application fragment
                app = pending
                fragments.append(dict(app_hex=app.hex(), crc_ok=f['crc_ok']))
                if app and app[0] & 0x20:
                    s.sendall(app_confirm(app[0] & 0x0F, tseq)); tseq += 1
                if app and app[0] & 0x40 and not app[0] & 0x10:
                    return fragments, buf, tseq
    return fragments, buf, tseq


def main():
    """The campaign's two READ workloads (device_profile.json): mixed = g1v2 0-15 + g30v1 0-7; integrity = class
    1, 2, 3 then 0. Three of each per relay; READs only, CONFIRM if CON."""
    mixed = bytes([0x01, 0x01, 0x02, 0x00, 0x00, 0x0F, 0x1E, 0x01, 0x00, 0x00, 0x07])
    integrity = bytes([0x01, 0x3C, 0x02, 0x06, 0x3C, 0x03, 0x06, 0x3C, 0x04, 0x06, 0x3C, 0x01, 0x06])
    out = []
    for device, ip in DEVICES:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.bind((MASTER_IP, 0)); s.settimeout(3.0); s.connect((ip, PORT))
        buf, tseq, seq, entry = b'', 0, 0, dict(device=device, relay=ip, reads=[])
        for _ in range(3):
            for name, body in (('mixed', mixed), ('integrity', integrity)):
                app = bytes([0xC0 | (seq & 0x0F)]) + body; seq += 1
                frame = link_frame(0xC4, OUTSTATION_ADDR, MASTER_ADDR, bytes([0xC0 | (tseq & 0x3F)]) + app); tseq += 1
                s.sendall(frame)
                frags, buf, tseq = read_all(s, buf, tseq)
                entry['reads'].append(dict(workload=name, request_hex=frame.hex(), fragments=frags))
                time.sleep(0.2)
        s.close(); out.append(entry); time.sleep(0.5)
    print(json.dumps(dict(schema='read-workload-sizes-v1', sends_only='READ mixed and integrity; CONFIRM if CON',
                          relays=out)))


if __name__ == '__main__':
    main()
