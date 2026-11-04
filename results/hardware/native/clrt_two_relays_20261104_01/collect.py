"""Native CLRT from two relays, read-only (Philip, 4 Nov 2026: "collect native CLRT from both relays").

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


class Capture(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        self.sock.bind((IFACE, 0))
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.sock.settimeout(0.2)
        self.segments, self.stop = [], False
        self.relays = {socket.inet_aton(ip) for _, ip in DEVICES}

    def run(self):
        m = socket.inet_aton(MASTER_IP)
        while not self.stop:
            try:
                data, anc, _flags, _addr = self.sock.recvmsg(4096, 64)
            except socket.timeout:
                continue
            if len(data) < 34 or data[12:14] != b'\x08\x00':
                continue
            ts = None
            for level, kind, value in anc:
                if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                    sec, nsec = struct.unpack('qq', value[:16])
                    ts = sec * 1_000_000_000 + nsec
            ip = data[14:]
            if ip[9] != 6:
                continue
            ihl = (ip[0] & 0x0F) * 4
            src, dst = ip[12:16], ip[16:20]
            if not ((src == m and dst in self.relays) or (dst == m and src in self.relays)):
                continue
            tcp = ip[ihl:]
            sport, dport, seq, ack = struct.unpack('!HHII', tcp[:12])
            if PORT not in (sport, dport):
                continue
            doff = (tcp[12] >> 4) * 4
            total = struct.unpack('!H', ip[2:4])[0]
            payload = ip[ihl + doff:total]
            self.segments.append(dict(t_ns=ts, dir='to_relay' if src == m else 'from_relay',
                                      relay=socket.inet_ntoa(dst if src == m else src),
                                      master_port=sport if src == m else dport, seq=seq, ack=ack, flags=tcp[13],
                                      len=len(payload), head=payload[:16].hex()))


def run_block(device, ip, rep):
    """One connection, READS_PER_BLOCK class 0 READs; returns the master-side record (timing comes from capture)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.bind((MASTER_IP, 0))
    s.settimeout(3.0)
    block = dict(device=device, relay=ip, repetition=rep, reads=[], started_ns=time.time_ns())
    try:
        s.connect((ip, PORT))
    except OSError as error:
        block['error'] = 'connect: %s' % error
        return block
    block['master_port'] = s.getsockname()[1]
    buf, tseq = b'', 0
    for k in range(READS_PER_BLOCK):
        s.sendall(class0_read(k, tseq))
        tseq += 1
        entry, deadline = dict(seq=k), time.time() + RESPONSE_TIMEOUT_S
        done = False
        while not done and time.time() < deadline:
            s.settimeout(max(0.01, deadline - time.time()))
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                entry['closed'] = True
                break
            buf += chunk
            frames, buf = parse_frames(buf)
            for f in frames:
                u = f['user']
                if len(u) >= 5 and u[0] & 0x40:                     # first transport segment of a fragment
                    entry.update(function=u[2], iin='%02x %02x' % (u[3], u[4]), crc_ok=f['crc_ok'],
                                 app_seq=u[1] & 0x0F, octets=f['octets'])
                    if u[1] & 0x20:                                  # CON: read-only acknowledgement
                        s.sendall(app_confirm(u[1] & 0x0F, tseq))
                        tseq += 1
                        entry['confirmed'] = True
                    if u[1] & 0x40 and not u[1] & 0x10:              # final fragment of the solicited response
                        done = True
        entry['complete'] = done
        block['reads'].append(entry)
        if entry.get('closed'):
            break
        time.sleep(PAUSE_S)
    try:
        s.shutdown(socket.SHUT_WR)
        s.settimeout(2.0)
        while s.recv(4096):
            pass
    except OSError:
        pass
    s.close()
    block['ended_ns'] = time.time_ns()
    return block


def exchanges(block, segments):
    """Per READ: request -> first relay segment acknowledging it; bare ACK then data = separate (CLRT = data - ack)."""
    mine = [x for x in segments if x['relay'] == block['relay'] and x['master_port'] == block.get('master_port')]
    reqs = [x for x in mine if x['dir'] == 'to_relay' and x['len'] >= 18 and x['head'][:4] == '0564'
            and x['head'][6:8] == 'c4' and x['head'][24:26] == '01']
    copies = {}
    for x in reqs:
        copies.setdefault((x['seq'], x['len']), []).append(x)
    unique = [c[0] for c in copies.values()]                          # a kernel retransmission is one exchange
    seen_resp, out = set(), []
    for k, req in enumerate(unique):
        retx = len(copies[(req['seq'], req['len'])]) > 1
        end = (req['seq'] + req['len']) & 0xFFFFFFFF
        nxt = unique[k + 1]['t_ns'] if k + 1 < len(unique) else float('inf')
        window = [x for x in mine if x['dir'] == 'from_relay' and req['t_ns'] < x['t_ns'] < nxt]
        first = next((x for x in window if ((x['ack'] - end) & 0xFFFFFFFF) < 1 << 31), None)
        data = [x for x in window if x['len']]
        resp_retx = any((x['seq'], x['len']) in seen_resp for x in data)
        seen_resp.update((x['seq'], x['len']) for x in data)
        row = dict(t_req_ns=req['t_ns'], req_len=req['len'], request_retransmitted=retx,
                   response_retransmitted=resp_retx, resp_len=sum(x['len'] for x in data))
        if first is None or not data:
            row['kind'] = 'incomplete'
        elif first['len']:
            row.update(kind='piggybacked', ack_ms=(first['t_ns'] - req['t_ns']) / 1e6,
                       rt_ms=(data[0]['t_ns'] - req['t_ns']) / 1e6)
        else:
            row.update(kind='separate', ack_ms=(first['t_ns'] - req['t_ns']) / 1e6,
                       rt_ms=(data[0]['t_ns'] - req['t_ns']) / 1e6, clrt_ms=(data[0]['t_ns'] - first['t_ns']) / 1e6)
        out.append(row)
    return out


def main():
    cap = Capture()
    cap.start()
    time.sleep(0.3)
    started = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    blocks = []
    for rep in range(1, REPETITIONS + 1):
        order = DEVICES if rep % 2 else DEVICES[::-1]                 # alternate which relay goes first
        for device, ip in order:
            blocks.append(run_block(device, ip, rep))
            time.sleep(0.5)
    time.sleep(0.5)
    cap.stop = True
    cap.join()
    for block in blocks:
        block['exchanges'] = exchanges(block, cap.segments)
    print(json.dumps(dict(schema='native-clrt-two-relays-v1', started=started, interface=IFACE, source=MASTER_IP,
                          request='class 0 READ g60v1 q06, link dst %d src %d' % (OUTSTATION_ADDR, MASTER_ADDR),
                          repetitions=REPETITIONS, reads_per_block=READS_PER_BLOCK, pause_ms=PAUSE_S * 1000,
                          path='Vision NIC -> Tofino production program -> dp64 -> relay-leg switch -> relay',
                          blocks=blocks, segments_captured=len(cap.segments))))


if __name__ == '__main__':
    main()
