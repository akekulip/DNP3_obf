"""Read-only DNP3 first contact with the SEL-787 (Philip approved 2026-11-04). Runs on Vision as root (raw capture).

Sends only: TCP connect, Request Link Status (FC 9), class 0 READ (g60v1, qualifier 06), application CONFIRM for
any response fragment with CON set, then a graceful close. No SELECT/OPERATE/WRITE/restart, ever.
Prints one JSON report on stdout.
"""
import json
import socket
import struct
import sys
import threading
import time

IFACE, MASTER_IP, RELAY_IP, PORT = 'enp59s0f0np0', '192.168.10.1', '192.168.10.8', 20000
MASTER_ADDR = 1
CANDIDATES = [0, 1, 10, 2, 3, 4, 5, 8, 787, 100, 1000]
READS = 5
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


def request_link_status(dst):
    return link_frame(0xC9, dst, MASTER_ADDR)                    # DIR=1 PRM=1 FC=9


def class0_read(dst, seq):
    app = bytes([0xC0 | (seq & 0x0F), 0x01, 0x3C, 0x01, 0x06])  # FIR FIN seq, READ, g60v1 all objects
    return link_frame(0xC4, dst, MASTER_ADDR, bytes([0xC0 | (seq & 0x3F)]) + app)


def app_confirm(dst, app_seq, tseq):
    app = bytes([0xC0 | (app_seq & 0x0F), 0x00])                 # FIR FIN, CONFIRM
    return link_frame(0xC4, dst, MASTER_ADDR, bytes([0xC0 | (tseq & 0x3F)]) + app)


def parse_frames(buf):
    """Complete link frames from buf -> ([dict], rest). CRCs checked."""
    frames = []
    while len(buf) >= 10:
        if buf[:2] != b'\x05\x64':
            j = buf.find(b'\x05\x64', 1)
            buf = buf[j:] if j > 0 else b''
            continue
        length = buf[2]
        user_len = length - 5
        total = 10 + user_len + 2 * ((user_len + 15) // 16)
        if len(buf) < total:
            break
        raw, buf = buf[:total], buf[total:]
        ok = crc_le(raw[:8]) == raw[8:10]
        user, i = b'', 10
        while i < total:
            n = min(16, user_len - len(user))
            block = raw[i:i + n]
            ok = ok and crc_le(block) == raw[i + n:i + n + 2]
            user += block
            i += n + 2
        frames.append(dict(ctrl=raw[3], dst=struct.unpack('<H', raw[4:6])[0], src=struct.unpack('<H', raw[6:8])[0],
                           user=user, crc_ok=ok, octets=total))
    return frames, buf


class Capture(threading.Thread):
    """Every IPv4/TCP segment between MASTER_IP and RELAY_IP:PORT on IFACE, with kernel receive timestamps."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))   # ETH_P_ALL: both directions
        self.sock.bind((IFACE, 0))
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.sock.settimeout(0.2)
        self.segments, self.stop = [], False

    def run(self):
        m, r = socket.inet_aton(MASTER_IP), socket.inet_aton(RELAY_IP)
        while not self.stop:
            try:
                data, anc, _flags, addr = self.sock.recvmsg(4096, 64)
            except socket.timeout:
                continue
            ts = None
            for level, kind, value in anc:
                if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                    sec, nsec = struct.unpack('qq', value[:16])
                    ts = sec * 1_000_000_000 + nsec
            if len(data) < 34 or data[12:14] != b'\x08\x00':
                continue
            ip = data[14:]
            if len(ip) < 20 or ip[9] != 6:
                continue
            ihl = (ip[0] & 0x0F) * 4
            src, dst = ip[12:16], ip[16:20]
            if {src, dst} != {m, r}:
                continue
            tcp = ip[ihl:]
            sport, dport, seq, ack = struct.unpack('!HHII', tcp[:12])
            if PORT not in (sport, dport):
                continue
            doff = (tcp[12] >> 4) * 4
            total = struct.unpack('!H', ip[2:4])[0]
            payload = ip[ihl + doff:total]
            self.segments.append(dict(t_ns=ts, dir='to_relay' if src == m else 'from_relay', seq=seq, ack=ack,
                                      flags=tcp[13], len=len(payload), payload_hex=payload.hex(),
                                      outgoing=addr[2] == socket.PACKET_OUTGOING))


def main():
    report = dict(target='%s:%d' % (RELAY_IP, PORT), source=MASTER_IP, master_link_address=MASTER_ADDR,
                  sends_only='TCP connect; FC9 request link status; class0 READ g60v1 q06; app CONFIRM if CON; close')
    cap = Capture()
    cap.start()
    time.sleep(0.3)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.bind((MASTER_IP, 0))
    s.settimeout(3.0)
    try:
        s.connect((RELAY_IP, PORT))
        report['tcp_connect'] = 'accepted'
        report['master_port'] = s.getsockname()[1]
    except (socket.timeout, OSError) as error:
        report['tcp_connect'] = 'failed: %s' % error
        cap.stop = True
        cap.join()
        report['segments'] = cap.segments
        print(json.dumps(report))
        return
    buf = b''

    def receive(wait):
        nonlocal buf
        end, frames, closed = time.time() + wait, [], False
        while time.time() < end:
            s.settimeout(max(0.01, end - time.time()))
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                closed = True
                break
            buf += chunk
            got, buf = parse_frames(buf)
            frames += got
            if got and wait_done(frames):
                break
        return frames, closed

    state = dict(done=lambda frames: False)

    def wait_done(frames):
        return state['done'](frames)

    # 0. does the relay close a session from this source on its own (allowlist)?
    state['done'] = lambda frames: False
    early, closed = receive(0.5)
    report['unprompted_frames'] = [dict(ctrl=f['ctrl'], src=f['src'], dst=f['dst'], user_hex=f['user'].hex())
                                   for f in early]
    if closed:
        report['closed_by_relay_before_any_request'] = True
    # 1. link address: Request Link Status
    found, scan = None, []
    if not closed:
        for dst in CANDIDATES:
            s.sendall(request_link_status(dst))
            state['done'] = lambda frames: any(f['ctrl'] & 0x0F == 0x0B for f in frames)
            frames, closed = receive(0.7)
            status = [f for f in frames if f['ctrl'] & 0x0F == 0x0B and not f['ctrl'] & 0x40]
            scan.append(dict(dst=dst, answered=bool(status),
                             frames=[dict(ctrl=f['ctrl'], src=f['src'], dst=f['dst'], crc_ok=f['crc_ok']) for f in frames]))
            if status:
                found = status[0]['src']
                break
            if closed:
                break
    report['link_status_scan'] = scan
    report['outstation_link_address'] = found
    report['closed_by_relay'] = closed
    # 2. class 0 READs
    reads = []
    if found is not None and not closed:
        tseq = 1
        for k in range(READS):
            time.sleep(1.0)
            t_send = time.time_ns()
            s.sendall(class0_read(found, k))
            tseq += 1
            fragments, frames_all = [], []
            for _fragment in range(4):                                   # one response may span several fragments
                state['done'] = lambda frames: any(f['user'] and f['user'][0] & 0x80 for f in frames)   # transport FIN
                frames, closed = receive(3.0)
                frames_all += frames
                app = b''.join(f['user'][1:] for f in frames if f['user'])
                if len(app) < 4:
                    break
                frag = dict(app_control='0x%02x' % app[0], function=app[1], iin='%02x %02x' % (app[2], app[3]),
                            fir=bool(app[0] & 0x80), fin=bool(app[0] & 0x40), con=bool(app[0] & 0x20),
                            uns=bool(app[0] & 0x10), app_seq=app[0] & 0x0F, app_octets=len(app),
                            head_hex=app[:12].hex())
                if app[0] & 0x20:
                    s.sendall(app_confirm(found, app[0] & 0x0F, tseq))   # read-only acknowledgement
                    tseq += 1
                    frag['confirmed'] = True
                fragments.append(frag)
                if (app[0] & 0x40 and not app[0] & 0x10) or closed:      # final fragment of the solicited response
                    break
            entry = dict(seq=k, t_send_ns=t_send, frames=len(frames_all),
                         response_octets=sum(f['octets'] for f in frames_all),
                         crc_ok=all(f['crc_ok'] for f in frames_all), link_src=sorted({f['src'] for f in frames_all}),
                         fragments=fragments)
            reads.append(entry)
            if closed:
                break
    report['reads'] = reads
    # 3. graceful close
    try:
        s.shutdown(socket.SHUT_WR)
        s.settimeout(2.0)
        while s.recv(4096):
            pass
    except OSError:
        pass
    s.close()
    time.sleep(0.3)
    cap.stop = True
    cap.join()
    report['segments'] = cap.segments
    report['ack_separation'] = ack_separation(cap.segments)
    print(json.dumps(report))


def ack_separation(segments):
    """For each master segment carrying a DNP3 READ (link ctrl C4, app function 01): the relay's first segment that
    acknowledges it. A zero-length first ACK followed later by data is a SEPARATE ACK (CLRT = data - ack); data on that
    first acknowledging segment is a PIGGYBACKED ACK."""
    out = []
    to_relay = [x for x in segments if x['dir'] == 'to_relay' and x['len'] >= 16]
    for req in to_relay:
        raw = bytes.fromhex(req['payload_hex'])
        if raw[:2] != b'\x05\x64' or raw[3] != 0xC4 or raw[12] != 0x01:
            continue
        end = (req['seq'] + req['len']) & 0xFFFFFFFF
        after = [x for x in segments if x['dir'] == 'from_relay' and x['t_ns'] >= req['t_ns']]
        first = next((x for x in after if ((x['ack'] - end) & 0xFFFFFFFF) < 1 << 31), None)
        data = next((x for x in after if x['len']), None)
        if first is None:
            out.append(dict(request_t_ns=req['t_ns'], kind='no acknowledgement captured'))
            continue
        kind = 'piggybacked' if first['len'] else ('separate' if data and data['t_ns'] > first['t_ns'] else 'ack only')
        out.append(dict(kind=kind, ack_ms=(first['t_ns'] - req['t_ns']) / 1e6,
                        response_ms=(data['t_ns'] - req['t_ns']) / 1e6 if data else None,
                        clrt_ms=(data['t_ns'] - first['t_ns']) / 1e6 if data and kind == 'separate' else None))
    return out


if __name__ == '__main__':
    main()
