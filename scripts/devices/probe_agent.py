"""Read-only DNP3 device discovery and first contact, run on Vision as root (raw sockets); standard library only.

scripts/devices/profile_devices.py sends this file over ssh to `sudo -n /usr/bin/python3 -`, with one line
`CONFIG_JSON = '...'` prepended (interface, subnet, master address, the campaign's READ workloads). On the wire it
sends only:
- RFC 5227 ARP probes (sender IP 0.0.0.0, so no neighbour cache is changed);
- TCP connects to the DNP3 port;
- Request Link Status (FC 9);
- READ requests (class 0 and the configured workloads);
- an application CONFIRM for any response that sets CON;
- a graceful close, bounded in time.
Never SELECT, OPERATE, WRITE, restart or enable-unsolicited. Confirming an event response clears that event from the
relay's buffer, so the contact is read-only for data but not quite stateless.

Per device it also records, from its own capture, the TCP profile: SYN-ACK header lengths and options, the header
octets of every data segment, DF, and the TCP timestamp clock (tcp_profile). The capture's segment records (headers
and the first 16 payload octets) are printed too, so a later header question is answered offline.

It probes only addresses inside the configured subnet, and stops at an overall deadline (`deadline_s`) so it
cannot outlive the caller's testbed lock. It prints one JSON document of raw observations; the profile is built
locally from it. Timestamps are kernel software receive times (SO_TIMESTAMPNS), so the NIC's interrupt coalescing
(adaptive, about 50 us on Vision) quantizes sub-0.1 ms gaps.
"""
import fcntl
import ipaddress
import json
import socket
import struct
import threading
import time

DEFAULT_CONFIG = dict(interface='enp59s0f0np0', subnet='192.168.10.0/24', master_ip='192.168.10.1', port=20000,
                      master_address=1, link_candidates=[0, 1, 10, 2, 3, 4, 5, 8, 100, 1000], reads_per_workload=4,
                      pause_s=0.2, deadline_s=480, workloads={})
SO_TIMESTAMPNS = 35
ETH_P_ALL, ETH_P_ARP = 0x0003, 0x0806


# ---- DNP3 framing (IEEE 1815 link layer: CRC-16/DNP over the header and every 16-octet block) ----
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


def parse_frames(buf):
    """Complete link frames in buf -> ([dict(raw, user, crc_ok, ctrl, dst, src)], rest)."""
    frames = []
    while len(buf) >= 10:
        if buf[:2] != b'\x05\x64':
            j = buf.find(b'\x05\x64', 1)
            buf = buf[j:] if j > 0 else b''
            continue
        if buf[2] < 5:                                       # LEN below the header's own 5 octets: not a frame
            buf = buf[2:]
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
        frames.append(dict(raw=raw, user=user, crc_ok=ok, ctrl=raw[3], dst=struct.unpack('<H', raw[4:6])[0],
                           src=struct.unpack('<H', raw[6:8])[0]))
    return frames, buf


def object_header(spec):
    """One READ object header from {group, variation, qualifier[, start, stop]} (qualifier 0x00/0x01 or 0x06)."""
    q = int(spec['qualifier'], 0) if isinstance(spec['qualifier'], str) else spec['qualifier']
    out = bytes([spec['group'], spec['variation'], q])
    if q == 0x00:
        out += bytes([spec['start'], spec['stop']])
    elif q == 0x01:
        out += struct.pack('<HH', spec['start'], spec['stop'])
    elif q != 0x06:
        raise ValueError('READ qualifier 0x%02x is not supported' % q)
    return out


def read_request(objects, app_seq, tseq, dst, src):
    app = bytes([0xC0 | (app_seq & 0x0F), 0x01]) + b''.join(object_header(o) for o in objects)
    return link_frame(0xC4, dst, src, bytes([0xC0 | (tseq & 0x3F)]) + app)


def request_link_status(dst, src):
    return link_frame(0xC9, dst, src)                        # DIR=1 PRM=1 FC=9


def app_confirm(app_seq, tseq, dst, src, unsolicited=False):
    """Application CONFIRM (FC 0) of the fragment with app_seq; UNS set when confirming an unsolicited response."""
    control = 0xC0 | (0x10 if unsolicited else 0) | (app_seq & 0x0F)
    return link_frame(0xC4, dst, src, bytes([0xC0 | (tseq & 0x3F), control, 0x00]))


# ---- ARP probing (RFC 5227) ----
def arp_probe(mine, target_ip):
    arp = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1, mine, b'\0\0\0\0', b'\0' * 6, socket.inet_aton(target_ip))
    return b'\xff' * 6 + mine + b'\x08\x06' + arp


def arp_reply(frame):
    """(sender ip, sender mac, target mac) of an ARP reply frame, else None."""
    if len(frame) < 42 or frame[12:14] != b'\x08\x06' or struct.unpack('!H', frame[20:22])[0] != 2:
        return None
    return socket.inet_ntoa(frame[28:32]), frame[22:28].hex(':'), frame[32:38]


def accept_reply(reply, mine, subnet, master_ip):
    """Only a reply to our own probe from inside the subnet counts: a gratuitous ARP or a host on another subnet
    sharing the L2 (the relay-leg switch answers at 192.168.1.1) is never probed."""
    if reply is None:
        return False
    ip, _mac, target = reply
    return target == mine and ip != master_ip and ipaddress.ip_address(ip) in ipaddress.ip_network(subnet)


def discover(cfg):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    s.bind((cfg['interface'], 0))
    s.setblocking(False)
    mine = fcntl.ioctl(s.fileno(), 0x8927, struct.pack('256s', cfg['interface'].encode()))[18:24]
    found = {}

    def drain():
        while True:
            try:
                f = s.recv(2048)
            except BlockingIOError:
                return
            reply = arp_reply(f)
            if accept_reply(reply, mine, cfg['subnet'], cfg['master_ip']):
                found[reply[0]] = reply[1]
    hosts = [str(h) for h in ipaddress.ip_network(cfg['subnet']).hosts() if str(h) != cfg['master_ip']]
    for ip in hosts:
        s.send(arp_probe(mine, ip))
        drain()
        time.sleep(0.02)
    end = time.time() + 3
    while time.time() < end:
        drain()
        time.sleep(0.05)
    s.close()
    return [dict(ip=ip, mac=mac) for ip, mac in sorted(found.items(), key=lambda kv: ipaddress.ip_address(kv[0]))]


# ---- capture and ACK classification ----
def tcp_options(raw):
    """TCP options in order: ('nop',), ('eol',), ('mss', n), ('wscale', n), ('sack_ok',), ('ts', tsval, tsecr);
    any other kind as ('kind<N>', body hex); a length that cannot be right as ('malformed', rest hex). EOL ends it."""
    out, p = [], 0
    while p < len(raw):
        kind = raw[p]
        if kind == 0:
            out.append(('eol',))
            break
        if kind == 1:
            out.append(('nop',))
            p += 1
            continue
        if p + 1 >= len(raw) or raw[p + 1] < 2 or p + raw[p + 1] > len(raw):
            out.append(('malformed', raw[p:].hex()))
            break
        length = raw[p + 1]
        body = raw[p + 2:p + length]
        if kind == 2 and length == 4:
            out.append(('mss', struct.unpack('!H', body)[0]))
        elif kind == 3 and length == 3:
            out.append(('wscale', body[0]))
        elif kind == 4 and length == 2:
            out.append(('sack_ok',))
        elif kind == 8 and length == 10:
            out.append(('ts',) + struct.unpack('!II', body))
        else:
            out.append(('kind%d' % kind, body.hex()))
        p += length
    return out


def segment(data, ts, master, net, port):
    """One captured Ethernet frame as a segment record, or None unless it is IPv4/TCP between the master and the
    subnet on the DNP3 port. Header lengths, options, window, TTL, DF and the TCP timestamp value are kept for the
    device's TCP profile."""
    if len(data) < 34 or data[12:14] != b'\x08\x00' or data[23] != 6:
        return None
    ip = data[14:]
    ihl = (ip[0] & 0x0F) * 4
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    outgoing = src == master
    peer = dst if outgoing else src
    if (dst if not outgoing else src) != master or ipaddress.ip_address(peer) not in net:
        return None
    tcp = ip[ihl:]
    sport, dport, seq, ack = struct.unpack('!HHII', tcp[:12])
    if port not in (sport, dport):
        return None
    doff = (tcp[12] >> 4) * 4
    total = struct.unpack('!H', ip[2:4])[0]
    payload = ip[ihl + doff:total]
    opts = tcp[20:doff]
    stamp = next((o for o in tcp_options(opts) if o[0] == 'ts'), None)
    return dict(t_ns=ts, dir='to_device' if outgoing else 'from_device', device=peer,
                master_port=sport if outgoing else dport, seq=seq, ack=ack, flags=tcp[13],
                len=len(payload), head=payload[:16].hex(), ip_hl=ihl, tcp_hl=doff, opts=opts.hex(),
                win=struct.unpack('!H', tcp[14:16])[0], ttl=ip[8], df=bool(ip[6] & 0x40),
                tsval=stamp[1] if stamp else None)


def tcp_profile(segments, device, master_port):
    """The device's TCP profile on one connection: its SYN-ACK (header lengths, options, window, TTL, DF), the
    master's SYN for context, the IPv4+TCP header octets of every data segment it sent, how many of its segments set
    DF, and its TCP timestamp clock (TSval increase per second of kernel receive time) when it sends timestamps."""
    mine = [x for x in segments if x['device'] == device and x['master_port'] == master_port]

    def handshake(direction, flags):
        x = next((x for x in mine if x['dir'] == direction and x['flags'] & 0x12 == flags), None)
        return None if x is None else dict(ip_header=x['ip_hl'], tcp_header=x['tcp_hl'],
                                           options=tcp_options(bytes.fromhex(x['opts'])), window=x['win'],
                                           ttl=x['ttl'], df=x['df'])
    data = [x for x in mine if x['dir'] == 'from_device' and x['len']]
    headers = {}
    for x in data:
        key = str(x['ip_hl'] + x['tcp_hl'])
        headers[key] = headers.get(key, 0) + 1
    ticks = [x for x in mine if x['dir'] == 'from_device' and x['tsval'] is not None and x['t_ns'] is not None]
    clock = None
    if len(ticks) >= 2 and ticks[-1]['t_ns'] > ticks[0]['t_ns']:
        span = (ticks[-1]['t_ns'] - ticks[0]['t_ns']) / 1e9
        delta = (ticks[-1]['tsval'] - ticks[0]['tsval']) & 0xFFFFFFFF          # a 32-bit wrap stays forward
        clock = dict(tsval_per_s=round(delta / span, 1), segments=len(ticks), span_s=round(span, 3))
        if delta >= 1 << 31:                                                  # half the space back: it decreased
            clock.update(tsval_per_s=None, problem='TSval decreased')
    sent = [x for x in mine if x['dir'] == 'from_device']
    return dict(syn_ack=handshake('from_device', 0x12), syn=handshake('to_device', 0x02),
                data_headers=dict(sorted(headers.items())), data_segments=len(data), ts_clock=clock,
                df=dict(set=sum(x['df'] for x in sent), clear=sum(not x['df'] for x in sent)))


class Capture(threading.Thread):
    """Every IPv4/TCP segment between the master and the subnet on the DNP3 port, with kernel receive timestamps."""

    def __init__(self, cfg):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.sock.bind((cfg['interface'], 0))
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.sock.settimeout(0.2)
        self.net, self.master, self.port = ipaddress.ip_network(cfg['subnet']), cfg['master_ip'], cfg['port']
        self.segments, self.stop = [], False

    def run(self):
        while not self.stop:
            try:
                data, anc, _flags, _addr = self.sock.recvmsg(4096, 64)
            except socket.timeout:
                continue
            if len(data) < 34 or data[12:14] != b'\x08\x00' or data[23] != 6:
                continue
            ts = None
            for level, kind, value in anc:
                if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                    sec, nsec = struct.unpack('qq', value[:16])
                    ts = sec * 1000000000 + nsec
            seg = segment(data, ts, self.master, self.net, self.port)
            if seg is not None:
                self.segments.append(seg)


def classify_exchanges(segments, device, master_port):
    """Per READ request: the device's first acknowledging segment. Zero length then data = 'separate' (CLRT =
    data - ack); data on that first segment = 'piggybacked'; no acknowledgement or no data = 'incomplete'. A kernel
    retransmission of a request is one exchange, flagged."""
    mine = [x for x in segments if x['device'] == device and x['master_port'] == master_port]
    reqs = [x for x in mine if x['dir'] == 'to_device' and x['len'] >= 18 and x['head'][:4] == '0564'
            and x['head'][6:8] == 'c4' and x['head'][24:26] == '01']
    copies = {}
    for x in reqs:
        copies.setdefault((x['seq'], x['len']), []).append(x)
    unique = [c[0] for c in copies.values()]
    out = []
    for k, req in enumerate(unique):
        end = (req['seq'] + req['len']) & 0xFFFFFFFF
        nxt = unique[k + 1]['t_ns'] if k + 1 < len(unique) else float('inf')
        window = [x for x in mine if x['dir'] == 'from_device' and req['t_ns'] < x['t_ns'] < nxt]
        first = next((x for x in window if ((x['ack'] - end) & 0xFFFFFFFF) < 1 << 31), None)
        data = [x for x in window if x['len']]
        row = dict(request_retransmitted=len(copies[(req['seq'], req['len'])]) > 1)
        if first is None or not data:
            row['kind'] = 'incomplete'
        elif first['len']:
            row.update(kind='piggybacked', rt_ms=(data[0]['t_ns'] - req['t_ns']) / 1e6)
        else:
            row.update(kind='separate', ack_ms=(first['t_ns'] - req['t_ns']) / 1e6,
                       rt_ms=(data[0]['t_ns'] - req['t_ns']) / 1e6, clrt_ms=(data[0]['t_ns'] - first['t_ns']) / 1e6)
        out.append(row)
    return out


# ---- first contact with one device ----
class Session:
    def __init__(self, cfg, ip):
        self.cfg, self.ip, self.buf, self.tseq, self.aseq, self.dst, self.other = cfg, ip, b'', 0, 0, None, []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.bind((cfg['master_ip'], 0))
        self.sock.settimeout(3.0)

    def frames(self, wait, done=None):
        """Link frames received within wait seconds (or until done(frames)); None if the device closed."""
        got, deadline = [], time.time() + wait
        while time.time() < deadline:
            self.sock.settimeout(max(0.01, deadline - time.time()))
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                break
            except OSError:                                  # reset by the device: treat as a close
                return None
            if not chunk:
                return None
            self.buf += chunk
            new, self.buf = parse_frames(self.buf)
            got += new
            if done and done(got):
                break
        return got

    def send(self, frame):
        try:
            self.sock.sendall(frame)
            return True
        except OSError:
            return False

    def response(self, expect_seq, wait=3.0):
        """Every fragment of the solicited response to the request with app sequence expect_seq: raw link frames and
        application bytes, CRC-checked over every frame; CONFIRM if CON. Fragments answering another sequence, and
        unsolicited ones, are confirmed when they ask for it and kept apart in self.other. Returns (fragments,
        closed)."""
        fragments, pending, raw, ok = [], b'', b'', True
        deadline = time.time() + wait
        while time.time() < deadline:
            got = self.frames(max(0.01, deadline - time.time()), done=lambda fs: any(f['user'][:1] and f['user'][0] & 0x80 for f in fs))
            if got is None:
                return fragments, True
            for f in got:
                if not f['user']:
                    continue                                     # a link-layer frame without user data
                if f['user'][0] & 0x40:
                    pending, raw, ok = b'', b'', True
                pending += f['user'][1:]
                raw += f['raw']
                ok = ok and f['crc_ok']
                if f['user'][0] & 0x80:
                    if not pending:
                        continue
                    unsolicited = bool(pending[0] & 0x10)
                    if pending[0] & 0x20:
                        if not self.send(app_confirm(pending[0] & 0x0F, self.tseq, self.dst,
                                                     self.cfg['master_address'], unsolicited)):
                            return fragments, True
                        self.tseq += 1
                    fragment = dict(app_hex=pending.hex(), frames_hex=raw.hex(), crc_ok=ok)
                    if unsolicited or (not fragments and (pending[0] & 0x0F) != (expect_seq & 0x0F)):
                        self.other.append(dict(fragment, reason='unsolicited' if unsolicited else 'sequence'))
                        continue
                    fragments.append(fragment)
                    expect_seq += 1
                    if pending[0] & 0x40:
                        return fragments, False
            if not got:
                break
        return fragments, False

    def read(self, objects):
        seq = self.aseq
        if not self.send(read_request(objects, seq, self.tseq, self.dst, self.cfg['master_address'])):
            return [], True
        self.aseq += 1
        self.tseq += 1
        return self.response(seq)


def probe_device(cfg, ip, deadline=float('inf')):
    obs = dict(ip=ip)
    s = Session(cfg, ip)
    try:
        s.sock.connect((ip, cfg['port']))
    except OSError as error:
        obs['tcp'] = 'connect failed: %s' % error
        return obs
    obs['tcp'], obs['master_port'] = 'accepted', s.sock.getsockname()[1]
    t_accept = time.time()
    early = s.frames(0.5)
    if early is None:
        obs['closed_by_device_ms'] = round((time.time() - t_accept) * 1000, 1)
        s.sock.close()
        return obs
    obs['unprompted_frames'] = [f['raw'].hex() for f in early]
    scan = []
    for dst in cfg['link_candidates']:
        if time.time() > deadline or not s.send(request_link_status(dst, cfg['master_address'])):
            break
        got = s.frames(0.7, done=lambda fs: any(f['ctrl'] & 0x4F == 0x0B for f in fs))
        if got is None:
            obs['closed_by_device_ms'] = round((time.time() - t_accept) * 1000, 1)
            break
        status = [f for f in got if f['ctrl'] & 0x4F == 0x0B]
        scan.append(dict(dst=dst, answered=bool(status)))
        if status:
            s.dst = obs['link_address'] = status[0]['src']
            break
    obs['link_scan'] = scan
    if s.dst is None:
        s.sock.close()
        return obs
    reads = {'class0': [dict(group=60, variation=1, qualifier=0x06)]}
    reads.update(cfg['workloads'])
    obs['reads'] = {}
    for name, objects in reads.items():
        count = 1 if name == 'class0' else cfg['reads_per_workload']
        obs['reads'][name] = []
        for _ in range(count):
            if time.time() > deadline:
                obs['stopped_at_deadline'] = True
                break
            fragments, closed = s.read(objects)
            obs['reads'][name].append(fragments)
            if closed:
                obs['closed_by_device_ms'] = round((time.time() - t_accept) * 1000, 1)
                obs['other_fragments'] = s.other
                return obs
            time.sleep(cfg['pause_s'])
    obs['other_fragments'] = s.other
    try:
        s.sock.shutdown(socket.SHUT_WR)
        s.sock.settimeout(1.0)
        end = time.time() + 5.0                              # bounded: a device that never closes is left
        while time.time() < end and s.sock.recv(4096):
            pass
    except OSError:
        pass
    s.sock.close()
    return obs


def main():
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(json.loads(globals().get('CONFIG_JSON', '{}')))
    started = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    deadline = time.time() + cfg['deadline_s']
    devices = discover(cfg)
    cap = Capture(cfg)
    cap.start()
    time.sleep(0.3)
    observations = []
    for device in devices:
        if time.time() > deadline:
            observations.append(dict(ip=device['ip'], mac=device['mac'], tcp='not probed: deadline'))
            continue
        obs = probe_device(cfg, device['ip'], deadline)
        obs['mac'] = device['mac']
        observations.append(obs)
        time.sleep(0.5)
    time.sleep(0.5)
    cap.stop = True
    cap.join()
    for obs in observations:
        if obs.get('master_port'):
            obs['exchanges'] = classify_exchanges(cap.segments, obs['ip'], obs['master_port'])
            obs['tcp_profile'] = tcp_profile(cap.segments, obs['ip'], obs['master_port'])
    print(json.dumps(dict(schema='device-observations-v1', started=started, config=cfg, discovered=devices,
                          timestamps='kernel software receive (SO_TIMESTAMPNS); NIC coalescing quantizes sub-0.1 ms gaps',
                          observations=observations, segments_captured=len(cap.segments), segments=cap.segments)))


if __name__ == '__main__':
    main()
