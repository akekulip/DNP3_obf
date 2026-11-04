"""probe_agent: the Vision-side read-only probe. Pure parts are checked against bytes the relays really sent."""
import json
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/devices'))
import probe_agent as pa  # noqa: E402

PROFILE = json.loads((ROOT / 'scripts/model/device_profile.json').read_text())
TEMPLATES = json.loads((ROOT / 'tests/fixtures/vectors/two_read_templates_relay.json').read_text())
MAPS = json.loads((ROOT / 'results/hardware/native/relay_maps_20261104_01/maps.json').read_text())


def test_read_requests_are_the_campaign_requests_byte_for_byte():
    """The workloads built from device_profile.json are exactly the SEL-751 campaign's request bytes."""
    classes = TEMPLATES['variants']['v0']['classes']
    for name, objects in (('mixed', PROFILE['read']['request_ranges']), ('integrity', PROFILE['read']['request_full'])):
        recorded = bytes.fromhex(classes[name]['request'])
        tseq, app_seq = recorded[10] & 0x3F, recorded[11] & 0x0F
        built = pa.read_request(objects, app_seq, tseq, dst=recorded[4], src=recorded[6])
        assert built == recorded, name


def test_frames_round_trip_and_crc_errors_are_reported():
    frame = pa.link_frame(0x44, 1, 0, bytes(range(40)))
    (parsed,), rest = pa.parse_frames(frame + b'\x05')
    assert parsed['crc_ok'] and parsed['user'] == bytes(range(40)) and parsed['raw'] == frame and rest == b'\x05'
    broken = bytearray(frame)
    broken[15] ^= 0xFF
    assert not pa.parse_frames(bytes(broken))[0][0]['crc_ok']


def test_relay_natives_parse_as_one_valid_frame():
    for item in TEMPLATES['variants']['v0']['classes'].values():
        frames, rest = pa.parse_frames(bytes.fromhex(item['native']))
        assert len(frames) == 1 and frames[0]['crc_ok'] and rest == b''
        assert frames[0]['ctrl'] == 0x44 and frames[0]['src'] == 0 and frames[0]['dst'] == 1


def test_only_supported_read_qualifiers_are_built():
    with pytest.raises(ValueError, match='qualifier'):
        pa.object_header(dict(group=1, variation=2, qualifier='0x17'))


def test_arp_probe_is_rfc5227_and_replies_are_parsed():
    mine = bytes.fromhex('3cfdfecc5dc0')
    frame = pa.arp_probe(mine, '192.168.10.8')
    assert frame[:6] == b'\xff' * 6 and frame[12:14] == b'\x08\x06'
    assert frame[28:32] == b'\0\0\0\0' and frame[38:42] == socket.inet_aton('192.168.10.8')   # sender IP 0.0.0.0
    reply = bytearray(frame)
    reply[20:22] = b'\x00\x02'
    reply[22:28] = bytes.fromhex('0030a7232fea')
    reply[28:32] = socket.inet_aton('192.168.10.8')
    assert pa.arp_reply(bytes(reply)) == ('192.168.10.8', '00:30:a7:23:2f:ea', bytes(6))       # target MAC last
    assert pa.arp_reply(frame) is None                                  # a request is not a reply


def segment(direction, t_ms, seq, ack, payload=b'', port=40000, device='192.168.10.8'):
    return dict(t_ns=int(t_ms * 1e6), dir=direction, device=device, master_port=port, seq=seq, ack=ack, flags=0x18,
                len=len(payload), head=payload[:16].hex())


def test_exchanges_are_classified_from_the_capture():
    r0 = pa.read_request(PROFILE['read']['request_ranges'], 0, 0, 0, 1)
    r1 = pa.read_request(PROFILE['read']['request_ranges'], 1, 1, 0, 1)
    end0, end1 = 100 + len(r0), 100 + len(r0) + len(r1)
    segs = [segment('to_device', 0, 100, 1, r0),
            segment('from_device', 0.5, 1, end0, b'z', device='192.168.10.7'),   # another device, first: ignored
            segment('from_device', 1, 1, end0), segment('from_device', 3, 1, end0, b'x' * 91),
            segment('to_device', 10, end0, 92, r1), segment('to_device', 210, end0, 92, r1),
            segment('from_device', 211, 92, end1, b'y' * 91)]
    rows = pa.classify_exchanges(segs, '192.168.10.8', 40000)
    assert rows[0] == dict(request_retransmitted=False, kind='separate', ack_ms=1.0, rt_ms=3.0, clrt_ms=2.0)
    assert rows[1]['kind'] == 'piggybacked' and rows[1]['request_retransmitted'] is True
    assert len(rows) == 2


def test_a_length_below_five_is_skipped_and_parsing_resynchronises():
    good = pa.link_frame(0x44, 1, 0, bytes(10))
    frames, rest = pa.parse_frames(b'\x05\x64\x03' + good)
    assert len(frames) == 1 and frames[0]['raw'] == good and rest == b''


def test_only_replies_to_our_probe_from_the_subnet_are_accepted():
    mine = bytes.fromhex('3cfdfecc5dc0')

    def reply(ip, target=mine):
        f = bytearray(pa.arp_probe(mine, ip))
        f[20:22], f[22:28], f[28:32], f[32:38] = b'\x00\x02', bytes.fromhex('0030a7232fea'), socket.inet_aton(ip), target
        return pa.arp_reply(bytes(f))
    net, master = '192.168.10.0/24', '192.168.10.1'
    assert pa.accept_reply(reply('192.168.10.8'), mine, net, master)
    assert not pa.accept_reply(reply('192.168.1.1'), mine, net, master)                  # another subnet on the L2
    assert not pa.accept_reply(reply('192.168.10.1'), mine, net, master)                 # the master itself
    assert not pa.accept_reply(reply('192.168.10.8', target=b'\xff' * 6), mine, net, master)   # gratuitous
    assert not pa.accept_reply(None, mine, net, master)


class FakeOutstation:
    """A TCP 'socket' that answers like a relay: link status for dst 0, every READ with CON set; before the first
    READ's answer it pushes one unsolicited fragment and one stale-sequence fragment."""

    def __init__(self, response_app):
        self.sent, self.queue, self.app, self.reads = [], [], response_app, 0

    def setsockopt(self, *a):
        pass

    def bind(self, *a):
        pass

    def settimeout(self, *a):
        pass

    def connect(self, *a):
        pass

    def getsockname(self):
        return ('192.168.10.1', 40000)

    def shutdown(self, *a):
        pass

    def close(self):
        pass

    def reply(self, app, tseq=0):
        self.queue.append(pa.link_frame(0x44, 1, 0, bytes([0xC0 | tseq]) + app))

    def sendall(self, frame):
        self.sent.append(frame)
        (f,), _ = pa.parse_frames(frame)
        if f['ctrl'] == 0xC9 and f['dst'] == 0:
            self.queue.append(pa.link_frame(0x0B, 1, 0))
        elif f['ctrl'] == 0xC4 and f['user'][2] == 0x01:
            seq = f['user'][1] & 0x0F
            if self.reads == 0:
                self.reply(bytes([0xF0 | 5]) + self.app[1:])                 # unsolicited, CON
                self.reply(bytes([0xE0 | ((seq + 7) & 0x0F)]) + self.app[1:])  # stale sequence, CON
            self.reads += 1
            self.reply(bytes([0xE0 | seq]) + self.app[1:])                   # FIR FIN CON, the answer

    def recv(self, n):
        if not self.queue:
            raise socket.timeout()
        return self.queue.pop(0)


def test_a_whole_probe_sends_only_link_status_reads_and_confirms(monkeypatch):
    app = bytes.fromhex(MAPS['relays'][0]['reads']['class0'][0]['app_hex'])
    fake = FakeOutstation(app)
    monkeypatch.setattr(pa.socket, 'socket', lambda *a, **k: fake)
    cfg = dict(pa.DEFAULT_CONFIG, pause_s=0, reads_per_workload=2,
               workloads=dict(mixed=PROFILE['read']['request_ranges'], integrity=PROFILE['read']['request_full']))
    obs = pa.probe_device(cfg, '192.168.10.8')
    kinds = []
    for frame in fake.sent:
        (f,), rest = pa.parse_frames(frame)
        assert rest == b'' and f['crc_ok']
        kinds.append('link status' if f['ctrl'] == 0xC9 else {0x01: 'READ', 0x00: 'CONFIRM'}[f['user'][2]])
    assert set(kinds) == {'link status', 'READ', 'CONFIRM'}
    assert kinds.count('READ') == 5 and obs['link_address'] == 0
    unsolicited_confirms = [f for f in fake.sent if pa.parse_frames(f)[0][0]['user'][1:3] == bytes([0xD5, 0x00])]
    assert len(unsolicited_confirms) == 1                                      # UNS set, seq 5
    assert [x['reason'] for x in obs['other_fragments']] == ['unsolicited', 'sequence']
    assert all(len(r) == 1 for name in ('mixed', 'integrity') for r in obs['reads'][name])


def test_a_reset_mid_probe_is_a_close_not_a_crash(monkeypatch):
    fake = FakeOutstation(bytes.fromhex(MAPS['relays'][0]['reads']['class0'][0]['app_hex']))

    def reset(_n):
        raise ConnectionResetError()
    fake.recv = reset
    monkeypatch.setattr(pa.socket, 'socket', lambda *a, **k: fake)
    obs = pa.probe_device(dict(pa.DEFAULT_CONFIG, pause_s=0), '192.168.10.8')
    assert 'closed_by_device_ms' in obs and obs.get('link_address') is None


# ---- TCP profile (step-2 plan T0b, R9): header layout and handshake options per device ----
B12_OFF = sorted((ROOT / 'results/hardware/blocks/lin_b12_qual_20261104_02_02_d5_reference/physical_relay/off')
                 .glob('*_t0'))


def real_segments():
    """The b12 'off' unit's Vision-side frames (SEL-751 through the switch) parsed by the agent's own parser."""
    sys.path.insert(0, str(ROOT / 'scripts/checks'))
    import wire_check as wc
    net = __import__('ipaddress').ip_network('192.168.10.0/24')
    out = []
    for pcap in ('out.pcap', 'in.pcap'):
        frames, _ = wc.parse(B12_OFF[0] / pcap)
        out += [pa.segment(s['frame'], s['timestamp_ns'], '192.168.10.1', net, 20000) for s in frames]
    return sorted((s for s in out if s), key=lambda s: s['t_ns'])


def test_the_sel751_syn_ack_options_are_decoded_from_its_real_frame():
    syn_ack = next(s for s in real_segments() if s['dir'] == 'from_device' and s['flags'] & 0x12 == 0x12)
    assert (syn_ack['ip_hl'], syn_ack['tcp_hl'], syn_ack['win'], syn_ack['ttl'], syn_ack['df']) == (20, 44, 8688, 64, False)
    names = [o[0] for o in pa.tcp_options(bytes.fromhex(syn_ack['opts']))]
    assert names == ['mss', 'nop', 'wscale', 'nop', 'nop', 'sack_ok', 'nop', 'nop', 'ts']
    assert pa.tcp_options(bytes.fromhex(syn_ack['opts']))[0] == ('mss', 1460)
    assert syn_ack['tsval'] == 0x85510b78


def test_tcp_profile_summarizes_the_handshake_data_headers_and_timestamp_clock():
    segs = real_segments()
    port = next(s['master_port'] for s in segs)
    prof = pa.tcp_profile(segs, '192.168.10.7', port)
    assert prof['syn_ack']['tcp_header'] == 44 and prof['syn_ack']['options'][0] == ('mss', 1460)
    assert prof['syn']['options']                      # the master's own SYN, for context
    data = [s for s in segs if s['dir'] == 'from_device' and s['len']]
    assert prof['data_headers'] == {'52': len(data)} and len(data) > 100
    assert prof['ts_clock']['segments'] > 100 and prof['ts_clock']['tsval_per_s'] > 0
    sent = [s for s in segs if s['dir'] == 'from_device']
    assert prof['df'] == dict(set=0, clear=len(sent))                    # the SEL-751 never sets DF in b12


def test_tcp_options_refuse_nothing_and_name_unknown_kinds():
    assert pa.tcp_options(bytes([0x01, 0x00, 0xFF])) == [('nop',), ('eol',)]          # EOL ends the list
    assert pa.tcp_options(bytes([0x1e, 0x04, 0xab, 0xcd])) == [('kind30', 'abcd')]
    assert pa.tcp_options(bytes([0x02, 0x09, 0x05])) == [('malformed', '020905')]     # length past the end


def test_a_timestamp_that_goes_backwards_gives_no_clock():
    """Review L4: a TSval that decreases is not a 4.29e9-per-second clock; the clock is withheld and flagged."""
    seg = dict(device='192.168.10.8', master_port=40000, dir='from_device', flags=0x10, len=0, ip_hl=20, tcp_hl=32,
               opts='', win=8688, ttl=64, df=True)
    segs = [dict(seg, t_ns=0, tsval=1000), dict(seg, t_ns=10**9, tsval=999)]
    prof = pa.tcp_profile(segs, '192.168.10.8', 40000)
    assert prof['ts_clock'] == dict(tsval_per_s=None, segments=2, span_s=1.0, problem='TSval decreased')
    wrapped = [dict(seg, t_ns=0, tsval=0xFFFFFF00), dict(seg, t_ns=10**9, tsval=0x100)]
    assert pa.tcp_profile(wrapped, '192.168.10.8', 40000)['ts_clock']['tsval_per_s'] == 512.0
