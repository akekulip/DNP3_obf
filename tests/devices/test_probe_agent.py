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
