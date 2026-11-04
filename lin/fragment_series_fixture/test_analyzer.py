"""Synthetic parser tests, not software-endpoint or timing evidence."""
import json
from pathlib import Path
import struct
import tempfile
import unittest

import analyzer as a

SOURCE = a.ROOT / 'evidence/archive/full_read_endpoint/endpoint/FullReadGate.cpp'


def obj(group, variation, start, values):
    return bytes((group, variation, 0, start, start + len(values) - 1)) + b''.join(values)


def fragment_objects():
    points = a.expected_points(SOURCE.read_text())
    def flagged(name, indexes, signed=False):
        return [bytes((points['%s:%d' % (name, i)][1],))
                + int(points['%s:%d' % (name, i)][0]).to_bytes(4, 'little', signed=signed) for i in indexes]
    return [obj(1, 2, 0, [bytes((points['bi:%d' % i][1],)) for i in range(16)]),
            obj(30, 1, 0, flagged('ai', range(21), True)),
            obj(30, 1, 21, flagged('ai', range(21, 42), True)),
            obj(20, 1, 0, flagged('ctr', range(8)))
            + obj(10, 2, 0, [bytes((points['bos:%d' % i][1],)) for i in range(23)])]


def link(app, direction, transport=0xc0):
    user = bytes((transport,)) + app
    dest, source = (10, 1) if direction == 'master_to_outstation' else (1, 10)
    return a.std.frame(b'\x05\x64' + bytes((len(user) + 5, 0xc4)) + struct.pack('<HH', dest, source), user)


def synthetic():
    """Four valid app fragments, genuine-shaped client CONFIRMs, fixed artificial ns times."""
    packets, client, server = [], 101, 201
    def add(direction, seq, ack, flags, payload=b''):
        packets.append(dict(index=len(packets), timestamp_ns=1000000000 + len(packets) * 1000,
                            direction=direction, seq=seq, ack=ack, flags=flags, len=len(payload), payload=payload))
    add('master_to_outstation', 100, 0, 2)
    add('outstation_to_master', 200, 101, 18)
    add('master_to_outstation', client, server, 16)
    request = link(b'\xc0\x01\x3c\x02\x06\x3c\x03\x06\x3c\x04\x06\x3c\x01\x06', 'master_to_outstation')
    add('master_to_outstation', client, server, 24, request)
    client += len(request)
    add('outstation_to_master', server, client, 16)
    objects = fragment_objects()
    for i, encoded in enumerate(objects):
        control = (0x80 if i == 0 else 0) | (0x40 if i == len(objects) - 1 else 0x20) | i
        frame = link(bytes((control, 0x81, 0x90, 0)) + encoded, 'outstation_to_master', 0xc0 | i)
        add('outstation_to_master', server, client, 24, frame)
        server += len(frame)
        if i + 1 < len(objects):
            confirm = link(bytes((0xc0 | i, 0)), 'master_to_outstation', 0xc1 | (i << 1))
            add('master_to_outstation', client, server, 24, confirm)
            client += len(confirm)
    return packets


def decode(packets):
    messages = []
    for direction, origin in (('master_to_outstation', 101), ('outstation_to_master', 201)):
        frames, _ = a.tcp_frames([p for p in packets if p['direction'] == direction], origin, direction)
        messages.extend(a.application_messages(frames))
    return sorted(messages, key=lambda m: m['first_record'])


def pcap(packets):
    out = bytearray(b'\x4d\x3c\xb2\xa1' + struct.pack('<HHIIII', 2, 4, 0, 0, 65535, 1))
    for packet in packets:
        sport, dport = (40000, 20000) if packet['direction'] == 'master_to_outstation' else (20000, 40000)
        tcp = struct.pack('!HHIIBBHHH', sport, dport, packet['seq'], packet['ack'], 80, packet['flags'], 65535, 0, 0) + packet['payload']
        ip = b'\x45\x00' + struct.pack('!H', len(tcp) + 20) + b'\0\0\x40\0\x40\x06\0\0' + b'\x7f\0\0\x01' * 2
        frame = b'\0' * 12 + b'\x08\0' + ip + tcp
        sec, ns = divmod(packet['timestamp_ns'], 1000000000)
        out += struct.pack('<IIII', sec, ns, len(frame), len(frame)) + frame
    return bytes(out)


class AnalyzerTests(unittest.TestCase):
    def test_complete_synthetic_series_and_point_validation(self):
        packets = synthetic()
        series = a.response_series(decode(packets), packets)
        self.assertTrue(series['all_nonfinal_matching_confirms_before_next'])
        self.assertEqual(len(series['fragments']), 4)
        self.assertEqual(series['first_response_clrt_ns'], 1000)
        self.assertEqual(a.wire_points(series['fragments']), a.expected_points(SOURCE.read_text()))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            capture, master = root / 'synthetic.pcap', root / 'synthetic_master.log'
            capture.write_bytes(pcap(packets))
            master.write_text(json.dumps(dict(mode='integrity', reads_requested=1, scans=[dict(completed=True,
                                  points=a.expected_points(SOURCE.read_text()))], tasks={'SUCCESS': 1}, other_types={})))
            report = a.analyze(capture, master, SOURCE)
            self.assertEqual(report['status'], 'PASS')
            self.assertEqual(report['capture_resolution'], 'ns')

    def test_missing_confirm_is_failed_gate(self):
        packets = synthetic()
        messages = [m for m in decode(packets) if not (m['function'] == 0 and m['app_sequence'] == 1)]
        self.assertFalse(a.response_series(messages, packets)['all_nonfinal_matching_confirms_before_next'])

    def test_wrong_confirm_sequence_is_failed_gate(self):
        packets = synthetic()
        messages = decode(packets)
        next(m for m in messages if m['function'] == 0)['app_sequence'] = 9
        self.assertFalse(a.response_series(messages, packets)['all_nonfinal_matching_confirms_before_next'])

    def test_link_ack_does_not_become_application_confirm(self):
        raw = a.std.frame(b'\x05\x64\x05\x00\x0a\x00\x01\x00', b'')
        packet = dict(index=0, timestamp_ns=1, seq=101, payload=raw)
        frames, _ = a.tcp_frames([packet], 101, 'master_to_outstation')
        self.assertEqual(a.application_messages(frames), [])

    def test_frame_cut_across_tcp_packets_preserves_byte_times(self):
        packets = synthetic()
        packet = packets[5]
        cut = 13
        chunks = [dict(packet, payload=packet['payload'][:cut]),
                  dict(packet, index=6, timestamp_ns=packet['timestamp_ns'] + 100, seq=packet['seq'] + cut,
                       payload=packet['payload'][cut:])]
        frames, overlaps = a.tcp_frames(chunks, packet['seq'], 'outstation_to_master')
        self.assertEqual(overlaps, 0)
        self.assertEqual(frames[0]['first_timestamp_ns'], packet['timestamp_ns'])
        self.assertEqual(frames[0]['complete_timestamp_ns'], packet['timestamp_ns'] + 100)

    def test_exact_retransmission_is_deduplicated(self):
        packet = synthetic()[5]
        frames, overlaps = a.tcp_frames([packet, dict(packet, index=99)], packet['seq'], 'outstation_to_master')
        self.assertEqual(len(frames), 1)
        self.assertEqual(overlaps, len(packet['payload']))

    def test_conflicting_retransmission_rejected(self):
        packet = synthetic()[5]
        bad = dict(packet, payload=packet['payload'][:-1] + bytes((packet['payload'][-1] ^ 1,)))
        with self.assertRaisesRegex(ValueError, 'conflicting TCP'):
            a.tcp_frames([packet, bad], packet['seq'], 'outstation_to_master')

    def test_tcp_sequence_wrap(self):
        packet = synthetic()[5]
        raw, origin, cut = packet['payload'], 0xfffffff0, 20
        frames, _ = a.tcp_frames([dict(packet, seq=origin, payload=raw[:cut]),
                                 dict(packet, seq=(origin + cut) & 0xffffffff, payload=raw[cut:])], origin,
                                'outstation_to_master')
        self.assertEqual(frames[0]['seq_end'], (origin + len(raw)) & 0xffffffff)

    def test_missing_final_fin_rejected(self):
        packets = synthetic()
        messages = decode(packets)
        [m for m in messages if m['function'] == 0x81][-1]['fin'] = False
        with self.assertRaisesRegex(ValueError, 'complete multi-fragment'):
            a.response_series(messages, packets)

    def test_duplicate_point_rejected(self):
        packets = synthetic()
        fragments = a.response_series(decode(packets), packets)['fragments']
        with self.assertRaisesRegex(ValueError, 'duplicate delivered point'):
            a.wire_points(fragments + [fragments[0]])


if __name__ == '__main__':
    unittest.main()
