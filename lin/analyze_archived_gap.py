"""Reproduce the archived two-piece READ gap using captured TCP sequence/ACK fields.

Offline only. The observation is packet ordering, not a diagnosis of its cause.
"""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts' / 'checks'))
import wire_check as wire  # Existing independent classic-PCAP/IPv4/TCP parser.


def percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return None
    pos = (len(ordered) - 1) * p
    lo = int(pos)
    return ordered[lo] + (ordered[min(lo + 1, len(ordered) - 1)] - ordered[lo]) * (pos - lo)


def summary(values):
    return {'n': len(values), 'min': min(values) if values else None,
            'p05': percentile(values, .05), 'p50': percentile(values, .5),
            'p95': percentile(values, .95), 'max': max(values) if values else None}


def covers(ack, end):
    """TCP serial comparison, only within a less-than-2**31-octet interval."""
    return ((ack - end) & 0xffffffff) < 0x80000000


def pairs(segments, server_port=20000):
    """Match adjacent server data by connection and exact native sequence continuity.

    Intervening server control packets are allowed. Any intervening server payload
    ends adjacency, so retransmitted or unexpected data cannot be silently skipped.
    """
    by_connection = {}
    for packet in segments:
        if packet['src'] == packet['dst'] == '127.0.0.1' and packet['sport'] == server_port and packet['len']:
            key = (packet['src'], packet['sport'], packet['dst'], packet['dport'])
            by_connection.setdefault(key, []).append(packet)
    result = []
    for key, data in by_connection.items():
        for first, second in zip(data, data[1:]):
            end = (first['seq'] + first['len']) & 0xffffffff
            if (first['len'], second['len'], second['seq']) != (292, 85, end):
                continue
            between = [p for p in segments if first['index'] < p['index'] < second['index']
                       and ((p['src'], p['sport'], p['dst'], p['dport']) == key
                            or (p['src'], p['sport'], p['dst'], p['dport']) == (key[2], key[3], key[0], key[1]))]
            if any(p['flags'] & 0x07 for p in between):
                continue  # Do not join payloads across a close/reset/new handshake.
            acks = [p for p in between
                    if (p['src'], p['sport'], p['dst'], p['dport']) == (key[2], key[3], key[0], key[1])
                    and p['flags'] & 0x10 and not p['flags'] & 0x06
                    and covers(p['ack'], end)]
            ack = acks[0] if acks else None
            result.append({
                'server': '%s:%d' % key[:2], 'client': '%s:%d' % key[2:],
                'first_record': first['index'], 'second_record': second['index'],
                'first_timestamp_ns': first['timestamp_ns'], 'second_timestamp_ns': second['timestamp_ns'],
                'first_seq': first['seq'], 'first_end_seq': end, 'second_seq': second['seq'],
                'first_payload_bytes': first['len'], 'second_payload_bytes': second['len'],
                'first_dnp3_valid': wire.dnp3_ok(first['payload'])[0],
                'second_dnp3_valid': wire.dnp3_ok(second['payload'])[0],
                'gap_ns': second['timestamp_ns'] - first['timestamp_ns'],
                'covering_ack_record': ack['index'] if ack else None,
                'covering_ack_number': ack['ack'] if ack else None,
                'covering_ack_timestamp_ns': ack['timestamp_ns'] if ack else None,
                'ack_to_second_ns': second['timestamp_ns'] - ack['timestamp_ns'] if ack else None,
            })
    return sorted(result, key=lambda p: p['first_record'])


def analyze(path, server_port=20000):
    raw = path.read_bytes()
    endian = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    if len(raw) < 24 or raw[:4] not in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        raise ValueError('expected classic PCAP')
    if struct.unpack(endian + 'I', raw[20:24])[0] != 1:
        raise ValueError('expected Ethernet link type 1')
    records, resolution = wire.read_pcap_records(path)
    if 24 + sum(16 + p['captured_len'] for p in records) != len(raw):
        raise ValueError('truncated or trailing PCAP record bytes')
    if any(p['captured_len'] < p['original_len'] for p in records):
        raise ValueError('snaplen-truncated frame')
    segments, _ = wire.parse(path)
    matched = pairs(segments, server_port)
    return {
        'schema': 'lin-archived-two-piece-gap-v1', 'hardware': False,
        'input': str(path), 'input_sha256': hashlib.sha256(raw).hexdigest(),
        'analysis_source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'wire_check_source_sha256': hashlib.sha256(Path(wire.__file__).read_bytes()).hexdigest(),
        'capture_resolution': resolution, 'pcap_records': len(records), 'tcp_records': len(segments),
        'server_port': server_port,
        'matching_rule': 'Consecutive loopback server data records on the same four-tuple; 292 then 85 bytes; seq1=(seq0+292) mod 2**32. First reverse-direction ACK covering seq0 end between the two captured records.',
        'gap_ms': summary([p['gap_ns'] / 1e6 for p in matched]),
        'gap_over_30_ms': sum(p['gap_ns'] > 30_000_000 for p in matched),
        'covering_ack_before_second': sum(p['covering_ack_record'] is not None for p in matched),
        'ack_to_second_us': summary([p['ack_to_second_ns'] / 1e3 for p in matched if p['ack_to_second_ns'] is not None]),
        'all_pieces_dnp3_valid': bool(matched) and all(p['first_dnp3_valid'] and p['second_dnp3_valid'] for p in matched),
        'interpretation': 'Observed software-endpoint loopback ordering. The ACK precedes the second piece; this alone does not establish Nagle or delayed ACK as the cause. Timestamp encoding resolution is not timing-accuracy qualification.',
        'pairs': matched,
    }


class MatchingTests(unittest.TestCase):
    def packet(self, index, seq=100, length=0, reverse=False, ack=0, port=12345):
        return dict(index=index, timestamp_ns=index * 1000, src='127.0.0.1', dst='127.0.0.1',
                    sport=port if reverse else 20000, dport=20000 if reverse else port,
                    seq=seq, ack=ack, flags=0x10, len=length, payload=b'')

    def test_sequence_ack_wrap_and_flow(self):
        a = self.packet(0, 0xffffff00, 292)
        b = self.packet(3, 36, 85)
        wrong = self.packet(1, reverse=True, ack=36, port=12346)
        ack = self.packet(2, reverse=True, ack=36)
        got = pairs([a, wrong, ack, b])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]['covering_ack_record'], 2)
        self.assertEqual(got[0]['ack_to_second_ns'], 1000)
        self.assertFalse(covers(35, 36))

    def test_payload_adjacency_and_missing_ack(self):
        a = self.packet(0, length=292)
        b = self.packet(2, 392, 85)
        self.assertEqual(len(pairs([a, b])), 1)
        self.assertIsNone(pairs([a, b])[0]['covering_ack_record'])
        self.assertFalse(pairs([a, self.packet(1, 100, 292), b]) == pairs([a, b]))
        self.assertFalse(pairs([a, self.packet(1, 101, 1), b]))
        self.assertFalse(pairs([a, self.packet(2, 393, 85)]))

    def test_connection_reset_between_payloads(self):
        reset = self.packet(1, reverse=True)
        reset['flags'] = 0x14
        self.assertFalse(pairs([self.packet(0, length=292), reset, self.packet(2, 392, 85)]))

    def test_percentiles(self):
        self.assertEqual(percentile([40, 10, 30, 20], .5), statistics.median([10, 20, 30, 40]))
        self.assertEqual(percentile([10, 20], .95), 19.5)

    def test_pcap_roundtrip_nanoseconds_and_truncation(self):
        import pcaptk
        first = pcaptk.dnp3_frame(bytes(250))
        second = pcaptk.dnp3_frame(bytes(65))
        frame = lambda seq, ack, payload, reverse=False: pcaptk.frame(
            '127.0.0.1', '127.0.0.1', 12345 if reverse else 20000,
            20000 if reverse else 12345, seq, ack, 0x10, payload)
        start = 1_700_000_000_000_000_123
        records = [(start, frame(100, 0, first)),
                   (start + 41_000_000, frame(0, 392, b'', True)),
                   (start + 41_030_001, frame(392, 0, second))]
        raw = struct.pack('<IHHIIII', 0xa1b23c4d, 2, 4, 0, 0, 262144, 1)
        for ts, data in records:
            raw += struct.pack('<IIII', ts // 1_000_000_000, ts % 1_000_000_000, len(data), len(data)) + data
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.pcap'
            path.write_bytes(raw)
            got = analyze(path)
            self.assertEqual(got['pairs'][0]['gap_ns'], 41_030_001)
            self.assertEqual(got['pairs'][0]['ack_to_second_ns'], 30_001)
            self.assertTrue(got['all_pieces_dnp3_valid'])
            path.write_bytes(raw[:-1])
            with self.assertRaises(ValueError):
                analyze(path)
            path.write_bytes(raw[:20] + struct.pack('<I', 113) + raw[24:])
            with self.assertRaises(ValueError):
                analyze(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pcap', nargs='?', type=Path, default=ROOT / 'evidence/archive/native_integrity_large.pcap')
    parser.add_argument('--output', type=Path, default=ROOT / 'evidence/analysis/archived_gap.json')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(MatchingTests)
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
    report = analyze(args.pcap)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({key: value for key, value in report.items() if key != 'pairs'}, indent=2))


if __name__ == '__main__':
    main()
