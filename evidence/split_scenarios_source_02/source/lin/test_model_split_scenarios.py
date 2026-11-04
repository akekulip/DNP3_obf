"""Local verifier tests; these do not execute an SDK or fabricate SDK results."""
import ast
import copy
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_split_scenarios as driver


def packet(payload=b'', seq=900001, ack=100028):
    """Independent checksummed server-direction packet for verifier tests."""
    def checksum(data):
        data += bytes(len(data) & 1)
        total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        return (~total) & 65535
    addresses = bytes((192, 168, 10, 7, 192, 168, 10, 1))
    options = bytes.fromhex('0101080a1122334455667788')
    tcp = struct.pack('!HHIIBBHHH', 20000, 54321, seq, ack, 0x80,
                      24 if payload else 16, 4096, 0, 0) + options + payload
    pseudo = addresses + struct.pack('!BBH', 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0) + addresses
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return bytes.fromhex('001122334455aabbccddeeff0800') + ip + tcp


def prepared(child, payload, epoch=4, tag=9):
    # N's wgen deliberately differs from the held ACK's T generation (33).
    frame = struct.pack('!IIIBBH', epoch, 0x12345678, tag, 11, 128 + child, 0x4c53)
    frame += packet(payload, seq=900001 + (292 if child else 0))
    return dict(pipe=1, port=180, ordinal=child, t_units=100,
                actions=['t_Ingress.admit_split_response'], frame=frame[:256].hex())


def held(child, payload, epoch=4, tag=9, generation=33):
    native = prepared(child, payload, epoch, tag)
    frame = struct.pack('!BBHI', 16, 128 + child, generation, epoch)
    frame += bytes.fromhex(native['frame'])
    return dict(pipe=1, port=182, ordinal=5 + child, t_units=112 + child * 2,
                frame=frame[:256].hex(), actions=['t_Ingress.release_split_response'])


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.parts = [bytes(i & 255 for i in range(316)), bytes(range(64, 157))]
        self.ack = packet()
        self.rows = [prepared(i, part) for i, part in enumerate(self.parts)]
        self.rows += [dict(pipe=0, port=64, ordinal=2, t_units=100,
                           frame=(self.ack + bytes(4)).hex(), actions=[]),
            dict(pipe=1, port=180, ordinal=3, t_units=100,
                frame=(struct.pack('!IIIBBH', 4, 0x12345678, 9, 10, 128, 0)
                       + self.ack + bytes(4)).hex(), actions=['t_Ingress.hold_ack']),
            dict(pipe=1, port=182, ordinal=4, t_units=102,
                frame=(struct.pack('!BBHI', 14, 0, 33, 4) + self.ack + bytes(4)).hex(),
                actions=['t_Ingress.release_ack_commit'])]
        self.rows += [held(child, self.parts[child]) for child in (0, 1)]

    def proof(self, rows=None, both_ready=False):
        return driver.shared_threshold(self.rows if rows is None else rows,
            self.parts, 10, 256, self.ack, both_ready=both_ready)

    def test_shared_threshold_requires_prepared_both_before_commit(self):
        proof = self.proof(both_ready=True)
        self.assertEqual(proof['first_to_completion_units'], 2)
        self.assertEqual(proof['held_t_generation'], 33)
        self.assertEqual(proof['prepared'][0]['generation'], 0x12345678)
        changed = copy.deepcopy(self.rows)
        changed[1]['ordinal'] = 5
        with self.assertRaisesRegex(AssertionError, 'before ACK'):
            self.proof(changed, both_ready=True)

    def test_clock_wrap_and_one_threshold(self):
        rows = copy.deepcopy(self.rows)
        rows[4]['t_units'], rows[5]['t_units'], rows[6]['t_units'] = 0xfffffff8, 2, 4
        proof = self.proof(rows)
        self.assertEqual(proof['release'][0]['since_ack_units'], 10)
        rows[5]['t_units'] = 0
        with self.assertRaisesRegex(AssertionError, 'before shared'):
            self.proof(rows)

    def test_wrong_epoch_child_and_absent_clock_are_rejected(self):
        for field, value in (('frame', prepared(1, self.parts[1], epoch=5)['frame']),
                             ('t_units', None)):
            rows = copy.deepcopy(self.rows)
            rows[1 if field == 'frame' else 5][field] = value
            with self.assertRaises(AssertionError):
                self.proof(rows)

    def test_unexercised_busy_and_second_delay_do_not_pass(self):
        with self.assertRaises(driver.Unexercised):
            driver.require_busy(self.rows)
        rows = copy.deepcopy(self.rows)
        rewait = dict(rows[-1], ordinal=6, actions=['t_Ingress.rewait_response'])
        rows.insert(6, rewait)
        rows[-1]['ordinal'] = 7
        with self.assertRaisesRegex(AssertionError, 'first eligible'):
            self.proof(rows)

    def test_one_ack_commit_and_order_are_mandatory(self):
        for rows in (self.rows + [self.rows[4]], self.rows[:5] + list(reversed(self.rows[5:]))):
            with self.assertRaises(AssertionError):
                self.proof(rows)

    def test_foreign_release_identity_cannot_borrow_prepared_payload(self):
        rows = copy.deepcopy(self.rows)
        for child in (0, 1):
            rows[5 + child]['frame'] = held(child, self.parts[child], epoch=999,
                                           tag=777, generation=99)['frame']
        with self.assertRaises(AssertionError):
            self.proof(rows)

    def test_each_held_identity_field_is_bound_at_its_exact_offset(self):
        # Outer role/child/T generation/epoch and retained TEV epoch/N wgen/tag/
        # kind/child/magic are independently necessary, not payload substrings.
        for offset in (0, 1, 3, 7, 11, 15, 19, 20, 21, 23):
            with self.subTest(offset=offset):
                rows = copy.deepcopy(self.rows)
                raw = bytearray.fromhex(rows[6]['frame'])
                raw[offset] ^= 1
                rows[6]['frame'] = raw.hex()
                with self.assertRaises(AssertionError):
                    self.proof(rows)

    def test_genuine_ack_scoped_entry_interval_and_capsule_must_all_match(self):
        for row_index, offset in ((2, 40), (3, 11), (3, 15), (3, 16 + 40),
                                  (4, 3), (4, 7), (4, 8 + 40)):
            with self.subTest(row=row_index, offset=offset):
                rows = copy.deepcopy(self.rows)
                raw = bytearray.fromhex(rows[row_index]['frame'])
                raw[offset] ^= 1
                rows[row_index]['frame'] = raw.hex()
                with self.assertRaises(AssertionError):
                    self.proof(rows)
        rows = copy.deepcopy(self.rows)
        raw = bytes.fromhex(rows[0]['frame'])
        rows[0]['frame'] = (raw[:16] + packet(self.parts[0], seq=900002))[:256].hex()
        with self.assertRaisesRegex(AssertionError, 'native TCP interval'):
            self.proof(rows)

    def test_foreign_tail_rewait_cannot_change_matching_transaction_proof(self):
        rows = copy.deepcopy(self.rows)
        foreign = held(1, self.parts[1], generation=34)
        foreign.update(ordinal=6, actions=['t_Ingress.rewait_response'])
        rows.insert(6, foreign)
        rows[-1]['ordinal'] = 7
        self.assertEqual(self.proof(rows)['held_t_generation'], 33)

    def test_short_log_and_payload_decoy_cannot_replace_exact_packet_prefix(self):
        rows = copy.deepcopy(self.rows)
        rows[5]['frame'] = rows[5]['frame'][:244]  # Exact header plus 32 bytes is insufficient.
        with self.assertRaisesRegex(AssertionError, 'shorter'):
            self.proof(rows)
        rows = copy.deepcopy(self.rows)
        raw = bytearray.fromhex(rows[6]['frame'])
        raw[24 + 66 + 40] ^= 1  # Beyond the former 32-byte substring check.
        rows[6]['frame'] = raw.hex()
        with self.assertRaisesRegex(AssertionError, 'identity'):
            self.proof(rows)

    def test_native_size_disabled_images_use_same_identity_proof(self):
        parts = [self.parts[0][:292], self.parts[1][:85]]
        rows = copy.deepcopy(self.rows)
        rows[:2] = [prepared(i, part) for i, part in enumerate(parts)]
        rows[5:] = [held(i, part) for i, part in enumerate(parts)]
        result = driver.shared_threshold(rows, parts, 10, 256, self.ack)
        self.assertEqual(result['prepared'][1]['packet']['payload_octets'], 85)

    def test_duplicate_inputs_require_two_actual_ingress_records(self):
        sent = dict(name='duplicate', port=64, hex=(b'x' * 300).hex())
        rows = [dict(pipe=0, port=64, ordinal=0, frame=(b'x' * 256).hex())]
        self.assertEqual(driver.public_inputs([sent], rows)[0]['compared_prefix_octets'], 256)
        with self.assertRaises(driver.Unexercised):
            driver.public_inputs([sent, sent], rows)
        rows.append(dict(rows[0], ordinal=1))
        self.assertEqual(len(driver.public_inputs([sent, sent], rows)), 2)


class OracleTests(unittest.TestCase):
    def test_transport_wrap_preserves_original_objects_and_both_flag_images(self):
        functional, _kernel, _support = driver.dependencies()
        for flag in (0, 1):
            samples, std, _ = functional.load_fixtures(flag)
            sample = driver.transport_wrap(samples[0], std, 63)
            functional.validate_pair(sample['native'], sample['prepared'], flag, std)
            self.assertEqual(functional.application(sample['native'], std)[0],
                             functional.application(samples[0]['native'], std)[0])
            native = [std.deframe(part)[1][0] & 63 for part in sample['native']]
            output = [std.deframe(frame)[1][0] & 63 for part in sample['prepared']
                      for frame in functional.link_frames(part, std)]
            self.assertEqual(native, [63, 0])
            self.assertEqual(output, [63, 0, 1])

    def test_conservative_partial_ack_boundaries_and_wrap(self):
        start = 0xfffffff0
        expected = {1: 0, 315: 0, 316: 292, 317: 292, 408: 292, 409: 377}
        for offset, native in expected.items():
            self.assertEqual(driver.native_ack(start, start, (start + offset) & driver.MASK, True),
                             (start + native) & driver.MASK)
            if offset <= 377:
                self.assertEqual(driver.native_ack(start, start, (start + offset) & driver.MASK, False),
                                 (start + offset) & driver.MASK)
        with self.assertRaises(ValueError):
            driver.native_ack(start, start, (start - 1) & driver.MASK, True)

    def test_python38_and_no_target_import_on_local_load(self):
        ast.parse(Path(driver.__file__).read_text(), feature_version=(3, 8))
        self.assertNotIn('bfrt_grpc.client', sys.modules)

    def test_changed_helper_is_rejected_before_import_or_sdk_setup(self):
        with patch.object(driver, 'sha', return_value='wrong'):
            with self.assertRaisesRegex(ValueError, 'frozen helper'):
                driver.dependencies()

    def test_runtime_guard_failure_cannot_reach_sdk_configuration(self):
        _functional, kernel, support = driver.dependencies()
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(support, 'verify_build', return_value={'required_model_ports': [9, 64]}), \
                    patch.object(support, 'verify_runtime', side_effect=ValueError('private namespace missing')), \
                    patch.object(kernel, 'configure_model') as configure, \
                    patch.dict(driver.os.environ, DEV_PORTS='9 64'):
                with self.assertRaisesRegex(ValueError, 'private namespace'):
                    driver.main(['--build', directory, '--output', directory])
                configure.assert_not_called()


class CaptureBoundaryTests(unittest.TestCase):
    def test_terminal_output_during_close_wait_is_not_discarded(self):
        extra = packet(b'unexpected terminal response')
        class Model:
            pending = True
            def capture(self, ports, timeout, quiet):
                result = {9: [extra] if self.pending else [], 64: []}
                self.pending = False
                return result
        class Gate:
            ports = [9, 64]
            m = Model()
        class Live:
            records = []
            offset = 0
            def poll(self):
                self.records.append(dict(actions=['n_Ingress.first_close']))
        class Packets:
            @staticmethod
            def assert_ip_tcp(frame):
                self.assertIsNotNone(driver.dependencies()[1].tcp_packet(frame))
        raw = io.StringIO()
        case = driver.Case(Gate(), None, Packets(), None, Live(), raw, 1)
        tx = dict(flow={'w': 900001, 'n': 900001}, c=100028, image=[bytes(316), bytes(93)])
        with patch.object(case, 'exchange'), patch.object(case, 'pair', return_value=(b'RST', b'RST')):
            with self.assertRaisesRegex(AssertionError, 'terminal|close'):
                case.reset(tx, complete=True)
        self.assertIn(extra.hex(), raw.getvalue())

    def test_capture_is_durable_before_bad_packet_assertion(self):
        class Model:
            def capture(self, ports, timeout, quiet):
                return {9: [b'bad'], 64: []}
        class Gate:
            ports = [9, 64]
            m = Model()
        class Live:
            records = []
            def poll(self):
                pass
        class Packet:
            @staticmethod
            def assert_ip_tcp(raw):
                raise ValueError('bad packet')
        raw = io.StringIO()
        case = driver.Case(Gate(), None, Packet(), None, Live(), raw, 1)
        with self.assertRaisesRegex(ValueError, 'bad packet'):
            case.poll()
        self.assertEqual(json.loads(raw.getvalue())['hex'], b'bad'.hex())
        self.assertEqual(case.observed, [(9, b'bad')])

    def test_no_private_injection_and_bounded_deadline(self):
        class Gate:
            class E:
                dev_port = 9
            master = E()
            class R:
                dev_port = 64
            relay = R()
        case = driver.Case(Gate(), None, None, None, None, io.StringIO(), 1)
        with self.assertRaisesRegex(ValueError, 'public'):
            case.send('private forbidden', b'x', port=180)
        case.deadline = 0
        with self.assertRaises(driver.Unexercised):
            case.check_deadline('bounded')


if __name__ == '__main__':
    unittest.main()
