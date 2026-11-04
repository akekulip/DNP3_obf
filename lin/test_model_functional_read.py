"""Local unit/oracle tests. These never run a compiled model or open BFRT."""
import ast
import copy
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import functional_model_support as support
import model_functional_read as driver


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


def reset_fixture():
    text = ('struct work_t {bit<32> generation;bit<32> phase;}\n'
            'struct pair_t {bit<32> lo;bit<32> hi;}\n'
            'control work_control() {Register<work_t,bit<1>>(1,{0,4}) work;apply{}}\n'
            'control n_Ingress() {Register<bit<32>,bit<1>>(1,0) owner;apply{}}\n'
            'control r_Egress() {Register<pair_t,bit<4>>(16,{0,0}) acct;apply{}}\n'
            'control t_Ingress() {')
    declarations = [('p0.n_Ingress.work.work', 1, {'generation': 32, 'phase': 32}),
                    ('p0.n_Ingress.owner', 1, {'f1': 32}),
                    ('p0.r_Egress.acct', 16, {'lo': 32, 'hi': 32})]
    for name in sorted(support.T_REGISTERS):
        initial = '0xffffffff' if name.startswith('child_seen') or name == 'ack_commit_gen_reg' else '0'
        text += 'Register<bit<32>,bit<1>>(1,%s) %s;' % (initial, name)
        declarations.append(('p1.t_Ingress.' + name, 1, {'f1': 32}))
    text += 'apply{}}'
    tables = [dict(name=name, table_type='Register', size=size,
                   data=[dict(singleton=dict(name=name.split('.', 1)[1] + '.' + field,
                                             type=dict(width=width))) for field, width in fields.items()])
              for name, size, fields in declarations]
    return text, dict(tables=tables)


class OracleTests(unittest.TestCase):
    def test_all_retained_samples_and_both_padding_flags(self):
        for flag in (0, 1):
            samples, _std, evidence = driver.load_fixtures(flag)
            self.assertEqual(len(samples), 16)
            self.assertEqual(len(evidence['validations']), 16)
            self.assertFalse(evidence['current_planner_used'])

    def test_crc_corruption_is_rejected(self):
        samples, std, _ = driver.load_fixtures(0)
        sample = samples[0]
        prepared = list(sample['prepared'])
        prepared[1] = prepared[1][:-1] + bytes([prepared[1][-1] ^ 1])
        with self.assertRaises(ValueError):
            driver.validate_pair(sample['native'], prepared, 0, std)

    def test_changed_original_data_is_rejected_even_with_repaired_crc(self):
        samples, std, _ = driver.load_fixtures(0)
        sample = samples[0]
        prepared = list(sample['prepared'])
        head, user = std.deframe(prepared[1])
        changed = bytearray(user)
        changed[-9] ^= 1  # final original point byte, before the eight-byte added object
        prepared[1] = std.frame(head, bytes(changed))
        std.deframe(prepared[1])
        with self.assertRaisesRegex(ValueError, 'original object bytes'):
            driver.validate_pair(sample['native'], prepared, 0, std)

    def test_wrong_flag_and_incomplete_tail_are_rejected(self):
        samples, std, _ = driver.load_fixtures(0)
        sample = samples[0]
        with self.assertRaises(ValueError):
            driver.validate_pair(sample['native'], sample['prepared'], 1, std)
        with self.assertRaises(ValueError):
            driver.application([sample['prepared'][0]], std)


class BindingAndResetTests(unittest.TestCase):
    def test_constructor_resets_cover_both_children_and_structs(self):
        text, schema = reset_fixture()
        rows = support.register_resets(text, schema)
        self.assertEqual(len(rows), 12)
        work = next(row for row in rows if row['table'].endswith('.work.work'))
        self.assertEqual(list(work['fields'].values()), [0, 4])
        children = [row for row in rows if '.child_seen' in row['table']]
        self.assertEqual([list(row['fields'].values()) for row in children], [[0xffffffff], [0xffffffff]])

    def test_missing_child_or_wrong_source_sentinel_is_rejected(self):
        text, schema = reset_fixture()
        missing = copy.deepcopy(schema)
        missing['tables'] = [table for table in missing['tables'] if not table['name'].endswith('child_seen1_reg')]
        with self.assertRaisesRegex(ValueError, 'inventory'):
            support.register_resets(text, missing)
        with self.assertRaisesRegex(ValueError, 'reset mismatch'):
            support.register_resets(text.replace('(1,0xffffffff) child_seen1_reg', '(1,0) child_seen1_reg'), schema)

    def test_nonliteral_constructor_and_schema_width_drift_are_rejected(self):
        text, schema = reset_fixture()
        with self.assertRaisesRegex(ValueError, 'nonliteral'):
            support.register_resets(text.replace('(1,0) owner', '(1,2+2) owner'), schema)
        changed = copy.deepcopy(schema)
        changed['tables'][0]['data'][0]['singleton']['type']['width'] = 16
        with self.assertRaisesRegex(ValueError, 'ABI mismatch'):
            support.register_resets(text, changed)
        duplicate = copy.deepcopy(schema)
        duplicate['tables'].append(duplicate['tables'][0])
        with self.assertRaisesRegex(ValueError, 'duplicate compiled register'):
            support.register_resets(text, duplicate)

    def test_compiled_endpoint_parity(self):
        pp = ('const bit<16> x_SPLIT_TCP_DEST = 16w54321;\n'
              '(16w0x0800,4w4,4w5,8w6,16w20000,(bit<16>)54321,4w8,4w0,16w0,16w0x0101,16w0x080a)')
        self.assertEqual(support.compiled_port(pp), 54321)
        with self.assertRaisesRegex(ValueError, 'port mismatch'):
            support.compiled_port(pp.replace('(bit<16>)54321', '(bit<16>)59410'))

    def test_source_constructor_readback_is_required(self):
        text, schema = reset_fixture()
        rows = support.register_resets(text, schema)

        class Registers:
            def __init__(self):
                self.values = {}
            def register_write(self, name, index, fields, pipe):
                self.values[name, index] = {field: [value] for field, value in fields.items()}
            def register_read(self, name, index, pipe):
                return self.values[name, index]

        model = Registers()
        evidence = support.initialize_registers(model, rows)
        self.assertEqual(len(evidence), sum(row['size'] for row in rows))
        model.register_read = lambda *args, **kwargs: {'wrong.field': [0]}
        with self.assertRaisesRegex(ValueError, 'readback mismatch'):
            support.initialize_registers(model, rows)

    def test_namespace_and_live_endpoint_are_rejected_before_binding_access(self):
        base = dict(MODEL_GRPC='192.168.10.1:50052', OUT=str(Path('out').resolve()),
                    PORT_MAP=str(Path('build/response_only.inputs.json').resolve()), DEV_PORTS='9')
        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, 'runtime environment'):
                support.verify_runtime('build', 'out', 'net:[1]', [9], environ=base,
                                       netns='net:[2]', interfaces=['lo', 'veth18', 'veth19'])
            with self.assertRaisesRegex(ValueError, 'private model namespace'):
                support.verify_runtime('build', 'out', 'net:[2]', [9], environ=base,
                                       netns='net:[2]', interfaces=['lo', 'veth18', 'veth19'])
            with self.assertRaisesRegex(ValueError, 'private model namespace'):
                support.verify_runtime('build', 'out', 'net:[1]', [9], environ=base,
                                       netns='net:[2]', interfaces=['lo', 'eth0', 'veth18', 'veth19'])

    def test_current_namespace_socket_inventory_not_host_sysfs(self):
        env = dict(MODEL_GRPC='remote:50052')
        with patch.object(sys, 'platform', 'linux'), patch.object(
                support.socket, 'if_nameindex', return_value=[(1, 'lo'), (2, 'veth18'), (3, 'veth19')]), patch.object(
                support.os, 'listdir', side_effect=AssertionError('host sysfs must not be queried')):
            with self.assertRaisesRegex(ValueError, 'runtime environment'):
                support.verify_runtime('build', 'out', 'net:[1]', [9], environ=env, netns='net:[2]')

    def test_twelve_stage_physical_limit_not_four_stage_baseline(self):
        def context(prefix, stage):
            return dict(tables=[dict(name=prefix + '.state', table_type='stateful', direction='ingress',
                                     stage_tables=[dict(stage_number=stage)]),
                                dict(name='egress', direction='egress', stage_tables=[dict(stage_number=11)])])
        contexts = {'p0': context('n_Ingress', 11), 'p1': context('t_Ingress', 11)}
        layout = support.physical_layout(contexts)
        self.assertEqual(layout['occupied_stages']['p1/egress'], [11])
        overflow = copy.deepcopy(contexts)
        overflow['p1']['tables'][1]['stage_tables'][0]['stage_number'] = 12
        with self.assertRaisesRegex(ValueError, 'physical placement'):
            support.physical_layout(overflow)
        duplicate = copy.deepcopy(contexts)
        duplicate['p1']['tables'][0]['stage_tables'].append(dict(stage_number=10))
        with self.assertRaisesRegex(ValueError, 'T state audit'):
            support.physical_layout(duplicate)


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.parts = [bytes(i & 255 for i in range(316)), bytes(range(64, 157))]
        self.ack = packet()

    def records(self):
        rows = [prepared(i, part) for i, part in enumerate(self.parts)]
        rows += [dict(pipe=0, port=64, ordinal=2, t_units=100,
                      frame=(self.ack + bytes(4)).hex(), actions=[]),
            dict(pipe=1, port=180, ordinal=3, t_units=100,
                frame=(struct.pack('!IIIBBH', 4, 0x12345678, 9, 10, 128, 0)
                       + self.ack + bytes(4)).hex(), actions=['t_Ingress.hold_ack']),
            dict(pipe=1, port=182, ordinal=4, t_units=102,
                frame=(struct.pack('!BBHI', 14, 0, 33, 4) + self.ack + bytes(4)).hex(),
                actions=['t_Ingress.release_ack_commit'])]
        return rows + [held(i, part) for i, part in enumerate(self.parts)]

    def proof(self, rows=None, ack=None):
        return driver.timing_proof(self.records() if rows is None else rows,
            self.parts, 10, 256, self.ack if ack is None else ack)

    def test_shared_threshold_and_unit_conversion(self):
        proof = self.proof()
        self.assertEqual(proof['first_to_completion_ns'], 512)
        self.assertEqual(proof['configured_gap_units'], 10)
        self.assertEqual(proof['release'][1]['port'], 182)
        self.assertEqual(proof['release'][1]['actions'], ['t_Ingress.release_split_response'])
        self.assertEqual(proof['prepared'][0]['generation'], 0x12345678)
        self.assertEqual(proof['held_t_generation'], 33)

    def test_foreign_held_epoch_generation_and_tag_cannot_borrow_payload(self):
        rows = self.records()
        for child in (0, 1):
            rows[5 + child]['frame'] = held(child, self.parts[child], epoch=999,
                                           tag=777, generation=99)['frame']
        with self.assertRaisesRegex(AssertionError, 'identity'):
            self.proof(rows)

    def test_early_release_missing_commit_and_restarted_tail_fail(self):
        early = self.records()
        early[5]['t_units'] = 110
        with self.assertRaisesRegex(AssertionError, 'threshold'):
            self.proof(early)
        missing = self.records()
        del missing[4]
        with self.assertRaisesRegex(AssertionError, 'one actual ACK'):
            self.proof(missing)
        restarted = self.records()
        rewait = dict(restarted[-1], ordinal=6, actions=['t_Ingress.rewait_response'])
        restarted.insert(6, rewait)
        restarted[-1]['ordinal'] = 7
        with self.assertRaisesRegex(AssertionError, 'first eligible'):
            self.proof(restarted)

    def test_genuine_ack_checksum_and_native_interval_are_required(self):
        bad = bytearray(self.ack)
        bad[-1] ^= 1
        with self.assertRaisesRegex(AssertionError, 'checksum'):
            self.proof(ack=bytes(bad))
        with self.assertRaisesRegex(AssertionError, 'matching public ACK'):
            self.proof(ack=packet(seq=900002))
        for row_index, offset in ((3, 11), (4, 7), (6, 3), (6, 19)):
            rows = self.records()
            raw = bytearray.fromhex(rows[row_index]['frame'])
            raw[offset] ^= 1
            rows[row_index]['frame'] = raw.hex()
            with self.assertRaises(AssertionError):
                self.proof(rows)

    def test_static_log_order_supplies_missing_ordinals_without_mutation(self):
        rows = self.records()
        for row in rows:
            del row['ordinal']
        original = copy.deepcopy(rows)
        proof = self.proof(rows)
        self.assertEqual(proof['ack_public_ordinal'], 2)
        self.assertEqual(proof['release'][1]['ordinal'], 6)
        self.assertEqual(rows, original)

    def test_partially_written_prepared_entry_is_not_ready_or_a_passing_proof(self):
        rows = self.records()
        rows[0]['frame'] = rows[0]['frame'][:256]
        self.assertEqual(set(driver.prepared_rows(rows, self.parts)), {1})
        with self.assertRaises(driver.TimingUnexercised):
            self.proof(rows)


class CompatibilityTests(unittest.TestCase):
    def test_python38_syntax(self):
        for name in ('model_functional_read.py', 'functional_model_support.py'):
            path = Path(__file__).with_name(name)
            ast.parse(path.read_text(), filename=str(path), feature_version=(3, 8))

    def test_size_rows_keep_e_and_x_in_agreement(self):
        class Rows:
            def e_conn_rows(self, slot, outstation, master, pad_enable=True, **kwargs):
                return [('E', pad_enable)]
            def p1_pad_rows(self, outstation, master, enabled):
                return [('x', True)] if enabled else []
        selected = driver.SizeRows(Rows(), False)
        self.assertEqual(selected.e_conn_rows(0, None, None), [('E', False)])
        self.assertEqual(selected.p1_pad_rows(None, None, True), [])


if __name__ == '__main__':
    unittest.main()
