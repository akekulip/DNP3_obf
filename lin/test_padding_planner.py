"""Offline construction tests; these do not establish receiver or P4 support."""
import json
import itertools
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / 'scripts/model'))

import dnp3_std as std
import padding_planner as planner


def object_bytes(gv, start=0, count=1, qualifier=0, value=None):
    width = 1 if qualifier == 0 else 2
    size = std.OBJECT_SIZE[gv]
    point = value if value is not None else bytes([1]) + bytes(size - 1)
    return (bytes([*gv, qualifier]) + start.to_bytes(width, 'little') +
            (start + count - 1).to_bytes(width, 'little') + point * count)


def response(objects, sequence=0, app_control=0xc0):
    app = bytes([app_control, 0x81, 0, 0]) + b''.join(objects)
    return encode_app(app, sequence)


def encode_app(app, sequence=0):
    out = []
    chunks = [app[i:i + 249] for i in range(0, len(app), 249)]
    for i, chunk in enumerate(chunks):
        th = ((sequence + i) & 63) | (0x40 if i == 0 else 0) | (0x80 if i == len(chunks) - 1 else 0)
        user = bytes([th]) + chunk
        out.append(std.frame(bytes.fromhex('0564004401000000')[:2] +
                             bytes([len(user) + 5]) + bytes.fromhex('4401000000'), user))
    return b''.join(out)


def app_bytes(encoded):
    frames = planner.split_frames(encoded)
    fragments, events = std.reassemble(frames)
    assert not events and len(fragments) == 1
    return fragments[0][0]


def target_for_added(native, added):
    return len(encode_app(app_bytes(native) + bytes(added)))


class InventoryTests(unittest.TestCase):
    def test_reports_complete_object_spans_and_crc_blocks(self):
        native = response([object_bytes((1, 2), count=3), object_bytes((20, 1))])
        result = planner.inventory(native)
        self.assertEqual(result['status'], 'valid')
        self.assertEqual([(o['group'], o['variation'], o['point_octets']) for o in result['objects']],
                         [(1, 2, 1), (20, 1, 5)])
        self.assertEqual(result['objects'][0]['application_interval'], [4, 12])
        self.assertEqual(result['objects'][1]['data_interval'], [17, 22])
        self.assertTrue(result['frames'][0]['header_crc']['verified'])
        self.assertEqual(sum(b['data_octets'] for b in result['frames'][0]['data_crcs']), 23)

    def test_rejects_crc_corruption_truncation_and_non_frames(self):
        native = response([object_bytes((1, 2))])
        for bad in (native[:-1], native[:12], native[:10] + bytes([native[10] ^ 1]) + native[11:],
                    b'not a DNP3 frame'):
            with self.subTest(bad=bad.hex()):
                self.assertEqual(planner.inventory(bad)['status'], 'unsupported')

    def test_rejects_event_control_unsolicited_and_confirmed_series(self):
        event = bytes.fromhex('020117010001')
        command = bytes.fromhex('0c01170101') + bytes(11)
        for objects, ac in (([event], 0xc0), ([command], 0xc0),
                            ([object_bytes((1, 2))], 0xd0),
                            ([object_bytes((1, 2))], 0xe0),
                            ([object_bytes((1, 2))], 0x80)):
            self.assertEqual(planner.inventory(response(objects, app_control=ac))['status'], 'unsupported')


class PlannerTests(unittest.TestCase):
    def test_malformed_options_return_unsupported(self):
        native = response([object_bytes((1, 2))])
        cases = ({'reserved_range': None}, {'qualifiers': None},
                 {'reserved_range': (1024.0, 4095.0)},
                 {'reserved_range': (False, 4095)},
                 {'reserved_range': ('1024', '4095')},
                 {'qualifiers': (True,)})
        for options in cases:
            with self.subTest(options=options):
                result = planner.plan_padding(native, target_for_added(native, 8), **options)
                self.assertEqual(result['status'], 'unsupported')
                json.dumps(result)

    def test_every_catalogue_type_can_synthesize_a_reserved_zero_point(self):
        for gv, (width, flagged) in planner.CATALOGUE.items():
            for flag in (0, 1):
                with self.subTest(type=gv, flag=flag):
                    native = response([object_bytes(gv)])
                    result = planner.plan_padding(native, target_for_added(native, 7 + width),
                                                  permitted_types=(gv,), max_points=1,
                                                  max_headers=1, padding_octet=flag)
                    self.assert_valid_preservation(native, result)
                    output = bytes.fromhex(result['output_hex'])
                    points = std.check_read_response(std.fragment_user(app_bytes(output)))[1]
                    added = [point for point in points if point[2] == 1024]
                    self.assertEqual(len(added), 1)
                    self.assertEqual(added[0][3], (bytes([flag]) if flagged else b'')
                                     + b'\x00' * (width - int(flagged)))

    def assert_valid_preservation(self, native, result):
        self.assertEqual(result['status'], 'valid', result.get('reason'))
        output = bytes.fromhex(result['output_hex'])
        self.assertEqual(len(output), result['target'])
        before = std.check_read_response(std.fragment_user(app_bytes(native)))[1]
        after = std.check_read_response(std.fragment_user(app_bytes(output)))[1]
        synthetic = {(p['group'], p['variation'], i) for p in result['insertions']
                     for i in range(p['first_index'], p['last_index'] + 1)}
        self.assertEqual([p for p in after if p[:3] not in synthetic], before)
        self.assertEqual(app_bytes(output)[:4], app_bytes(native)[:4])
        self.assertTrue(result['validation']['original_point_bytes_preserved'])
        for mapping in result['application_byte_mapping']:
            a, b = mapping['native_application_interval']
            c, d = mapping['output_application_interval']
            self.assertEqual(app_bytes(native)[a:b], app_bytes(output)[c:d])
        json.dumps(result)

    def test_existing_type_preferred_to_fewer_points_of_new_type(self):
        native = response([object_bytes((1, 2))])
        result = planner.plan_padding(native, target_for_added(native, 12))
        self.assert_valid_preservation(native, result)
        self.assertEqual([(o['group'], o['variation'], o['point_count']) for o in result['insertions']],
                         [(1, 2, 5)])
        self.assertEqual(result['objective']['new_types'], 0)

    def test_combines_existing_types_before_fallback(self):
        native = response([object_bytes((20, 1)), object_bytes((30, 4))])
        result = planner.plan_padding(native, target_for_added(native, 26))
        self.assert_valid_preservation(native, result)
        self.assertEqual({(o['group'], o['variation']) for o in result['insertions']}, {(20, 1), (30, 4)})
        self.assertEqual(sum(o['point_count'] for o in result['insertions']), 3)
        self.assertEqual(result['objective']['new_types'], 0)

    def test_repeated_headers_of_existing_type_precede_a_new_type(self):
        native = response([object_bytes((20, 1))])
        result = planner.plan_padding(native, target_for_added(native, 24))
        self.assert_valid_preservation(native, result)
        self.assertEqual([(o['group'], o['variation'], o['point_count']) for o in result['insertions']],
                         [(20, 1, 1), (20, 1, 1)])
        self.assertEqual([o['first_index'] for o in result['insertions']], [1024, 1025])
        self.assertEqual(result['objective']['new_types'], 0)

    def test_new_type_only_after_existing_tier_is_unreachable(self):
        native = response([object_bytes((20, 1))])
        target = target_for_added(native, 9)
        blocked = planner.plan_padding(native, target, permitted_types=((20, 1),))
        self.assertEqual(blocked['status'], 'unreachable')
        result = planner.plan_padding(native, target)
        self.assert_valid_preservation(native, result)
        self.assertEqual(result['objective']['new_types'], 1)
        # Two unflagged INT16 bytes use fewer points than two one-byte flags.
        self.assertEqual([(o['group'], o['variation'], o['point_count']) for o in result['insertions']],
                         [(30, 4, 1)])

    def test_extends_only_a_contiguous_reserved_range(self):
        native = response([object_bytes((1, 2), start=1023, qualifier=1, value=b'\x81')])
        result = planner.plan_padding(native, target_for_added(native, 2))
        self.assert_valid_preservation(native, result)
        self.assertEqual(result['insertions'][0]['kind'], 'extend')
        self.assertEqual(result['insertions'][0]['first_index'], 1024)
        self.assertEqual(result['objective']['additional_object_headers'], 0)
        self.assertFalse(result['validation']['original_object_headers_unchanged'])

    def test_qualifier_promotion_preserves_values(self):
        native = response([object_bytes((1, 2), start=255, value=b'\x81')])
        result = planner.plan_padding(native, target_for_added(native, 3), reserved_range=(256, 260))
        self.assert_valid_preservation(native, result)
        self.assertEqual(result['insertions'][0]['qualifier'], 1)
        self.assertEqual(result['insertions'][0]['point_count'], 1)

    def test_extension_and_same_type_additional_header_can_combine(self):
        native = response([object_bytes((20, 1), start=1023, qualifier=1, value=bytes.fromhex('8101020304'))])
        result = planner.plan_padding(native, target_for_added(native, 17))
        self.assert_valid_preservation(native, result)
        self.assertEqual([o['kind'] for o in result['insertions']], ['extend', 'append'])
        self.assertEqual([o['first_index'] for o in result['insertions']], [1024, 1025])
        self.assertEqual(result['objective']['new_types'], 0)

    def test_one_byte_range_and_exact_impossible_targets(self):
        native = response([object_bytes((1, 2))])
        result = planner.plan_padding(native, target_for_added(native, 6), reserved_range=(128, 255))
        self.assert_valid_preservation(native, result)
        self.assertEqual(result['insertions'][0]['qualifier'], 0)
        self.assertEqual(planner.plan_padding(native, len(native) + 1)['status'], 'unreachable')
        self.assertEqual(planner.plan_padding(native, len(native) - 1)['status'], 'unreachable')

    def test_reservation_conflicts_and_declared_bounds(self):
        native = response([object_bytes((1, 2))])
        target = target_for_added(native, 12)
        cases = [dict(max_points=0), dict(max_headers=0), dict(max_app_bytes=6), dict(max_frames=0),
                 dict(reserved_range=(1025, 1024)), dict(permitted_types=((12, 1),)),
                 dict(padding_octet=2)]
        for options in cases:
            with self.subTest(options=options):
                self.assertIn(planner.plan_padding(native, target, **options)['status'],
                              ('unreachable', 'unsupported'))
        reserved = response([object_bytes((1, 2), start=1024, qualifier=1)])
        self.assertEqual(planner.plan_padding(reserved, target_for_added(reserved, 8))['status'], 'unsupported')

    def test_crc_boundary_sequence_wrap_and_determinism(self):
        native = response([object_bytes((1, 2), count=240)], sequence=63)
        target = target_for_added(native, 12)
        first = planner.plan_padding(native, target)
        self.assert_valid_preservation(native, first)
        self.assertEqual([f['transport']['sequence'] for f in first['frames']], [63, 0])
        self.assertEqual(first, planner.plan_padding(native, target))

    def test_small_bounded_search_agrees_with_independent_exhaustive_constructions(self):
        native = response([object_bytes((20, 1)), object_bytes((30, 4))])
        native_app = app_bytes(native)
        types = ((1, 2), (20, 1), (30, 4))
        expected = {}
        for headers in (1, 2):
            for groups in itertools.product(types, repeat=headers):
                for counts in itertools.product(range(1, 5), repeat=headers):
                    if sum(counts) > 4:
                        continue
                    next_index, blocks = {gv: 1024 for gv in types}, []
                    for gv, count in zip(groups, counts):
                        blocks.append(object_bytes(gv, next_index[gv], count, 1, bytes(std.OBJECT_SIZE[gv])))
                        next_index[gv] += count
                    app = native_app + b''.join(sorted(blocks))
                    output = encode_app(app)
                    score = (int((1, 2) in groups), headers, sum(counts), app)
                    previous = expected.get(len(output))
                    if previous is None or score < previous[0]:
                        expected[len(output)] = (score, output)
        for target in range(len(native) + 1, len(native) + 46):
            with self.subTest(target=target):
                result = planner.plan_padding(native, target, permitted_types=types, max_headers=2, max_points=4)
                if target in expected:
                    self.assertEqual(result['status'], 'valid', result.get('reason'))
                    self.assertEqual(bytes.fromhex(result['output_hex']), expected[target][1])
                else:
                    self.assertEqual(result['status'], 'unreachable')

    def relay_natives(self):
        templates = json.loads((ROOT / 'tests/fixtures/vectors/two_read_templates_relay.json').read_text())
        return [(name, item) for variant in templates['variants'].values() for name, item in variant['classes'].items()]

    def test_prefix_placement_restricted_to_g1v2_is_the_c72_switch_construction(self):
        # The switch's existing images are exactly Dr. Lin's procedure with the prefix placement and G1V2 only
        import read_policy_expect
        # The 0x01 (ONLINE) case read c76's constants_two_read_relay_online.json, which was set aside with c76's other
        # uncommitted work in Archive/c76_wip/ on 4 Nov 2026; b12 pads with 0x00 (Dr. Lin), the case kept here.
        for octet, filename in ((0, 'constants_two_read_relay.json'),):
            constants = json.loads((ROOT / 'tests/fixtures/vectors' / filename).read_text())
            by_size = {s['native_total']: s for s in constants['shapes'].values()}
            for _, item in self.relay_natives():
                native = bytes.fromhex(item['native'])
                shape = by_size[len(native)]
                result = planner.plan_padding(native, shape['target'], padding_octet=octet, placement='prefix',
                                              permitted_types=[(1, 2)])
                self.assert_valid_preservation(native, result)
                self.assertEqual(result['construction'], 'prefix-switch')
                self.assertEqual(bytes.fromhex(result['output_hex']), read_policy_expect.construct(native, shape))
                self.assertEqual(result['switch']['link_crc_delta'], shape['link_crc_delta'])
                if octet == 0:
                    self.assertEqual(result['output_hex'], item['expected'])

    def test_boundary_images_cross_one_link_frame_with_existing_groups(self):
        want = {91: (293, [202, 91], (1, 2), 0xaf), 134: (294, [160, 134], (30, 4), 0x89)}
        for _, item in self.relay_natives():
            native = bytes.fromhex(item['native'])
            target, frames, gv, link_len = want[len(native)]
            self.assertEqual(planner.target_policy(native)['supported_target'], target)
            result = planner.plan_padding(native, target, placement='prefix')
            self.assert_valid_preservation(native, result)
            self.assertGreater(result['output_total'], 292)
            self.assertEqual(result['switch']['frames'], frames)
            self.assertEqual(result['switch']['prefix_link_len'], link_len)
            self.assertEqual([(i['group'], i['variation']) for i in result['insertions']], [gv])
            self.assertFalse(any(i['new_type'] for i in result['insertions']))      # step 3 sufficed
            self.assertTrue(all(b['all_zero'] for b in result['switch']['prefix_blocks']))
            self.assertEqual(result['switch']['continuation_slot_hex'], '00000000')
            out = bytes.fromhex(result['output_hex'])
            prefix = result['switch']['prefix_octets']
            self.assertEqual(out[prefix + 10 + 18:], native[10 + 18:])           # native bytes after block 0 unchanged

    def test_unbuildable_targets_say_why(self):
        native = bytes.fromhex(self.relay_natives()[0][1]['native'])
        odd = planner.plan_padding(native, len(native) + 201, placement='prefix')
        self.assertEqual(odd['status'], 'unreachable')
        self.assertIn('odd prefix', odd['reason'])
        gap = next(t for t in range(len(native) + 2, len(native) + 300, 2)
                   if planner._prefix_geometry(len(native), t)[0] is None)
        self.assertIn('framing gap', planner.plan_padding(native, gap, placement='prefix')['reason'])

    def test_transport_sequence_wraps_and_fir_moves_to_the_prefix(self):
        native = response([object_bytes((1, 2), count=16), object_bytes((30, 1), count=8)], sequence=63)
        result = planner.plan_padding(native, planner.target_policy(native)['supported_target'], placement='prefix')
        self.assert_valid_preservation(native, result)
        out = bytes.fromhex(result['output_hex'])
        frames = planner.split_frames(out)
        self.assertEqual(std.deframe(frames[0])[1][0], std.FIR | 63)
        self.assertEqual(std.deframe(frames[1])[1][0], std.FIN | 0)

    def test_target_policy_is_deterministic(self):
        native = bytes.fromhex(self.relay_natives()[0][1]['native'])
        self.assertEqual(planner.target_policy(native), planner.target_policy(native))


class SplitTests(unittest.TestCase):
    assert_valid_preservation = PlannerTests.assert_valid_preservation
    @classmethod
    def setUpClass(cls):
        cls.archive = json.loads((ROOT / 'evidence/archive/read_complete_01__vectors__segmented_vectors.json').read_text())

    def test_all_archive_samples_both_padding_values_and_continuation(self):
        for number, sample in enumerate(self.archive['samples']):
            native = bytes.fromhex(sample['native'])
            for octet in (0, 1):
                with self.subTest(number=number, octet=octet):
                    result = planner.construct_split([native[:292], native[292:]], padding_octet=octet)
                    self.assert_valid_preservation(native, result)
                    self.assertEqual(result['native_piece_lengths'], [292, 85])
                    self.assertEqual(result['output_piece_lengths'], [316, 93])
                    self.assertEqual([f['wire_octets'] for f in result['frames']], [24, 292, 93])
                    self.assertEqual(result['native_application_octets'], 313)
                    self.assertEqual(result['output_application_octets'], 332)
                    self.assertEqual([m['expansion'] for m in result['stream_mapping']], [24, 8])
                    for mapping in result['application_byte_mapping']:
                        self.assertEqual(mapping['native_child'], mapping['output_child'])
                    counter = next(o for o in result['inventory']['objects'] if o['group'] == 20)
                    self.assertEqual(counter['data_interval'], [245, 285])
                    self.assertTrue(counter['data_interval'][0] < 249 < counter['data_interval'][1])

    def test_split_sequence_wrap_and_single_application_header(self):
        native = bytes.fromhex(self.archive['samples'][0]['native'])
        frames = planner.split_frames(native)
        wrapped = []
        for index, frame in enumerate(frames):
            head, user = std.deframe(frame)
            user = bytes([(user[0] & 0xc0) | ((63 + index) & 63)]) + user[1:]
            wrapped.append(std.frame(head, user))
        result = planner.construct_split(wrapped)
        self.assert_valid_preservation(b''.join(wrapped), result)
        self.assertEqual([f['transport']['sequence'] for f in result['frames']], [63, 0, 1])
        self.assertEqual([(f['transport']['fir'], f['transport']['fin']) for f in result['frames']],
                         [(True, False), (False, False), (False, True)])
        self.assertTrue(result['validation']['single_application_header'])

    def test_unsupported_piece_cuts_shapes_and_bad_crc_fail_closed(self):
        native = bytes.fromhex(self.archive['samples'][0]['native'])
        for pieces in ([native], [native[:291], native[291:]], [native[:292], native[292:-1]],
                       [native[292:], native[:292]], [response([object_bytes((1, 2))])] ):
            self.assertEqual(planner.construct_split(pieces)['status'], 'unsupported')

    def test_historical_prefix_only_is_diagnostic_not_both_piece_success(self):
        sample = self.archive['samples'][0]
        old = bytes.fromhex(sample['expected'])
        old_app = app_bytes(old)
        self.assertEqual(len(old), 401)
        self.assertEqual(len(old_app), 324)
        result = planner.construct_split([bytes.fromhex(sample['native'])[:292], bytes.fromhex(sample['native'])[292:]])
        self.assertEqual(result['target'], 409)
        self.assertNotEqual(result['output_hex'], sample['expected'])


if __name__ == '__main__':
    unittest.main()


class CommonSplitTest(unittest.TestCase):
    """Philip's decision (4 Nov): equal size AND equal frame split for the integrity READ, original points kept and no
    fictitious points. placement='split' serializes into a declared frame-size list, here 147 + 147 = 294."""
    DEVICES = {name: json.loads((ROOT / 'devices' / ('schweitzer_%s.json' % mac)).read_text())
               for name, mac in (('SEL-751', '0030a7024ca2'), ('SEL-787', '0030a7232fea'))}

    def native(self, name):
        return bytes.fromhex(self.DEVICES[name]['identity']['natives']['integrity']['native_hex'])

    def test_both_relays_reach_147_plus_147_with_their_points_unchanged(self):
        splits, headers = {}, {}
        for name in self.DEVICES:
            native = self.native(name)
            result = planner.plan_padding(native, 294, placement='split', frames=(147, 147))
            self.assertEqual(result['status'], 'valid', result.get('reason'))
            self.assertEqual((result['construction'], result['output_total']), ('split-leading', 294))
            output = bytes.fromhex(result['output_hex'])
            frames = planner.split_frames(output)
            self.assertEqual([len(f) for f in frames], [147, 147])
            users = [std.deframe(f)[1] for f in frames]
            self.assertEqual([u[0] & (std.FIR | std.FIN) for u in users], [std.FIR, std.FIN])
            self.assertEqual((users[1][0] - users[0][0]) & 63, 1)                 # consecutive transport sequence
            before, after = planner.inventory(native), planner.inventory(output)
            # the switch's object order: one leading padding object at reserved indices, then the native objects
            # byte for byte (the master's codec requires padding to lead: dnp3_codec.validate_response)
            native_objects = [o['original_hex'] for o in before['objects']]
            self.assertEqual([o['original_hex'] for o in after['objects'][1:]], native_objects)
            self.assertGreaterEqual(after['objects'][0]['first_index'], 1024)
            v = result['validation']
            self.assertTrue(v['original_point_bytes_preserved'] and v['original_object_headers_unchanged'] and
                            v['all_lengths_and_crcs_valid'])
            splits[name] = [f['wire_octets'] for f in after['frames']]
            headers[name] = [o['header_hex'] for o in after['objects']]
        self.assertEqual(splits['SEL-751'], splits['SEL-787'])                    # the frame split is common
        self.assertNotEqual(headers['SEL-751'], headers['SEL-787'])               # headers differ: stated, not hidden

    def test_a_split_that_cannot_be_framed_or_summed_is_refused(self):
        native = self.native('SEL-787')
        cases = (((147, 146), 'sum'), ((265, 29), '29'), ((), 'frames'))
        for frames, needle in cases:
            result = planner.plan_padding(native, 294, placement='split', frames=frames)
            self.assertNotEqual(result['status'], 'valid', frames)
            self.assertIn(needle, result['reason'], frames)
        other = planner.plan_padding(native, 294, placement='prefix', frames=(147, 147))   # frames only with split
        self.assertEqual(other['status'], 'unsupported')
        self.assertIn('split', other['reason'])
