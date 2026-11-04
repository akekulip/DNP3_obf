"""Bounded, offline READ padding constructions using the independent DNP3 checker.

The catalogue is software scope, not advertised P4 or receiver support. Reserved
indices are an explicit fixture contract. Values are zero; flagged objects use
the selected 0x00 or 0x01 flag octet. Events and commands are never synthesized.
"""
import argparse
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts/model'))
import dnp3_std as std

CATALOGUE = {
    (1, 2): (1, True), (10, 2): (1, True),
    (20, 1): (5, True), (20, 2): (3, True),
    (30, 1): (5, True), (30, 2): (3, True), (30, 3): (4, False),
    (30, 4): (2, False), (30, 5): (5, True),
}


class Unsupported(ValueError):
    pass


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def split_frames(stream):
    """Require complete link frames; never treat a TCP cut as a link boundary."""
    result, offset = [], 0
    while offset < len(stream):
        if stream[offset:offset + 2] != b'\x05\x64' or len(stream) - offset < 10:
            raise Unsupported('incomplete link header or non-DNP3 input')
        user_length = stream[offset + 2] - 5
        if not 2 <= user_length <= 250:
            raise Unsupported('transport segment must carry 1..249 application octets')
        length = std.frame_length(user_length)
        if offset + length > len(stream):
            raise Unsupported('TCP piece cuts inside a link frame')
        frame = stream[offset:offset + length]
        std.deframe(frame)
        result.append(frame)
        offset += length
    if not result:
        raise Unsupported('empty response')
    return result


def _parts(native):
    parts = (bytes(native),) if isinstance(native, (bytes, bytearray)) else tuple(native)
    if not parts or len(parts) > 2 or any(not isinstance(p, bytes) for p in parts):
        raise Unsupported('supply one or two byte-string TCP payload pieces')
    if sum(map(len, parts)) > 20000:
        raise Unsupported('input exceeds the bounded 20,000-octet decoder scope')
    return parts


def _decode(native):
    parts = _parts(native)
    frames, locations = [], []
    for child, part in enumerate(parts):
        offset = 0
        for frame in split_frames(part):
            locations.append((child, offset))
            frames.append(frame)
            offset += len(frame)
    if len(frames) > 64:
        raise Unsupported('more than 64 link frames outside decoder scope')
    heads = [std.deframe(f)[0] for f in frames]
    if any(h[3:] != heads[0][3:] for h in heads):
        raise Unsupported('link control or addresses change within the fragment')
    fragments, events = std.reassemble(frames)
    if events or len(fragments) != 1:
        raise Unsupported('require one complete transport series: ' + '; '.join(events))
    app = fragments[0][0]
    if len(app) < 4 or app[0] & 0xf0 != 0xc0 or app[1] != 0x81:
        raise Unsupported('require one solicited, unconfirmed, FIR/FIN application response')
    _, points = std.check_read_response(std.fragment_user(app))
    objects, offset = [], 4
    for group, variation, qualifier, values in std.parse_objects(app[4:], response=True):
        gv = (group, variation)
        if gv not in CATALOGUE or qualifier not in (0, 1):
            raise Unsupported('only the declared static catalogue with range qualifiers is supported')
        width = 1 if qualifier == 0 else 2
        header_end = offset + 3 + 2 * width
        end = header_end + len(values) * CATALOGUE[gv][0]
        objects.append(dict(group=group, variation=variation, qualifier=qualifier,
                            first_index=values[0][0], last_index=values[-1][0],
                            point_count=len(values), point_octets=CATALOGUE[gv][0],
                            application_interval=[offset, end], data_interval=[header_end, end],
                            header_hex=app[offset:header_end].hex(), original_hex=app[offset:end].hex()))
        offset = end
    return dict(parts=parts, frames=frames, locations=locations, app=app,
                objects=objects, points=points, sequence=fragments[0][2])


def _frame_records(decoded, origins=None):
    records, app_offset = [], 0
    for index, (frame, (child, wire_offset)) in enumerate(zip(decoded['frames'], decoded['locations'])):
        head, user = std.deframe(frame)
        origin = origins[index] if origins else None
        old_head, old_user = std.deframe(origin) if origin else (None, None)
        data_crcs = []
        for block, start in enumerate(range(0, len(user), 16)):
            data = user[start:start + 16]
            crc_offset = 10 + block * 18 + len(data)
            old_data = old_user[start:start + 16] if old_user is not None else None
            provenance = ('input' if origins is None else 'new' if not old_data else
                          'retained' if old_data == data else 'updated')
            data_crcs.append(dict(data_octets=len(data), user_interval=[start, start + len(data)],
                                  wire_interval=[wire_offset + crc_offset, wire_offset + crc_offset + 2],
                                  crc_hex=frame[crc_offset:crc_offset + 2].hex(),
                                  provenance=provenance, verified=True))
        records.append(dict(index=index, child=child, wire_interval=[wire_offset, wire_offset + len(frame)],
                            wire_octets=len(frame), user_octets=len(user),
                            application_interval=[app_offset, app_offset + len(user) - 1],
                            link_header_hex=head.hex(),
                            header_crc=dict(crc_hex=frame[8:10].hex(), verified=True,
                                            provenance='input' if origins is None else 'new' if origin is None else
                                            'retained' if old_head == head else 'updated'),
                            transport=dict(sequence=user[0] & 63, fir=bool(user[0] & std.FIR),
                                           fin=bool(user[0] & std.FIN)), data_crcs=data_crcs))
        app_offset += len(user) - 1
    return records


def _inventory(decoded):
    return dict(status='valid', native_total=sum(map(len, decoded['parts'])),
                application_octets=len(decoded['app']), application_header_hex=decoded['app'][:4].hex(),
                sequence=decoded['sequence'], objects=decoded['objects'],
                piece_lengths=list(map(len, decoded['parts'])), frames=_frame_records(decoded))


def inventory(native):
    """Inventory a complete fragment, including object/data spans and verified CRCs."""
    try:
        return _inventory(_decode(native))
    except (ValueError, IndexError, TypeError, struct.error) as error:
        return dict(status='unsupported', reason=str(error))


def _application_positions(decoded):
    positions = []
    for frame, (child, wire_offset) in zip(decoded['frames'], decoded['locations']):
        _, user = std.deframe(frame)
        positions.extend((child, wire_offset + 10 + (i // 16) * 18 + i % 16)
                         for i in range(1, len(user)))
    return positions


def _byte_mapping(before, after, app_map):
    old_positions, new_positions = _application_positions(before), _application_positions(after)
    mappings = []
    for old, new in enumerate(app_map):
        if new is None:
            continue                 # an explicitly extended range header was rewritten
        if before['app'][old] != after['app'][new]:
            raise AssertionError('original byte changed')
        old_child, old_wire = old_positions[old]
        new_child, new_wire = new_positions[new]
        if mappings:
            last = mappings[-1]
            if (last['native_child'], last['output_child'], last['native_application_interval'][1],
                    last['output_application_interval'][1], last['native_wire_interval'][1],
                    last['output_wire_interval'][1]) == (old_child, new_child, old, new, old_wire, new_wire):
                for field in ('native_application_interval', 'output_application_interval',
                              'native_wire_interval', 'output_wire_interval'):
                    last[field][1] += 1
                continue
        mappings.append(dict(native_child=old_child, output_child=new_child,
                             native_application_interval=[old, old + 1], output_application_interval=[new, new + 1],
                             native_wire_interval=[old_wire, old_wire + 1], output_wire_interval=[new_wire, new_wire + 1]))
    return mappings


def _manifest(before, output_parts, insertions, app_map, construction, origins=None,
              preserve_children=False, headers_unchanged=True):
    after = _decode(output_parts)
    synthetic = {(p['group'], p['variation'], i) for p in insertions
                 for i in range(p['first_index'], p['last_index'] + 1)}
    if len(synthetic) != sum(p['point_count'] for p in insertions):
        raise AssertionError('synthetic ranges overlap')
    retained = [p for p in after['points'] if p[:3] not in synthetic]
    if retained != before['points'] or after['app'][:4] != before['app'][:4]:
        raise AssertionError('original header or ordered measurements changed')
    if {p[:3] for p in after['points']} != {p[:3] for p in before['points']} | synthetic:
        raise AssertionError('undeclared output point')
    mappings = _byte_mapping(before, after, app_map)
    same_children = all(m['native_child'] == m['output_child'] for m in mappings)
    if preserve_children and not same_children:
        raise AssertionError('original bytes moved between TCP children')
    old_stream, new_stream = b''.join(before['parts']), b''.join(output_parts)
    stream_mapping, native_start, output_start = [], 0, 0
    if len(before['parts']) == len(output_parts):
        for child, (old, new) in enumerate(zip(before['parts'], output_parts)):
            stream_mapping.append(dict(child=child, native_interval=[native_start, native_start + len(old)],
                                       output_interval=[output_start, output_start + len(new)],
                                       expansion=len(new) - len(old)))
            native_start += len(old)
            output_start += len(new)
    def accounting(decoded):
        return dict(application=len(decoded['app']), transport_headers=len(decoded['frames']),
                    link_headers_including_header_crcs=10 * len(decoded['frames']),
                    data_block_crcs=sum(2 * ((len(std.deframe(f)[1]) + 15) // 16) for f in decoded['frames']),
                    tcp_payload=sum(map(len, decoded['parts'])))

    return dict(status='valid', construction=construction, target=len(new_stream),
                native_total=len(old_stream), output_total=len(new_stream),
                native_sha256=_sha(old_stream), output_sha256=_sha(new_stream), output_hex=new_stream.hex(),
                native_piece_lengths=list(map(len, before['parts'])),
                output_piece_lengths=list(map(len, output_parts)),
                output_piece_hex=[p.hex() for p in output_parts],
                native_application_octets=len(before['app']), output_application_octets=len(after['app']),
                byte_accounting=dict(native=accounting(before), prepared=accounting(after)),
                inventory=_inventory(before),
                frames=_frame_records(after, origins if origins is not None else [None] * len(after['frames'])),
                insertions=insertions,
                stream_mapping=stream_mapping, application_byte_mapping=mappings,
                mapping_scope='relative TCP payload boundaries and exact retained application-byte spans; '
                              'not a TCP ACK-translation implementation',
                validation=dict(checked_by='scripts/model/dnp3_std.py', original_point_bytes_preserved=True,
                                original_object_headers_unchanged=headers_unchanged,
                                single_application_header=True, original_bytes_stay_in_children=same_children,
                                all_lengths_and_crcs_valid=True, receiver_acceptance='not tested',
                                p4_qualification='not tested', hardware_qualification='not tested'))


def _frame(head, user):
    return std.frame(head[:2] + bytes([5 + len(user)]) + head[3:], user)


def _serialize(app, head, sequence, sizes=None):
    """Transport segments of 249 application octets (canonical), or of the declared sizes (split placement)."""
    if sizes is None:
        chunks = [app[i:i + 249] for i in range(0, len(app), 249)]
    else:
        ends = [sum(sizes[:i + 1]) for i in range(len(sizes))]
        chunks = [app[end - size:end] for size, end in zip(sizes, ends)]
    return b''.join(_frame(head, bytes([((sequence + i) & 63) |
                                       (std.FIR if i == 0 else 0) |
                                       (std.FIN if i == len(chunks) - 1 else 0)]) + chunk)
                    for i, chunk in enumerate(chunks))


def _encoded_size(app_size):
    return sum(std.frame_length(1 + min(249, app_size - i)) for i in range(0, app_size, 249))


def _object_header(gv, qualifier, start, stop):
    width = 1 if qualifier == 0 else 2
    return bytes([*gv, qualifier]) + start.to_bytes(width, 'little') + stop.to_bytes(width, 'little')


def _point(gv, octet):
    size, flagged = CATALOGUE[gv]
    return (bytes([octet]) + bytes(size - 1)) if flagged else bytes(size)


@dataclass(frozen=True)
class _Choice:
    gv: tuple
    kind: str
    object_index: int
    qualifier: int
    first: int
    count: int
    header: bytes
    data: bytes
    added: int


def _apply(decoded, choices):
    app, mapping = decoded['app'][:4], list(range(4))
    extensions = {c.object_index: c for c in choices if c.kind == 'extend'}
    for index, obj in enumerate(decoded['objects']):
        start, end = obj['application_interval']
        data_start = obj['data_interval'][0]
        choice = extensions.get(index)
        if choice is None:
            mapping.extend(range(len(app), len(app) + end - start))
            app += decoded['app'][start:end]
        else:
            mapping.extend([None] * (data_start - start))
            mapping.extend(range(len(app) + len(choice.header),
                                 len(app) + len(choice.header) + end - data_start))
            app += choice.header + decoded['app'][data_start:end] + choice.data
    for choice in sorted((c for c in choices if c.kind == 'append'), key=lambda c: c.header + c.data):
        app += choice.header + choice.data
    return app, mapping


def _options(decoded, gv, increase, reserved_range, qualifiers, max_points, max_headers, octet, extend=True):
    first, last = reserved_range
    size = CATALOGUE[gv][0]
    point = _point(gv, octet)
    # Per-type DP retains the lexicographically first encoding for each finite
    # (added application bytes, new headers, synthetic points) combination.
    states = {(0, 0, 0): ()}

    def offer(key, choices):
        old = states.get(key)
        if old is None or _apply(decoded, choices)[0] < _apply(decoded, old)[0]:
            states[key] = choices

    # An extension consumes the first reserved indices; later range objects can
    # use the remaining indices of this same type without overlapping them.
    for count in range(1, (min(max_points, last - first + 1, increase // size) if extend else 0) + 1):
        stop = first + count - 1
        for qualifier in qualifiers:
            if stop >= (256 if qualifier == 0 else 65536):
                continue
            for index, obj in enumerate(decoded['objects']):
                if ((obj['group'], obj['variation']) != gv or obj['last_index'] + 1 != first or
                        qualifier < obj['qualifier']):
                    continue
                header = _object_header(gv, qualifier, obj['first_index'], stop)
                added = len(header) - len(bytes.fromhex(obj['header_hex'])) + size * count
                if added <= increase:
                    choice = _Choice(gv, 'extend', index, qualifier, first, count, header, point * count, added)
                    offer((added, 0, count), (choice,))
    for headers in range(1, max_headers + 1):
        previous = [(key, choices) for key, choices in states.items() if key[1] == headers - 1]
        for (delta, _, points), choices in previous:
            start = first + points
            for count in range(1, min(max_points - points, last - start + 1, (increase - delta) // size) + 1):
                stop = start + count - 1
                for qualifier in qualifiers:
                    if stop >= (256 if qualifier == 0 else 65536):
                        continue
                    header = _object_header(gv, qualifier, start, stop)
                    added = len(header) + size * count
                    if delta + added <= increase:
                        choice = _Choice(gv, 'append', -1, qualifier, start, count, header, point * count, added)
                        offer((delta + added, headers, points + count), choices + (choice,))
    return [(key, choices) for key, choices in states.items() if key[0] > 0]


def _search(decoded, increase, allowed, reserved_range, qualifiers, max_points, max_headers, octet, extend=True):
    existing = {(o['group'], o['variation']) for o in decoded['objects']}

    @lru_cache(maxsize=4096)
    def encoding(choices):
        return _apply(decoded, choices)[0]

    def offer(frontier, state):
        metrics, choices = state[:3], state[3]
        for old in frontier:
            if old[:3] == metrics:
                if encoding(old[3]) <= encoding(choices):
                    return
            elif all(a <= b for a, b in zip(old[:3], metrics)):
                return
        frontier[:] = [old for old in frontier if not (
            all(a <= b for a, b in zip(metrics, old[:3])))]
        frontier.append(state)

    states = {0: [(0, 0, 0, ())]}
    for gv in sorted(allowed):
        options = _options(decoded, gv, increase, reserved_range, qualifiers, max_points, max_headers, octet, extend)
        following = {delta: list(frontier) for delta, frontier in states.items()}
        for delta, frontier in states.items():
            for (added, added_headers, added_points), additions in options:
                total = delta + added
                if total > increase:
                    continue
                for new_types, headers, points, choices in frontier:
                    new_headers, new_points = headers + added_headers, points + added_points
                    if new_headers <= max_headers and new_points <= max_points:
                        state = (new_types + (gv not in existing), new_headers, new_points, choices + additions)
                        offer(following.setdefault(total, []), state)
        states = following
    matches = states.get(increase, [])
    return min(matches, key=lambda s: (s[:3], encoding(s[3])))[3] if matches else None


def _insertions(choices, existing, octet):
    return [dict(kind=c.kind, group=c.gv[0], variation=c.gv[1], qualifier=c.qualifier,
                 first_index=c.first, last_index=c.first + c.count - 1, point_count=c.count,
                 point_octets=CATALOGUE[c.gv][0], synthetic_point_hex=_point(c.gv, octet).hex(),
                 new_type=c.gv not in existing, header_hex=c.header.hex(),
                 extended_object_index=c.object_index if c.kind == 'extend' else None)
            for c in choices]


def _prefix_geometry(native_total, target):
    """The switch's placement: one prefix link frame before the unchanged native frames.

    The prefix carries [transport FIR|seq] + the response's 4-octet application header + the first S-4 synthetic
    octets; the last 4 synthetic octets overwrite the native frame's old application-header slot, so the
    application fragment grows by S = prefix user octets - 1. x keeps the unparsed native bytes in its TCP
    checksum residual, so only an even shift of them is correct (the prefix must have even length)."""
    prefix = target - native_total
    if prefix <= 0:
        return None, 'padding cannot decrease the encoded size'
    if prefix % 2:
        return None, 'odd prefix (%d octets): the switch can only shift the unparsed native bytes by an even amount' % prefix
    user = next((u for u in range(6, 251) if std.frame_length(u) == prefix), None)
    if user is None:
        return None, 'framing gap: no link frame is exactly %d octets long' % prefix
    return dict(prefix_octets=prefix, prefix_user_octets=user, synthetic_octets=user - 1), None


def _split_geometry(frames, target, max_frames):
    """A declared common frame split: every wire size is exactly one link frame and they sum to the target. Returns
    the application octets each frame carries (its user octets minus the transport header), or a reason."""
    if not frames or len(frames) > max_frames or any(type(w) is not int for w in frames):
        return None, 'split needs 1..%d integer frame sizes; got frames %r' % (max_frames, frames)
    if sum(frames) != target:
        return None, 'frame sizes %r sum to %d, not the target %d' % (frames, sum(frames), target)
    sizes = []
    for wire in frames:
        user = next((u for u in range(2, 251) if std.frame_length(u) == wire), None)
        if user is None:
            return None, 'framing gap: no link frame is exactly %d octets long' % wire
        sizes.append(user - 1)
    return sizes, None


def _synthetic(choices):
    ordered = sorted(choices, key=lambda c: c.header + c.data)
    return ordered, b''.join(c.header + c.data for c in ordered)


def _serialize_prefix(decoded, synthetic):
    """Prefix frame + native frames: FIR moves to the prefix, native sequences advance by one, and the native frame's
    four application-header octets become the last four synthetic octets."""
    head, user0 = std.deframe(decoded['frames'][0])
    sequence = user0[0] & 63
    prefix = _frame(head, bytes([std.FIR | sequence]) + decoded['app'][:4] + synthetic[:-4])
    frames = []
    for index, frame in enumerate(decoded['frames']):
        h, user = std.deframe(frame)
        th = (user[0] & (std.FIN | 63)) & ~63 | (((user[0] & 63) + 1) & 63)
        body = synthetic[-4:] + user[5:] if index == 0 else user[1:]
        frames.append(_frame(h, bytes([th]) + body))
    return prefix + b''.join(frames)


def _crc_field(data):
    """A DNP3 CRC as x stores it: the two wire octets read as one big-endian 16-bit field."""
    value = std.crc(data)
    return ((value & 0xff) << 8) | (value >> 8)


def _switch_block(decoded, geometry, synthetic, output, target):
    """Everything x and E need to build/recognise this image, derived from the bytes (validated, not assumed)."""
    head, user0 = std.deframe(decoded['frames'][0])
    native_len, prefix_len = head[2], 5 + geometry['prefix_user_octets']
    delta = _crc_field(head[:2] + bytes([prefix_len]) + head[3:8]) ^ _crc_field(head[:8])
    for ctrl, dst, src in ((0x44, 0, 1), (0xc4, 0x1234, 0xbeef), (0x73, 0xffff, 0)):   # independent of addresses
        probe = head[:3] + bytes([ctrl]) + dst.to_bytes(2, 'little') + src.to_bytes(2, 'little')
        if (_crc_field(probe[:2] + bytes([prefix_len]) + probe[3:]) ^ _crc_field(probe)) != delta:
            raise AssertionError('link CRC delta depends on addresses')
    in_prefix = synthetic[:-4]
    block0 = in_prefix[:11]                       # block 0 = transport + 4 application + 11 synthetic octets
    rest = in_prefix[11:]
    blocks = [dict(data_hex=rest[i:i + 16].hex(), crc_field=_crc_field(rest[i:i + 16]),
                   all_zero=not any(rest[i:i + 16])) for i in range(0, len(rest), 16)]
    return dict(prefix_link_len=prefix_len, native_link_len=native_len, link_crc_delta=delta,
                prefix_octets=geometry['prefix_octets'], prefix_user_octets=geometry['prefix_user_octets'],
                synthetic_octets=geometry['synthetic_octets'], block0_synthetic_hex=block0.hex(),
                prefix_blocks=blocks, continuation_slot_hex=synthetic[-4:].hex(),
                image_total=target, image_ip_len=52 + target, native_ip_len=52 + len(b''.join(decoded['parts'])),
                len_delta=geometry['prefix_octets'], e_first_object_hex=synthetic[:5].hex(),
                frames=[len(output) - len(b''.join(decoded['parts']))] + [len(f) for f in decoded['frames']],
                parity_ok=geometry['prefix_octets'] % 2 == 0)


def _plan_prefix(decoded, target, allowed, reserved_range, qualifiers, max_points, max_headers, octet, bounds):
    geometry, reason = _prefix_geometry(sum(map(len, decoded['parts'])), target)
    if geometry is None:
        return dict(status='unreachable', target=target, reason=reason, bounds=bounds)
    increase = geometry['synthetic_octets']
    existing = {(o['group'], o['variation']) for o in decoded['objects']}
    # Dr. Lin's step 3 then step 4: existing group types first, the rest of the catalogue only if they cannot
    choices = _search(decoded, increase, allowed & existing, reserved_range, qualifiers,
                      max_points, max_headers, octet, extend=False)
    if choices is None:
        choices = _search(decoded, increase, allowed, reserved_range, qualifiers,
                          max_points, max_headers, octet, extend=False)
    if choices is None:
        return dict(status='unreachable', target=target, bounds=bounds,
                    reason='no exact construction of %d synthetic octets in the declared catalogue and bounds' % increase)
    ordered, synthetic = _synthetic(choices)
    if len(ordered[-1].data) < 4:
        return dict(status='unreachable', target=target, bounds=bounds,
                    reason='the last insertion has fewer than 4 data octets for the native header slot')
    output = _serialize_prefix(decoded, synthetic)
    mapping = list(range(4)) + list(range(4 + len(synthetic), len(decoded['app']) + len(synthetic)))
    result = _manifest(decoded, (output,), _insertions(ordered, existing, octet), mapping, 'prefix-switch',
                       origins=[None] + list(decoded['frames']))
    result['switch'] = _switch_block(decoded, geometry, synthetic, output, target)
    return result


def _plan_split(decoded, target, frames, allowed, reserved_range, qualifiers, max_points, max_headers, max_frames,
                octet, bounds):
    """The switch's object order (application header, the synthetic padding objects, then the native objects byte for
    byte, as _plan_prefix) serialized into the declared common frame split instead of a prefix frame."""
    sizes, reason = _split_geometry(frames, target, max_frames)
    if sizes is None:
        return dict(status='unreachable', target=target, reason=reason, bounds=bounds)
    increase = sum(sizes) - len(decoded['app'])
    if increase <= 0:
        return dict(status='unreachable', target=target, bounds=bounds,
                    reason='the split carries %d application octets, no more than the native %d'
                           % (sum(sizes), len(decoded['app'])))
    existing = {(o['group'], o['variation']) for o in decoded['objects']}
    # Dr. Lin's step 3 then step 4: existing group types first, the rest of the catalogue only if they cannot
    choices = _search(decoded, increase, allowed & existing, reserved_range, qualifiers,
                      max_points, max_headers, octet, extend=False)
    if choices is None:
        choices = _search(decoded, increase, allowed, reserved_range, qualifiers,
                          max_points, max_headers, octet, extend=False)
    if choices is None:
        return dict(status='unreachable', target=target, bounds=bounds,
                    reason='no exact construction of %d synthetic octets in the declared catalogue and bounds' % increase)
    ordered, synthetic = _synthetic(choices)
    app = decoded['app'][:4] + synthetic + decoded['app'][4:]
    head, _ = std.deframe(decoded['frames'][0])
    output = _serialize(app, head, decoded['sequence'], sizes)
    mapping = list(range(4)) + list(range(4 + len(synthetic), len(app)))
    return _manifest(decoded, (output,), _insertions(ordered, existing, octet), mapping, 'split-leading')


def plan_padding(native, target, *, reserved_range=(1024, 4095), permitted_types=None,
                 qualifiers=(0, 1), max_app_bytes=2048, max_frames=9,
                 max_points=256, max_headers=3, padding_octet=0, placement='canonical', frames=None):
    """Find an exact canonical construction within the declared finite catalogue/bounds.

    Dr. Lin's procedure: (1) inventory the response's objects (_decode); (2) the target is given here and chosen by
    target_policy; (3) search existing group types first (knapsack over exact added octets); (4) only then the rest
    of the catalogue. placement='prefix' is the switch's construction (_prefix_geometry); 'canonical' re-frames
    the whole fragment (software scope only); 'split' re-frames it into the declared wire sizes `frames` (one link
    frame each, summing to the target), so different devices can share one frame split (software scope only).

    Existing types are searched to exhaustion first. Each type may extend one
    contiguous existing range and add ranges within the header/point bounds.
    All original point values and
    ordering survive. A legal extension may rewrite its original range header.
    The result is not a claim of optimality beyond these declared constructions.
    """
    bounds = {}
    try:
        bounds = dict(reserved_range=list(reserved_range), max_app_bytes=max_app_bytes,
                      max_frames=max_frames, max_points=max_points, max_additional_headers=max_headers,
                      max_contiguous_extensions_per_type=1,
                      framing=('declared split %s' % list(frames) if placement == 'split' and frames is not None
                               else 'canonical 249-application-octet segments'),
                      index_allocation='ascending contiguous reserved indices, separately for each group/variation',
                      object_placement=('switch prefix frame before the native objects' if placement == 'prefix' else
                                        'leading padding objects, then the native objects' if placement == 'split' else
                                        'extend at the original header; append new ranges at fragment end'),
                      placement=placement, qualifiers=list(qualifiers))
        decoded = _decode(native)
        if (type(target) is not int or type(padding_octet) is not int or padding_octet not in (0, 1) or
                len(reserved_range) != 2 or any(type(n) is not int for n in reserved_range) or
                not 0 <= reserved_range[0] <= reserved_range[1] <= 65535 or
                not qualifiers or any(type(q) is not int or q not in (0, 1) for q in qualifiers) or
                any(type(n) is not int or n < 0 for n in (max_app_bytes, max_frames, max_points, max_headers)) or
                max_app_bytes > 16384 or max_frames > 64 or max_headers > len(CATALOGUE) or
                placement not in ('canonical', 'prefix', 'split')):
            raise Unsupported('invalid target, flags, reservation, qualifier or finite search bounds')
        if frames is not None and placement != 'split':
            raise Unsupported('frames are declared only with placement=split')
        allowed = set(CATALOGUE if permitted_types is None else map(tuple, permitted_types))
        if not allowed <= set(CATALOGUE):
            raise Unsupported('permitted types include a type outside the static catalogue')
        bounds['permitted_types'] = [list(gv) for gv in sorted(allowed)]
        if any(reserved_range[0] <= index <= reserved_range[1] for _, _, index, _ in decoded['points']):
            raise Unsupported('native points conflict with the declared reserved-index contract')
        if target < sum(map(len, decoded['parts'])):
            return dict(status='unreachable', target=target, reason='padding cannot decrease the encoded size', bounds=bounds)
        if target == sum(map(len, decoded['parts'])):
            result = _manifest(decoded, decoded['parts'], [], list(range(len(decoded['app']))), 'unchanged',
                               origins=decoded['frames'])
        elif placement == 'prefix':
            result = _plan_prefix(decoded, target, allowed, reserved_range, qualifiers, max_points, max_headers,
                                  padding_octet, bounds)
            if result['status'] != 'valid':
                return result
        elif placement == 'split':
            result = _plan_split(decoded, target, frames, allowed, reserved_range, qualifiers, max_points,
                                 max_headers, max_frames, padding_octet, bounds)
            if result['status'] != 'valid':
                return result
        else:
            app_sizes = [n for n in range(len(decoded['app']) + 1, max_app_bytes + 1)
                         if _encoded_size(n) == target and (n + 248) // 249 <= max_frames]
            if not app_sizes:
                return dict(status='unreachable', target=target,
                            reason='no canonical framed size equals the exact target within bounds', bounds=bounds)
            increase = app_sizes[0] - len(decoded['app'])
            existing = {(o['group'], o['variation']) for o in decoded['objects']}
            choices = _search(decoded, increase, allowed & existing, reserved_range, qualifiers,
                              max_points, max_headers, padding_octet)
            if choices is None:
                choices = _search(decoded, increase, allowed, reserved_range, qualifiers,
                                  max_points, max_headers, padding_octet)
            if choices is None:
                return dict(status='unreachable', target=target,
                            reason='no exact construction in the declared finite catalogue and bounds', bounds=bounds)
            app, app_map = _apply(decoded, choices)
            head, _ = std.deframe(decoded['frames'][0])
            output = _serialize(app, head, decoded['sequence'])
            result = _manifest(decoded, (output,), _insertions(choices, existing, padding_octet),
                               app_map, 'catalogue-canonical',
                               headers_unchanged=all(c.kind != 'extend' for c in choices))
        if (result['output_application_octets'] > max_app_bytes or len(result['frames']) > max_frames):
            return dict(status='unreachable', target=target, reason='construction exceeds framing bounds', bounds=bounds)
        if result['output_total'] != target:
            raise AssertionError('target mismatch')
        result['bounds'] = bounds
        result['catalogue'] = [dict(group=g, variation=v, point_octets=size, qualifiers=[0, 1],
                                    synthetic_point_hex=_point((g, v), padding_octet).hex(),
                                    value_rule='zero value; declared flags' if flagged else 'zero value')
                                for (g, v), (size, flagged) in sorted(CATALOGUE.items()) if (g, v) in allowed]
        result['objective'] = dict(new_types=len({(o['group'], o['variation']) for o in result['insertions'] if o['new_type']}),
                                   additional_frames=max(0, len(result['frames']) - len(decoded['frames'])),
                                   additional_object_headers=sum(o['kind'] != 'extend' for o in result['insertions']),
                                   synthetic_points=sum(o['point_count'] for o in result['insertions']),
                                   final_tie='lexicographic application encoding')
        return result
    except (ValueError, IndexError, TypeError, KeyError, struct.error) as error:
        return dict(status='unsupported', target=target, reason=str(error), bounds=bounds)


def target_policy(native, floor=292, sweep_end=340, **kwargs):
    """Dr. Lin's step 2 for the boundary experiment: the smallest image larger than one maximal DNP3 link frame
    (floor = 292 octets on the wire) that the switch can build, plus the characterization of every size up to
    sweep_end (reachable with its construction, or the reason it is not)."""
    sweep = []
    for target in range(floor + 1, sweep_end + 1):
        result = plan_padding(native, target, placement='prefix', **kwargs)
        row = dict(target=target, status=result['status'])
        if result['status'] == 'valid':
            sw = result['switch']
            row.update(frames=sw['frames'], prefix_link_len=sw['prefix_link_len'],
                       synthetic_octets=sw['synthetic_octets'],
                       insertions=[[i['group'], i['variation'], i['qualifier'], i['first_index'], i['last_index']]
                                   for i in result['insertions']],
                       new_types=result['objective']['new_types'],
                       zero_prefix_blocks=all(b['all_zero'] for b in sw['prefix_blocks']))
        else:
            row['reason'] = result.get('reason')
        sweep.append(row)
    supported = next((row['target'] for row in sweep if row['status'] == 'valid'), None)
    return dict(policy='smallest switch-buildable image above one maximal link frame', floor=floor,
                native_total=sum(map(len, _parts(native))), supported_target=supported, sweep=sweep)


def construct_split(native_pieces, padding_octet=0):
    """The pinned [292,85] -> [316,93] construction; no endpoint/P4 claim."""
    try:
        decoded = _decode(native_pieces)
        expected = [(1, 2, 0, 0, 15), (30, 1, 0, 0, 41),
                    (20, 1, 0, 0, 7), (10, 2, 0, 0, 22)]
        signature = [tuple(o[k] for k in ('group', 'variation', 'qualifier', 'first_index', 'last_index'))
                     for o in decoded['objects']]
        if (list(map(len, decoded['parts'])) != [292, 85] or len(decoded['frames']) != 2 or
                signature != expected or len(decoded['app']) != 313 or padding_octet not in (0, 1)):
            raise Unsupported('input is not the pinned two-piece integrity profile or flag policy')
        if any(1024 <= i <= 4095 for _, _, i, _ in decoded['points']):
            raise Unsupported('native points occupy the reserved range')
        (head0, user0), (head1, user1) = map(std.deframe, decoded['frames'])
        prefix_header = _object_header((1, 2), 1, 1024, 1027)
        tail_header = _object_header((1, 2), 1, 1028, 1028)
        octet = bytes([padding_octet])
        prefix = _frame(head0, bytes([std.FIR | (user0[0] & 63)]) + decoded['app'][:4] + prefix_header)
        first = _frame(head0, bytes([((user0[0] & 63) + 1) & 63]) + octet * 4 + user0[5:])
        tail = _frame(head1, bytes([std.FIN | (((user1[0] & 63) + 1) & 63)]) + user1[1:] + tail_header + octet)
        insertions = [dict(kind=kind, group=1, variation=2, qualifier=1, first_index=first_index,
                           last_index=last_index, point_count=last_index - first_index + 1,
                           point_octets=1, synthetic_point_hex=octet.hex(), new_type=False,
                           header_hex=header.hex())
                      for kind, first_index, last_index, header in
                      [('prefix', 1024, 1027, prefix_header), ('append', 1028, 1028, tail_header)]]
        mapping = list(range(4)) + list(range(15, len(decoded['app']) + 11))
        result = _manifest(decoded, (prefix + first, tail), insertions, mapping, 'pinned-two-piece',
                           origins=[None, decoded['frames'][0], decoded['frames'][1]], preserve_children=True)
        if result['output_piece_lengths'] != [316, 93] or result['output_application_octets'] != 332:
            raise AssertionError('pinned split lengths changed')
        result['reserved_range'] = [1024, 4095]
        result['provenance'] = dict(profile='archived segmented_integrity_377',
                                    diagnostic_377_to_401='prefix-only predecessor; not both-piece acceptance',
                                    construction='24-byte prefix + unchanged original child-0 object bytes; '
                                                 '8-byte appended G1V2 range after final child-1 object')
        return result
    except (ValueError, IndexError, TypeError, struct.error) as error:
        return dict(status='unsupported', target=409, reason=str(error))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-hex', action='append', required=True,
                        help='TCP payload hex; repeat for two existing pieces')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--target', type=int, help='exact encoded TCP-payload size')
    mode.add_argument('--split', action='store_true', help='use the pinned two-piece construction')
    mode.add_argument('--inventory', action='store_true')
    parser.add_argument('--padding-octet', type=lambda value: int(value, 0), choices=(0, 1), default=0)
    parser.add_argument('--output', type=Path, help='write JSON manifest, otherwise use stdout')
    args = parser.parse_args(argv)
    try:
        parts = [bytes.fromhex(value) for value in args.native_hex]
    except ValueError as error:
        parser.error(str(error))
    if args.inventory:
        result = inventory(parts)
    elif args.split:
        result = construct_split(parts, args.padding_octet)
    elif args.target is not None:
        result = plan_padding(parts, args.target, padding_octet=args.padding_octet)
    else:
        parser.error('--target, --split or --inventory is required')
    text = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.output:
        with args.output.open('w', encoding='utf-8', newline='\n') as output:
            output.write(text)
    else:
        print(text, end='')
    return 0 if result['status'] == 'valid' else 2


if __name__ == '__main__':
    raise SystemExit(main())
