"""Qualify the 186-byte integrity READ image using the existing SDK driver."""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys

import mixed_sdk_driver as sdk
from dnp3_codec import crc_le
from integrity_probe import RELAY_IPS, integrity_read_frame, native_lengths, validate_integrity
from mixed_profile import documents
from verify_integrity import verify_arm


TARGET = 186
APPLICATION = 155
VERSION = 'integrity-read-one-frame-v1'
POLICY = 'integrity-read-sdk-v1'
CONST_TABLES = {'p0.n_Ingress.read_request_full_profile', 'p0.n_Ingress.read_response_profile'}


@dataclass(frozen=True)
class Case:
    id: str
    relay: str


def check_image(case, native_wire, image_wire, target):
    native, original = sdk.one_application(native_wire)
    image, padded = sdk.one_application(image_wire)
    validate_integrity(original, [len(native_wire)], case.relay, 'baseline')
    validate_integrity(padded, [len(image_wire)], case.relay, 'combined')
    if (target != TARGET or len(image_wire) != target or len(padded) != APPLICATION
            or padded[:len(original)] != original
            or (image.control, image.source, image.destination, image.user_data[0])
            != (native.control, native.source, native.destination, native.user_data[0])):
        raise ValueError(f'{case.id}: unexpected integrity padding or preserved fields')
    return len(original)


def fixtures(path, relay, target):
    vectors = sdk.read_json(path)
    selected = vectors['targets'][str(target)]
    if vectors['delay_from_ack_tx_commit_microseconds'] != 5000 or selected['application_bytes'] != APPLICATION:
        raise ValueError('Unexpected integrity fixture policy')
    result = {}
    for row in selected['vectors']:
        if row['relay'] != relay:
            continue
        sequence = len(result)
        case = Case(f'integrity_{sequence}', relay)
        request, native, image = (bytes.fromhex(row[key]) for key in
                                  ('request_wire_hex', 'native_wire_hex', 'target_wire_hex'))
        if row['case'] != case.id or request != integrity_read_frame(sequence):
            raise ValueError('Unexpected request fixture or sequence')
        if sdk.one_application(native)[1][0] & 15 != sequence:
            raise ValueError('Native response sequence differs from the request')
        check_image(case, native, image, target)
        result[case.id] = case, request, native, image
    if len(result) != 5:
        raise ValueError(f'Expected exactly five fixtures for {relay}')
    return result


def encode_image(wire):
    link, app = sdk.one_application(wire)
    points = APPLICATION - len(app) - 7
    suffix = bytes.fromhex('0102010004') + (1024 + points - 1).to_bytes(2, 'little') + bytes(points)
    data = link.user_data[:1] + app + suffix
    header = bytes.fromhex('0564') + bytes([5 + len(data)]) + wire[3:8]
    blocks = [data[i:i + 16] for i in range(0, len(data), 16)]
    return header + crc_le(header) + b''.join(block + crc_le(block) for block in blocks)


def prepare(args):
    vectors = []
    for relay in RELAY_IPS:
        evidence = args.native / relay / 'evidence'
        check = verify_arm(evidence)
        if not check['ok']:
            raise ValueError(f'Unverified native evidence for {relay}: {check["errors"]}')
        for sequence, row in enumerate(sdk.read_json(evidence / 'observations.json')['rows']):
            native = bytes.fromhex(row['response_hex'])
            vectors.append(dict(relay=relay, case=f'integrity_{sequence}', request_wire_hex=row['request_hex'],
                                native_wire_hex=native.hex(), target_wire_hex=encode_image(native).hex()))
    selected = dict(application_bytes=APPLICATION, vectors=vectors,
                    cases={f'integrity_{sequence}': {} for sequence in range(5)})
    args.vectors.write_text(json.dumps(dict(delay_from_ack_tx_commit_microseconds=5000,
                                           targets={str(TARGET): selected}), indent=2) + '\n')
    package = documents(args.source, args.vectors, TARGET, native_lengths=[native_lengths(r)[1] for r in RELAY_IPS],
                        label='Integrity', profile_version=VERSION, policy=POLICY, fixture_reader=fixtures)
    for path, doc in zip((args.template, args.observations), package):
        path.write_text(json.dumps(doc, indent=2) + '\n')


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'prepare':
        parser = argparse.ArgumentParser(description=__doc__)
        for option in ('source', 'native', 'vectors', 'template', 'observations'):
            parser.add_argument(f'--{option}', type=Path, required=True)
        prepare(parser.parse_args(sys.argv[2:]))
        return
    sdk.fixtures = fixtures
    sdk.check_image = check_image
    sdk.CONTROL_ONLY |= CONST_TABLES
    sdk.__file__ = __file__
    sdk.main()


if __name__ == '__main__':
    main()
