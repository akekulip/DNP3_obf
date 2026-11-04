"""Measure egress intrinsic length with zero/four bytes of ingress growth."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'p4/probes/egress_packet_length_growth.p4'
SOURCE_SHA256 = '92aa9832f05cbe58e9528d8b2baa7cfec6eec602c636b0c6f0832313aa5964fb'
BASE_PATH = ROOT / 'lin/model_egress_packet_length.py'
BASE_SHA256 = '178bcf0db608c9838941befa2a961c58c361b9515ff3ad18428401513cba242d'
PREFIX = bytes.fromhex('4c504734')


def sha(data):
    return hashlib.sha256(data).hexdigest()


if sha(BASE_PATH.read_bytes()) != BASE_SHA256:
    raise ValueError('frozen egress measurement verifier differs')
_spec = importlib.util.spec_from_file_location('_growth_private_egress_measurement', BASE_PATH)
_base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_base)
_ORIGINAL_CASE_MATRIX = _base.case_matrix
_ORIGINAL_VERIFY_INPUTS = _base.verify_inputs
_ORIGINAL_PREFLIGHT = _base.preflight
_ORIGINAL_VERIFY_RUNTIME = _base.verify_runtime


def verify_inputs():
    if sha(BASE_PATH.read_bytes()) != BASE_SHA256:
        raise ValueError('frozen egress measurement verifier differs')
    if sha(SOURCE.read_bytes()) != SOURCE_SHA256:
        raise ValueError('growth measurement source differs')
    result = _ORIGINAL_VERIFY_INPUTS()
    result['lin/model_egress_packet_length.py'] = BASE_SHA256
    return result


def case_matrix():
    return [dict(case, ingress_growth_bytes=4 if case['port'] == 48 else 0)
            for case in _ORIGINAL_CASE_MATRIX()]


def preflight():
    report = _ORIGINAL_PREFLIGHT()
    report.update(schema='egress-length-growth-measurement-v1',
                  driver_sha256=sha(Path(__file__).read_bytes()),
                  known_ingress_prefix_hex=PREFIX.hex(),
                  ingress_growth_bytes_by_port={'64': 0, '48': 4},
                  scope='measurement only; no numerical length-offset, admission, TCP, timing, N or hardware qualification')
    for description, case in zip(report['cases'], case_matrix()):
        description['ingress_growth_bytes'] = case['ingress_growth_bytes']
    return report


def measure_output(case, captured):
    if set(captured) != set(_base.PORTS) or captured[48] or captured[64] or len(captured[9]) != 1:
        raise AssertionError('measurement requires exactly one output on port 9 only')
    prefix = PREFIX if case['port'] == 48 else b''
    prepared = prefix + case['input']
    output = captured[9][0]
    if len(output) != len(prepared) + 2 or output[2:] != prepared:
        raise AssertionError('observed output changed native bytes, known ingress prefix, or length')
    observed = struct.unpack('>H', output[:2])[0]
    return dict(observed_pkt_length=observed, observed_pkt_length_hex=output[:2].hex(),
                observed_minus_sent_bytes=observed - len(case['input']),
                observed_minus_prepared_bytes=observed - len(prepared),
                sent_bytes=len(case['input']), prepared_bytes=len(prepared),
                actual_output_bytes=len(output), ingress_prefix_bytes=len(prefix),
                egress_observation_bytes=2, native_and_phase_bytes_preserved=True,
                admission_qualified=False, observation_recorded=True)


def verify_runtime(build, output, parent, driver_hash):
    if sha(Path(__file__).read_bytes()) != driver_hash:
        raise ValueError('growth driver differs from externally frozen hash')
    verify_inputs()
    # Keep the reviewed verifier's own __file__/hash check intact. Its private
    # module instance expects this new source, while this adapter is separately
    # authenticated by the externally supplied growth-driver hash above.
    result = _ORIGINAL_VERIFY_RUNTIME(build, output, parent, BASE_SHA256)
    result.update(driver_sha256=driver_hash, private_verifier_driver_sha256=BASE_SHA256)
    return result


# Callbacks are installed only in this privately loaded module. The historical
# module and shared helper retain their original source and identity contracts.
_base.SOURCE = SOURCE
_base.SOURCE_SHA256 = SOURCE_SHA256
_base.verify_inputs = verify_inputs
_base.case_matrix = case_matrix
_base.preflight = preflight
_base.measure_output = measure_output
_base.verify_runtime = verify_runtime


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--preflight', action='store_true')
    mode.add_argument('--sdk-run', action='store_true')
    parser.add_argument('--build', type=Path)
    parser.add_argument('--parent-netns')
    parser.add_argument('--driver-sha256')
    args = parser.parse_args(argv)
    if args.sdk_run and not all((args.build, args.parent_netns, args.driver_sha256)):
        parser.error('--sdk-run requires --build, --parent-netns and externally frozen --driver-sha256')
    result = _base.run_sdk(args.build, args.parent_netns, args.driver_sha256) if args.sdk_run else preflight()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if args.preflight or result['measurement_complete'] else 1


if __name__ == '__main__':
    sys.exit(main())
