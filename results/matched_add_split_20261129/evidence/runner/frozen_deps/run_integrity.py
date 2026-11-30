"""Run the two qualified physical integrity READ arms with automatic restoration."""

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import sys

import integrity_sdk as sdk
from mixed_hardware_gate import audit_run, candidate, module
from verify_integrity import verify_arm
from run_combined import AUX, SWITCH, VISION, arm, atomic_json, digest, scp, ssh, stage_target, switch_state, testbed_guard


WORK = Path(__file__).resolve().parent
TARGET = sdk.TARGET
VISION_FILES = ('integrity_probe.py', 'capture.py', 'capture_observation.py', 'dnp3_codec.py', 'read_requests.py')


def qualify(args):
    scripts = args.repo / 'scripts'
    sys.path[:0] = [str(scripts / part) for part in ('hardware', 'model', 'checks')]
    import model_response_ready as timing
    import reset_application_check as parser
    import sealed_profile as sealed
    import t_config
    from check_mirror_select import check_out
    from wire_check import ip_tcp_checksum

    package = module('integrity_profile_verifier', scripts / 'profile.py')
    selected = candidate(args.build, TARGET, args.vectors, package, sealed, check_out,
                         profile_version=sdk.VERSION, policy=sdk.POLICY)
    results = [audit_run(args.model_root / f'model_{relay}', selected, args.vectors, TARGET, relay,
                         package.compiler_module(), timing, parser, ip_tcp_checksum, t_config,
                         fixture_reader=sdk.fixtures, image_checker=sdk.check_image, driver_path=Path(sdk.__file__))
               for relay in sdk.RELAY_IPS]
    pins = {key: selected[key] for key in ('source_sha256', 'inputs_sha256', 'manifest_sha256', 'pins')}
    return dict(candidate=pins, arms=results, target_frame_bytes=TARGET, policy=sdk.POLICY)


def live(args, result):
    out = args.output
    out.mkdir()
    atomic_json(out / 'qualification.json', result)
    log = out / 'prepare.log'
    with testbed_guard(out, {'evidence_kind': 'hardware'}, {'kind': 'block'}) as ownership:
        original = switch_state()
        remote = ssh(log, SWITCH, 'mktemp', '-d', '/tmp/integrity_read_switch.XXXXXXXX').stdout.strip()
        ssh(log, SWITCH, 'mkdir', f'{remote}/scripts')
        scp(args.repo / 'scripts' / 'hardware', args.repo / 'scripts' / 'model', f'{SWITCH}:{remote}/scripts/')
        scp(WORK / 'mixed_hardware_installer.py', WORK / 'integrity_installer.py', f'{SWITCH}:{remote}/scripts/hardware/')
        plan = stage_target(args.build, TARGET, remote, result['candidate'], log)
        ssh(log, SWITCH, 'python3', f'{AUX}/live_snapshot.py', original['program'], f'{remote}/production_before.json')
        for port, relay in enumerate(sdk.RELAY_IPS, start=60103):
            vision = ssh(log, VISION, 'mktemp', '-d', '/tmp/integrity_read_vision.XXXXXXXX').stdout.strip()
            scp(*(WORK / name for name in VISION_FILES), f'{VISION}:{vision}/')
            hashes = ssh(log, VISION, 'sha256sum', *(f'{vision}/{name}' for name in VISION_FILES)).stdout.splitlines()
            if [line.split()[0] for line in hashes] != [digest(WORK / name) for name in VISION_FILES]:
                raise ValueError('Vision capture workload hashes differ')
            directory = out / relay
            owner = dict(campaign_dir=str(directory), step_id=relay)
            atomic_json(ownership, dict(owner, active=True, unsafe_restoration=False))
            try:
                arm(directory, remote, vision, original, plan, TARGET, relay, port,
                    installer_name='integrity_installer.py',
                    capture_arguments=[f'{vision}/integrity_probe.py', '--apply', '--arm', 'combined', '--relay', relay,
                                       '--master-port', port, '--output-dir', f'{vision}/evidence'],
                    verifier=lambda evidence, _: verify_arm(evidence))
                print(f'Verified protected integrity READ on {relay}', flush=True)
            finally:
                restoration = directory / 'restore.json'
                safe = restoration.is_file() and json.loads(restoration.read_text())['ok']
                atomic_json(ownership, dict(owner, active=False, unsafe_restoration=not safe))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'vectors', 'build', 'model-root'):
        parser.add_argument(f'--{name}', type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument('--output', type=lambda value: Path(value).resolve())
    args = parser.parse_args()
    if args.output and (socket.gethostname().split('.')[0] != 'gambit'
                        or os.environ.get('DEFENSE4_HW_AUTHORIZED') != '1'):
        raise SystemExit('The authorized Gambit context is required for the physical arm')
    result = qualify(args)
    if args.output:
        live(args, result)
    else:
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    def terminate(signum, _):
        signal.signal(signum, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    main()
