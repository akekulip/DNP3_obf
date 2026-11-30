"""Run the physical native matrix under the existing Gambit testbed lock."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys

sys.path.insert(0, '/home/philip/Projects/DNP3/scripts/hardware')
from evaluation_campaign import atomic_json, testbed_guard


SWITCH = 'decps@10.10.54.81'
VISION = 'decps@10.10.54.19'
OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=7']
FILES = ('native_probe.py', 'matrix.py', 'capture.py', 'dnp3_codec.py', 'capture_observation.py', 'vision_native.py')


def ssh(host, *args):
    return subprocess.check_output(['ssh', *OPTIONS, host, shlex.join(args)], text=True)


def switch_state():
    tool = '/home/decps/Philip_repo/dnp3-defense4/response_only_composite/aux/observe_program.py'
    observed = json.loads(ssh(SWITCH, 'python3', tool))
    observed['pid'] = int(ssh(SWITCH, 'pgrep', '-x', 'bf_switchd').strip())
    if observed['program'] != 'case4_response_path':
        raise ValueError('expected the production reference program')
    return observed


def main():
    if socket.gethostname().split('.')[0] != 'gambit' or os.environ.get('DEFENSE4_HW_AUTHORIZED') != '1':
        raise SystemExit('requires the authorized hardware-run context on Gambit')
    work = Path(__file__).resolve().parent
    out = work / 'results'
    out.mkdir()
    with testbed_guard(out, {'evidence_kind': 'hardware'}, {'kind': 'block'}) as ownership:
        state = dict(campaign_dir=str(out), step_id=work.name, operation='mixed_read_native')
        vision = ssh(VISION, 'mktemp', '-d', '/tmp/mixed_read_native_20261120.XXXXXXXX').strip()
        print(f'Vision evidence directory {vision}', flush=True)
        subprocess.run(['scp', '-q', *OPTIONS, *[str(work / name) for name in FILES], f'{VISION}:{vision}/'], check=True)
        remote = ssh(VISION, 'sha256sum', *[f'{vision}/{name}' for name in FILES])
        if {line.split()[0] for line in remote.splitlines()} != {sha256((work / name).read_bytes()).hexdigest() for name in FILES}:
            raise SystemExit('Vision workload file hashes differ')
        before = switch_state()
        atomic_json(ownership, dict(state, active=True, unsafe_restoration=False))
        safe = False
        try:
            subprocess.run(['ssh', *OPTIONS, VISION,
                            shlex.join(['sudo', '-n', '/usr/bin/python3', '-B', f'{vision}/vision_native.py', '--apply', *sys.argv[1:]])], check=True)
        finally:
            try:
                subprocess.run(['scp', '-qr', *OPTIONS, f'{VISION}:{vision}/evidence', str(out)], check=True)
                after = switch_state()
                offloads = json.loads((out / 'evidence' / 'capture_offloads.json').read_text())
                safe = before == after and offloads['restore_ok']
                atomic_json(out / 'restore.json', dict(before=before, after=after, offloads=offloads['restore_ok'], ok=safe))
            finally:
                atomic_json(ownership, dict(state, active=False, unsafe_restoration=not safe))
        if not safe:
            raise SystemExit('could not verify baseline restoration')
        print(f'Native evidence on Gambit at {out}', flush=True)


if __name__ == '__main__':
    main()
