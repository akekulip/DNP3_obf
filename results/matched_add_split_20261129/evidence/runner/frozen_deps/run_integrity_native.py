from pathlib import Path
import json
import subprocess
import sys

from run_native import OPTIONS, VISION, atomic_json, ssh, switch_state, testbed_guard

here = Path(__file__).resolve().parent
output = here / 'native'
output.mkdir()
names = ('integrity_probe.py', 'capture.py', 'capture_observation.py', 'read_requests.py', 'dnp3_codec.py')
with testbed_guard(output, {'evidence_kind': 'hardware'}, {'kind': 'block'}) as ownership:
    original = switch_state()
    for relay, port in (('sel751', 60101), ('sel787', 60102)):
        destination = output / relay
        destination.mkdir()
        vision = ssh(VISION, 'mktemp', '-d', '/tmp/integrity_vision.XXXXXXXX').strip()
        subprocess.run(['scp', '-q', *OPTIONS, *(str(here / name) for name in names), f'{VISION}:{vision}/'], check=True)
        owner = dict(campaign_dir=str(destination), step_id=relay)
        atomic_json(ownership, dict(owner, active=True, unsafe_restoration=False))
        safe = False
        try:
            print(ssh(VISION, 'sudo', '-n', '/usr/bin/python3', '-B', vision + '/integrity_probe.py',
                      '--apply', '--relay', relay, '--arm', 'baseline', '--master-port', str(port),
                      '--output-dir', vision + '/evidence'), flush=True)
        finally:
            try:
                subprocess.run(['scp', '-qr', *OPTIONS, f'{VISION}:{vision}/evidence', str(destination)], check=True)
                offloads = json.loads((destination / 'evidence' / 'capture_offloads.json').read_text())
                final = switch_state()
                safe = original == final and offloads['restore_ok']
                atomic_json(destination / 'restore.json', dict(ok=safe, before=original, after=final))
            finally:
                atomic_json(ownership, dict(owner, active=False, unsafe_restoration=not safe))
        if not safe:
            raise SystemExit('restore check failed')
        print('Captured baseline', relay, flush=True)
