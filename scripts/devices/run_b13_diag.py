#!/usr/bin/env python3
"""Launch the b13 diagnostic model run (scripts/devices/model_b13_read.py) as run_model.py launches gate drivers.

  python3 scripts/devices/run_b13_diag.py ATTEMPT

Evidence: results/models/b13_diag/model_b13_read_NN/. A diagnostic driver, outside the 17-driver gate. The
PORT_MAP is b13's own verified package (results/builds/b13/response_only.inputs.json; canonical template since
4 Nov), the compiled program results/builds/b13/compile_local/out.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / 'scripts/model'
sys.path[:0] = [str(MODEL)]
from run_model import model_ports  # noqa: E402

BUILD = ROOT / 'results/builds/b13'
DIAG = ROOT / 'results/models/b13_diag'
DRIVER = ROOT / 'scripts/devices/model_b13_read.py'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main(attempt):
    inputs = json.loads((BUILD / 'response_only.inputs.json').read_text())
    DIAG.mkdir(parents=True, exist_ok=True)
    out = DIAG / ('model_b13_read_%02d' % attempt)
    if out.exists():
        raise SystemExit('model evidence must not be overwritten: %s' % out)
    command = ['bash', str(MODEL / 'launch_model.sh'), '-p', str(BUILD / 'compile_local/out'), '-o', str(out),
               '-P', model_ports(inputs), '-d', str(MODEL / 'record_closure.py')]
    env = {k: v for k, v in os.environ.items() if k not in ('CONTENTION_SECTIONS', 'POLICY_CASE', 'MODEL_EXTRA',
                                                             'PYTHONPATH', 'LIN_PROFILE_SOURCE')}
    env.update(PORT_MAP=str(BUILD / 'response_only.inputs.json'), PAD_ENABLE='1', MILESTONE=inputs['milestone'],
               MODEL_SDE='/home/philip/bf-sde-9.13.2', CTL_CLOSURE_REPO=str(ROOT), CTL_CLOSURE_TARGET=str(DRIVER),
               CTL_CLOSURE_OUT=str(out / 'dependency_closure.json'))
    result = subprocess.run(command, env=env)
    if out.is_dir():
        (out / 'launch_command.json').write_text(json.dumps(dict(
            command=command, exit_code=result.returncode, PORT_MAP=env['PORT_MAP'], diagnostic=True,
            sha256={str(p.relative_to(ROOT)): sha(p) for p in (DRIVER, BUILD / 'response_only.p4',
                                                               BUILD / 'compile_local/manifest.json',
                                                               BUILD / 'response_only.inputs.json',
                                                               ROOT / 'devices/schweitzer_0030a7024ca2.json',
                                                               ROOT / 'devices/schweitzer_0030a7232fea.json')}),
            indent=1) + '\n')
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main(int(sys.argv[1])))
