"""scripts/devices/split_probe.py (S2 of docs/B13_PLAN.md "Split questions for Monday"), offline: the remote program is
probe_agent.py unchanged except for its main, the large READ asks for exactly the planned objects, a dry run contacts
nothing, and the predicted response sizes follow from each relay's object map."""
import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices'), str(ROOT / 'lin'), str(ROOT / 'scripts/model')]
import probe_agent  # noqa: E402
import split_probe as sp  # noqa: E402
import padding_planner as planner  # noqa: E402


def test_the_remote_program_is_the_agent_with_only_its_main_replaced():
    cfg = sp.config('192.168.10.8', 'sel787', 20)
    program = sp.remote_program(cfg)
    agent = (ROOT / 'scripts/devices/probe_agent.py').read_text()
    assert program == 'CONFIG_JSON = %r\n' % json.dumps(cfg) + agent[:-len(sp.GUARD)] + sp.REMOTE_MAIN
    compile(program, 'remote', 'exec')
    assert 'probe_device(cfg, ip' in sp.REMOTE_MAIN and '.send(' not in sp.REMOTE_MAIN   # it sends nothing itself
    assert cfg['workloads']['large'] == sp.LARGE and cfg['reads_per_workload'] == 20


def test_the_large_read_asks_for_binaries_outputs_and_three_analog_variations_all_points():
    headers = b''.join(probe_agent.object_header(o) for o in sp.LARGE)
    assert headers == bytes.fromhex('010206' '0a0206' '1e0406' '1e0106' '1e0206')
    request = probe_agent.read_request(sp.LARGE, 0, 0, 0, 1)
    assert request[10:13] == bytes([0xC0, 0xC0, 0x01])        # transport FIR+FIN, application FIR+FIN seq 0, READ


def test_a_dry_run_contacts_nothing(tmp_path, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError('no subprocess in a dry run')
    monkeypatch.setattr(subprocess, 'run', refuse)
    assert sp.run(tmp_path / 'out', 20, dry_run=True) is None and not (tmp_path / 'out').exists()


@pytest.mark.parametrize('device,frames', [('devices/schweitzer_0030a7024ca2.json', [292, 55]),
                                           ('devices/schweitzer_0030a7232fea.json', [292, 77])])
def test_the_predicted_response_needs_two_link_frames(device, frames):
    objects = {(o['group'], o['variation']): o['stop'] - o['start'] + 1
               for o in json.loads((ROOT / device).read_text())['identity']['object_map']}
    size = {gv: v[0] for gv, v in planner.CATALOGUE.items()}
    points = {1: objects[(1, 2)], 10: objects[(10, 2)], 30: objects[(30, 4)]}     # every g30 variation: same points
    app = 4 + sum(5 + points[g] * size[(g, v)] for g, v in [(o['group'], o['variation']) for o in sp.LARGE])
    out, left = [], app
    while left > 0:
        a = min(249, left)
        out.append(10 + (1 + a) + 2 * math.ceil((1 + a) / 16))
        left -= a
    assert out == frames
