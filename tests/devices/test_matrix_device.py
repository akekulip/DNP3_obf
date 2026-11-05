"""matrix.py for a block or probe that names a device (b13, both profiled relays): the native probe targets the device
(Vision gets its file and --device), and prepare writes each device block's config from the device and the build's
declared shape for it. Without a device both stay as they were."""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices')]
import matrix  # noqa: E402

SEL787 = 'devices/schweitzer_0030a7232fea.json'


def probe(tmp_path, **kw):
    with contextlib.redirect_stdout(io.StringIO()) as commands:
        result = matrix.native_probe(tmp_path / 'not_compiled', tmp_path / 'native', 'native_fixture', 59410, **kw)
    assert result == dict(status='dry-run', hardware_contact=False) and not (tmp_path / 'native').exists()
    return commands.getvalue()


def test_the_native_probe_targets_the_named_device(tmp_path):
    plain = probe(tmp_path)
    assert '--device' not in plain and 'schweitzer_' not in plain
    named = probe(tmp_path, device=SEL787)
    vision = [line for line in named.splitlines() if 'vision_run.py run' in line]
    assert len(vision) == 1 and '--device ' in vision[0] and vision[0].count('schweitzer_0030a7232fea.json') == 1
    assert '--run-sbo 0' in vision[0]
    assert named.count('schweitzer_0030a7232fea.json') >= 3        # copied to Vision, sha-checked, passed to the run
    def rest(plan):         # otherwise the same plan: device mode adds the registry and the device file on Vision
        added = r'\S*(registry\.py|schweitzer_0030a7232fea\.json)'
        return [re.sub(r' (--device )?' + added, '', line) for line in plan.splitlines()
                if not re.search(r'deploy relay helper (registry\.py|schweitzer_)|scp -q ' + added, line)]
    assert rest(named) == rest(plain)
    assert 'deploy relay helper registry.py' in named and 'registry.py' not in plain


def test_device_config_names_the_device_and_its_endpoint():
    common = json.loads((ROOT / 'scripts/hardware/lab.json').read_text())['common']
    cfg = matrix.device_config(common, SEL787)
    identity = json.loads((ROOT / SEL787).read_text())['identity']
    assert cfg['device']['file'] == SEL787 and len(cfg['device']['sha256']) == 64
    assert (cfg['endpoints']['outstation_ip'], cfg['endpoints']['read_dst']) == (identity['ip'], identity['link_address'])
    assert 'device' not in common and common['endpoints']['outstation_ip'] == '192.168.10.7'   # input untouched
