"""R5 (docs/EFFICIENCY_REVIEW_20261106.md, 2a): vision_run writes master.json compact and without the three record
fields no reader uses (a five-field version broke relay_check, which reads the frames copies). Proven on a real
trial: relay_check, called as the campaign calls it, gives the same report on the lean file as on the original
(apart from the file's own hash), and the original still reproduces the campaign's stored relay_wire.json verdict."""
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks')]
import campaign_base  # noqa: E402
import checks  # noqa: E402
import relay_check  # noqa: E402
import vision_run  # noqa: E402

BLOCK = 'b13_two_relay_eval_20261105_01_e002_d5_r01'
TRIAL = next((ROOT / 'results/hardware/blocks' / BLOCK / 'physical_relay/combined').glob('*_t0'))
CONFIG = ROOT / 'results/hardware/campaigns/b13_two_relay_eval_20261105_01/configs/e002_d5_r01.json'


def campaign_analyze(directory):
    cfg = json.loads(CONFIG.read_text())
    device = json.loads((ROOT / cfg['device']['file']).read_text())
    arm = next(a for a in cfg['arms'] if a['name'] == 'combined')
    trial = json.loads((TRIAL / 'trial.json').read_text())
    planned = dict(READ=trial['reads'], **checks.planned_controls(cfg['traffic']))
    report = relay_check.analyze(directory, trial['master_port'], planned, cfg['traffic']['read_schedule'],
                                 relay_ip=device['identity']['ip'], relay_mac=device['identity']['mac'],
                                 read_schemas=campaign_base.device_read_schemas(device),
                                 padding=cfg['builds'][arm['build']]['read_padding_objects'])
    report['artifacts'].pop('master.json')
    return report


def test_lean_master_drops_only_the_three_unread_fields():
    master = json.loads((TRIAL / 'master.json').read_text())
    lean = vision_run.lean_master(master)
    assert {k: v for k, v in lean.items() if k != 'records'} == {k: v for k, v in master.items() if k != 'records'}
    for full, slim in zip(master['records'], lean['records']):
        assert set(full) - set(slim) == set(vision_run.REDUNDANT_RECORD_FIELDS)
        assert all(slim[k] == full[k] for k in slim)


def test_relay_check_reports_the_same_on_the_lean_file(tmp_path):
    original, lean = tmp_path / 'original', tmp_path / 'lean'
    shutil.copytree(TRIAL, original)
    shutil.copytree(TRIAL, lean)
    vision_run.write_master(vision_run.lean_master(json.loads((TRIAL / 'master.json').read_text())), lean / 'master.json')
    before, after = campaign_analyze(original), campaign_analyze(lean)
    stored = json.loads((TRIAL / 'relay_wire.json').read_text())
    assert before['ok'] is stored['ok'] is True and before['failures'] == stored['failures'] == []
    assert after == before
    assert (lean / 'master.json').stat().st_size < 0.4 * (TRIAL / 'master.json').stat().st_size
