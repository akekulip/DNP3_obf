"""Vision side of the device plumbing (step-2 plan, T4; failures #7, #16, #20 and block 10's false 'port busy')."""
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/hardware'), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices'),
                str(ROOT / 'scripts/hardware/active_harness')]
import vision_run  # noqa: E402
import relay_loss  # noqa: E402
import relay_master  # noqa: E402

SEL787 = ROOT / 'devices/schweitzer_0030a7232fea.json'
SS = '''State    Recv-Q Send-Q   Local Address:Port        Peer Address:Port Process
ESTAB    0      0        10.10.54.19:22            10.10.54.133:59972
TIME-WAIT 0     0        192.168.10.1:40011        192.168.10.7:20000
'''


def test_only_the_masters_own_local_socket_counts_as_busy():
    assert not vision_run.port_in_use(SS, '192.168.10.1', 59972)        # a peer using 59972 is not our socket
    assert vision_run.port_in_use(SS, '192.168.10.1', 40011)
    assert not vision_run.port_in_use(SS, '192.168.10.1', 20000)        # 20000 is the relay's port, not ours


def test_device_selection_sets_ip_contracts_and_capture(monkeypatch):
    monkeypatch.setattr(vision_run, 'RELAY_DEVICE', None)
    assert vision_run.relay_ip() == '192.168.10.7' and vision_run.relay_read_schemas() is None
    legacy = vision_run.capture_filter('192.168.10.1', '192.168.10.7')
    assert legacy == 'tcp and host 192.168.10.1 and host 192.168.10.7 and port 20000'      # unchanged
    device = vision_run.load_device(str(SEL787))
    monkeypatch.setattr(vision_run, 'RELAY_DEVICE', device)
    assert vision_run.relay_ip() == '192.168.10.8' and device['read_schemas']['integrity'][(30, 4)] == range(0, 23)
    assert vision_run.capture_filter('192.168.10.1', '192.168.10.8') == \
        'tcp and host 192.168.10.1 and net 192.168.10.0/24 and port 20000'


def test_the_master_session_targets_the_device(monkeypatch):
    seen = {}

    class Stop(Exception):
        pass

    def fake_session(host, port, source_address=None, read_schemas=None):
        seen.update(host=host, port=port, read_schemas=read_schemas)
        raise Stop()
    monkeypatch.setenv('DEFENSE4_HW_AUTHORIZED', '1')
    monkeypatch.setattr(relay_master, 'Session', fake_session)
    schemas = vision_run.load_device(str(SEL787))['read_schemas']
    with pytest.raises(Stop):
        relay_master.workload(40000, 2, relay_ip='192.168.10.8', read_schemas=schemas)
    assert seen == dict(host='192.168.10.8', port=20000, read_schemas=schemas)
    with pytest.raises(Stop):
        relay_master.workload(40000, 2)
    assert seen['host'] == '192.168.10.7' and seen['read_schemas'] is None   # no device: the SEL-751


def test_loss_rules_target_the_device_and_the_state_records_its_ips(tmp_path):
    spec = relay_loss.parse_drop('read_resp_padded:3', 'full', 1, 294)
    rule, _ = relay_loss.owned_rule(spec, 40000, 'lbl', run=lambda argv: None, relay_ip='192.168.10.8')
    flat = ' '.join(' '.join(map(str, r)) for r in rule.rules)
    assert '192.168.10.8' in flat and '192.168.10.7' not in flat
    calls = []

    class Done:
        returncode, stdout, stderr = 1, '', ''

    def run(argv):
        calls.append(argv)
        return Done()
    state = tmp_path / 'state.json'
    owner = relay_loss.RelayLoss(spec, 40000, 'lbl', state, run=run, relay_ip='192.168.10.8')
    owner.before = []
    owner._write_state(None, create=True)
    saved = json.loads(state.read_text())
    assert (saved['master_ip'], saved['relay_ip']) == ('192.168.10.1', '192.168.10.8')


def test_restore_rebuilds_rules_from_the_recorded_ip_and_reads_old_state_as_the_sel751(tmp_path, monkeypatch):
    spec = relay_loss.parse_drop('read_resp_padded:3', 'full', 1, 294)
    built = []
    real = relay_loss.owned_rule

    def spy(*args, **kwargs):
        built.append(kwargs.get('relay_ip'))
        return real(*args, **kwargs)
    monkeypatch.setattr(relay_loss, 'owned_rule', spy)
    for relay, expect in (('192.168.10.8', '192.168.10.8'), (None, '192.168.10.7')):
        _, prefix = real(spec, 40000, 'lbl', run=lambda argv: None)
        state = dict(spec=spec, port=40000, label='lbl', prefix=prefix, before=[])
        if relay:
            state.update(master_ip='192.168.10.1', relay_ip=relay)
        path = tmp_path / ('s_%s.json' % expect)
        path.write_text(json.dumps(state))
        relay_loss.restore_owned(path, run=lambda argv: type('R', (), dict(returncode=1, stdout='', stderr=''))())
        assert built[-1] == expect
    bad = dict(spec=spec, port=40000, label='lbl', prefix=prefix, before=[], master_ip='192.168.10.9', relay_ip='192.168.10.8')
    (tmp_path / 'bad.json').write_text(json.dumps(bad))
    result = relay_loss.restore_owned(tmp_path / 'bad.json', run=lambda argv: None)
    assert not result['restored'] and 'names master' in result['errors'][0]


def test_a_wildcard_listener_on_the_master_port_counts_as_busy():
    """Review L3: the old substring check caught 0.0.0.0:PORT / [::]:PORT listeners; the local-address check must too."""
    for local in ('0.0.0.0:40011', '*:40011', '[::]:40011', '[::ffff:192.168.10.1]:40011'):
        ss = 'State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 1 %s 0.0.0.0:*\n' % local
        assert vision_run.port_in_use(ss, '192.168.10.1', 40011), local
    assert not vision_run.port_in_use('h\nLISTEN 0 1 10.10.54.19:40011 0.0.0.0:*\n', '192.168.10.1', 40011)
