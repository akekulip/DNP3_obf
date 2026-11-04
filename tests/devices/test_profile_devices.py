"""profile_devices: observations -> runtime device profiles. Built from bytes the two relays really sent; the SEL-751
profile must reproduce device_profile.json and b12's compiled images."""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/devices'))
import probe_agent as pa  # noqa: E402
import profile_devices as pd  # noqa: E402

WORKLOAD = json.loads((ROOT / 'scripts/model/device_profile.json').read_text())
TEMPLATES = json.loads((ROOT / 'tests/fixtures/vectors/two_read_templates_relay.json').read_text())
MAPS = {r['device']: r for r in json.loads((ROOT / 'results/hardware/native/relay_maps_20261104_01/maps.json').read_text())['relays']}
SIZES = {r['device']: r for r in json.loads(
    (ROOT / 'results/hardware/native/read_workload_sizes_20261104_01/sizes.json').read_text())['relays']}


def fragment_from_app(app):
    wire = pa.link_frame(0x44, 1, 0, bytes([0xC0]) + app)       # relay -> master, transport FIR FIN
    return [dict(app_hex=app.hex(), frames_hex=wire.hex(), crc_ok=True)]


def fragment_from_wire(wire):
    (frame,), _ = pa.parse_frames(wire)
    return [dict(app_hex=frame['user'][1:].hex(), frames_hex=wire.hex(), crc_ok=frame['crc_ok'])]


def observation(device, reads=3, kind='separate'):
    if device == 'SEL-751':
        classes = TEMPLATES['variants']['v0']['classes']
        mixed = fragment_from_wire(bytes.fromhex(classes['mixed']['native']))
        integrity = fragment_from_wire(bytes.fromhex(classes['integrity']['native']))
        ip, mac = '192.168.10.7', '00:30:a7:02:4c:a2'
    else:
        by = {x['workload']: bytes.fromhex(x['fragments'][0]['app_hex']) for x in SIZES[device]['reads']}
        mixed, integrity = fragment_from_app(by['mixed']), fragment_from_app(by['integrity'])
        ip, mac = '192.168.10.8', '00:30:a7:23:2f:ea'
    class0 = fragment_from_app(bytes.fromhex(MAPS[device]['reads']['class0'][0]['app_hex']))
    return dict(ip=ip, mac=mac, tcp='accepted', link_address=0, link_scan=[dict(dst=0, answered=True)],
                reads=dict(class0=[class0], mixed=[mixed] * reads, integrity=[integrity] * reads),
                exchanges=[dict(kind=kind, request_retransmitted=False)] * (1 + 2 * reads),
                tcp_profile=dict(data_headers={'52': 1 + 2 * reads}, data_segments=1 + 2 * reads))  # synthetic


def test_sel751_profile_reproduces_device_profile_and_b12_images():
    result = pd.build_profile(observation('SEL-751'), WORKLOAD)
    assert result['defendable'] and result['problems'] == []
    profile = result['profile']
    for key in ('link', 'fir_fin', 'select_operate'):
        assert profile[key] == WORKLOAD[key]
    assert profile['read']['responses'] == WORKLOAD['read']['responses']            # mixed 71, integrity 110
    assert profile['read']['response_first_object'] == WORKLOAD['read']['response_first_object']
    mixed, integrity = result['images']['mixed']['switch'], result['images']['integrity']['switch']
    assert (mixed['frames'], mixed['prefix_link_len'], mixed['link_crc_delta']) == ([202, 91], 175, 11485)
    assert (integrity['frames'], integrity['prefix_link_len'], integrity['link_crc_delta']) == ([160, 134], 137, 54922)
    b12 = (ROOT / 'p4/response_only_b12.p4').read_text()                            # b12's compiled constants
    assert 'hdr.pll.len = 8w137' in b12 and 'hdr.dl.crc ^ 16w54922' in b12
    assert result['identity']['ack_case'] == 'A' and result['identity']['vendor'] == 'schweitzer'


def test_sel787_profile_has_its_own_integrity_shape_and_image():
    result = pd.build_profile(observation('SEL-787'), WORKLOAD)
    assert result['defendable'], result['problems']
    assert {r['name']: r['user_octets'] for r in result['profile']['read']['responses']} == dict(mixed=71, integrity=114)
    integrity = result['images']['integrity']['switch']
    assert (integrity['frames'], integrity['prefix_link_len'], integrity['link_crc_delta']) == ([154, 140], 133, 2576)
    assert result['images']['mixed']['switch']['frames'] == [202, 91]
    assert dict(group=30, variation=4, qualifier='0x00', start=0, stop=22) in result['identity']['object_map']
    assert result['identity']['natives']['integrity']['wire_octets'] == 140


def test_a_piggybacking_device_is_profiled_but_not_defendable():
    result = pd.build_profile(observation('SEL-787', kind='piggybacked'), WORKLOAD)
    assert not result['defendable'] and result['identity']['ack_case'] == 'B'
    assert any('ACK case B' in p for p in result['problems'])


def test_a_refused_session_has_no_profile_and_says_why():
    obs = dict(ip='192.168.10.9', mac='00:30:a7:00:00:01', tcp='accepted', closed_by_device_ms=2.3)
    result = pd.build_profile(obs, WORKLOAD)
    assert not result['defendable'] and 'profile' not in result
    assert 'closed the session 2.3 ms' in result['problems'][0]
    assert not pd.build_profile(dict(ip='192.168.10.9', tcp='connect failed: refused'), WORKLOAD)['defendable']


def test_a_response_that_changes_size_is_a_problem():
    obs = observation('SEL-787')
    other = fragment_from_app(bytes.fromhex(SIZES['SEL-751']['reads'][1]['fragments'][0]['app_hex']))  # 134-octet
    obs['reads']['integrity'] = [obs['reads']['integrity'][0], other]
    result = pd.build_profile(obs, WORKLOAD)
    assert not result['defendable'] and any('changes between READs' in p for p in result['problems'])


def test_build_writes_one_file_per_device_and_an_index(tmp_path):
    observations = dict(started='t', observations=[observation('SEL-751'), observation('SEL-787')])
    index = pd.build(observations, tmp_path, WORKLOAD)
    assert sorted(r['file'] for r in index) == ['schweitzer_0030a7024ca2.json', 'schweitzer_0030a7232fea.json']
    saved = json.loads((tmp_path / 'schweitzer_0030a7232fea.json').read_text())
    assert saved['schema'] == 'device-profile-v1' and saved['targets'] == dict(mixed=293, integrity=294)
    assert json.loads((tmp_path / 'index.json').read_text())['devices'][0]['defendable'] is True


def test_profile_rows_accepts_a_built_profile():
    """The built profile is consumable by the existing serializer (profile_rows.rows), unchanged."""
    sys.path.insert(0, str(ROOT / 'scripts/model'))
    import profile_rows
    built = pd.build_profile(observation('SEL-751'), WORKLOAD)['profile']
    assert profile_rows.rows(built) == profile_rows.rows(WORKLOAD)
    assert profile_rows.rows(pd.build_profile(observation('SEL-787'), WORKLOAD)['profile']) != profile_rows.rows(WORKLOAD)


def test_select_operate_size_is_derived_and_images_record_the_padding_octet():
    result = pd.build_profile(observation('SEL-787'), WORKLOAD)
    assert result['identity']['natives']['select_operate']['wire_octets'] == 49     # the SEL-751's measured native
    assert {im['padding_octet'] for im in result['images'].values()} == {0}


def test_incomplete_or_missing_exchanges_are_not_defendable():
    obs = observation('SEL-787')
    obs['exchanges'] = obs['exchanges'][:-1] + [dict(kind='incomplete', request_retransmitted=False)]
    assert not pd.build_profile(obs, WORKLOAD)['defendable']
    obs['exchanges'] = obs['exchanges'][:3]
    result = pd.build_profile(obs, WORKLOAD)
    assert any('exchanges classified for' in p for p in result['problems'])


def test_an_error_response_is_not_a_native():
    obs = observation('SEL-787')
    app = bytearray(bytes.fromhex(obs['reads']['integrity'][0][0]['app_hex']))
    app[3] |= 0x02                                                                  # IIN2.1 object unknown
    obs['reads']['integrity'] = [fragment_from_app(bytes(app))] * 3
    result = pd.build_profile(obs, WORKLOAD)
    assert not result['defendable'] and any('IIN2 error' in p for p in result['problems'])


def test_a_device_that_closes_mid_probe_is_reported_not_crashed():
    obs = observation('SEL-787')
    del obs['reads']['integrity']
    obs['closed_by_device_ms'] = 812.0
    result = pd.build_profile(obs, WORKLOAD)
    assert not result['defendable'] and any('closed the session 812.0 ms' in p for p in result['problems'])


def test_two_devices_with_one_mac_are_refused(tmp_path):
    a, b = observation('SEL-787'), observation('SEL-787')
    b['ip'] = '192.168.10.9'
    with pytest.raises(SystemExit, match='same MAC'):
        pd.build(dict(started='t', observations=[a, b]), tmp_path, WORKLOAD)


def test_the_tcp_profile_is_recorded_and_a_header_layout_the_parsers_refuse_is_a_problem():
    """The N/x parsers require IPv4 20 + TCP 20 + timestamps 12 = 52 octets (profile_rows.TCP_IP_HEADERS); a device
    whose data segments differ, or whose observation has no TCP profile, is profiled but not defendable (R9)."""
    obs = observation('SEL-751')
    assert pd.build_profile(obs, WORKLOAD)['identity']['tcp_profile'] == obs['tcp_profile']
    other = copy.deepcopy(obs)
    other['tcp_profile']['data_headers'] = {'40': 3}
    result = pd.build_profile(other, WORKLOAD)
    assert not result['defendable'] and any('52' in p and '40' in p for p in result['problems'])
    none = copy.deepcopy(obs)
    del none['tcp_profile']
    result = pd.build_profile(none, WORKLOAD)
    assert not result['defendable'] and any('TCP profile' in p for p in result['problems'])


def test_provenance_names_the_command_head_and_tool_hashes():
    import hashlib
    record = pd.provenance(['profile_devices.py', 'probe'])
    assert record['command'] == 'profile_devices.py probe' and len(record['git_head']) == 40
    assert record['sha256']['scripts/devices/probe_agent.py'] == hashlib.sha256(
        (ROOT / 'scripts/devices/probe_agent.py').read_bytes()).hexdigest()
    assert set(record['sha256']) == {'scripts/devices/probe_agent.py', 'scripts/devices/profile_devices.py',
                                     'scripts/model/device_profile.json'}


def test_a_built_device_file_names_its_observation(tmp_path):
    """Review M3: the freeze can bind the observation a profile was built from only if the profile names it."""
    import hashlib
    source = ROOT / 'devices/observations_20261104T174111.json'
    observations = json.loads(source.read_text())
    pd.build(observations, tmp_path, WORKLOAD, source=source)
    for path in tmp_path.glob('schweitzer_*.json'):
        record = json.loads(path.read_text())['source']
        assert record == dict(observations='devices/observations_20261104T174111.json',
                              sha256=hashlib.sha256(source.read_bytes()).hexdigest())
