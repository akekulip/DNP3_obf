"""Per-device READ contracts and native sizes (step-2 plan, T4; failure #6): the master and checkers take them from the
device file. The SEL-751's device-derived contracts must equal the hard-coded ones; the SEL-787's real integrity
response must validate against its own contract and fail against the SEL-751's."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices'), str(ROOT / 'scripts/hardware/active_harness')]
import registry  # noqa: E402
import dnp3_codec as codec  # noqa: E402

SEL751 = registry.load(ROOT / 'devices/schweitzer_0030a7024ca2.json')
SEL787 = registry.load(ROOT / 'devices/schweitzer_0030a7232fea.json')


def response(device, workload):
    """The device's captured native response for a workload, parsed by the master's own codec."""
    frames = [codec.parse_frame(bytes.fromhex(device['identity']['natives'][workload]['native_hex']))]
    (application,) = codec.reassemble_application([f[0] if isinstance(f, tuple) else f for f in frames])
    return codec.parse_application_response(application)


def problems(resp, workload, schemas=None):
    return codec.validate_response(resp, expect_seq=resp.app_seq, expect_function=codec.FUNC_READ,
                                   expect_read_workload=workload, read_schemas=schemas)


def test_the_sel751_contracts_derived_from_its_profile_equal_the_hard_coded_ones():
    derived = registry.read_schemas(SEL751)
    for workload in ('mixed', 'integrity', 'legacy'):
        assert derived[workload] == codec.READ_SCHEMAS[workload], workload


def test_the_sel787_integrity_response_validates_only_against_its_own_contract():
    resp = response(SEL787, 'integrity')
    assert problems(resp, 'integrity', registry.read_schemas(SEL787)) == []
    assert problems(resp, 'integrity') != []                                  # SEL-751's contract: 21 analogs
    assert registry.read_schemas(SEL787)['integrity'][(30, 4)] == range(0, 23)


def test_both_relays_mixed_responses_validate_under_either_contract():
    for device in (SEL751, SEL787):
        resp = response(device, 'mixed')
        assert problems(resp, 'mixed') == [] and problems(resp, 'mixed', registry.read_schemas(device)) == []


def test_native_sizes_come_from_the_device_file():
    assert registry.natives(SEL751) == dict(mixed=91, integrity=134, SELECT=49, OPERATE=49)
    assert registry.natives(SEL787) == dict(mixed=91, integrity=140, SELECT=49, OPERATE=49)


def test_relay_check_accepts_the_sel787_integrity_response_only_with_its_contract():
    """The checker decodes the captured request and response bytes; with the block device's contract the SEL-787's
    real response passes, with the default SEL-751 contract it fails (failure #6 caught, not silently passed)."""
    sys.path[:0] = [str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/devices')]
    import relay_check
    import probe_agent
    request = probe_agent.read_request(SEL787['profile']['read']['request_full'], 3, 3, dst=0, src=1)
    native = bytes.fromhex(SEL787['identity']['natives']['integrity']['native_hex'])
    app = relay_check.application_from_wire(native)
    response = native[:10] + bytes(native[10:])                     # captured relay frame as-is
    record = dict(operation='READ', workload='integrity', request_app_hex=relay_check.application_from_wire(request).hex(),
                  response_app_hex=app.hex())
    # the captured response answers app sequence (app[0] & 15); align the request's sequence with it
    request = probe_agent.read_request(SEL787['profile']['read']['request_full'], app[0] & 15, 3, dst=0, src=1)
    record['request_app_hex'] = relay_check.application_from_wire(request).hex()
    own = relay_check.application_observation(request, response, record, read_schemas=registry.read_schemas(SEL787))
    default = relay_check.application_observation(request, response, record)
    assert own['failures'] == [], own['failures']
    assert default['failures'] != []


def test_relay_check_refuses_a_capture_from_another_physical_device():
    """On a real b12 capture (SEL-751 at .7), the device MAC check passes for the SEL-751 and fails for the SEL-787's
    MAC: the wrong device behind the IP is caught (failure #19)."""
    import glob
    sys.path[:0] = [str(ROOT / 'scripts/checks')]
    import relay_check
    run = glob.glob(str(ROOT / 'results/hardware/blocks/lin_b12_qual_20261104_02_02_d5_reference/physical_relay/combined/*_t0'))[0]
    port = __import__('json').loads((Path(run) / 'result.json').read_text())['master_port']
    right = relay_check.analyze(run, port, relay_mac=SEL751['identity']['mac'])
    wrong = relay_check.analyze(run, port, relay_mac=SEL787['identity']['mac'])
    assert not any('Ethernet source' in f for f in right['failures'])
    assert any('Ethernet source 00:30:a7:02:4c:a2 differs from the device 00:30:a7:23:2f:ea' in f for f in wrong['failures'])


def test_device_mode_reports_traffic_with_other_relay_leg_hosts(monkeypatch):
    """Review M2 / failure #16: the device-mode capture filter keeps the whole relay leg, so segments between the master
    and any other host there are counted and reported, never silently dropped. Legacy reports are unchanged."""
    import glob
    sys.path[:0] = [str(ROOT / 'scripts/checks')]
    import relay_check
    import wire_check
    run = glob.glob(str(ROOT / 'results/hardware/blocks/lin_b12_qual_20261104_02_02_d5_reference/physical_relay/off/*_t0'))[0]
    port = __import__('json').loads((Path(run) / 'result.json').read_text())['master_port']
    assert 'other_hosts' not in relay_check.analyze(run, port)
    assert relay_check.analyze(run, port, relay_ip='192.168.10.7')['other_hosts'] == {}
    real = wire_check.parse

    def with_idle_relay(path):
        segments, rest = real(path)
        extra = dict(segments[0], src='192.168.10.8', dst='192.168.10.1') if path.name == 'in.pcap' else None
        return segments + ([extra] if extra else []), rest
    monkeypatch.setattr(wire_check, 'parse', with_idle_relay)
    assert relay_check.analyze(run, port, relay_ip='192.168.10.7')['other_hosts'] == {'192.168.10.8': 1}
