"""Dr. Lin's split questions (docs/B13_PLAN.md, "Split questions for Monday"): scripts/analysis/split_answers.py groups
each DNP3 response's TCP pieces and link frames from pcaps. Checked only on hardware captures from the two relays
(Philip, 5 Nov: real relays and hardware captures only): evaluation trials of b13_two_relay_eval_20261105_01, whose
padded responses are two link frames in one TCP segment and whose unpadded responses are one link frame."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import split_answers as sa  # noqa: E402

BLOCKS = ROOT / 'results/hardware/blocks'


def trial(block, arm):
    return next(BLOCKS.glob('b13_two_relay_eval_20261105_01_%s/physical_relay/%s/*_t0' % (block, arm)))


@pytest.mark.parametrize('block,ip,arm,expected', [
    ('e001_d5_r01', '192.168.10.7', 'combined', {(293, (202, 91)), (294, (160, 134))}),
    ('e002_d5_r01', '192.168.10.8', 'combined', {(293, (202, 91)), (294, (154, 140))}),
    ('e001_d5_r01', '192.168.10.7', 'off', {(91, (91,)), (134, (134,))}),
    ('e002_d5_r01', '192.168.10.8', 'off', {(91, (91,)), (140, (140,))}),
])
def test_each_relays_responses_as_captured(block, ip, arm, expected):
    path = trial(block, arm)
    report = sa.analyze([path / 'out.pcap', path / 'in.pcap'], outstation_ip=ip)
    reads = [r for r in report['exchanges'] if r['request_function'] == 1]
    assert len(reads) == 65                                           # 33 mixed + 32 integrity READs per trial
    assert {(r['octets'], tuple(r['frames'])) for r in reads} == expected and all(r['leftover'] == 0 for r in reads)
    assert all(len(r['pieces']) == 1 and r['gaps_ms'] == [] for r in reads)
    assert all(r['clrt_first_ms'] == r['clrt_last_ms'] and r['clrt_first_ms'] > 0 and not r['piggyback'] for r in reads)
    pieces = [p for r in reads for p in r['pieces']]
    assert all(b['seq'] == a['seq'] + a['len'] for a, b in zip(pieces, pieces[1:]))   # one byte stream, no reuse


def test_a_padded_response_carries_one_application_fragment_across_its_two_frames():
    path = trial('e002_d5_r01', 'combined')
    report = sa.analyze([path / 'out.pcap', path / 'in.pcap'], outstation_ip='192.168.10.8')
    for r in (r for r in report['exchanges'] if r['request_function'] == 1):
        first, last = r['frame_details'][0], r['frame_details'][-1]
        assert (first['fir'], last['fin']) == (True, True) and first['function'] == 0x81
        assert first['app_fir'] and first['app_fin']


def test_the_summary_counts_pieces_and_frames_per_request_kind():
    path = trial('e001_d5_r01', 'combined')
    report = sa.analyze([path / 'out.pcap', path / 'in.pcap'], outstation_ip='192.168.10.7')
    rows = {(s['request_function'], s['octets'], s['pieces'], tuple(s['frames'])): s['n'] for s in report['summary']}
    assert rows[(1, 293, 1, (202, 91))] == 33 and rows[(1, 294, 1, (160, 134))] == 32


S2 = ROOT / 'results/hardware/split/s2_20261105_01'


@pytest.mark.parametrize('name,ip,large,second', [('sel751', '192.168.10.7', 347, 55), ('sel787', '192.168.10.8', 369, 77)])
def test_each_relay_splits_its_own_large_response_into_two_tcp_packets(name, ip, large, second):
    """S2 (docs/B13_PLAN.md): one READ of g1v2, g10v2, g30v4, g30v1, g30v2 answered as one application fragment in two
    link frames, each in its own TCP packet; the master acknowledges piece 1 before piece 2 arrives."""
    report = sa.analyze([S2 / name / 'out.pcap', S2 / name / 'in.pcap'], outstation_ip=ip)
    big = [r for r in report['exchanges'] if r['octets'] == large]
    assert len(big) == 20 and all([p['len'] for p in r['pieces']] == [292, second] and r['frames'] == [292, second]
                                  for r in big)
    assert all(r['pieces'][1]['seq'] == (r['pieces'][0]['seq'] + 292) % 2 ** 32 for r in big)
    assert all(any(a['ack'] == r['pieces'][1]['seq'] and a['t_ns'] < r['pieces'][1]['t_ns'] for a in r['acks_between'])
               for r in big)
    first, last = big[0]['frame_details']
    assert (first['fir'], first['fin'], last['fir'], last['fin']) == (True, False, False, True)
    assert first['app_fir'] and first['app_fin'] and not first['app_con'] and first['iin'] == '8000'
    assert all(r['clrt_last_ms'] > r['clrt_first_ms'] > 0 for r in big)
    control = [r for r in report['exchanges'] if r['request_function'] == 1 and r['octets'] != large]
    assert len(control) == 21 and all(len(r['pieces']) == 1 for r in control)
