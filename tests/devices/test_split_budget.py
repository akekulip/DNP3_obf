"""split_budget (b13 plan): the byte provenance reproduces the planner's images exactly, the budget model reproduces
b12's compiled x parser (27 + 16 + 66 + 28 = 137 B), and a 147 + 147 split needs the whole native frame parsed."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices')]
import split_budget as sb  # noqa: E402

DEVICES = [json.loads((ROOT / ('devices/schweitzer_%s.json' % m)).read_text()) for m in ('0030a7024ca2', '0030a7232fea')]


def native(device):
    return bytes.fromhex(device['identity']['natives']['integrity']['native_hex'])


def plans(device):
    n = native(device)
    return dict(prefix=sb.planner.plan_padding(n, 294, placement='prefix'),
                split=sb.planner.plan_padding(n, 294, placement='split', frames=(147, 147)))


def test_every_output_octet_has_the_source_the_provenance_names():
    for device in DEVICES:
        n = native(device)
        native_user = sb.planner.std.deframe(n)[1]
        for plan in plans(device).values():
            out = sb.planner.split_frames(bytes.fromhex(plan['output_hex']))
            for sources, frame in zip(sb.provenance(n, plan), out):
                user = sb.planner.std.deframe(frame)[1]
                assert len(sources) == len(user)
                for (kind, i), octet in zip(sources, user):
                    if kind in ('native', 'session'):
                        assert octet == native_user[i], (kind, i)


def test_the_model_reproduces_b12s_compiled_prefix_parser_depth():
    """b12's x READ path extracts the link header, native block 0 and its CRC c0 (p4/response_only_b12.p4:4783-4789)
    after TEV, Ethernet, IPv4 and the 32-octet TCP header; b12 compiled (0 errors)."""
    for device in DEVICES:
        b = sb.budget(native(device), plans(device)['prefix'])
        assert (b['dnp3_octets_to_parse'], b['parse_depth']) == (28, 137) and b['parse_depth'] <= sb.LIMIT


def test_a_147_147_split_needs_the_whole_native_frame_for_both_relays():
    for device in DEVICES:
        n = native(device)
        b = sb.budget(n, plans(device)['split'])
        assert b['dnp3_octets_to_parse'] == len(n) and b['counts']['verbatim'] == 0
        assert b['parse_depth_compact'] > sb.LIMIT
