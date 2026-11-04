"""observer_view (step-2 plan T0b): what a passive observer reads from each relay, side by side, from the device files."""
import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/devices'))
import observer_view as ov  # noqa: E402

FILES = [ROOT / 'devices/schweitzer_0030a7024ca2.json', ROOT / 'devices/schweitzer_0030a7232fea.json']


def test_the_view_separates_what_padding_equalizes_from_what_it_leaves():
    view = ov.view(FILES)
    f = view['features']
    assert f['integrity.padded.wire_octets'] == dict(values={'192.168.10.7': 294, '192.168.10.8': 294}, differs=False)
    assert f['integrity.padded.frames']['values'] == {'192.168.10.7': [160, 134], '192.168.10.8': [154, 140]}
    assert f['integrity.padded.objects']['differs'] and f['integrity.native.wire_octets']['differs']
    assert not any(f[k]['differs'] for k in f if k.startswith('mixed.padded.'))
    assert f['tcp.df']['values'] == {'192.168.10.7': 'clear', '192.168.10.8': 'set'} and f['tcp.df']['differs']
    assert not f['tcp.data_headers']['differs'] and not f['tcp.syn_ack_options']['differs']
    assert view['provenance']['sha256'][str(FILES[0].relative_to(ROOT))] == hashlib.sha256(FILES[0].read_bytes()).hexdigest()


def test_an_image_that_is_not_the_device_files_own_plan_is_refused(tmp_path):
    device = json.loads(FILES[1].read_text())
    bad = copy.deepcopy(device)
    bad['images']['integrity']['switch']['prefix_octets'] += 1
    path = tmp_path / 'bad.json'
    path.write_text(json.dumps(bad))
    with pytest.raises(ValueError, match='integrity'):
        ov.view([FILES[0], path])
