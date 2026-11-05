"""b13 ingress re-cut probe: the cuts derived from each device file rebuild the planner's 147 + 147 frame 2 octet for
octet, and no object segment crosses a native CRC or a new 16-octet block boundary."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/devices')]
import b13_recut_probe as probe  # noqa: E402


def test_the_cuts_rebuild_frame_2_and_respect_both_block_grids():
    for rel in probe.DEVICES.values():
        native = bytes.fromhex(json.loads((ROOT / rel).read_text())['identity']['natives']['integrity']['native_hex'])
        lay = probe.layout(native)
        assert probe.model(native, lay) == lay['planner_frame2']
        for kind, start, n, block in lay['segments']:
            if kind == 'obj':
                assert start // 16 == (start + n - 1) // 16                         # within one native block
                assert (start + lay['shift']) // 16 == (start + n - 1 + lay['shift']) // 16 == block
