"""Range-width choices preserve the genuine indexed point set."""

from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/analysis"))
from representation_padding_probe import parse_application_response, points, recode_mask  # noqa: E402


def test_eight_qualifier_masks_preserve_every_point():
    # G1V2 and G10V2 have three one-byte points; G30V4 has two two-byte points.
    app = bytes.fromhex("c0 81 00 00 01 02 00 00 02 01 01 01 "
                        "0a 02 00 00 02 01 01 01 1e 04 00 00 01 0a 00 3c 00")
    original = points(parse_application_response(app))
    for mask in range(8):
        rewritten = recode_mask(app, mask)
        parsed = parse_application_response(rewritten)
        assert not parsed.problems
        assert points(parsed) == original
        assert len(rewritten) == len(app) + 2 * mask.bit_count()


@pytest.mark.parametrize("mask", (-1, 8))
def test_invalid_masks_rejected(mask):
    with pytest.raises(ValueError, match="one bit"):
        recode_mask(b"", mask)
