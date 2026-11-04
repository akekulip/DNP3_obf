"""Guard (step-2 plan, R2 / failure #18): device data must never enter a build's package closure.

scripts/profile.py packages scripts/profile.py, scripts/build.py, p4/profile_template.json and every
tests/fixtures/vectors/*.json into each build; profile.verify_package requires them byte-identical. A change to any
of them, or a new JSON in tests/fixtures/vectors/, would stop c72, c74 and c75 verifying (and so being gated or
frozen) in this tree. Device profiles live in devices/ and tests/fixtures/devices/ instead. b12 already fails here
(its gate ran in a scratch copy with another template), so it is not guarded.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import profile as prof  # noqa: E402


@pytest.mark.parametrize('build', ['c72', 'c74', 'c75'])
def test_canonical_build_packages_still_verify(build):
    result = prof.verify_package(ROOT / 'results/builds' / build)
    assert result['package_closure_matches'], (build, result)


def test_no_device_profile_is_placed_where_a_package_or_gate_closure_would_bind_it():
    for folder in ('tests/fixtures/vectors', 'scripts/model'):
        for path in (ROOT / folder).glob('*.json'):
            assert '"device-profile-v1"' not in path.read_text(), path
