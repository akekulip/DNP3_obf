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


def test_the_canonical_build_package_verifies():
    """b13 is canonical since 4 Nov 2026 (Philip): its whole package matches the tree."""
    assert all(prof.verify_package(ROOT / 'results/builds/b13').values())


@pytest.mark.parametrize('build', ['c72', 'c74', 'c75'])
def test_c72_era_packages_verify_against_their_own_template(build):
    """They no longer match in place (the template is b13's) but still match the template they recorded."""
    sys.path.insert(0, str(ROOT / 'tests/hardware'))
    import historical_template
    assert not prof.verify_package(ROOT / 'results/builds' / build)['package_closure_matches']
    with historical_template.c72_template():
        result = prof.verify_package(ROOT / 'results/builds' / build)
    assert result['package_closure_matches'], (build, result)


def test_no_device_profile_is_placed_where_a_package_or_gate_closure_would_bind_it():
    for folder in ('tests/fixtures/vectors', 'scripts/model'):
        for path in (ROOT / folder).glob('*.json'):
            assert '"device-profile-v1"' not in path.read_text(), path
