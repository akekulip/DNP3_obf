"""Guard the narrow IPv4 ID change against drift in the qualified source."""

from hashlib import sha256
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/matched_integrity"))
import build_metadata  # noqa: E402


def test_candidate_changes_only_atomic_ipv4_normalization():
    safety = (ROOT / "p4/matched_integrity/safety_candidate.p4").read_text()
    candidate = (ROOT / "p4/matched_integrity/metadata_candidate.p4").read_text()
    sealed = (ROOT / "p4/matched_integrity/response_only.p4").read_text()
    assert sha256(safety.encode()).hexdigest() == (
        "d581b215233b7b9847b3bcff1d03b6f9da50ad37b0db23cc46acab5251287a31")
    assert build_metadata.derive(sealed) == candidate
    expected = safety.replace("32w390625", "32w1171875")
    assert candidate == expected.replace(build_metadata.OLD, build_metadata.NEW, 1)
    assert candidate.count("hdr.ip.id = 16w0;") == 1
    assert candidate.count("32w1171875") == 4
