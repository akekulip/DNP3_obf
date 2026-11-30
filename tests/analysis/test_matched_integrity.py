"""scripts/matched_integrity: the sealed P4 regenerates from committed inputs, the PCAP audit reproduces the committed
summary.json from the raw captures, and the audit fails on a corrupted CRC, relay data outside any reply, a missing
readback, an undrawn or contradicting ASIC decision, and a reply without a decision slot."""
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/matched_integrity"))
pytest.importorskip("scapy")
import audit_pcaps  # noqa: E402
import regenerate  # noqa: E402

EVIDENCE = ROOT / "results/matched_add_split_20261129/evidence"
PROTECTED_751 = "hardware/protected/sel751/evidence/integrity.pcap"
pytestmark = pytest.mark.skipif(not EVIDENCE.is_dir(), reason="matched ADD/SPLIT evidence absent")


def run_audit(evidence, tmp_path):
    out = tmp_path / "audit.json"
    code = audit_pcaps.main(["--evidence", str(evidence), "--output", str(out)])
    return code, (json.loads(out.read_text()) if code == 0 else None)


def test_sealed_source_regenerates_from_committed_inputs():
    assert regenerate.main([]) == 0


def test_audit_reproduces_the_published_numbers(tmp_path):
    code, audit = run_audit(EVIDENCE, tmp_path)
    assert code == 0
    assert audit == json.loads((EVIDENCE.parent / "summary.json").read_text())
    arms = audit["arms"]
    assert arms["native"]["sel751"]["read_patterns"] == {"134": 5}
    assert arms["native"]["sel787"]["read_patterns"] == {"140": 5}
    for relay in ("sel751", "sel787"):
        protected = arms["protected"][relay]
        assert protected["read_patterns"] == {"167": 3, "154+20": 2}
        assert protected["read_seqs"] == [0, 1, 2, 3, 4]
        assert protected["timing_ms"]["READ"]["ack_to_first_ms"]["median"] == 5.001
        commands = [t for t in protected["transactions"] if t["function"] != "READ"]
        assert len(commands) == 10 and all(t["crob_status"] == [0, 0] and t["frame_lengths"] == [49] for t in commands)
    assert arms["protected"]["sel751"]["timing_ms"]["READ"]["req_to_ack_ms"]["median"] == 3.382
    assert arms["protected"]["sel787"]["timing_ms"]["READ"]["req_to_ack_ms"]["median"] == 2.823
    assert {s["app_seq"] for s in audit["admitted_slots"]} == {0, 1, 2, 3, 4}
    assert audit["resources"]["p0"]["egress_stages"] == 12 and audit["resources"]["p1"]["ingress_stages"] == 12


@pytest.fixture
def evidence_copy(tmp_path):
    copy = tmp_path / "evidence"
    shutil.copytree(EVIDENCE, copy)
    return copy


def test_a_flipped_reply_byte_fails_the_block_crc(evidence_copy, tmp_path, capsys):
    pcap = evidence_copy / PROTECTED_751
    raw = bytearray(pcap.read_bytes())
    start = raw.index(b"\x05\x64\x90\x44")  # first 167 B ADD reply (LEN 0x90), relay-to-master
    raw[start + 30] ^= 0x01  # inside the second 16-byte data block of that frame
    pcap.write_bytes(bytes(raw))
    assert run_audit(evidence_copy, tmp_path)[0] == 1
    assert "block CRC" in capsys.readouterr().err


def test_a_missing_decision_readback_fails(evidence_copy, tmp_path, capsys):
    (evidence_copy / "management/sel751/decision_readback.json").unlink()
    assert run_audit(evidence_copy, tmp_path)[0] == 1
    assert "decision_readback.json" in capsys.readouterr().err


def test_a_decision_that_disagrees_with_the_frames_fails(evidence_copy, tmp_path, capsys):
    path = evidence_copy / "management/sel751/decision_readback.json"
    data = json.loads(path.read_text())
    data["slots"][0] = [3]  # slot 0 replied ADD (one frame); claim SPLIT
    path.write_text(json.dumps(data))
    assert run_audit(evidence_copy, tmp_path)[0] == 1
    assert "ASIC decision" in capsys.readouterr().err


def test_relay_data_outside_any_reply_fails(evidence_copy, tmp_path, capsys):
    from scapy.all import TCP, rdpcap, wrpcap
    pcap = evidence_copy / PROTECTED_751
    packets = rdpcap(str(pcap))
    stray = next(p for p in packets if TCP in p and p[TCP].sport == 20000 and bytes(p[TCP].payload)).copy()
    stray[TCP].seq += 100000
    del stray[TCP].chksum
    wrpcap(str(pcap), list(packets) + [stray])
    assert run_audit(evidence_copy, tmp_path)[0] == 1
    assert "outside any request/reply" in capsys.readouterr().err


def test_an_undrawn_decision_fails(evidence_copy, tmp_path, capsys):
    path = evidence_copy / "management/sel751/decision_readback.json"
    data = json.loads(path.read_text())
    data["slots"][0] = [0]
    path.write_text(json.dumps(data))
    assert run_audit(evidence_copy, tmp_path)[0] == 1
    assert "never drawn" in capsys.readouterr().err


def test_a_reply_without_a_slot_fails(evidence_copy, tmp_path, capsys):
    source = tmp_path / "response_only.p4"
    text = (ROOT / "p4/matched_integrity/response_only.p4").read_text()
    row = "16w186,2w3,8w192): matched_slot(4w0);\n"
    assert text.count(row) == 1
    source.write_text("\n".join(line for line in text.split("\n") if not line.endswith(row[:-1])))
    out = tmp_path / "audit.json"
    assert audit_pcaps.main(["--evidence", str(evidence_copy), "--source", str(source), "--output", str(out)]) == 1
    assert "no decision slot" in capsys.readouterr().err
