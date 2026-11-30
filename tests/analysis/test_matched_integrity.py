"""scripts/matched_integrity: the sealed P4 regenerates from committed inputs; the PCAP audit reproduces the committed
summary.json from the raw captures; and the audit refuses damaged or mispaired evidence. Nothing here is skipped: the
evidence is committed, and scapy is a stated requirement of the audit."""
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/matched_integrity"))
import regenerate  # noqa: E402

EVIDENCE = ROOT / "results/matched_add_split_20261129/evidence"
PROTECTED_751 = "hardware/protected/sel751/evidence/integrity.pcap"


def test_sealed_source_regenerates_from_committed_inputs():
    assert regenerate.main([]) == 0


@pytest.fixture
def audit():
    import audit_pcaps  # needs scapy

    def run(evidence, tmp_path, source=None):
        out = tmp_path / "audit.json"
        args = ["--evidence", str(evidence), "--output", str(out)] + (["--source", str(source)] if source else [])
        code = audit_pcaps.main(args)
        return code, (json.loads(out.read_text()) if code == 0 else None)
    return run


@pytest.fixture
def evidence_copy(tmp_path):
    copy = tmp_path / "evidence"
    shutil.copytree(EVIDENCE, copy)
    return copy


def rewrite_capture(pcap, edit):
    """Replace a capture with edit(list of scapy packets)."""
    from scapy.all import rdpcap, wrpcap
    wrpcap(str(pcap), edit(list(rdpcap(str(pcap)))))


def relay_segments(packets, payload):
    """Indices of relay-to-master segments with (payload=True) or without data, excluding SYN/FIN."""
    from scapy.all import TCP
    return [i for i, p in enumerate(packets) if TCP in p and p[TCP].sport == 20000
            and bool(bytes(p[TCP].payload)) == payload and not p[TCP].flags & 0x03]


def test_audit_reproduces_the_committed_summary(audit, tmp_path):
    code, result = audit(EVIDENCE, tmp_path)
    assert code == 0
    assert result == json.loads((EVIDENCE.parent / "summary.json").read_text())
    arms = result["arms"]
    assert arms["native"]["sel751"]["read_patterns"] == {"134": 5}
    assert arms["native"]["sel787"]["read_patterns"] == {"140": 5}
    assert [t["matches_admission_row"] for t in arms["native"]["sel751"]["transactions"]
            if t["function"] == "READ"] == [True, True, False, False, False]
    for relay, analog in (("sel751", "0-20"), ("sel787", "0-22")):
        protected = arms["protected"][relay]
        assert protected["read_patterns"] == {"167": 3, "154+20": 2}
        assert protected["genuine_point_ranges"]["G30V4"] == analog
        assert protected["timing_ms"]["READ"]["ack_to_first_ms"]["median"] == 5.001
        commands = [t for t in protected["transactions"] if t["function"] != "READ"]
        assert len(commands) == 10 and all(t["crob_status"] == [0, 0] and t["frame_lengths"] == [49] for t in commands)
    assert result["draws_per_relay_to_show_add_rates_within_0_10"]["draws"] == 429


def test_a_flipped_reply_byte_fails_the_block_crc(audit, evidence_copy, tmp_path, capsys):
    pcap = evidence_copy / PROTECTED_751
    raw = bytearray(pcap.read_bytes())
    start = raw.index(b"\x05\x64\x90\x44")  # first 167 B ADD reply (LEN 0x90), relay-to-master
    raw[start + 30] ^= 0x01  # inside the second 16-byte data block of that frame
    pcap.write_bytes(bytes(raw))
    assert audit(evidence_copy, tmp_path)[0] == 1
    assert "block CRC" in capsys.readouterr().err


def test_a_missing_reply_fails(audit, evidence_copy, tmp_path, capsys):
    pcap = evidence_copy / PROTECTED_751
    rewrite_capture(pcap, lambda pk: [p for i, p in enumerate(pk) if i != relay_segments(pk, True)[0]])
    assert audit(evidence_copy, tmp_path)[0] == 1
    assert "continuity" in capsys.readouterr().err


def test_a_reply_without_its_standalone_ack_fails(audit, evidence_copy, tmp_path, capsys):
    pcap = evidence_copy / PROTECTED_751

    def drop_first_ack(pk):
        first_reply = relay_segments(pk, True)[0]
        ack = max(i for i in relay_segments(pk, False) if i < first_reply)
        return [p for i, p in enumerate(pk) if i != ack]
    rewrite_capture(pcap, drop_first_ack)
    assert audit(evidence_copy, tmp_path)[0] == 1
    assert "no standalone ACK" in capsys.readouterr().err


def test_a_reply_cut_mid_frame_across_segments_fails(audit, evidence_copy, tmp_path, capsys):
    from scapy.all import IP, TCP, Raw
    pcap = evidence_copy / PROTECTED_751

    def cut(pk):
        i = relay_segments(pk, True)[0]
        data = bytes(pk[i][TCP].payload)
        head, tail = pk[i].copy(), pk[i].copy()
        for part, chunk in ((head, data[:100]), (tail, data[100:])):
            part[TCP].remove_payload()
            part[TCP].add_payload(Raw(chunk))
            del part[TCP].chksum
            del part[IP].len
            del part[IP].chksum
        tail[TCP].seq += 100
        return pk[:i] + [head, tail] + pk[i + 1:]
    rewrite_capture(pcap, cut)
    assert audit(evidence_copy, tmp_path)[0] == 1
    assert "truncated" in capsys.readouterr().err


def test_relay_data_outside_any_reply_fails(audit, evidence_copy, tmp_path, capsys):
    from scapy.all import TCP
    pcap = evidence_copy / PROTECTED_751

    def append_stray(pk):
        stray = pk[relay_segments(pk, True)[0]].copy()
        stray[TCP].seq += 100000
        del stray[TCP].chksum
        return pk + [stray]
    rewrite_capture(pcap, append_stray)
    assert audit(evidence_copy, tmp_path)[0] == 1
    assert "continuity" in capsys.readouterr().err


def test_a_missing_decision_readback_fails(audit, evidence_copy, tmp_path, capsys):
    (evidence_copy / "management/sel751/decision_readback.json").unlink()
    assert audit(evidence_copy, tmp_path)[0] == 1
    assert "decision_readback.json" in capsys.readouterr().err


@pytest.mark.parametrize("value, message", [([0], "never drawn"), ([3], "ASIC decision")])
def test_a_wrong_decision_fails(audit, evidence_copy, tmp_path, capsys, value, message):
    path = evidence_copy / "management/sel751/decision_readback.json"
    data = json.loads(path.read_text())
    data["slots"][0] = value  # slot 0 replied ADD (one frame)
    path.write_text(json.dumps(data))
    assert audit(evidence_copy, tmp_path)[0] == 1
    assert message in capsys.readouterr().err


def test_a_reply_without_an_admission_row_fails(audit, evidence_copy, tmp_path, capsys):
    source = tmp_path / "response_only.p4"
    text = (ROOT / "p4/matched_integrity/response_only.p4").read_text()
    row = "16w186,2w3,8w192): matched_slot(4w0);"
    assert text.count(row) == 1
    source.write_text("\n".join(line for line in text.split("\n") if not line.endswith(row)))
    assert audit(evidence_copy, tmp_path, source)[0] == 1
    assert "matches no matched_slots row" in capsys.readouterr().err


def test_review_candidates_regenerate_from_the_sealed_source():
    import hashlib
    import build_review_fixes
    sealed = (ROOT / "p4/matched_integrity/response_only.p4").read_text(encoding="utf-8")
    names = list(build_review_fixes.FIXES)
    assert names == ["generation_wrap", "tail_crc_check", "every_sequence", "matched_object_layout"]
    digest = lambda fixes: hashlib.sha256(build_review_fixes.apply(sealed, fixes).encode()).hexdigest()
    # the three-fix candidate of results/matched_review_candidate_20261129, then the matched-layout candidate
    assert digest(names[:3]) == "4564476b69d44ad37ed0894d163de35651d002d7062fb4993f248db28ccacd1c"
    assert digest(names) == "519a6d580daecded9f74227de0888a820c73115c7b5ffe6ee6f4df433b3782bf"
