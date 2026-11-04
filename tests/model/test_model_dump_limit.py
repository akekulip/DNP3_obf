"""model_response_ready's packet comparisons against model-log records. The model prints at most --pkt-log-len
octets (launch_model.sh: 256) and gives the true length in the record header; b12's 293-octet READ image is longer."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/model'))
import model_response_ready as mrr  # noqa: E402
import reset_application_check as rac  # noqa: E402

HEADER = bytes(range(82))
IMAGE = bytes((7 * k + 3) & 0xff for k in range(293))
PACKET = HEADER + IMAGE + bytes(4)                                         # 379 octets, printed as 256


def record(packet, printed=256, length=True):
    return dict(frame=packet[:printed].hex(), length=len(packet) if length else None)


def test_header_gives_port_and_true_length():
    assert rac.ingress_header('========== Ingress Pkt from port 180 (379 bytes)  ==========') == (180, 379)
    assert rac.ingress_header('========== Ingress Pkt from port 9 ==========') == (9, None)


def test_long_packet_matches_on_length_and_printed_octets():
    rec = record(PACKET)
    assert mrr.dump_is(rec, PACKET) and mrr.dump_starts(rec, PACKET) and mrr.dump_shows(rec, IMAGE)
    assert not mrr.dump_is(rec, PACKET + b'\0')                           # true length differs
    assert not mrr.dump_is(record(PACKET[:-1]), PACKET)                    # a shorter packet with the same print
    assert not mrr.dump_shows(record(PACKET[:300]), IMAGE)                 # payload would run past the packet
    bad = bytearray(PACKET)
    bad[200] ^= 1
    assert not mrr.dump_is(rec, bytes(bad)) and not mrr.dump_shows(rec, bytes(bad)[82:375])


def test_short_packet_keeps_exact_semantics():
    short = PACKET[:120]
    rec = record(short)
    assert mrr.dump_is(rec, short) and not mrr.dump_is(rec, short[:-1])
    assert mrr.dump_starts(rec, short[:40]) and not mrr.dump_starts(record(short[:39]), short[:40])
    assert mrr.dump_shows(rec, short[82:]) and not mrr.dump_shows(rec, short[82:] + b'\0')


def test_records_from_before_the_length_was_parsed_must_print_whole():
    assert mrr.dump_is(record(PACKET[:120], length=False), PACKET[:120])
    assert not mrr.dump_is(record(PACKET, length=False), PACKET)           # truncated: no length, no match
