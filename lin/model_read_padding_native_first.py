"""Native-first48/compact-tail35 adapter; SDK execution is explicit and isolated."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "p4/response_only_split_x_native_first.p4"
PROBE = ROOT / "p4/probes/read_padding_native_first.p4"
SOURCE_SHA256 = "3ee226fb469b915203c7c8b1c70245b9acb12c98ca26a76331ea042769766bd2"
REFERENCE_DRIVER_SHA256 = "73868cec8c582f50a23336a0d15f5cf2d39f159551fe338e9f1c47d804e1086f"
RAW_FIRST = 48

# Load a private instance: reuse the evidence-preserving SDK runner without
# changing the original module's globals or copying its model/network code.
reference = ROOT / "lin/model_read_padding.py"
if hashlib.sha256(reference.read_bytes()).hexdigest() != REFERENCE_DRIVER_SHA256:
    raise ValueError("reference driver differs from the reviewed hybrid adapter")
spec = importlib.util.spec_from_file_location("_lin_native_first_reference", reference)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
driver.FUNCTIONAL_SOURCE = SOURCE
driver.FUNCTIONAL_DIAGNOSTIC = PROBE
driver.FUNCTIONAL_SOURCE_SHA256 = SOURCE_SHA256
original_cases, original_preflight = driver.case_matrix, driver.preflight


def native_first_carrier(native, sequence, epoch=0x11223344, generation=7, tag=0x7654321):
    prefix = struct.pack("!IIIBBH", epoch, generation, tag, 11, RAW_FIRST, 0x4c53)
    return prefix + driver.ethernet_packet(native, sequence, 0)


def expand_first(compact):
    """Restore only format bytes; preserve every malformed fixture field."""
    prefix, mac, ip, tcp, ts = compact[:16], compact[16:28], compact[28:46], compact[46:59], compact[59:67]
    if prefix[13] == 34:
        prefix = prefix[:13] + bytes([RAW_FIRST]) + prefix[14:]
    full_ip = b"\x45" + ip[:8] + b"\x06" + ip[8:]
    full_tcp = struct.pack("!HH", 20000, 54321) + tcp[:8] + b"\x80" + tcp[8:] + b"\0\0"
    return prefix + mac + b"\x08\x00" + full_ip + full_tcp + bytes.fromhex("0101080a") + ts + compact[67:]


def varied_native_packet(packet, high):
    """Independent native-header fixture; it never changes P4 or captured bytes."""
    packet = bytearray(packet)
    packet[:12] = bytes.fromhex("fffffffffffffedcba987654" if high else "000000000000000000000000")
    packet[15] = 255 if high else 0
    packet[18:20] = bytes.fromhex("ffff" if high else "0000")
    packet[20:22] = bytes.fromhex("4000" if high else "0000")
    packet[22] = 255 if high else 1
    packet[42:46] = bytes.fromhex("ffffffff" if high else "00000000")
    packet[47] = 0x18 if high else 0x10
    packet[48:50] = bytes.fromhex("ffff" if high else "0000")
    packet[58:66] = bytes.fromhex("80000000ffffffff" if high else "0000000000000000")
    packet[24:26], packet[50:52] = b"\0\0", b"\0\0"
    packet[24:26] = struct.pack("!H", driver.checksum(bytes(packet[14:34])))
    pseudo = bytes(packet[26:34]) + struct.pack("!BBH", 0, 6, len(packet) - 34)
    packet[50:52] = struct.pack("!H", driver.checksum(pseudo + bytes(packet[34:])))
    return bytes(packet)


def case_matrix(octet, receiver_fixture=None):
    cases = []
    for before in original_cases(octet, receiver_fixture):
        after = dict(before)
        if before["child"] == 0:
            after["input"] = expand_first(before["input"])
            if before["expectation"] == "opaque-unprepared":
                after["expected"] = after["input"]
        cases.append(after)

    sample = driver.load_vectors(octet)["samples"][0]
    native = [bytes.fromhex(p) for p in sample["native_pieces"]]
    prepared = [bytes.fromhex(p) for p in sample["expected_pieces"]]
    # Existing cases already cover0/62/63; add the other61 transport starts.
    for enabled in (0, 1):
        for tp in range(1, 62):
            old = driver.retime(native, tp)
            expected = driver.retime(prepared, tp) if enabled else old
            pair = "hybrid-tp%d-pad%d" % (tp, enabled)
            for child in (0, 1):
                sequence = (0xffffff80 + (292 if child else 0)) & 0xffffffff
                carrier = (native_first_carrier(old[child], sequence) if child == 0
                           else driver.compact_carrier(old[child], child, sequence)[0])
                prefix = carrier[:13] + bytes([128 + child]) + carrier[14:16]
                cases.append(dict(name=pair + "-child%d" % child, pair=pair, child=child,
                                  padding_enabled=enabled, expectation="wire", input=carrier,
                                  expected=prefix + driver.ethernet_packet(expected[child], sequence, child)))

    for enabled in (0, 1):
        for high in (0, 1):
            pair = "native-headers%d-pad%d" % (high, enabled)
            expected = prepared if enabled else native
            start = 0xffffffc0 if high else 0
            for child in (0, 1):
                sequence = (start + (292 if child else 0)) & 0xffffffff
                if child:
                    carrier = driver.compact_carrier(native[child], child, sequence)[0]
                    output = driver.ethernet_packet(expected[child], sequence, child)
                else:
                    carrier = native_first_carrier(native[child], sequence)
                    carrier = carrier[:16] + varied_native_packet(carrier[16:], high)
                    output = varied_native_packet(driver.ethernet_packet(expected[child], sequence, child), high)
                prefix = carrier[:13] + bytes([128 + child]) + carrier[14:16]
                cases.append(dict(name=pair + "-child%d" % child, pair=pair, child=child,
                                  padding_enabled=enabled, expectation="wire", input=carrier,
                                  expected=prefix + output))

    base = next(case for case in cases if case["name"] == "archive0-pad1-child0")
    # Offsets are in TEV16 + genuine Ethernet14/IP20/TCP20/TS12.
    for enabled in (0, 1):
        raw = base["input"]
        changes = {
            "native-wrong-ethertype": (28, bytes.fromhex("86dd")),
            "native-wrong-version": (30, b"\x65"),
            "native-ihl4": (30, b"\x44"),
            "native-ihl6": (30, b"\x46"),
            "native-wrong-protocol": (39, b"\x11"),
            "native-fragment-offset": (36, b"\x00\x01"),
            "native-fragment-mf": (36, b"\x20\x00"),
            "native-wrong-sport": (50, struct.pack("!H", 20001)),
            "native-wrong-dport": (52, struct.pack("!H", 54320)),
            "native-tcp-offset7": (62, b"\x70"),
            "native-tcp-reserved": (62, b"\x81"),
            "native-tcp-urgent": (68, b"\x00\x01"),
            "native-wrong-tsmarker": (70, bytes.fromhex("0101080b")),
            "native-old-compact-marker": (13, b"\x22"),
        }
        for name, (offset, replacement) in changes.items():
            changed = raw[:offset] + replacement + raw[offset + len(replacement):]
            cases.append(dict(name=name + "-pad%d" % enabled, pair="", child=0,
                              padding_enabled=enabled, expectation="drop", input=changed, expected=None))
        for name, changed in (("native-truncated", raw[:-1]), ("native-extra-byte", raw + b"\0")):
            cases.append(dict(name=name + "-pad%d" % enabled, pair="", child=0,
                              padding_enabled=enabled, expectation="drop", input=changed, expected=None))
        compact = driver.compact_carrier(native[0], 0, 0x10200000)[0]
        compact = compact[:13] + bytes([RAW_FIRST]) + compact[14:]
        cases.append(dict(name="compact-under-native-marker-pad%d" % enabled, pair="", child=0,
                          padding_enabled=enabled, expectation="drop", input=compact, expected=None))
    return cases


def diagnostic_source():
    return driver.diagnostic_source(functional=True)


def preflight(octet, functional=True, receiver_fixture=None):
    report = original_preflight(octet, functional=True, receiver_fixture=receiver_fixture)
    report.update(carrier_format="native-first48-compact-tail35-v1",
                  adapter_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  reference_driver_sha256=REFERENCE_DRIVER_SHA256)
    return report


driver.case_matrix, driver.preflight = case_matrix, preflight


if __name__ == "__main__":
    arguments = sys.argv[1:]
    if "--functional" not in arguments:
        arguments += ["--functional"]
    driver.main(arguments)
