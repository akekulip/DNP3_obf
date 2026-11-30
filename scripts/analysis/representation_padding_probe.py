"""Offline check of size equalization without synthetic DNP3 measurements.

Reads committed native SEL-751A/SEL-787 observations. Re-encodes two SEL-751A
static object ranges with 16-bit start/stop indices and checks that every
group, variation, point index, value, and flag survives unchanged. This is a
feasibility probe, not a Tofino or production-master qualification.
"""

import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/hardware/active_harness"))

from dnp3_codec import FUNC_READ, parse_application_response, parse_frame, validate_response  # noqa: E402
from wire_builders import build_frame  # noqa: E402


OBSERVATIONS = ROOT / "results/matched_safety_hardware_20261129/off"


def points(response):
    return [
        (obj["group"], obj["variation"], point["index"], point["raw_hex"])
        for obj in response.objects
        for point in obj["points"]
    ]


def recode_mask(application, mask):
    """Change only the range-qualifier width of selected existing objects."""
    if not 0 <= mask < 8:
        raise ValueError("expected one bit for each of the three native objects")
    parsed = parse_application_response(application)
    if parsed.problems or len(parsed.objects) != 3:
        raise ValueError(f"unexpected native response: {parsed.problems}")
    offset, output = 4, bytearray(application[:4])
    for position, obj in enumerate(parsed.objects):
        group, variation, qualifier, first, last = application[offset:offset + 5]
        if (group, variation, qualifier) != (obj["group"], obj["variation"], 0):
            raise ValueError("native object is not an 8-bit static range")
        values = b"".join(bytes.fromhex(point["raw_hex"]) for point in obj["points"])
        if len(obj["points"]) != last - first + 1:
            raise ValueError("native point range disagrees with parsed points")
        if application[offset + 5:offset + 5 + len(values)] != values:
            raise ValueError("native point bytes disagree with parsed points")
        offset += 5 + len(values)
        if mask & (1 << position):
            output.extend((group, variation, 1))
            output.extend(first.to_bytes(2, "little"))
            output.extend(last.to_bytes(2, "little"))
        else:
            output.extend((group, variation, qualifier, first, last))
        output.extend(values)
    if offset != len(application):
        raise ValueError("unparsed native trailing bytes")
    return bytes(output)


def recode(application, widen_first_two):
    return recode_mask(application, 3 if widen_first_two else 0)


def check_relay(relay):
    path = OBSERVATIONS / relay / "evidence/observations.json"
    rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
    measurements = []
    for row in rows:
        if row["status"] != "accepted":
            raise ValueError("native READ was not accepted")
        original_wire = bytes.fromhex(row["response_hex"])
        native_frame, remainder = parse_frame(original_wire)
        if remainder or native_frame is None:
            raise ValueError("native response is not one complete link frame")
        native = native_frame.user_data[1:]
        if native != bytes.fromhex(row["application_hex"]):
            raise ValueError("observation does not match the native wire frame")
        changed = recode(native, widen_first_two=(relay == "sel751"))
        frame = build_frame(
            native_frame.user_data[:1] + changed,
            dst=native_frame.destination,
            src=native_frame.source,
            ctrl=native_frame.control,
        )
        decoded_frame, remainder = parse_frame(frame)
        if remainder or decoded_frame is None or decoded_frame.user_data[1:] != changed:
            raise ValueError("recoded link frame did not parse with CRC checks")
        original = parse_application_response(native)
        decoded = parse_application_response(changed)
        if decoded.problems or points(original) != points(decoded):
            raise ValueError("re-encoding changed point identity or bytes")
        schema = {"integrity": {
            (obj["group"], obj["variation"]): [point["index"] for point in obj["points"]]
            for obj in original.objects
        }}
        issues = validate_response(
            decoded,
            expect_seq=row["app_sequence"],
            expect_function=FUNC_READ,
            expect_read_workload="integrity",
            read_schemas=schema,
        )
        if issues:
            raise ValueError(f"repository READ validator rejected recoded response: {issues}")
        measurements.append((len(native), native_frame.total, len(changed), len(frame)))
    if len(rows) != 10 or len(set(measurements)) != 1:
        raise ValueError("expected ten consistent native READs")
    return dict(relay=relay, reads=len(rows), application_and_link_bytes=measurements[0])


def main():
    results = [check_relay(relay) for relay in ("sel751", "sel787")]
    expected = [(109, 134, 113, 140), (113, 140, 113, 140)]
    if [tuple(result["application_and_link_bytes"]) for result in results] != expected:
        raise ValueError("recorded native and recoded sizes changed")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
