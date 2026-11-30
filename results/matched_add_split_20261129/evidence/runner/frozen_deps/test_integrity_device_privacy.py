"""Test size-only device indistinguishability offline on captured integrity READs."""

from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[3]
CAPTURES = ROOT / "research/integrity_read_hardware_20261121"
sys.path.insert(0, str(CAPTURES))

from verify_integrity import verify
from dnp3_codec import parse_application_response, parse_frame, reassemble_application
from wire_builders import build_frame


GROUPS = ((1, 2), (10, 2), (30, 4))
RELAYS = ("sel751", "sel787")
PADDING_START = 1024
FAIR_COUNTS = (2, 2, 1)


def responses():
    verified = verify(CAPTURES, require_complete=True)
    if not verified["ok"]:
        raise ValueError({arm["directory"]: arm["errors"] for arm in verified["arms"] if not arm["ok"]})
    arms = {(arm["relay"], arm["arm"]): arm for arm in verified["arms"]}
    evidence, native = [], {}
    for relay in RELAYS:
        for mode in ("baseline", "combined"):
            arm = arms[relay, mode]
            directory = Path(arm["directory"])
            evidence.append(dict(
                relay=relay, mode=mode, capture=str((directory / "integrity.pcap").relative_to(ROOT)),
                sha256=arm["capture"]["sha256"], packet_count=arm["capture"]["packets"],
                responses=arm["rows"],
            ))
            if mode == "baseline":
                rows = json.loads((directory / "observations.json").read_text(encoding="utf-8"))["rows"]
                native[relay] = [bytes.fromhex(row["response_hex"]) for row in rows]
    return evidence, native


def point_rows(application):
    parsed = parse_application_response(application)
    if parsed.problems:
        raise ValueError(parsed.problems)
    return [((obj["group"], obj["variation"]), obj["qualifier"],
             [(p["index"], bytes.fromhex(p["raw_hex"])) for p in obj["points"]])
            for obj in parsed.objects]


def range_block(gv, points, width):
    first, last = points[0][0], points[-1][0]
    if list(range(first, last + 1)) != [index for index, _ in points]:
        raise ValueError("Expected contiguous point indices")
    return (bytes((*gv, width - 1)) + first.to_bytes(width, "little") + last.to_bytes(width, "little")
            + b"".join(value for _, value in points))


def native_response(wire):
    frame, extra = parse_frame(wire)
    if frame is None or extra:
        raise ValueError("Expected one native link frame")
    application, = reassemble_application([frame])
    objects = point_rows(application)
    if tuple(gv for gv, _, _ in objects) != GROUPS or any(q != 0 for _, q, _ in objects):
        raise ValueError("Unexpected native group/variation or qualifier")
    return frame, application, objects


def encode_and_check(native, action, *, link_frames=False, transport_seq=None, app_seq=None):
    """Positive count adds points. Negative count moves genuine points to a second link frame."""
    frame, application, objects = native
    if app_seq is not None:
        application = bytes(((application[0] & 0xf0) | app_seq,)) + application[1:]
    head, tail = bytearray(application[:4]), bytearray()
    expected_originals, expected_pads = {}, {}
    for (gv, _, points), count in zip(objects, action, strict=True):
        expected_originals.update({(gv, index): value for index, value in points})
        if count > 0:
            head.extend(range_block(gv, points, width=1))
            pads = [(index, points[-1][1]) for index in range(PADDING_START, PADDING_START + count)]
            head.extend(range_block(gv, pads, width=2))
            expected_pads.update({(gv, index): value for index, value in pads})
        else:
            if not 0 < -count < len(points):
                raise ValueError("SPLIT must leave genuine points in both frames")
            head.extend(range_block(gv, points[:count], width=1))
            tail.extend(range_block(gv, points[count:], width=1))

    seq = frame.user_data[0] & 0x3f if transport_seq is None else transport_seq
    segments = [(seq | (0x40 if tail else 0xc0), bytes(head))]
    if tail:
        segments.append((0x80 | ((seq + 1) & 0x3f), bytes(tail)))
    frames = []
    for transport, payload in segments:
        wire = build_frame(bytes([transport]) + payload, frame.destination, frame.source, frame.control)
        link, extra = parse_frame(wire)
        if link is None or extra:
            raise ValueError("Invalid reconstructed link frame")
        frames.append(link)
    reconstructed, = reassemble_application(frames)
    if reconstructed[:4] != application[:4] or reconstructed != bytes(head + tail):
        raise ValueError("Application header or reassembly changed")

    originals, padding = {}, {}
    for gv, qualifier, points in point_rows(reconstructed):
        destination = padding if qualifier == 1 else originals
        for index, value in points:
            if (gv, index) in destination:
                raise ValueError(f"Duplicate {gv} point {index}")
            destination[gv, index] = value
    if originals != expected_originals or padding != expected_pads or originals.keys() & padding.keys():
        raise ValueError("Reconstruction changed genuine point indices or values")
    return tuple(link.wire if link_frames else link.total for link in frames)


def distribution(shapes):
    return {shape: Fraction(count, len(shapes)) for shape, count in Counter(shapes).items()}


def accuracy(first, second, reads):
    # An observer knows the poll and sees the ordered link lengths of each complete reply.
    # Equal device priors and independent draws are part of the model.
    overlap = Fraction(0)
    shared = first.keys() & second.keys()
    joint = {(Fraction(1), Fraction(1)): 1}
    for _ in range(reads):
        next_joint = Counter()
        for (p, q), multiplicity in joint.items():
            for shape in shared:
                next_joint[p * first[shape], q * second[shape]] += multiplicity
        joint = next_joint
    for (p, q), multiplicity in joint.items():
        overlap += multiplicity * min(p, q)
    return float(1 - overlap / 2)


def score(distributions):
    first, second = distributions
    expected = [float(sum(sum(shape) * p for shape, p in dist.items())) for dist in distributions]
    return dict(
        outcomes=[[(shape, float(p)) for shape, p in sorted(dist.items())] for dist in distributions],
        shared_outcomes=len(first.keys() & second.keys()),
        classifier_accuracy={n: accuracy(first, second, n) for n in (1, 5)},
        expected_link_bytes=expected,
    )


def analyze():
    evidence, raw = responses()
    caps = (1, 2, 3)
    native = {relay: [native_response(wire) for wire in raw[relay]] for relay in RELAYS}
    actions = tuple(product((-3, -2, -1, 1, 2, 3), repeat=len(GROUPS)))
    layouts = {}
    checked = 0
    for relay, examples in native.items():
        layouts[relay] = {}
        for action in actions:
            shapes = {encode_and_check(example, action) for example in examples}
            if len(shapes) != 1:
                raise ValueError("A decision gave different lengths across a relay's capture batch")
            layouts[relay][action], = shapes
            checked += len(examples)

    captured = {}
    for arm in evidence:
        captured[arm["mode"], arm["relay"]] = distribution(
            [tuple(row["frame_lengths"]) for row in arm["responses"]])
    results = {mode: score([captured[mode, relay] for relay in RELAYS]) for mode in ("baseline", "combined")}
    fair = list(product(*(tuple((-count, count)) for count in FAIR_COUNTS)))
    results["fair_add_split"] = score([distribution([layouts[relay][a] for a in fair]) for relay in RELAYS])

    bounds = []
    for cap in caps:
        available = [defaultdict(list) for relay in RELAYS]
        for relay, by_shape in zip(RELAYS, available):
            for action, shape in layouts[relay].items():
                if max(map(abs, action)) <= cap:
                    by_shape[shape].append(action)
        shared = sorted(available[0].keys() & available[1].keys(), key=lambda shape: (sum(shape), shape))
        bounds.append(dict(max_points_changed_per_group=cap, shared_shapes=shared))
        if cap == 2:
            if len(shared) != 2 or sorted(map(len, shared)) != [1, 2]:
                raise ValueError("Expected exactly one common single-frame and two-frame outcome")
            choices = {relay: [min(by_shape[shape], key=lambda a: (sum(map(abs, a)), a)) for shape in shared]
                       for relay, by_shape in zip(RELAYS, available)}
            matched = [distribution([layouts[relay][a] for a in choices[relay]]) for relay in RELAYS]
            results["matched_add_split"] = dict(**score(matched), actions=choices,
                                                max_points_changed_per_group=cap)

    return dict(relays=RELAYS, group_variations=GROUPS, captures=evidence,
                scope="Measured capture controls and offline DNP3 link sizes only. No new hardware captures.",
                signed_actions="Positive adds points in a separate same-G/V range. Negative moves a native suffix.",
                padding_first_index=PADDING_START, fair_counts=FAIR_COUNTS, verified_encodings=checked,
                search_bounds=bounds, results=results)


if __name__ == "__main__":
    print(json.dumps(analyze(), indent=2))
