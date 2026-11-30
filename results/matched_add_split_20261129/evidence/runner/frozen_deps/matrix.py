"""Offline encoders and sizing calculations for the bounded mixed DNP3 READ matrix."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product
from pathlib import Path
import sys


HARNESS = Path(__file__).resolve().parents[1] / "live_read_20261107" / "worktree" / "scripts" / "hardware" / "active_harness"
if HARNESS.is_dir() and str(HARNESS) not in sys.path:
    sys.path.insert(0, str(HARNESS))

from dnp3_codec import (  # noqa: E402
    BLOCK,
    FUNC_READ,
    FUNC_RESPONSE,
    IIN_ERROR_MASK,
    START,
    TRANSPORT_FIN,
    TRANSPORT_FIR,
    crc_le,
    frame_total_length,
    parse_frame,
    reassemble_application,
)


GROUPS = (1, 10, 30)
VARIATIONS = ((1, 2), (1, 2), (1, 4))
COUNTS = ((8, 16, 8), (16, 32, 16))
POINT_WIDTHS = {(1, 1): 0, (1, 2): 1, (10, 1): 0, (10, 2): 1, (30, 1): 5, (30, 4): 2}
MAX_APPLICATION_BYTES = 249
PAD_HEADER_BYTES = 7
REQUEST_CONTROL = 0xC4
FIRST_PADDING_INDEX = 1024


@dataclass(frozen=True)
class ReadCase:
    id: str
    ranges: tuple[tuple[int, int, int, int], ...]  # group, variation, first, last


CASES = tuple(
    ReadCase(
        f"g1v{g1}_g10v{g10}_g30v{g30}_{counts[0]}_{counts[1]}_{counts[2]}",
        tuple((group, variation, 0, count - 1) for group, variation, count in zip(GROUPS, (g1, g10, g30), counts)),
    )
    for counts in COUNTS
    for g1, g10, g30 in product(*VARIATIONS)
)


def decode_read_request(frame: bytes) -> tuple[ReadCase, int, int, int]:
    """Verify CRCs and the full READ-only matrix shape. Return case, app sequence, source, destination."""
    parsed, remaining = parse_frame(frame)
    if parsed is None or remaining or parsed.control != REQUEST_CONTROL:
        raise ValueError("Expected one unconfirmed master data frame")
    if not parsed.user_data or parsed.user_data[0] & 0xC0 != 0xC0:
        raise ValueError("Expected a single transport segment")
    (application,) = reassemble_application([parsed])
    if len(application) != 17 or application[0] & 0xF0 != 0xC0 or application[1] != FUNC_READ:
        raise ValueError("Expected a complete READ with three 8-bit range headers")
    ranges = []
    for offset in range(2, len(application), 5):
        group, variation, qualifier, first, last = application[offset : offset + 5]
        if qualifier != 0:
            raise ValueError("Expected qualifier 0x00")
        ranges.append((group, variation, first, last))
    case = next((candidate for candidate in CASES if candidate.ranges == tuple(ranges)), None)
    if case is None:
        raise ValueError(f"READ is outside the bounded matrix: {ranges}")
    return case, application[0] & 0x0F, parsed.source, parsed.destination


def build_read_frame(
    case: ReadCase, app_seq: int, src: int = 1, dst: int = 0, transport_seq: int | None = None
) -> bytes:
    """Build the approved explicit-range READ; performs no I/O."""
    if case not in CASES:
        raise ValueError("READ case is outside the bounded matrix")
    if not 0 <= app_seq <= 15:
        raise ValueError("Application sequence must be in 0..15")
    if transport_seq is None:
        transport_seq = app_seq
    if not 0 <= transport_seq <= 63:
        raise ValueError("Transport sequence must be in 0..63")
    if not all(0 <= address <= 0xFFEF for address in (src, dst)) or src == dst:
        raise ValueError("Expected distinct unicast DNP3 addresses")
    objects = b"".join(bytes((group, variation, 0, first, last)) for group, variation, first, last in case.ranges)
    user_data = bytes((TRANSPORT_FIR | TRANSPORT_FIN | transport_seq, 0xC0 | app_seq, FUNC_READ)) + objects
    header = START + bytes((5 + len(user_data), REQUEST_CONTROL)) + dst.to_bytes(2, "little") + src.to_bytes(2, "little")
    blocks = [user_data[offset : offset + BLOCK] for offset in range(0, len(user_data), BLOCK)]
    frame = header + crc_le(header) + b"".join(block + crc_le(block) for block in blocks)
    if decode_read_request(frame) != (case, app_seq, src, dst):
        raise ValueError("Built READ did not round-trip through the codec")
    return frame


def point_data_bytes(group: int, variation: int, count: int) -> int:
    if count < 1:
        raise ValueError("Expected at least one point")
    width = POINT_WIDTHS[group, variation]
    return width * count if width else (count + 7) // 8


def single_frame_bytes(application_bytes: int) -> int:
    """Translate a DNP3 application length into one complete DNP3 link frame."""
    if not 1 <= application_bytes <= MAX_APPLICATION_BYTES:
        raise ValueError("Application bytes must fit one DNP3 link frame")
    return frame_total_length(5 + 1 + application_bytes)


@dataclass(frozen=True)
class NativeShape:
    id: str
    application_bytes: int
    objects: tuple[tuple[int, int, tuple[int, ...]], ...]  # group, variation, point indices
    qualifiers: tuple[int, ...] = ()


def measure_native_shape(application: bytes, case: ReadCase, observation_id: str) -> NativeShape:
    """Check a reassembled, solicited response against the read's exact point sets.

    Records the actual variation returned by the relay even if it used a different
    variation of the requested group. Supports only the six matrix response encodings.
    """
    if case not in CASES:
        raise ValueError("READ case is outside the bounded matrix")
    if len(application) < 4 or application[0] & 0xD0 != 0xC0 or application[1] != FUNC_RESPONSE:
        raise ValueError("Expected one complete solicited response application fragment")
    if int.from_bytes(application[2:4], "little") & IIN_ERROR_MASK:
        raise ValueError("Native response reported an IIN error")
    wanted = {group: set(range(first, last + 1)) for group, _, first, last in case.ranges}
    objects = []
    qualifiers = []
    offset = 4
    while offset < len(application):
        if offset + 3 > len(application):
            raise ValueError("Truncated native object header")
        group, variation, qualifier = application[offset : offset + 3]
        offset += 3
        point_width = POINT_WIDTHS.get((group, variation))
        index_width = {0x00: 1, 0x01: 2, 0x17: 1, 0x28: 2}.get(qualifier)
        if point_width is None or index_width is None:
            raise ValueError(f"Unsupported native object G{group}V{variation} qualifier 0x{qualifier:02x}")
        prefixed = qualifier in (0x17, 0x28)
        if prefixed and point_width == 0:
            raise ValueError("Packed binary points require a range header")
        header_width = index_width if prefixed else 2 * index_width
        if offset + header_width > len(application):
            raise ValueError("Truncated native range or count")
        first = int.from_bytes(application[offset : offset + index_width], "little")
        offset += index_width
        if prefixed:
            count = first
            stride = index_width + point_width
            end = offset + count * stride
        else:
            last = int.from_bytes(application[offset : offset + index_width], "little")
            offset += index_width
            count = last - first + 1
            end = offset + point_data_bytes(group, variation, count)
        if count < 1 or end > len(application):
            raise ValueError("Empty or truncated native object")
        if prefixed:
            indices = tuple(int.from_bytes(application[i : i + index_width], "little") for i in range(offset, end, stride))
        else:
            indices = tuple(range(first, last + 1))
        for index in indices:
            if index not in wanted[group]:
                raise ValueError(f"Unexpected or repeated native G{group} point {index}")
            wanted[group].remove(index)
        objects.append((group, variation, indices))
        qualifiers.append(qualifier)
        offset = end
    if any(wanted.values()):
        raise ValueError("Native response omitted requested points")
    return NativeShape(observation_id, len(application), tuple(objects), tuple(qualifiers))


@dataclass(frozen=True)
class PaddingChoice:
    group: int
    variation: int
    first_index: int
    point_count: int
    application_bytes_added: int


@dataclass(frozen=True)
class CommonTarget:
    application_bytes: int
    frame_bytes: int
    choices: dict[str, PaddingChoice]


def _choose_block(shape: NativeShape, gap: int, padding_start: int, padding_stop: int) -> PaddingChoice | None:
    data_bytes = gap - PAD_HEADER_BYTES
    if data_bytes < 1:
        return None
    choices = []
    for group, variation in sorted({(group, variation) for group, variation, _ in shape.objects}):
        width = POINT_WIDTHS[group, variation]
        if width and data_bytes % width:
            continue
        count = data_bytes // width if width else (data_bytes - 1) * 8 + 1
        padding_end = padding_start + count - 1
        occupied = (index for native_group, _, indices in shape.objects if native_group == group for index in indices)
        if padding_end <= padding_stop and not any(padding_start <= index <= padding_end for index in occupied):
            choices.append(PaddingChoice(group, variation, padding_start, count, gap))
    return min(choices, key=lambda choice: choice.point_count, default=None)


def select_common_target(
    shapes: list[NativeShape], *, padding_start: int = FIRST_PADDING_INDEX, padding_stop: int = 0xFFFF
) -> CommonTarget | None:
    """Find the smallest single-frame target with one appended same-G/V block per observation.

    The result models a qualifier-0x01 range header and packed or fixed-width data.
    It makes no claim that the reserved indices or edits are supported on hardware.
    """
    if not shapes or len({shape.id for shape in shapes}) != len(shapes):
        raise ValueError("Expected nonempty, uniquely identified native response observations")
    if not 0 <= padding_start <= padding_stop <= 0xFFFF:
        raise ValueError("Invalid 16-bit padding index range")
    first_target = max(shape.application_bytes for shape in shapes) + PAD_HEADER_BYTES + 1
    for target in range(first_target, MAX_APPLICATION_BYTES + 1):
        choices = {}
        for shape in shapes:
            choice = _choose_block(shape, target - shape.application_bytes, padding_start, padding_stop)
            if choice is None:
                break
            choices[shape.id] = choice
        if len(choices) == len(shapes):
            return CommonTarget(target, single_frame_bytes(target), choices)
    return None
