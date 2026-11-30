"""Offline regression against ten archived native replies and their matched encodings."""
import json
from pathlib import Path
import sys

from matched_probe import ACTIONS, GROUPS, legacy, validate_reply

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from test_integrity_device_privacy import native_response, range_block, encode_and_check


def application(native, actions):
    _, app, objects = native
    first, last = bytearray(app[:4]), bytearray()
    for (gv, _, points), action in zip(objects, actions):
        if action > 0:
            first.extend(range_block(gv, points, 1))
            pads = [(1024 + i, points[-1][1]) for i in range(action)]
            first.extend(range_block(gv, pads, 2))
        else:
            first.extend(range_block(gv, points[:action], 1))
            last.extend(range_block(gv, points[action:], 1))
    return bytes(first + last)


def main():
    ok = 0
    for relay, actions_by_shape in ACTIONS.items():
        fixture = HERE.parents[2]/"integrity_read_hardware_20261121/native"/relay/"evidence/observations.json"
        for row in json.loads(fixture.read_bytes())["rows"]:
            native = native_response(bytes.fromhex(row["response_hex"]))
            for arm,outcome in (("native","native"),("protected","native_bypass")):
                result = validate_reply(native[1], row["frame_lengths"], relay, arm)
                assert result["policy_outcome"] == outcome
                assert result["original_application_hex"] == native[1].hex()
                ok += 1
            for lengths, actions in actions_by_shape.items():
                assert encode_and_check(native, actions) == lengths
                app = application(native, actions)
                result = validate_reply(app, list(lengths), relay, "protected")
                assert result["signed_actions"] == list(actions)
                assert result["policy_outcome"] == "transformed"
                assert result["original_application_hex"] == native[1].hex()
                ok += 1
                if len(lengths) == 1:
                    damaged = app[:-1] + bytes([app[-1]^1])
                    try:
                        validate_reply(damaged, list(lengths), relay, "protected")
                    except ValueError:
                        ok += 1
                    else:
                        raise AssertionError("Changed pad value accepted")
                try:
                    validate_reply(app, [168], relay, "protected")
                except ValueError:
                    ok += 1
                else:
                    raise AssertionError("Unexpected link shape accepted")
    assert ok == 70
    print(f"{ok} offline receiver checks passed on ten archived native integrity replies")


if __name__ == "__main__":
    main()
