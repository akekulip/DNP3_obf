"""Bind a matched SDK certificate to the compiled image and captured SDK bytes."""
import hashlib
import json
from pathlib import Path

from matched_probe import ACTIONS, legacy, validate_reply
from matched_installer import decision_register
from dnp3_codec import crc_le


REQUIRED = {"bfrt.json","response_only.p4pp","p0/tofino.bin","p1/tofino.bin",
            "p0/context.json","p1/context.json","p1/response_only.bfa"}
PLAN = (("unforced_rng",0),("unforced_rng",1),("unforced_rng",2),("forced_single",3),("forced_split",4),
        ("changed_single",3),("changed_split",4),("guard_miss",0))


def mutate_fixture(wire, relay, method):
    """Re-encode transmitted FT3 blocks after changing point bytes or an object range."""
    frame, rest = legacy.parse_frame(wire)
    if frame is None or rest or not frame.user_data:
        raise ValueError("Expected one complete native response")
    app = bytearray(frame.user_data[1:])
    validate_reply(bytes(app), [len(wire)], relay, "native")
    if method == "guard_miss":
        # Same legal G10V2 cardinality and wire length, different point indices.
        # Keep the leading G1V2 header so the existing forwarder accepts the case.
        app[28:30] = bytes((1,32))
    elif method in ("changed_single", "changed_split"):
        split = method == "changed_split"
        app[2] ^= 0x20 if split else 0x02
        offset = 4
        for width, count in ((1,16), (1,32), (2,legacy.ANALOG_COUNTS[relay])):
            offset += 5
            for i in range(count):
                for k in range(width):
                    # Change both status and flags. Change both octets of each analog sample.
                    mask = ((0x89 if split else 0x83) if width == 1
                            else 1 + ((37*i + k + 91*split) % 255))
                    app[offset+width*i+k] ^= mask
            offset += width*count
        if offset != len(app):
            raise ValueError("Native fixture differs from the verified object layout")
    else:
        raise ValueError("Unknown negative/positive fixture case")
    user = frame.user_data[:1] + bytes(app)
    blocks = [user[i:i+16] for i in range(0,len(user),16)]
    changed = wire[:10] + b"".join(b + crc_le(b) for b in blocks)
    if decoded(changed)[1] != app or changed == wire:
        raise ValueError("Mutated FT3 input failed round-trip")
    return changed


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def read(p):
    return json.loads(p.read_bytes())


def decoded(wire):
    frames = []
    assembler = legacy.TransportAssembler()
    app = None
    while wire:
        frame, wire = legacy.parse_frame(wire)
        if frame is None or (frame.control,frame.source,frame.destination) != (0x44,0,1) or app is not None:
            raise ValueError("Bad SDK link output or second response")
        frames.append(frame.total)
        app = assembler.add(frame.user_data)
    if app is None or app[0] >> 4 != 12 or app[1] != 129:
        raise ValueError("Incomplete SDK solicited response")
    return frames,app


def validate_case(case):
    relay, outcome = case["relay"], case["outcome"]
    source, wire = [bytes.fromhex(case[k]) for k in ("native_wire_hex","response_wire_hex")]
    source_lengths, genuine = decoded(source)
    if bytes.fromhex(case["request_hex"]) != legacy.integrity_read_frame(genuine[0]&15):
        raise ValueError("SDK request differs from frozen integrity READ")
    if case["method"] == "guard_miss":
        parsed = legacy.parse_application_response(genuine)
        inventory = [legacy.point_layout(obj) for obj in parsed.objects]
        if (parsed.problems or inventory != [(1,2,0,tuple(range(16))),
                (10,2,0,tuple(range(1,33))),(30,4,0,tuple(range(legacy.ANALOG_COUNTS[relay])))]
                or outcome != "native_bypass" or wire != source):
            raise ValueError("Structural bypass must preserve the entire valid unmatched input")
        return relay,outcome
    validate_reply(genuine,source_lengths,relay,"native")
    lengths, result = decoded(wire)
    verified=validate_reply(result,lengths,relay,"protected")
    expected = {"single":[167],"split":[154,20],"native_bypass":source_lengths}
    if (lengths != expected[outcome] or verified["original_application_hex"] != genuine.hex()
            or (outcome=="native_bypass" and source != wire)):
        raise ValueError("SDK witness did not preserve its input and expected shape")
    return relay,outcome


def qualify(build, certificate):
    build, certificate = Path(build), Path(certificate)
    doc = read(certificate)
    candidate = doc["candidate"]
    if not (doc["schema"]=="live-matched-integrity-sdk-v1" and doc["passed"] is True and doc["hardware"] is False):
        raise ValueError("Incomplete matched SDK qualification")
    inputs = read(build/"response_only.inputs.json")
    if inputs["matched_integrity"].get("live_payload") is not True:
        raise ValueError("Expected a package for variable native object bytes")
    manifest = read(build/"compile_local/manifest.json")
    if (manifest["exit_code"] != 0 or manifest["source_sha256"] != candidate["source_sha256"]
            or inputs["source_sha256"] != candidate["source_sha256"]):
        raise ValueError("Wrong program input contract or compiler source")
    for filename,key in (("response_only.p4","source_sha256"),("response_only.inputs.json","inputs_sha256"),
                         ("compile_local/manifest.json","manifest_sha256")):
        if sha(build/filename) != candidate[key]:
            raise ValueError("SDK qualification pin differs at " + filename)
    out = build/"compile_local/out"
    if not REQUIRED <= candidate["pins"].keys():
        raise ValueError("Incomplete compiler artifact pins")
    for name, expected in candidate["pins"].items():
        if Path(name).is_absolute() or ".." in Path(name).parts or sha(out/name) != expected:
            raise ValueError("Compiler artifact pin differs at " + name)
    decision_register(inputs, read(out/"bfrt.json"))
    for pipeline in ("p0","p1"):
        for n in ("ingress","egress"):
            if not 0 <= manifest["resources"]["pipes"][pipeline]["stages"][n] <= 12:
                raise ValueError("Image exceeds Tofino-1 stage capacity")
    if not doc["model_evidence"] or any(sha(certificate.parent/e["path"]) != e["sha256"]
                                        for e in doc["model_evidence"]):
        raise ValueError("Missing or changed SDK evidence files")
    expected = {(r,shape) for r in ACTIONS for shape in ("single","split","native_bypass")}
    if {validate_case(c) for c in doc["sdk_cases"]} != expected:
        raise ValueError("SDK needs both shapes and native bypass for both relay profiles")
    for relay in ACTIONS:
        cases = [c for c in doc["sdk_cases"] if c["relay"] == relay]
        if [(c["method"], c["sequence"]) for c in cases] != list(PLAN):
            raise ValueError("Missing randomized or mutated payload witnesses")
        if any(c["outcome"] not in ("single","split") for c in cases[:3]):
            raise ValueError("An unforced input hit the bypass path")
        if [c["outcome"] for c in cases[3:]] != ["single","split","single","split","native_bypass"]:
            raise ValueError("Matched shape witness did not cover both requested branches")
        guard = mutate_fixture(bytes.fromhex(cases[0]["native_wire_hex"]), relay, "guard_miss")
        if guard.hex() != cases[-1]["native_wire_hex"]:
            raise ValueError("Structural guard probe differs from its captured fixture")
        for positive, changed in zip(cases[3:5], cases[5:7]):
            expected_wire = mutate_fixture(bytes.fromhex(positive["native_wire_hex"]), relay, changed["method"])
            if changed["outcome"] != positive["outcome"] or expected_wire.hex() != changed["native_wire_hex"]:
                raise ValueError("Mutated model witness differs from captured input transformation")
    return candidate
