"""Reproduce the bounded split-READ ACK source/software audit.

This reads pinned sources and regenerates archived software fixtures. It does
not execute P4, BFRT, the SDE model, endpoints, or hardware. Only genuine TCP
ACKs in [output_start, released_output_end] are covered. T and x are identity
pins, not independently exercised controls in this audit. The frozen E17 source
is compared with the immutable reviewed E16 source before its tables are used.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
MASK = 0xFFFFFFFF
BASES = (0, 1, 0xFFFFFF00, 0xFFFFFFF0, 0x80000000)
E_SOURCE = "results/builds/lin_e_functional_17/source/response_only_split_e_functional.p4"
E_REFERENCE = "results/builds/lin_e_functional_16/source/response_only_split_e_functional.p4"
PINS = {
    "p4/response_only_split_n_functional.p4": "a8f55f21422b27dbdabf6aeb7c58a296bd7578309cab40c11112e88502d1e00e",
    E_SOURCE: "8f3a52f1ba9e858690cf860019f31e0c9253f47dd852dc1c016a352527d230fe",
    E_REFERENCE: "d2f8c76854e1d07177c1fc2e63fc336c66c596761df56597ee431ade6064db18",
    "p4/response_only_split_t_bound.p4": "502fc3fb45b24ceac73b9cb5e6af4bb8ebe8437d26fcde6113011cbf54bf5f4a",
    "p4/response_only_split_x_functional.p4": "234ad71599ebe44e428c960ce68986c832a0d544e8e76ab7ef207cd16dc7ceb7",
    "lin/padding_planner.py": "ead62712d95074e9873fd26fe5e8874312f9c34f2fdaf9f65fe6a558999b1931",
    "scripts/model/dnp3_std.py": "31d3e1cc9ae68de346fa814d78bad896eefdc73cedb89a0ef6ecf56916f5c67a",
    "lin/fixtures/split409_vectors_00.json": "aa98ed4c8bdea04128b7ea53a03ca2ab3f8f6d0c9c2859bcff1faab161feed71",
    "lin/fixtures/split409_vectors_01.json": "05670be4433cfc833e3ceef2127f3fd44c83ead3123a6e45143d2f0f51072054",
}


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_inputs():
    actual = {name: sha(ROOT / name) for name in PINS}
    require(actual == PINS, {"input_hash_mismatch": {
        name: {"expected": PINS[name], "actual": value}
        for name, value in actual.items() if value != PINS[name]}})
    return actual


def block(source, marker):
    """Read one balanced P4 block; this is not a general P4 parser."""
    start = source.index(marker)
    opening = source.index("{", start)
    depth, cursor = 1, opening + 1
    while depth:
        depth += (source[cursor] == "{") - (source[cursor] == "}")
        cursor += 1
    return source[start:cursor]


def number(token):
    token = token.strip()
    if token in ("true", "false"):
        return int(token == "true")
    literal = re.fullmatch(r"(?:\d+w)?(0x[0-9a-fA-F]+|\d+)", token)
    require(literal is not None, ("unsupported P4 literal", token))
    return int(literal[1], 16 if literal[1].startswith("0x") else 10)


def matches(pattern, value):
    if pattern == "_":
        return True
    if "&&&" in pattern:
        expected, mask = map(number, pattern.split("&&&"))
        return (value & mask) == (expected & mask)
    return number(pattern) == value


def source_table(source, name):
    """Use actual const rows in their source order, as in the original audit.

    No claim about compiler priority/lowering follows from this evaluator.
    All inputs are SHA-pinned and these tables use this bounded syntax.
    """
    source = re.sub(r"\s*([{}=;:(),])\s*", r"\1", source)
    table = block(source, "table " + name + "{")
    keys = re.findall(r"([^;{}]+):(?:exact|ternary);", block(table, "key="))
    rows = [(tuple(x.strip() for x in patterns.split(",")), action,
             tuple(number(x) for x in args.split(",") if x.strip()))
            for patterns, action, args in re.findall(
                r"\(([^()]*)\)\s*:\s*(\w+)\(([^()]*)\);",
                block(table, "const entries"))]
    require(keys and rows, ("empty source table", name))
    require(all(len(patterns) == len(keys) for patterns, _, _ in rows), name)
    default = re.search(r"const default_action=(\w+)\(", table)[1]

    def lookup(values):
        actual = [values.get(key.strip(), 0) for key in keys]
        for patterns, action, args in rows:
            if all(matches(p, v) for p, v in zip(patterns, actual)):
                return action, args
        return default, ()

    return lookup


def extents(padded, both):
    native = 377 if both else 292
    output = (409 if both else 316) if padded else native
    return native, output


def expected_inverse(offset, padded):
    if not padded:
        return offset
    return 0 if offset < 316 else 292 if offset < 409 else 377


def compact(source):
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.DOTALL)
    return re.sub(r"\s+", "", source)


def check_e_parser_rebind(e_source):
    """Check the exact allowed parser-only repair, not compiler behavior."""
    reference = (ROOT / E_REFERENCE).read_text()
    restored = e_source
    for name, lengths in (("split_first_ip", (344, 368)), ("split_last_ip", (137, 145))):
        old = block(reference, "state " + name + " ")
        new = block(e_source, "state " + name + " ")
        body = block(e_source, "state " + name + "_body ")
        expected_old = (
            f"state {name} {{ pkt.extract(hdr.ip); transition select(hdr.ip.version,hdr.ip.ihl,hdr.ip.proto,hdr.ip.len) {{"
            f"(4w4,4w5,8w6,16w{lengths[0]}): split_ip_frag;"
            f"(4w4,4w5,8w6,16w{lengths[1]}): split_ip_frag; default: reject; }} }}")
        expected_new = (f"state {name} {{ transition select(pkt.lookahead<bit<8>>()) {{"
                        f"8w0x45: {name}_body; default: split_bad_ip; }} }}")
        expected_body = (
            f"state {name}_body {{ pkt.extract(hdr.ip); transition select(hdr.ip.proto,hdr.ip.len) {{"
            f"(8w6,16w{lengths[0]}): split_ip_frag;"
            f"(8w6,16w{lengths[1]}): split_ip_frag; default: reject; }} }}")
        require(compact(old) == compact(expected_old), (name, "E16 parser contract"))
        require(compact(new) == compact(expected_new), (name, "E17 lookahead contract"))
        require(compact(body) == compact(expected_body), (name, "E17 extraction contract"))
        restored = restored.replace(new, old, 1).replace(body, "", 1)
    bad = block(e_source, "state split_bad_ip ")
    require(compact(bad) == compact("state split_bad_ip { pkt.extract(hdr.ip); transition reject; }"),
            "bad-prefix extraction changed")
    restored = restored.replace(bad, "", 1)
    require(compact(restored) == compact(reference), "change outside the allowed E17 parser repair")
    for octet in range(256):
        require(((octet >> 4) == 4 and (octet & 15) == 5) == (octet == 0x45), octet)
    return {"status": "PASS", "prefix_predicate_values_compared": 256,
            "outside_allowed_parser_states_equal": True,
            "scope": "source equivalence; lookahead consumes zero bytes and both branches still extract the IP header"}


def check_inverse(e_source):
    padded_table = source_table(e_source, "classify_split_rev")
    native_table = source_table(e_source, "classify_split_native_rev")
    # These are the selected source actions, not a P4 execution engine.
    for name, assignment in (
        ("rev_translate", "hdr.tcp.ack = m.q + m.r;"),
        ("split_withhold_first", "hdr.tcp.ack = m.p;"),
        ("split_withhold_tail", "hdr.tcp.ack = m.q - 85;"),
    ):
        require(assignment in block(e_source, "action " + name + "("), name)
    checks = 0
    for padded in (False, True):
        for both in (False, True):
            native, output = extents(padded, both)
            table = padded_table if padded else native_table
            for native_base in BASES:
                for output_base in BASES:
                    previous = 0
                    for offset in range(output + 1):
                        native_end = (native_base + native) & MASK
                        wire_ack = (output_base + offset) & MASK
                        wire_end = (output_base + output) & MASK
                        residual = (wire_ack - wire_end) & MASK
                        action, _ = table({"m.s_end": native, "m.r": residual})
                        if action == "rev_translate":
                            ack = (native_end + residual) & MASK
                        elif action == "split_withhold_first":
                            ack = native_base
                        elif action == "split_withhold_tail":
                            ack = (native_end - 85) & MASK
                        else:
                            raise AssertionError((padded, both, offset, action))
                        progress = (ack - native_base) & MASK
                        require(progress == expected_inverse(offset, padded),
                                (padded, both, offset, action, progress))
                        require(previous <= progress <= native, "nonmonotone ACK")
                        previous = progress
                        checks += 1
    return {"status": "PASS", "table_evaluations": checks,
            "native_and_output_bases": list(BASES)}


def check_replay(e_source):
    table = source_table(e_source, "classify_split_fwd")
    checks = 0
    for padded in (False, True):
        first, tail = (316, 93) if padded else (292, 85)
        for state in (1, 2, 4):  # first released, both released, retired
            native_total = 292 if state == 1 else 377
            output_total = first if state == 1 else first + tail
            for child in ((1,) if state == 1 else (1, 2)):
                native_start = 0 if child == 1 else 292
                values = {"m.split": child, "m.front_ret": 0xFFFFFF00,
                          "m.grant": 0, "m.p": native_start,
                          "m.q": (native_start - native_total) & MASK,
                          "m.split_context": state + (8 if padded else 0),
                          "m.ina": first if child == 1 else tail}
                action, args = table(values)
                require(action == "split_replay", (values, action))
                for base in BASES:
                    actual = (base + output_total + args[0]) & MASK
                    expected = (base + (0 if child == 1 else first)) & MASK
                    require(actual == expected, (values, args, base))
                    checks += 1
    return {"status": "PASS", "replay_offset_comparisons": checks,
            "states": ["first released", "both released", "retired"],
            "scope": "selected source rows and sequence arithmetic; not state-machine execution"}


def check_n_events(n_source):
    table = source_table(n_source, "first_event")
    checks = completions = 0
    for padded in (False, True):
        for both in (False, True):
            _, output = extents(padded, both)
            proof = 131 if both else 130
            for phase in (17, 18, 19):
                for offset in range(output + 1):
                    values = {"m.kind": 3, "m.direction": 1, "m.split_tag": 73,
                              "m.split_epoch_ok": 1, "m.split_protocol_ok": 1,
                              "m.observed": (phase << 16) | 5,
                              "m.split_ack_proof": proof,
                              "m.split_ack_span": expected_inverse(offset, padded)}
                    actual = table(values)
                    completion = both and phase == 19 and offset == output
                    expected = ("first_split", (37 if completion else 39 if both else 38,))
                    require(actual == expected, (values, actual, expected))
                    completions += completion
                    checks += 1
    # Reproduce the separately run descriptor-fault boundary checks.
    boundary_checks = faults = 0
    for phase in (17, 18, 19):
        for proof in (130, 131):
            for span in (0, 292, 377):
                values = {"m.kind": 3, "m.direction": 1, "m.split_tag": 73,
                          "m.split_epoch_ok": 1, "m.split_protocol_ok": 1,
                          "m.observed": (phase << 16) | 5,
                          "m.split_ack_proof": proof, "m.split_ack_span": span}
                completion = phase == 19 and proof == 131 and span == 377
                expected = ("first_split", (37 if completion else 38 if proof == 130 else 39,))
                require(table(values) == expected, values)
                boundary_checks += 1
                for field in ("m.split_tag", "m.split_epoch_ok", "m.split_protocol_ok"):
                    faulty = dict(values)
                    faulty[field] = 0
                    require(table(faulty) == ("first_split_reject", ()),
                            (field, values))
                    faults += 1
    return {"status": "PASS", "offset_phase_table_evaluations": checks,
            "completion_matches": completions, "valid_boundary_table_evaluations": boundary_checks,
            "descriptor_fault_table_evaluations": faults,
            "scope": "provided descriptor/state inputs; descriptor RegisterActions are not executed"}


def check_planner():
    sys.path.insert(0, str(ROOT))
    from lin import padding_planner as planner
    require(Path(planner.__file__).resolve() == ROOT / "lin/padding_planner.py", "planner import")
    require(Path(planner.std.__file__).resolve() == ROOT / "scripts/model/dnp3_std.py", "decoder import")
    samples = comparisons = 0
    outputs = []
    for flag in (0, 1):
        data = json.loads((ROOT / f"lin/fixtures/split409_vectors_{flag:02}.json").read_text())
        for sample in data["samples"]:
            native = tuple(bytes.fromhex(piece) for piece in sample["native_pieces"])
            result = planner.construct_split(native, flag)
            require(result.get("status") == "valid", (sample["id"], result))
            require(result["output_piece_hex"] == sample["expected_pieces"], sample["id"])
            require(result["native_piece_lengths"] == [292, 85], "native lengths")
            require(result["output_piece_lengths"] == [316, 93], "output lengths")
            require([f["wire_octets"] for f in result["frames"]] == [24, 292, 93], "frame lengths")
            require(result["validation"]["all_lengths_and_crcs_valid"], "independent decode")
            require(result["validation"]["original_bytes_stay_in_children"], "child preservation")
            spans = result["application_byte_mapping"]
            require(sum(s["native_application_interval"][1] - s["native_application_interval"][0]
                        for s in spans) == 313, "original application coverage")
            for offset in range(410):
                ack = expected_inverse(offset, True)
                for span in spans:
                    for byte in range(span["native_application_interval"][1] - span["native_application_interval"][0]):
                        old = (292 if span["native_child"] else 0) + span["native_wire_interval"][0] + byte
                        new = (316 if span["output_child"] else 0) + span["output_wire_interval"][0] + byte
                        require(not (old < ack and new >= offset),
                                (flag, sample["id"], offset, old, new))
                        comparisons += 1
            outputs.append({"padding_octet": flag, "sample_id": sample["id"],
                            "native_sha256": result["native_sha256"],
                            "output_sha256": result["output_sha256"]})
            samples += 1
    return {"status": "PASS", "fresh_archived_constructions": samples,
            "retained_byte_partial_ack_comparisons": comparisons, "outputs": outputs,
            "scope": "repeated software-fixture comparisons, not observed network exchanges"}


def capture_command():
    original = getattr(sys, "orig_argv", None)
    return {"executable": sys.executable, "argv": list(sys.argv),
            "original_argv": original, "original_argv_available": original is not None,
            "cwd": str(Path.cwd()), "python": sys.version,
            "bytecode_writes_disabled": sys.dont_write_bytecode}


def retain(directory, report, command):
    allowed = ROOT / "evidence/ack_safety_source_01"
    directory = directory.resolve()
    try:
        directory.relative_to(allowed)
    except ValueError as error:
        raise AssertionError("evidence path must be inside evidence/ack_safety_source_01") from error
    directory.mkdir(parents=True, exist_ok=False)
    for name, value in (("result.json", report), ("command.json", command),
                        ("inputs.json", {"expected_sha256": PINS,
                                         "verified_sha256": report.get("verified_input_sha256")})):
        (directory / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    argv = command["original_argv"]
    if argv is None:
        argv = [command["executable"], *command["argv"]]
        availability = ("Original interpreter argv unavailable; this replay invocation is reconstructed "
                        "from sys.executable and sys.argv. Original interpreter flags are unknown.\n")
    else:
        availability = "Original interpreter argv recorded.\n"
    rendered = subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)
    (directory / "command.txt").write_text(
        f"Working directory: {command['cwd']}\n{availability}{rendered}\n\n"
        "Re-run without --evidence-dir to preserve this retained run.\n", encoding="utf-8")
    (directory / "audit_script.py").write_bytes(Path(__file__).read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path,
                        help="create a NEW evidence directory; never overwrite a retained run")
    args = parser.parse_args()
    report = {
        "schema": "split-read-ack-source-audit-v1", "status": "FAIL", "software_only": True,
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "audit_script_sha256": sha(Path(__file__)),
        "e_source_selection": "frozen E17 source at " + E_SOURCE,
        "e_reference_selection": "immutable reviewed E16 source at " + E_REFERENCE,
        "policies": {
            "native_unexpanded": "identity within released native extent; shared arithmetic for off/timing-only",
            "split409_padded": "0..315 -> 0; 316..408 -> 292; 409 -> 377; shared arithmetic for size-only/combined",
            "first_only": "released extent is 292 native, or 316 padded",
            "both": "released extent is 377 native, or 409 padded",
        },
        "limits": [
            "Only genuine cumulative ACKs within the released extent are enumerated; no beyond-end ACK claim.",
            "Source-table evaluation and selected arithmetic are not compiled P4 execution or model evidence.",
            "No kernel/endpoint progress, window/loss liveness, hardware timing, or deployment qualification.",
            "Legacy one-child profiles and historical prefix-only 377->401 are not tested by this audit.",
            "No coverage claim for arbitrary TCP cuts, application-fragment series, or other profiles.",
            "T and x are hash-pinned context only; this audit executes neither control.",
        ],
        "checks": {},
    }
    try:
        require(not sys.flags.optimize, "run without -O: the independent decoder uses assertions")
        report["verified_input_sha256"] = verify_inputs()
        e_source = (ROOT / E_SOURCE).read_text()
        n_source = (ROOT / "p4/response_only_split_n_functional.p4").read_text()
        report["checks"]["e16_to_e17_parser_rebind"] = check_e_parser_rebind(e_source)
        report["checks"]["e_inverse"] = check_inverse(e_source)
        report["checks"]["e_replay"] = check_replay(e_source)
        report["checks"]["n_ack_events"] = check_n_events(n_source)
        report["checks"]["planner_original_byte_safety"] = check_planner()
        require(verify_inputs() == report["verified_input_sha256"], "input changed during audit")
        report["status"] = "PASS"
    except Exception:
        report["error"] = traceback.format_exc()
    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    command = capture_command()
    if args.evidence_dir is not None:
        retain(args.evidence_dir, report, command)
    print(json.dumps(report, indent=2))
    return report["status"] != "PASS"


if __name__ == "__main__":
    raise SystemExit(main())
