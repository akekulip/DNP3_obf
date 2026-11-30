"""Verify the local evidence for the four bounded mixed READ hardware arms."""

import argparse
import importlib.util
from ipaddress import IPv4Address
import json
from pathlib import Path, PurePosixPath
import re
import sys

from mixed_sdk_driver import GAP_NS, PORTS, RELAYS, TARGETS, check_image, digest, fixtures


HERE = Path(__file__).resolve().parent
POLICY = "mixed-read-sdk-v1"
CONTRACT = "response_ready_ack_d_no_j_v3"
REQUIRED_ARTIFACTS = {"bfrt.json", "response_only.p4pp", "p0/context.json", "p1/context.json",
                      "p0/tofino.bin", "p1/tofino.bin", "p1/response_only.bfa"}
EVENTS = ("hold_ack", "admit_response", "release_ack_commit", "release_response_counted")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    def unique(items):
        result = {}
        for key, value in items:
            require(key not in result, f"Duplicate field {key!r} in {path}")
            result[key] = value
        return result

    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def candidate(build, target, vectors, package, sealed, mirror_check, *,
              profile_version="mixed-read-one-frame-v1", policy=POLICY):
    source = build / "response_only.p4"
    inputs_path = build / "response_only.inputs.json"
    compile_dir = build / "compile_local"
    manifest_path = compile_dir / "manifest.json"
    out = compile_dir / "out"
    inputs, manifest = load(inputs_path), load(manifest_path)
    profile = inputs["supported_profile"]
    descriptor = inputs["mixed_read"]
    measured = load(vectors)["targets"][str(target)]
    require(all(package.verify_package(build).values()), f"{target}: candidate package closure differs")
    require(profile["profile_version"] == profile_version and profile["t_child_count"] == 1
            and profile["timing_contract"] == CONTRACT and profile["timing_ns"] == {"D_release_budget": GAP_NS}
            and profile["encoding"]["target_application_octets"] == TARGETS[target]
            and profile["encoding"]["read_output_octets"] == [target], f"{target}: wrong source-bound profile")
    require(descriptor == dict(model_gate=policy, vectors_sha256=digest(vectors), cases=sorted(measured["cases"])),
            f"{target}: candidate inputs do not bind the requested matrix")
    require(manifest["source_sha256"] == inputs["source_sha256"] == digest(source) and manifest["exit_code"] == 0,
            f"{target}: stored manifest did not compile the selected source")
    pins = profile["candidate"]["artifact_sha256"]["compile_local"]
    require(REQUIRED_ARTIFACTS <= pins.keys(), f"{target}: missing pinned BFRT, bank, or mirror evidence")
    require(package.compiler_module().verify_evidence(compile_dir, source_root=build)["compiled_artifacts_verified"],
            f"{target}: compiler evidence differs from the selected package")
    for pipe in ("p0", "p1"):
        for gress in ("ingress", "egress"):
            stages = manifest["resources"]["pipes"][pipe]["stages"][gress]
            require(type(stages) is int and 0 <= stages <= 12, f"{target}: {pipe} {gress} exceeds Tofino-1 stages")
    require(sealed.describe(out)["sealed"], f"{target}: mixed candidate does not qualify for sealed bringup")
    mirror_ok, mirror_notes = mirror_check(out)
    require(mirror_ok, f"{target}: compiled mirror guard fails: {mirror_notes}")
    return dict(out=out, manifest=manifest, pins=pins, manifest_sha256=digest(manifest_path),
                source_sha256=digest(source), inputs_sha256=digest(inputs_path),
                vectors_sha256=digest(vectors), clock=inputs["t_time"])


def binding(run_dir, selected, compiler):
    out, manifest = selected["out"], selected["manifest"]
    conf = run_dir / "noagent.conf"
    raw = load(run_dir / "model_config_binding.json")
    selected_out = PurePosixPath(raw["selected_out"])
    require(selected_out.is_absolute() and ".." not in selected_out.parts,
            f"{run_dir}: invalid original model path")
    original, = (name for name in manifest["artifact_sha256"] if name.endswith(".conf"))
    expected = dict(schema="private-model-config-v1", source_sha256=selected["source_sha256"],
                    compile_manifest_sha256=selected["manifest_sha256"], selected_out=str(selected_out),
                    original_config=original, original_config_sha256=selected["pins"][original],
                    derived_config=conf.name, derived_config_sha256=digest(conf))
    require(raw == expected, f"{run_dir}: private model config binding differs")
    config = load(out / original)
    inventory = compiler.pipeline_contexts(out)
    names = set()
    for device in config["p4_devices"]:
        device.pop("agent0", None)
        for program in device["p4_programs"]:
            program["bfrt-config"] = str(selected_out / "bfrt.json")
            if "model_json_path" in program:
                program["model_json_path"] = str(selected_out / "share" / program["program-name"] / "aug_model.json")
            for pipeline in program["p4_pipelines"]:
                name = pipeline["p4_pipeline_name"]
                require(name not in names and name in inventory, f"{run_dir}: unexpected selected bank {name}")
                names.add(name)
                context = PurePosixPath(inventory[name].as_posix())
                pipeline.update(context=str(selected_out / context), config=str(selected_out / context.parent / "tofino.bin"),
                                path=str(selected_out))
    require(names == {"p0", "p1"} and load(conf) == config, f"{run_dir}: wrong model bank binding")
    return expected


def tcp_frame(raw, relay, reverse, flags, checksum):
    frame = bytes.fromhex(raw)
    relay_ip, relay_mac = RELAYS[relay]
    master_mac = bytes.fromhex("3cfdfecc5dc0")
    macs = master_mac + bytes.fromhex(relay_mac) if reverse else bytes.fromhex(relay_mac) + master_mac
    master, remote = IPv4Address("192.168.10.1").packed, IPv4Address(relay_ip).packed
    ips = remote + master if reverse else master + remote
    to = 14 + 20
    end = 14 + int.from_bytes(frame[16:18], "big")
    require(frame[:14] == macs + b"\x08\x00" and frame[14] == 0x45 and frame[23] == 6 and frame[26:34] == ips
            and frame[to + 12] == 0x80 and frame[to + 13] == flags and frame[to + 20:to + 24] == b"\x01\x01\x08\x0a"
            and end == len(frame) and checksum({"frame": frame})[:2] == (True, True), "Invalid mixed model TCP frame")
    master_port = int.from_bytes(frame[to + (2 if reverse else 0):to + (4 if reverse else 2)], "big")
    relay_port = int.from_bytes(frame[to + (0 if reverse else 2):to + (2 if reverse else 4)], "big")
    require(relay_port == 20000 and master_port == 59410, "Model frames differ from the configured TCP binding")
    signature = tuple(int.from_bytes(frame[index:index + 4], "big") for index in (to + 4, to + 8))
    return frame[to + 32:end], signature


def one_capture(row, destination):
    packets = row["received"]
    require(set(packets) == {"9", "64"} and not packets[str(73 - destination)]
            and len(packets[str(destination)]) == 1, f"{row['name']}: unexpected packet destinations")
    return packets[str(destination)][0]


def checks_match(rows):
    indexed = {row["name"]: row for row in rows}
    early_suffix = "_no_public_packet_before_response"
    for row in rows:
        name = row["name"]
        if row["ok"] is not True:
            return False
        if row["expected"] == row["observed"]:
            continue
        # The original driver retained the shared capture list after checking
        # that it was empty. Its two later departures also appear in this row.
        if not name.endswith(early_suffix) or row["expected"] != []:
            return False
        later = indexed[name[:-len(early_suffix)] + "_no_extra_departures"]
        if row["observed"] != later["captured"] or len(later["captured"]) != 2:
            return False
    return bool(rows)


def audit_run(run_dir, selected, vectors, target, relay, compiler, timing, parser, checksum, t_config, *,
              driver_path=HERE / "mixed_sdk_driver.py", fixture_reader=fixtures, image_checker=check_image):
    report_file = run_dir / "mixed_read_model_results.json"
    report = load(report_file)
    meta, rows = report["meta"], report["cases"]
    require(report["program"] == "response_only" and meta["physical"] is False
            and meta["relay"] == relay and meta["target_frame_bytes"] == target and meta["configured_gap_ns"] == GAP_NS
            and re.fullmatch(r"net:\[\d+\]", meta["namespace"]), f"{run_dir}: wrong private model identity")
    require(all(meta[key] == selected[key] for key in ("inputs_sha256", "vectors_sha256"))
            and meta["artifact_sha256"] == selected["manifest"]["artifact_sha256"]
            and meta["driver_sha256"] == digest(driver_path)
            and meta["binding"] == binding(run_dir, selected, compiler), f"{run_dir}: report provenance differs")
    session = run_dir / "session.log"
    require("driver exit code 0" in session.read_text().splitlines(), f"{run_dir}: driver did not exit successfully")
    port_map = load(run_dir / "ports.json")["PortToVeth"]
    require(len(port_map) == len(PORTS) and {row["device_port"] for row in port_map} == PORTS
            and all((row["veth1"], row["veth2"]) == (2 * row["device_port"], 2 * row["device_port"] + 1)
                    for row in port_map), f"{run_dir}: private port map differs")
    require(checks_match(rows)
            and report["summary"] == dict(total=len(rows), passed=len(rows), failed=[]), f"{run_dir}: model checks failed")
    evidence = {row["name"]: row for row in rows if not row["name"].startswith("runtime_table:")}
    require(len(evidence) == sum(not row["name"].startswith("runtime_table:") for row in rows),
            f"{run_dir}: repeated model evidence rows")
    common = ("SYN", "SYN_ACK", "initial_ACK", "FIN", "FIN_ACK", "final_ACK")
    require(all(evidence[name]["observed"] is True and evidence[name + "_IP_and_TCP_checksums"]["observed"] == [True, True]
                for name in common) and evidence["loopback_EtherType"]["observed"] == {},
            f"{run_dir}: model connection did not open and close cleanly")
    params_file = run_dir / "t_params_written.json"
    params, = load(params_file)
    values = dict(gap=GAP_NS, budget=240_000, enabled=1)
    clock = selected["clock"]
    written = t_config.t_units(values, clock["unit_ns"], clock["grid_ns"])
    require(params == dict(timing_contract=CONTRACT, supplied_ns=values, values_ns=values, t_time=clock, written=written),
            f"{run_dir}: written T parameters do not match the selected source")
    log, = run_dir.glob("model_*.log")
    require(log.is_file() and not log.is_symlink(), f"{run_dir}: missing retained SDK model log")
    with log.open(encoding="utf-8", errors="replace") as stream:
        ingress = parser.ingress_records(stream)
    events = [[(index, record) for index, record in enumerate(ingress) if record["pipe"] == 1
               and "t_Ingress." + action in record["actions"]] for action in EVENTS]
    checked = []
    cases = fixture_reader(vectors, relay, target)
    require([len(series) for series in events] == [len(cases)] * len(EVENTS), f"{run_dir}: incomplete SDK T actions")
    suffix = "_native_prefix_and_CRCs"
    require({name[:-len(suffix)] for name in evidence if name.endswith(suffix)}
            == set(cases), f"{run_dir}: model matrix differs")
    offset = 0
    for (name, (case, request, native, image)), observed in zip(cases.items(), zip(*events)):
        (held_index, held), (arrived_index, arrived), (commit_index, commit), (release_index, release) = observed
        require(held_index < arrived_index < commit_index < release_index and arrived["port"] == 180
                and timing.dump_shows(arrived, native), f"{name}: T log does not show native response before ACK commit")
        stamp = [record["t_units"] for record in (held, arrived, commit, release)]
        require(all(type(value) is int for value in stamp), f"{name}: no measured T clock")
        point = evidence[name + "_genuine_ACK_then_full_compiled_D"]["point"]
        require([value & ~1 for value in stamp] == [point[key] for key in ("held_ack_units", "response_arrival_units",
                    "ack_release_units", "response_release_units")] and not timing.committed_problems(point, written["gap"]),
                f"{name}: ACK/response points disagree with retained T clock")
        gap = timing.delta(point["response_release_units"], point["ack_release_units"]) * clock["unit_ns"]
        require(GAP_NS <= gap < (1 << 31) * clock["unit_ns"], f"{name}: measured T delay is outside the contract")
        original = evidence[name + "_original_request"]
        sent_request, (client_seq, wire_ack) = tcp_frame(original["sent"], relay, False, 24, checksum)
        forwarded, (relay_client_seq, relay_ack) = tcp_frame(one_capture(original, 64), relay, False, 24, checksum)
        require(sent_request == forwarded == request and client_seq == relay_client_seq
                and (wire_ack - relay_ack) % (1 << 32) == offset,
                f"{name}: native request changed")
        ack_pair, response_pair = evidence[name + "_no_extra_departures"]["captured"]
        require(ack_pair[0] == response_pair[0] == 9, f"{name}: ACK and response did not leave toward master")
        ack_payload, ack_state = tcp_frame(ack_pair[1], relay, True, 16, checksum)
        padded, response_state = tcp_frame(response_pair[1], relay, True, 24, checksum)
        client_end = (client_seq + len(request)) % (1 << 32)
        require(not ack_payload and ack_state == response_state == (wire_ack, client_end) and padded == image,
                f"{name}: invalid ACK or padded wire image")
        native_app = image_checker(case, native, padded, target)
        offset += len(padded) - len(native)
        reverse = evidence[name + "_reverse_ACK_translation"]
        wire_payload, (wire_seq, padded_end) = tcp_frame(reverse["sent"], relay, False, 16, checksum)
        translated, (native_seq, native_end) = tcp_frame(one_capture(reverse, 64), relay, False, 16, checksum)
        require(not wire_payload and not translated and wire_seq == native_seq == client_end
                and padded_end == (wire_ack + len(padded)) % (1 << 32)
                and (padded_end - native_end) % (1 << 32) == offset, f"{name}: wrong reverse TCP ACK adjustment")
        checked.append(dict(case=name, native_application_bytes=native_app, target_frame_bytes=len(padded), sdk_gap_ns=gap))
    return dict(target=target, relay=relay, report_sha256=digest(report_file), model_log_sha256=digest(log),
                model_config_binding_sha256=digest(run_dir / "model_config_binding.json"),
                params_sha256=digest(params_file), session_sha256=digest(session), namespace=meta["namespace"], cases=checked)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--model-repo", type=Path, required=True)
    cli.add_argument("--vectors", type=Path, required=True)
    cli.add_argument("--build-186", type=Path, required=True)
    cli.add_argument("--build-292", type=Path, required=True)
    cli.add_argument("--run", action="append", nargs=3, metavar=("TARGET", "RELAY", "MODEL_OUT"), required=True)
    args = cli.parse_args()
    scripts = args.model_repo.resolve() / "scripts"
    sys.path[:0] = [str(scripts / part) for part in ("hardware", "model", "checks")]
    import model_response_ready as timing
    import reset_application_check as parser
    import sealed_profile as sealed
    import t_config
    from check_mirror_select import check_out
    from wire_check import ip_tcp_checksum

    try:
        arms = {(int(target), relay): Path(run_dir).resolve() for target, relay, run_dir in args.run}
        require(set(arms) == {(target, relay) for target in TARGETS for relay in RELAYS}
                and len(args.run) == len(arms) == len(set(arms.values())), "Provide four separate model runs, one for each target and relay")
        package = module("mixed_profile_verifier", scripts / "profile.py")
        compiler = package.compiler_module()
        candidates = {target: candidate(path.resolve(), target, args.vectors, package, sealed, check_out)
                      for target, path in [(186, args.build_186), (292, args.build_292)]}
        require(len({value["source_sha256"] for value in candidates.values()}) == 2, "Targets need distinct compiled sources")
        results = [audit_run(path, candidates[target], args.vectors, target, relay, compiler, timing, parser,
                             ip_tcp_checksum, t_config) for (target, relay), path in sorted(arms.items())]
    except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError) as error:
        raise SystemExit(f"Mixed hardware gate refused: {error}") from None
    pinned = {target: {key: audit[key] for key in ("source_sha256", "inputs_sha256", "manifest_sha256", "pins")}
              for target, audit in candidates.items()}
    print(json.dumps(dict(schema="mixed-read-hardware-gate-v1", model_policy=POLICY, authorized_scope="READ only",
                          scope="Eight single-frame mixed READ cases per relay and target", hardware=False,
                          vectors_sha256=digest(args.vectors), candidates=pinned, arms=results), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
