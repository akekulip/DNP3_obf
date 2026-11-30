"""Exercise the bounded mixed READ images in the private Tofino SDK model."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import sys
import time
import traceback

from matrix import CASES, FIRST_PADDING_INDEX, decode_read_request, measure_native_shape
from dnp3_codec import parse_frame, reassemble_application


TARGETS = {186: 155, 292: 249}
PORTS = {9, 48, 64, 68, 180, 182, 196}
RELAYS = {"sel751": ("192.168.10.7", "0030a7024ca2"), "sel787": ("192.168.10.8", "0030a7232fea")}
GAP_NS = 5_000_000
CONTROL_ONLY = {"p0.n_Ingress.profile", "p0.n_Ingress.response_profile", "p1.x_Egress.ctl_profile"}


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text())


def one_application(wire):
    frame, remainder = parse_frame(wire)
    if frame is None or remainder:
        raise ValueError("Expected one complete DNP3 link frame")
    (application,) = reassemble_application([frame])
    return frame, application


def check_image(case, native_wire, target_wire, target):
    native, application = one_application(native_wire)
    image, padded = one_application(target_wire)
    measure_native_shape(application, case, "mixed SDK native fixture")
    points = TARGETS[target] - len(application) - 7
    expected_suffix = (bytes.fromhex("0a0201") + FIRST_PADDING_INDEX.to_bytes(2, "little")
                       + (FIRST_PADDING_INDEX + points - 1).to_bytes(2, "little") + bytes(points))
    if (len(target_wire) != target or len(padded) != TARGETS[target] or points < 1
            or padded != application + expected_suffix
            or image.control != native.control or image.source != native.source or image.destination != native.destination
            or image.user_data[0] != native.user_data[0]):
        raise ValueError(f"{case.id}: invalid native prefix or G10V2 padding image")
    return len(application)


def fixtures(vectors, relay, target):
    document = read_json(vectors)
    selected = document["targets"][str(target)]
    if document["delay_from_ack_tx_commit_microseconds"] != GAP_NS // 1000 or selected["application_bytes"] != TARGETS[target]:
        raise ValueError("Fixture metadata differs from the requested target and delay")
    expected = {case.id for case in CASES if case.ranges[1][1] == 2}
    rows = {}
    for row in selected["vectors"]:
        if row["relay"] != relay or row["attempt"] != 1:
            continue
        request, native, image = (bytes.fromhex(row[key]) for key in
                                  ("request_wire_hex", "native_wire_hex", "target_wire_hex"))
        case, sequence, source, destination = decode_read_request(request)
        if case.id not in expected or case.id != row["case"] or case.id in rows or (source, destination) != (1, 0):
            raise ValueError("The captured request does not match its approved case")
        check_image(case, native, image, target)
        if one_application(native)[1][0] & 0xF != sequence:
            raise ValueError("The captured reply does not match the request application sequence")
        rows[case.id] = (case, request, native, image)
    if set(rows) != expected:
        raise ValueError("The SDK model requires exactly the eight admitted mixed READ cases")
    return rows


def private_model(model_repo):
    """Refuse before importing a model client or opening a packet socket."""
    parent = os.environ.get("MIXED_PARENT_NETNS")
    current = os.readlink("/proc/self/ns/net")
    if (not parent or parent == current or os.environ.get("MODEL_GRPC") != "127.0.0.1:50052"
            or set(map(int, os.environ["DEV_PORTS"].split())) != PORTS):
        raise RuntimeError("Run under the private SDK model launcher with MIXED_PARENT_NETNS set before launch")
    interfaces = {name for _, name in socket.if_nameindex()}
    expected = {"lo"} | {f"veth{2 * port + side}" for port in PORTS for side in (0, 1)}
    if interfaces != expected:
        raise RuntimeError(f"Unexpected model network namespace interfaces: {sorted(interfaces)}")
    out = Path(os.environ["OUT"])
    config = out / "noagent.conf"
    binding = read_json(out / "model_config_binding.json")
    build_out = Path(binding["selected_out"]).resolve()
    manifest = build_out.parent / "manifest.json"
    inputs = Path(os.environ["PORT_MAP"]).resolve()
    source = inputs.with_name("response_only.p4")
    if (binding["schema"] != "private-model-config-v1" or digest(config) != binding["derived_config_sha256"]
            or source.parent != build_out.parent.parent or digest(source) != binding["source_sha256"]
            or digest(manifest) != binding["compile_manifest_sha256"]
            or read_json(inputs)["source_sha256"] != binding["source_sha256"]):
        raise RuntimeError("The private SDK launch does not bind this source, inputs, and compiled package")
    pins = read_json(manifest)["artifact_sha256"]
    for name in ("bfrt.json", "p0/tofino.bin", "p1/tofino.bin"):
        if digest(build_out / name) != pins[name]:
            raise RuntimeError(f"SDK model artifact does not match its compiler manifest: {name}")
    sys.path[:0] = [str(model_repo / "scripts" / name) for name in ("model", "checks", "hardware")]
    return out, source, binding, inputs, pins


def run_sdk(args, rows):
    out, source, binding, inputs, pins = private_model(args.model_repo)
    import cp
    import model_drive_composite as helpers
    import model_log_view
    import read_policy_expect as tcp
    import telemetry_from_log
    import wire_check
    from model_response_ready import LiveIngress, UNIT_NS, committed_problems, delta, dump_shows

    if not (tcp.SEL751 and tcp.TCP_TIMESTAMPS):
        raise RuntimeError("The candidate must use the relay's timestamped TCP envelope profile")
    if read_json(inputs)["mixed_read"]["vectors_sha256"] != digest(args.vectors):
        raise RuntimeError("The candidate does not bind the selected case vectors")
    telemetry_from_log.verified_observations(source)
    report = helpers.Report(os.environ["PROG"], physical=False, target_frame_bytes=args.target,
                            relay=args.relay, configured_gap_ns=GAP_NS, namespace=os.readlink("/proc/self/ns/net"),
                            binding=binding, inputs_sha256=digest(inputs), vectors_sha256=digest(args.vectors),
                            driver_sha256=digest(__file__), artifact_sha256=pins)

    class MixedGate:
        def __init__(self, model):
            tcp.configure_helpers(helpers)
            self.m = model
            self.master, self.relay, self.pm = helpers.MASTER, helpers.OUTSTATION, helpers.PM
            self.ports = sorted({self.master.dev_port, self.relay.dev_port})

        def add(self, name, expected, actual, **fields):
            if not report.add(name, expected, actual, **fields):
                raise AssertionError(name)

        def configure(self):
            self.log = model_log_view.log_path(out)
            if self.log is None:
                raise RuntimeError("The SDK model must provide its compiled T action and clock log")
            ip, mac = RELAYS[args.relay]
            self.relay = helpers.rp.Endpoint(ip, self.relay.port, self.relay.dev_port)
            self.relay_mac = bytes.fromhex(mac)
            self.packet_with_timestamp = helpers.vectors.packet
            inventory = set(self.m.info.table_name_list_get())
            self.m.enable_ports(self.ports + helpers.FRONT_LOOPS)
            self.m.enable_ports([port for port in helpers.LOOP_PORTS if port not in helpers.FRONT_LOOPS])
            self.reflectors = [helpers.Reflector(port) for port in helpers.FRONT_LOOPS]
            for reflector in self.reflectors:
                reflector.start()
            master, relay, lap = self.master, self.relay, self.pm.n_ack_return
            installs = [(f"p0.n_{table}", keys, f"n_{action}", data, priority)
                        for table, keys, action, data, priority in
                        (cp.n_ports_rows(master.dev_port, relay.dev_port, master.ip_int, relay.ip_int, n_ack_return=lap)
                         + cp.n_connection_rows(relay, master, n_ack_return=lap) + cp.n_read_rows(relay, master))]
            installs += [(f"p0.r_{table}", keys, f"r_{action}", data, priority)
                         for table, keys, action, data, priority in cp.e_conn_rows(0, relay, master, n_ack_return=lap)]
            installs += cp.e_parser_rows(master, relay, n_ack_return=lap) + cp.p1_pad_rows(relay, master)
            for table, keys, action, data, priority in installs:
                if table in CONTROL_ONLY:
                    continue
                # Profile builders already omit absent tables and compiled const entries. Every row that remains
                # should exist in the selected build's actual BFRT schema.
                self.add(f"runtime_table:{table}", True, table in inventory)
                self.m.add(table, dict(keys), action, dict(data), priority)
            mirror = self.m.table("$mirror.cfg", raw=True)
            gc = helpers.gc
            mirror.entry_add(self.m.target, [mirror.make_key([gc.KeyTuple("$sid", helpers.SID)])],
                [mirror.make_data([gc.DataTuple("$direction", str_val="INGRESS"),
                                   gc.DataTuple("$ucast_egress_port", helpers.PKTGEN_RETURN),
                                   gc.DataTuple("$ucast_egress_port_valid", bool_val=True),
                                   gc.DataTuple("$session_enable", bool_val=True)], "$normal")])
            self.m.set_default("p1.t_Ingress.params", "t_Ingress.set_params", dict(gap=GAP_NS, budget=240_000, enabled=1))
            self.gap = read_json(out / "t_params_written.json")[-1]["written"]["gap"]
            self.add("T_configured_at_least_5_ms", True, self.gap * UNIT_NS >= GAP_NS)

        def packet(self, flags, seq, ack=0, reverse=False, **kwargs):
            master, relay = self.master, self.relay
            frame = self.packet_with_timestamp(flags, seq, ack, reverse=reverse,
                tuple4=(master.ip_int, relay.ip_int, master.port, relay.port), **kwargs)
            master_mac = bytes.fromhex("3cfdfecc5dc0")
            addresses = master_mac + self.relay_mac if reverse else self.relay_mac + master_mac
            return addresses + frame[12:]

        def check_checksums(self, tag, raw):
            ip_ok, tcp_ok, _ = wire_check.ip_tcp_checksum({"frame": raw})
            self.add(tag + "_IP_and_TCP_checksums", [True, True], [ip_ok, tcp_ok])

        def exchange(self, name, sent, expected, reverse=False):
            source, destination = (self.relay, self.master) if reverse else (self.master, self.relay)
            expected = tcp.preserve_options(sent, expected)
            tcp.advance_timestamp()
            result = self.m.exchange(source.dev_port, sent, self.ports, timeout=3, quiet=.05)
            received = result[destination.dev_port]
            okay = not result[source.dev_port] and len(received) == 1 and helpers.same_frame(received[0], expected, sent)
            self.add(name, True, okay, sent=sent, expected_frame=expected, received=result)
            self.check_checksums(name, received[0])

        def handshake(self, client, relay):
            syn = self.packet(2, client, mss=1460)
            self.exchange("SYN", syn, syn)
            syn_ack = self.packet(18, relay, client + 1, reverse=True, mss=1460)
            self.exchange("SYN_ACK", syn_ack, syn_ack, reverse=True)
            ack = self.packet(16, client + 1, relay + 1)
            self.exchange("initial_ACK", ack, ack)
            return client + 1, relay + 1, relay + 1

        def close(self, client, relay_native, relay_wire):
            self.exchange("FIN", self.packet(17, client, relay_wire), self.packet(17, client, relay_native))
            self.exchange("FIN_ACK", self.packet(17, relay_native, client + 1, reverse=True),
                          self.packet(17, relay_wire, client + 1, reverse=True), reverse=True)
            self.exchange("final_ACK", self.packet(16, client + 1, relay_wire + 1),
                          self.packet(16, client + 1, relay_native + 1))

        def timed_read(self, case, request, native, image, state):
            client, relay_native, relay_wire = state
            name = case.id
            self.exchange(name + "_original_request", self.packet(24, client, relay_wire, payload=request),
                          self.packet(24, client, relay_native, payload=request))
            client += len(request)
            tcp.advance_timestamp()
            ack = self.packet(16, relay_native, client, reverse=True)
            expected_ack = tcp.preserve_options(ack, self.packet(16, relay_wire, client, reverse=True))
            tcp.advance_timestamp()
            response = self.packet(24, relay_native, client, reverse=True, payload=native)
            expected_response = tcp.preserve_options(
                response, self.packet(24, relay_wire, client, reverse=True, payload=image))
            _, idle = model_log_view.wait_idle(self.log)
            self.add(name + "_prior_model_passes_settled", True, idle)
            live = LiveIngress(self.log, self.log.stat().st_size)
            captured = []

            def poll():
                received = self.m.capture(self.ports, timeout=.01, quiet=.01)
                captured.extend((port, raw) for port, frames in received.items() for raw in frames)
                live.poll()

            def wait_for(predicate, label):
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    poll()
                    if predicate():
                        return
                self.add(name + "_" + label, True, False)

            def records(action):
                return [p for p in live.records if "t_Ingress." + action in p["actions"]]

            self.m.drain(self.ports)
            self.m.send(self.relay.dev_port, ack)
            wait_for(lambda: records("hold_ack"), "hold_genuine_ACK")
            self.add(name + "_no_public_packet_before_response", [], captured)
            self.m.send(self.relay.dev_port, response)
            wait_for(lambda: records("release_response_counted") and len(captured) >= 2, "release_response")
            poll()
            public = [raw for port, raw in captured if port == self.master.dev_port]
            labels = ["ack" if helpers.same_frame(raw, expected_ack, ack)
                      else "response" if helpers.same_frame(raw, expected_response, response)
                      else "unexpected" for raw in public]
            self.add(name + "_no_extra_departures", 2, len(captured), captured=captured)
            arrival = next((p for p in live.records if p["pipe"] == 1 and p["port"] == self.pm.t_in
                            and response[34:46].hex() in p["frame"]
                            and (dump_shows(p, native) or dump_shows(p, image))), {})
            held, committed, released = (records(action) for action in
                                        ("hold_ack", "release_ack_commit", "release_response_counted"))
            point = dict(order="ack_first", master_frames=labels, held_ack_units=held[0]["t_units"],
                         ack_arrival_ordinal=held[0]["ordinal"], response_arrival_units=arrival.get("t_units"),
                         response_arrival_ordinal=arrival.get("ordinal"), ack_release_units=committed[0]["t_units"] if committed else None,
                         response_release_units=released[0]["t_units"],
                         lane=dict(ACK_COMMIT=len(committed), RESP_RELEASE=len(released)))
            problems = committed_problems(point, self.gap)
            self.add(name + "_genuine_ACK_then_full_compiled_D", [], problems, point=point,
                     gap_ns=delta(point["response_release_units"], point["ack_release_units"]) * UNIT_NS if not problems else None)
            for label, raw in zip(labels, public):
                self.check_checksums(name + "_" + label, raw)
            outgoing = public[-1]
            payload = outgoing[tcp.tcp_payload_offset(outgoing):14 + int.from_bytes(outgoing[16:18], "big")]
            native_app = check_image(case, native, payload, args.target)
            self.add(name + "_native_prefix_and_CRCs", len(one_application(native)[1]), native_app)
            relay_native += len(native)
            relay_wire += len(image)
            self.exchange(name + "_reverse_ACK_translation", self.packet(16, client, relay_wire),
                          self.packet(16, client, relay_native))
            return client, relay_native, relay_wire

    try:
        gate = MixedGate(helpers.Model(ports=[], enable=False))
        gate.configure()
        state = gate.handshake(1_100_000, 1_150_000)
        for row in rows.values():
            state = gate.timed_read(*row, state)
        gate.close(*state)
        gate.add("loopback_EtherType", {}, helpers.loop_type_violations(gate.reflectors))
    except Exception:
        report.add("exception", "none", traceback.format_exc(), ok=False)
    return 0 if report.finish(out / "mixed_read_model_results.json") else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=int, choices=sorted(TARGETS))
    parser.add_argument("vectors", type=Path)
    parser.add_argument("--relay", choices=tuple(RELAYS), default="sel751")
    parser.add_argument("--model-repo", type=Path)
    parser.add_argument("--vectors-only", action="store_true")
    args = parser.parse_args()
    rows = fixtures(args.vectors, args.relay, args.target)
    if args.vectors_only:
        print(f"Verified {len(rows)} {args.relay} fixtures at {args.target} B")
        return 0
    if args.model_repo is None:
        parser.error("--model-repo is required for private model execution")
    return run_sdk(args, rows)


if __name__ == "__main__":
    raise SystemExit(main())
