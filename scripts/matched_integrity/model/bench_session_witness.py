"""Qualify the ingress witness and mixed READ/SELECT/OPERATE session in the private SDK model."""
import argparse
import os
from pathlib import Path
import sys
import time
import traceback

import mixed_sdk_driver as sdk
from long_session_witness import LongSession, atomic_ipv4_id_zero, legacy, native_replies, reencode
from ingress_witness import COPY_PORT, MAX_PKT_LEN, RELAY_PORT, SESSION_RX
from model_witness import DECISION_REGISTERS
from qualified import decoded
from dnp3_codec import crc_le

COMMANDS = ((3, "SELECT"), (4, "OPERATE"))
FORCED_PREFIX = ("single", "split")
HOLD_NS = 100_000_000
COMMAND_TABLES = {"p0.n_Ingress.profile": 2, "p0.n_Ingress.response_profile": 1}


def command_wire(native, sequence, transport_sequence):
    frame, rest = legacy.parse_frame(native)
    if frame is None or rest or not frame.user_data or len(frame.user_data) < 3:
        raise ValueError("Expected one complete DNP3 command fixture frame")
    user = frame.user_data
    updated = bytes(((user[0] & 0xC0) | (transport_sequence & 0x3F),
                     (user[1] & 0xF0) | (sequence & 0x0F))) + user[2:]
    return native[:10] + b"".join(updated[i:i + 16] + crc_le(updated[i:i + 16])
                                  for i in range(0, len(updated), 16))


def command_fixtures(observations):
    pairs = sdk.read_json(observations).get("command_pairs", [])
    if not pairs or any(len(pair) != len(COMMANDS) for pair in pairs):
        raise ValueError("Expected captured SELECT/OPERATE pairs")
    templates = []
    for pair in pairs:
        exchanges = []
        for (function, operation), row in zip(COMMANDS, pair):
            sent, response = (bytes.fromhex(row[key]) for key in ("request_wire_hex", "response_wire_hex"))
            request_frame, rest = legacy.parse_frame(sent)
            lengths, app = decoded(response)
            if (not row["ok"] or row["operation"] != operation or row["function"] != function
                    or row["points"] != [[1, "SUCCESS"], [3, "SUCCESS"]] or rest or request_frame is None
                    or request_frame.user_data[2] != function or lengths != [49] or app[1] != 0x81
                    or app[4:] != request_frame.user_data[3:]):
                raise ValueError(f"Invalid native {operation} fixture")
            exchanges.append((sent, response))
        templates.append(exchanges)
    return templates


def private_model(model_repo):
    # The frozen validator checks each interface and the namespace before it
    # imports model sockets. Extend its expected inventory by the passive port.
    sdk.PORTS = sdk.PORTS | {COPY_PORT}
    return sdk.private_model(model_repo)


class BenchSession(LongSession):
    def __init__(self, *args, mode, mirror, install_receipt, **kwargs):
        super().__init__(*args, **kwargs)
        self.mode, self.mirror, self.install_receipt = mode, mirror, install_receipt
        self.witness_cases, self.command_cases = [], []

    def configure(self):
        super().configure()
        # The archived READ-only helper deliberately omits these command
        # profile rows. Use the exact port-independent rows installed in
        # the prior mixed hardware run.
        installed = sdk.read_json(self.install_receipt)["installed"]
        for table, count in COMMAND_TABLES.items():
            rows = [row for row in installed if row.get("table") == table]
            self.check(table + " native command rows", count, len(rows))
            for row in rows:
                self.check(table + " command admission action", "n_Ingress.eligible", row["action"])
                keys = {key: value if mask is None else (value, mask) for key, value, mask in row["key"]}
                self.model.add(table, keys, row["action"], dict(row["data"]), row["priority"])
        self.check("relay ingress dev_port", RELAY_PORT, self.relay.dev_port)
        if self.mode == "off":
            self.model.clear("p1.x_Egress.p1_conn")
            self.model.clear("p0.r_Egress.conn")
            for table, keys, action, data, priority in self.h.cp.e_conn_rows(
                    0, self.relay, self.master, pad_enable=False, n_ack_return=self.h.PM.n_ack_return):
                if table == "Egress.conn":
                    self.model.add("p0.r_" + table, dict(keys), "r_" + action, dict(data), priority)
            self.model.set_default("p1.t_Ingress.params", "t_Ingress.set_params",
                                   dict(gap=sdk.GAP_NS, budget=240000, enabled=0))
            self.check("timing disabled write",
                       0, sdk.read_json(self.output / "t_params_written.json")[-1]["written"]["enabled"])
        table = self.model.table("p1.t_Ingress.params")
        data, _ = next(table.default_entry_get(self.model.target, {"from_hw": True}))
        timing = data.to_dict()
        self.check("timing configuration readback", int(self.mode == "both"), timing["enabled"])
        self.check("gap configuration readback", self.gap_units, timing["gap"])
        self.model.enable_ports([COPY_PORT])
        self.check("witness port configured", None, self.model.port_errors.get(COPY_PORT))
        self.model.drain([COPY_PORT])
        if self.mirror:
            table = self.model.table("$mirror.cfg", raw=True)
            gc = self.h.gc
            key = table.make_key([gc.KeyTuple("$sid", SESSION_RX)])
            fields = [gc.DataTuple("$direction", str_val="INGRESS"),
                      gc.DataTuple("$ucast_egress_port", COPY_PORT),
                      gc.DataTuple("$ucast_egress_port_valid", bool_val=True),
                      gc.DataTuple("$session_enable", bool_val=True),
                      gc.DataTuple("$max_pkt_len", MAX_PKT_LEN)]
            table.entry_add(self.model.target, [key], [table.make_data(fields, "$normal")])

    def check_copy(self, label, copies):
        expected = list(copies) if self.mirror else []
        observed = self.model.capture([COPY_PORT], timeout=.15, quiet=.04)[COPY_PORT]
        self.check(label + " ingress witness byte-exact", [frame.hex() for frame in expected],
                   [frame.hex() for frame in observed], dev_port=COPY_PORT)
        self.witness_cases.append(dict(label=label, expected_frames=len(expected), observed_frames=len(observed)))

    def discharge(self, label, sent, reverse):
        forwarded = super().discharge(label, sent, reverse)
        self.check_copy(label, [sent] if reverse else [])
        return forwarded

    def timed_departures(self, label, ack, response):
        _, idle = self.clock.wait_idle(self.log)
        self.check(label + " prior passes settled", True, idle)
        live = self.timing.LiveIngress(self.log, self.log.stat().st_size)
        captured = []
        self.model.drain(self.ports)
        # Inject the genuine pair before host-side log polling. The model can
        # otherwise age a held ACK past its compiled wall-clock deadline.
        self.model.send(self.relay.dev_port, ack)
        self.model.send(self.relay.dev_port, response)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            received = self.model.capture(self.ports, timeout=.01, quiet=.01)
            captured.extend((port, raw) for port, frames in received.items() for raw in frames)
            live.poll()
            if (any("t_Ingress.release_response_counted" in row["actions"] for row in live.records)
                    and len(captured) >= 2):
                break
        self.check(label + " public departures", [self.master.dev_port] * 2,
                   [port for port, _ in captured], frames=captured)
        records = lambda action: [row for row in live.records if "t_Ingress." + action in row["actions"]]
        held, committed, released = (records(action) for action in
                                     ("hold_ack", "release_ack_commit", "release_response_counted"))
        self.check(label + " timed action counts", [1, 1, 1],
                   [len(held), len(committed), len(released)])
        self.check_copy(label + " relay ACK and READ reply", [ack, response])
        return captured, live.records, held, committed, released

    def collect_until(self, label, live, captured, ready):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            received = self.model.capture(self.ports, timeout=.01, quiet=.01)
            captured.extend((port, raw) for port, frames in received.items() for raw in frames)
            live.poll()
            if ready():
                return
        self.check(label, True, False, frames=captured, actions=sorted(
            {action for row in live.records for action in row["actions"] if action.startswith("t_Ingress.")}))

    def timing_trace(self, label):
        _, idle = self.clock.wait_idle(self.log)
        self.check(label + " prior passes settled", True, idle)
        self.model.drain(self.ports)
        return self.timing.LiveIngress(self.log, self.log.stat().st_size)


    def safety_session(self, fixtures):
        self.configure()
        client, original, observed = self.handshake()
        self.safety_cases = {}

        def request(sequence):
            label = f"READ safety {sequence}"
            payload = legacy.integrity_read_frame(sequence)
            self.exchange(label + " request", self.packet(24, client, observed, payload=payload),
                          self.packet(24, client, original, payload=payload))
            return client + len(payload)

        def expired(label, live, start_action, release_action):
            start, release = live.action(start_action), live.action(release_action)
            age = self.timing.delta(release["t_units"], start["t_units"]) * self.timing.UNIT_NS
            self.check(label + " pipeline deadline", True, HOLD_NS <= age < 2 * HOLD_NS,
                       age_ns=age, start=start["t_units"], release=release["t_units"])
            return age

        label = "ACK expiry and invalid-checksum READ"
        before = self.decision_pair(self.slot_for(0xC0))
        client = request(0)
        live, captured = self.timing_trace(label), []
        self.tcp.advance_timestamp()
        ack = self.packet(16, original, client, reverse=True)
        self.tcp.advance_timestamp()
        native = reencode(fixtures[0], 0xC0, fixtures[0][10] & 0x3F, 0)
        reply = self.packet(24, original, client, reverse=True, payload=native)
        tcp = 14 + 4 * (reply[14] & 0x0F)
        bad = reply[:tcp + 16] + bytes([reply[tcp + 16] ^ 1]) + reply[tcp + 17:]
        public_ack = atomic_ipv4_id_zero(ack) if self.atomic_id_zero else ack
        public_bad = atomic_ipv4_id_zero(bad) if self.atomic_id_zero else bad
        self.check(label + " fixture",
                   [True, False], list(self.wire_check.ip_tcp_checksum({"frame": bad})[:2]))
        self.model.send(self.relay.dev_port, ack)
        self.model.send(self.relay.dev_port, bad)
        self.collect_until(label, live, captured,
                           lambda: live.action("release_ack_commit") and any(raw == public_ack for _, raw in captured))
        age = expired(label, live, "hold_ack", "release_ack_commit")
        self.check(label + " no admitted response", None, live.action("admit_response"))
        self.check(label + " checksum failure neither repaired nor rewritten", True,
                   captured in ([(self.master.dev_port, public_ack)],
                                [(self.master.dev_port, public_ack), (self.master.dev_port, public_bad)],
                                [(self.master.dev_port, public_bad), (self.master.dev_port, public_ack)]),
                   frames=captured)
        self.check(label + " unchanged decision", before, self.decision_pair(self.slot_for(0xC0)))
        self.check_copy(label, [ack, bad])
        self.safety_cases["ack_timeout_bad_checksum"] = {
            "age_ns": age, "ack": ack.hex(), "bad_reply": bad.hex(),
            "master": [raw.hex() for _, raw in captured],
        }

        label = "valid reply after ACK expiry"
        result = self.safety_response(label, reply, native, client, original, observed, expect_expiry=False)
        original, observed = result[:2]
        self.safety_cases["valid_after_ack_timeout"] = result[2]

        client = request(1)
        self.tcp.advance_timestamp()
        native = reencode(fixtures[1], 0xC1, ((fixtures[0][10] & 0x3F) + 1), 1)
        reply = self.packet(24, original, client, reverse=True, payload=native)
        original, observed, summary = self.safety_response(
            "reply expiry without standalone ACK", reply, native, client, original, observed, expect_expiry=True)
        self.safety_cases["response_timeout"] = summary

        third = reencode(fixtures[2], 0xC2, ((fixtures[0][10] & 0x3F) + 2), 2)
        client, original, observed = self.long_transaction(
            2, legacy.integrity_read_frame(2), third, (client, original, observed))
        self.safety_cases["normal_recovery"] = self.cases[-1]
        self.finish_connection(client, original, observed)

    def safety_response(self, label, reply, native, client, original, observed, expect_expiry):
        live, captured = self.timing_trace(label), []
        self.model.send(self.relay.dev_port, reply)
        self.collect_until(label, live, captured,
                           lambda: live.action("release_response_counted") and captured)
        self.check(label + " one master departure", [self.master.dev_port], [port for port, _ in captured])
        output = captured[0][1]
        self.check(label + " IP/TCP checksums", [True, True],
                   list(self.wire_check.ip_tcp_checksum({"frame": output})[:2]))
        payload = output[self.tcp.tcp_payload_offset(output):14 + int.from_bytes(output[16:18], "big")]
        lengths, app = decoded(payload)
        outcome = {(167,): "single", (154, 20): "split"}[tuple(lengths)]
        self.check_points(label, decoded(native)[1], app, outcome)
        self.match(label, reply, self.packet(24, observed, client, reverse=True, payload=payload), output)
        self.check_copy(label, [reply])
        summary = {"input": reply.hex(), "output": output.hex(), "link_bytes": lengths}
        if expect_expiry:
            start, release = live.action("admit_response"), live.action("release_response_counted")
            age = self.timing.delta(release["t_units"], start["t_units"]) * self.timing.UNIT_NS
            self.check(label + " pipeline deadline", True, HOLD_NS <= age < 2 * HOLD_NS,
                       age_ns=age, start=start["t_units"], release=release["t_units"])
            self.check(label + " no standalone ACK committed", None, live.action("release_ack_commit"))
            summary["age_ns"] = age
        original += len(native)
        observed += len(payload)
        self.exchange(label + " translated master ACK", self.packet(16, client, observed),
                      self.packet(16, client, original))
        return original, observed, summary

    def handshake(self):
        client, original = 1100000, 1150000
        self.exchange("SYN", self.packet(2, client, mss=1460))
        self.exchange("SYN ACK", self.packet(18, original, client + 1, reverse=True, mss=1460), reverse=True)
        client, original = client + 1, original + 1
        self.exchange("initial ACK", self.packet(16, client, original))
        return client, original, original

    def finish_connection(self, client, original, observed):
        self.exchange("FIN", self.packet(17, client, observed), self.packet(17, client, original))
        self.exchange("FIN ACK", self.packet(17, original, client + 1, reverse=True),
                      self.packet(17, observed, client + 1, reverse=True), reverse=True)
        self.exchange("final ACK", self.packet(16, client + 1, observed + 1),
                      self.packet(16, client + 1, original + 1))
        self.check_copy("session settled", [])
        self.check("loopback EtherTypes", {}, self.h.loop_type_violations(self.reflectors))


    def force_prefix(self, app, outcome):
        slot = self.slot_for(app)
        fields = self.model.register_read(self.decision_register, slot, pipe=1)
        by_suffix = {name.rsplit(".", 1)[-1]: name for name in fields}
        choice = {"single": 2, "split": 3}[outcome]
        self.model.register_write(self.decision_register, slot,
                                  {by_suffix["app"]: app, by_suffix["choice"]: choice}, pipe=1)
        self.check("model-only force " + outcome, (app, choice), self.decision_pair(slot))

    def native_transaction(self, label, request, response, state):
        client, original, observed = state
        self.exchange(label + " request", self.packet(24, client, observed, payload=request),
                      self.packet(24, client, original, payload=request))
        client += len(request)
        self.tcp.advance_timestamp()
        self.exchange(label + " relay ACK", self.packet(16, original, client, reverse=True),
                      self.packet(16, observed, client, reverse=True), reverse=True)
        self.tcp.advance_timestamp()
        self.exchange(label + " relay reply", self.packet(24, original, client, reverse=True, payload=response),
                      self.packet(24, observed, client, reverse=True, payload=response), reverse=True)
        original += len(response)
        observed += len(response)
        self.exchange(label + " translated master ACK", self.packet(16, client, observed),
                      self.packet(16, client, original))
        return client, original, observed

    def run(self, fixtures, commands):
        self.configure()
        self.check("fresh decision slots", [(0, 0)] * 16, [self.decision_pair(slot) for slot in range(16)])
        client, original = 1100000, 1150000
        self.exchange("SYN", self.packet(2, client, mss=1460))
        self.exchange("SYN ACK", self.packet(18, original, client + 1, reverse=True, mss=1460), reverse=True)
        client, original = client + 1, original + 1
        self.exchange("initial ACK", self.packet(16, client, original))
        state = client, original, original
        first_transport = fixtures[0][10] & 0x3F
        for k in range(self.reads):
            order = 3 * k
            app_ctrl = 0xC0 | (order & 0x0F)
            request = legacy.integrity_read_frame(order & 0x0F)
            native = reencode(fixtures[k % len(fixtures)], app_ctrl, first_transport + order, k)
            if self.mode == "off":
                state = self.native_transaction(f"READ {k}", request, native, state)
                self.cases.append(dict(read=k, app_ctrl=app_ctrl, outcome="native", link_bytes=[len(native)],
                                       response_wire_hex=native.hex()))
            else:
                forced = FORCED_PREFIX[k] if k < len(FORCED_PREFIX) else None
                if forced is not None:
                    self.force_prefix(app_ctrl, forced)
                state = self.long_transaction(k, request, native, state)
                self.cases[-1]["forced_sdk_only"] = forced is not None
                if forced is not None:
                    self.check(f"READ {k} forced model outcome", forced, self.cases[-1]["outcome"])
            self.cases[-1]["relay_wire_hex"] = native.hex()
            for offset, ((function, operation), wire) in enumerate(zip(COMMANDS, commands[k % len(commands)]), 1):
                txn = order + offset
                command = command_wire(wire[0], txn, txn)
                response = command_wire(wire[1], txn, first_transport + txn)
                state = self.native_transaction(f"{operation} {k}", command, response, state)
                self.command_cases.append(dict(read=k, operation=operation, function=function,
                                               app_sequence=txn & 0x0F, request_wire_hex=command.hex(),
                                               response_wire_hex=response.hex(), expected_frame_bytes=[45, 49]))
        if self.mode == "off":
            self.check("off mode leaves decision slots fresh", [(0, 0)] * 16,
                       [self.decision_pair(slot) for slot in range(16)])
        else:
            outcomes = sorted({case["outcome"] for case in self.cases})
            self.check("both layouts exercised", ["single", "split"], outcomes)
        client, original, observed = state
        self.exchange("FIN", self.packet(17, client, observed), self.packet(17, client, original))
        self.exchange("FIN ACK", self.packet(17, original, client + 1, reverse=True),
                      self.packet(17, observed, client + 1, reverse=True), reverse=True)
        self.exchange("final ACK", self.packet(16, client + 1, observed + 1),
                      self.packet(16, client + 1, original + 1))
        self.check_copy("session settled", [])
        self.check("loopback EtherTypes", {}, self.h.loop_type_violations(self.reflectors))


def main():
    global HOLD_NS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relay", choices=tuple(sdk.RELAYS), required=True)
    parser.add_argument("--native-observations", type=Path, required=True)
    parser.add_argument("--model-repo", type=Path, required=True)
    parser.add_argument("--install-receipt", type=Path, required=True)
    parser.add_argument("--mode", choices=("both", "off"), required=True)
    parser.add_argument("--reads", type=int, default=10)
    parser.add_argument("--no-mirror", action="store_true", help="same-image mirror-disabled control")
    parser.add_argument("--safety-only", action="store_true", help="checksum and expiry SDK checks")
    parser.add_argument("--atomic-id-zero", action="store_true",
                        help="require atomic relay IPv4 ID normalization in this candidate")
    parser.add_argument("--hold-ns", type=int, default=HOLD_NS,
                        help="compiled held-packet fallback deadline")
    args = parser.parse_args()
    if args.reads < 6 and not args.safety_only:
        parser.error("At least six interleaved READs are required to cross application sequence wrap")
    out, source, binding, inputs, pins = private_model(args.model_repo)
    import model_drive_composite as helpers
    import model_log_view as clock
    import model_response_ready as timing
    import read_policy_expect as tcp
    import wire_check

    config = sdk.read_json(inputs)["matched_integrity"]
    decision_register = config["decision_register"]
    source_text = source.read_text(encoding="utf-8")
    if (args.hold_ns not in (100_000_000, 300_000_000)
            or source_text.count(f"32w{args.hold_ns // 256}") != 4):
        raise ValueError("SDK hold expectation differs from the compiled source")
    HOLD_NS = args.hold_ns
    if (decision_register not in DECISION_REGISTERS or config["link_shapes"] != [[167], [154, 20]]
            or source_text.count(f"n_WITNESS_SESSION=10w{SESSION_RX}") != 1
            or source_text.count(f"n_WITNESS_RELAY_PORT=9w{RELAY_PORT}") != 1):
        raise ValueError("Wrong integrity policy or ingress witness source")
    mirror = not args.no_mirror
    report = helpers.Report(os.environ["PROG"], hardware=False, relay=args.relay, binding=binding,
                            source_sha256=sdk.digest(source), inputs_sha256=sdk.digest(inputs),
                            compiler_artifact_sha256=pins, driver_sha256=sdk.digest(__file__),
                            native_observations_sha256=sdk.digest(args.native_observations),
                            command_profile_receipt_sha256=sdk.digest(args.install_receipt),
                            decision_register=decision_register, reads=args.reads,
                            distinct_values=True, matched_layout=args.mode == "both",
                            mode=args.mode, configured_gap_ns=sdk.GAP_NS,
                            capture_witness=dict(relay_port=RELAY_PORT, copy_port=COPY_PORT,
                                                 session=SESSION_RX, enabled=mirror),
                            atomic_id_zero=args.atomic_id_zero,
                            hold_ns=args.hold_ns,
                            namespace=os.readlink("/proc/self/ns/net"))
    gate = None
    try:
        gate = BenchSession(args.relay, report, helpers, tcp, wire_check, decision_register,
                            output=out, clock=clock, timing=timing, reads=args.reads,
                            gen_preset=None, corrupt_tail=None, distinct_values=True, matched_layout=True,
                            atomic_id_zero=args.atomic_id_zero,
                            mode=args.mode, mirror=mirror, install_receipt=args.install_receipt)
        fixtures = native_replies(args.native_observations, args.relay)
        if args.safety_only:
            if args.mode != "both":
                raise ValueError("Safety checks require protected mode")
            gate.safety_session(fixtures)
        else:
            gate.run(fixtures, command_fixtures(args.native_observations))
    except Exception:
        report.add("exception", "none", traceback.format_exc(), ok=False)
    report.record["sdk_cases"] = [] if gate is None else gate.cases
    report.record["command_cases"] = [] if gate is None else gate.command_cases
    report.record["witness_cases"] = [] if gate is None else gate.witness_cases
    report.record["safety_cases"] = {} if gate is None else getattr(gate, "safety_cases", {})
    return 0 if report.finish(out / "long_session_report.json") else 1


if __name__ == "__main__":
    sys.exit(main())

