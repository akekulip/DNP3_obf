"""Check sizing and D-only READ timing together in the isolated Tofino SDK model."""

import argparse
import os
from pathlib import Path
import sys
import time
import traceback

from model_witness import DECISION_REGISTERS, ModelChecks, native_fixtures, sdk
from qualified import decoded, mutate_fixture, validate_case


PLAN = (
    ("unforced_rng", 0),
    ("forced_single", 1),
    ("forced_split", 2),
    ("changed_single", 3),
    ("changed_split", 4),
)
OUTCOME = {2: "single", 3: "split"}
PATTERNS = {(167,): "single", (154, 20): "split"}


class TimedChecks(ModelChecks):
    def __init__(self, *args, output, clock, timing, **kwargs):
        super().__init__(*args, **kwargs)
        self.output, self.clock, self.timing = output, clock, timing
        self.log = clock.log_path(output)
        if self.log is None:
            raise RuntimeError("No SDK timing action log")

    def configure(self):
        super().configure()
        self.model.set_default("p1.t_Ingress.params", "t_Ingress.set_params",
                               dict(gap=sdk.GAP_NS, budget=240000, enabled=1))
        params = sdk.read_json(self.output / "t_params_written.json")[-1]["written"]
        self.gap_units = params["gap"]
        self.check("timing enabled", 1, params["enabled"])
        self.check("compiled threshold at least 5 ms", True,
                   self.gap_units * self.timing.UNIT_NS >= sdk.GAP_NS)

    def timed_departures(self, label, ack, response):
        _, idle = self.clock.wait_idle(self.log)
        self.check(label + " prior passes settled", True, idle)
        live = self.timing.LiveIngress(self.log, self.log.stat().st_size)
        captured = []

        def poll():
            received = self.model.capture(self.ports, timeout=.01, quiet=.01)
            captured.extend((port, raw) for port, frames in received.items() for raw in frames)
            live.poll()

        def records(action):
            return [row for row in live.records if "t_Ingress." + action in row["actions"]]

        def wait(predicate, stage):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                poll()
                if predicate():
                    return
            self.check(label + " " + stage, True, False, public=captured,
                       timing_actions=sorted({action for row in live.records for action in row["actions"]
                                              if action.startswith("t_Ingress.")}))

        self.model.drain(self.ports)
        self.model.send(self.relay.dev_port, ack)
        wait(lambda: bool(records("hold_ack")), "genuine ACK held")
        self.check(label + " ACK held until complete response", [], captured)
        self.model.send(self.relay.dev_port, response)
        wait(lambda: records("release_response_counted") and len(captured) >= 2, "response released")
        poll()
        self.check(label + " public departures", [self.master.dev_port] * 2,
                   [port for port, _ in captured], frames=captured)
        held, committed, released = (records(action) for action in
                                    ("hold_ack", "release_ack_commit", "release_response_counted"))
        return captured, live.records, held, committed, released

    def transaction(self, sequence, request, native, method, state):
        client, original_seq, observed_seq = state
        slot = sequence + (8 if self.relay_id == "sel787" else 0)
        label = f"{method} {sequence}"
        preset = {"forced_single": 2, "forced_split": 3, "changed_single": 2, "changed_split": 3}.get(method)
        if preset is None:
            self.check(label + " starts with an empty RNG slot", 0, self.decision(slot))
        else:
            self.preseed(slot, preset)
        self.exchange(label + " READ", self.packet(24, client, observed_seq, payload=request),
                      self.packet(24, client, original_seq, payload=request))
        client += len(request)
        self.tcp.advance_timestamp()
        ack = self.packet(16, original_seq, client, reverse=True)
        self.tcp.advance_timestamp()
        response = self.packet(24, original_seq, client, reverse=True, payload=native)
        captured, ingress, held, committed, released = self.timed_departures(label, ack, response)
        public_ack, public_response = (raw for _, raw in captured)
        payload = public_response[self.tcp.tcp_payload_offset(public_response):
                                  14 + int.from_bytes(public_response[16:18], "big")]
        self.match(label + " genuine ACK first", ack,
                   self.packet(16, observed_seq, client, reverse=True), public_ack)
        self.match(label + " complete response second", response,
                   self.packet(24, observed_seq, client, reverse=True, payload=payload), public_response)
        for name, frame in (("ACK", public_ack), ("response", public_response)):
            self.check(label + " " + name + " IP/TCP checksums", [True, True],
                       list(self.wire_check.ip_tcp_checksum({"frame": frame})[:2]))

        lengths, _ = decoded(payload)
        outcome = PATTERNS.get(tuple(lengths))
        self.check(label + " qualified wire pattern", True, outcome is not None, link_bytes=lengths)
        decision = self.decision(slot)
        self.check(label + " decision matches output", outcome, OUTCOME.get(decision))
        if preset is not None:
            self.check(label + " forced pattern", OUTCOME[preset], outcome)
        case = dict(relay=self.relay_id, outcome=outcome, method=method, sequence=sequence,
                    request_hex=request.hex(), native_wire_hex=native.hex(), response_wire_hex=payload.hex())
        validate_case(case)
        self.check(label + " first transport sequence", native[10] & 0x3f, payload[10] & 0x3f)

        arrival = next((row for row in ingress if row["pipe"] == 1 and row["port"] == self.h.PM.t_in
                        and response[34:46].hex() in row["frame"]
                        and "t_Ingress.admit_response" in row["actions"]
                        and self.timing.dump_shows(row, native)), {})
        point = dict(order="ack_first", master_frames=["ack", "response"], held_ack_units=held[0]["t_units"],
                     ack_arrival_ordinal=held[0]["ordinal"], response_arrival_units=arrival.get("t_units"),
                     response_arrival_ordinal=arrival.get("ordinal"),
                     ack_release_units=committed[0]["t_units"] if committed else None,
                     response_release_units=released[0]["t_units"],
                     lane=dict(ACK_COMMIT=len(committed), RESP_RELEASE=len(released)))
        problems = self.timing.committed_problems(point, self.gap_units)
        gap_ns = (self.timing.delta(point["response_release_units"], point["ack_release_units"])
                  * self.timing.UNIT_NS) if not problems else None
        self.check(label + " genuine ACK commit and full compiled D", [], problems, point=point, gap_ns=gap_ns)

        original_seq += len(native)
        observed_seq += len(payload)
        self.exchange(label + " translated master ACK", self.packet(16, client, observed_seq),
                      self.packet(16, client, original_seq))
        self.cases.append(dict(case, slot=slot, decision=decision, link_bytes=lengths, sdk_gap_ns=gap_ns))
        return client, original_seq, observed_seq

    def run(self, fixtures):
        self.configure()
        self.check("fresh decision slots", [0] * 16, [self.decision(slot) for slot in range(16)])
        client, original_seq = 1100000, 1150000
        self.exchange("SYN", self.packet(2, client, mss=1460))
        self.exchange("SYN ACK", self.packet(18, original_seq, client + 1, reverse=True, mss=1460),
                      reverse=True)
        client, original_seq = client + 1, original_seq + 1
        self.exchange("initial ACK", self.packet(16, client, original_seq))
        state = (client, original_seq, original_seq)
        for method, sequence in PLAN:
            _, request, native = fixtures[sequence]
            if method.startswith("changed_"):
                native = mutate_fixture(native, self.relay_id, method)
            state = self.transaction(sequence, request, native, method, state)
        client, original_seq, observed_seq = state
        self.exchange("FIN", self.packet(17, client, observed_seq), self.packet(17, client, original_seq))
        self.exchange("FIN ACK", self.packet(17, original_seq, client + 1, reverse=True),
                      self.packet(17, observed_seq, client + 1, reverse=True), True)
        self.exchange("final ACK", self.packet(16, client + 1, observed_seq + 1),
                      self.packet(16, client + 1, original_seq + 1))
        self.check("loopback EtherTypes", {}, self.h.loop_type_violations(self.reflectors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relay", choices=tuple(sdk.RELAYS), required=True)
    parser.add_argument("--native-observations", type=Path, required=True)
    parser.add_argument("--model-repo", type=Path, required=True)
    args = parser.parse_args()
    out, source, binding, inputs, pins = sdk.private_model(args.model_repo)
    import model_drive_composite as helpers
    import model_log_view as clock
    import model_response_ready as timing
    import read_policy_expect as tcp
    import wire_check

    config = sdk.read_json(inputs)["matched_integrity"]
    decision_register = config["decision_register"]
    if (not tcp.TCP_TIMESTAMPS or not tcp.SEL751 or decision_register not in DECISION_REGISTERS
            or config["link_shapes"] != [[167], [154, 20]]):
        raise ValueError("Wrong compiled TCP or integrity policy profile")
    report = helpers.Report(os.environ["PROG"], hardware=False, relay=args.relay, binding=binding,
                            source_sha256=sdk.digest(source), inputs_sha256=sdk.digest(inputs),
                            compiler_artifact_sha256=pins, driver_sha256=sdk.digest(__file__),
                            native_observations_sha256=sdk.digest(args.native_observations),
                            decision_register=decision_register, configured_gap_ns=sdk.GAP_NS,
                            namespace=os.readlink("/proc/self/ns/net"))
    gate = None
    try:
        gate = TimedChecks(args.relay, report, helpers, tcp, wire_check, decision_register,
                           output=out, clock=clock, timing=timing)
        gate.run(native_fixtures(args.native_observations, args.relay))
    except Exception:
        report.add("exception", "none", traceback.format_exc(), ok=False)
    report.record["sdk_cases"] = [] if gate is None else gate.cases
    return 0 if report.finish(out / "timed_integrity_model_report.json") else 1


if __name__ == "__main__":
    sys.exit(main())
