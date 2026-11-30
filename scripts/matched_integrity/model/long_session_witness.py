"""SDK-model check of a matched-integrity candidate over one long timed TCP session (no hardware).

The 29 Nov qualification drove five READs at application sequence 0-4. This driver sends --reads READs (default 20)
on one connection, so replies cross sequence 5-15 and the 4-bit sequence wrap. --gen-preset starts t_Ingress's
generation counter just below 0xffff, so admissions also cross the 16-bit generation wrap. Every READ must come back
as a qualified ADD or SPLIT pattern with the full timing hold; the decision register must hold the reply's
application-control byte and the choice that matches the wire. The sealed build is expected to fail this check.

Relay replies are the five captured native replies, re-encoded with the READ's application sequence and an
advancing transport sequence (CRCs recomputed). Runs inside the private launcher (run_long_session.sh).
"""
import argparse
import os
from pathlib import Path
import sys
import traceback

import mixed_sdk_driver as sdk
from dnp3_codec import crc_le
from model_witness import DECISION_REGISTERS
from qualified import decoded
from timed_witness import PATTERNS, TimedChecks
from matched_probe import legacy, validate_reply

GEN_REGISTER = "p1.t_Ingress.gen_alloc_reg"
CHOICE = {"single": 2, "split": 3}


def native_replies(path, relay):
    """The captured native READ replies of one relay, each checked against the verified layout."""
    evidence = sdk.read_json(path)
    if not evidence["ok"] or evidence["relay"] != relay or not evidence["rows"]:
        raise ValueError("Expected successful native observations for this relay")
    replies = []
    for row in evidence["rows"]:
        native = bytes.fromhex(row["response_hex"])
        lengths, app = decoded(native)
        validate_reply(app, lengths, relay, "native")
        replies.append(native)
    return replies


def reencode(native, app_ctrl, transport_seq):
    """Native reply with a new application-control byte and transport sequence, FT3 CRCs recomputed."""
    frame, rest = legacy.parse_frame(native)
    if frame is None or rest or not frame.user_data:
        raise ValueError("Expected one complete native response")
    user = bytes([(frame.user_data[0] & 0xC0) | (transport_seq & 0x3F), app_ctrl]) + frame.user_data[2:]
    wire = native[:10] + b"".join(user[i:i + 16] + crc_le(user[i:i + 16]) for i in range(0, len(user), 16))
    if decoded(wire)[1][0] != app_ctrl or len(wire) != len(native):
        raise ValueError("Re-encoded reply failed round-trip")
    return wire


class LongSession(TimedChecks):
    def __init__(self, *args, reads, gen_preset, corrupt_tail, **kwargs):
        super().__init__(*args, **kwargs)
        self.reads, self.gen_preset, self.corrupt_tail = reads, gen_preset, corrupt_tail

    def decision_pair(self, slot):
        """(app-control byte or None, choice) from the decision register; handles the sealed bit<8> layout too."""
        raw = self.model.register_read(self.decision_register, slot, pipe=1)
        pick = {key.rsplit(".", 1)[-1]: (v[0] if isinstance(v, list) else v) for key, v in raw.items()
                if key.rsplit(".", 1)[-1] in ("app", "choice", "f1")}
        if not ({"app", "choice"} <= pick.keys() or "f1" in pick):
            raise ValueError(f"Unexpected decision register fields: {sorted(raw)}")
        if "choice" in pick:
            return pick["app"], pick["choice"]
        return None, pick["f1"]

    def slot_for(self, app_ctrl):
        base = 8 if self.relay_id == "sel787" else 0
        return base if self.decision_pair(base)[0] is not None else base + (app_ctrl & 0x0F)

    def preset_generation(self):
        raw = self.model.register_read(GEN_REGISTER, 0, pipe=1)
        keys = [key for key in raw if key.endswith(".f1")]
        if len(keys) != 1:
            raise ValueError(f"Expected one data field in {GEN_REGISTER}: {sorted(raw)}")
        key = keys[0]
        self.model.register_write(GEN_REGISTER, 0, {key: self.gen_preset}, pipe=1)
        value = raw_value = self.model.register_read(GEN_REGISTER, 0, pipe=1)[key]
        value = value[0] if isinstance(value, list) else value
        self.check("generation preset", self.gen_preset, value, readback=raw_value)

    def long_transaction(self, k, request, native, state, corrupt=False):
        client, original_seq, observed_seq = state
        label = f"READ {k}"
        self.exchange(label + " request", self.packet(24, client, observed_seq, payload=request),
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
        self.match(label + " genuine ACK first", ack, self.packet(16, observed_seq, client, reverse=True), public_ack)
        for name, frame in (("ACK", public_ack), ("response", public_response)):
            self.check(label + " " + name + " IP/TCP checksums", [True, True],
                       list(self.wire_check.ip_tcp_checksum({"frame": frame})[:2]))
        slot = self.slot_for(native[11])
        seen_app, choice = self.decision_pair(slot)
        if corrupt:
            # The relay's final block fails its CRC: the switch must forward the bytes unchanged, never re-sign them.
            self.check(label + " corrupted tail forwarded unchanged", native.hex(), payload.hex())
            lengths, outcome = [len(native)], "corrupt_forwarded"
        else:
            lengths, app = decoded(payload)
            outcome = PATTERNS.get(tuple(lengths))
            self.check(label + " rewritten (not native)", True, outcome is not None, link_bytes=lengths)
            self.check(label + " application control preserved", native[11], app[0])
            self.check(label + " decision matches the wire", CHOICE.get(outcome), choice, slot=slot)
            if seen_app is not None:
                self.check(label + " decision keyed to this reply", native[11], seen_app, slot=slot)
        arrival = next((row for row in ingress if row["pipe"] == 1 and row["port"] == self.h.PM.t_in
                        and response[34:46].hex() in row["frame"] and "t_Ingress.admit_response" in row["actions"]
                        and self.timing.dump_shows(row, native)), {})
        point = dict(order="ack_first", master_frames=["ack", "response"], held_ack_units=held[0]["t_units"],
                     ack_arrival_ordinal=held[0]["ordinal"], response_arrival_units=arrival.get("t_units"),
                     response_arrival_ordinal=arrival.get("ordinal"),
                     ack_release_units=committed[0]["t_units"] if committed else None,
                     response_release_units=released[0]["t_units"],
                     lane=dict(ACK_COMMIT=len(committed), RESP_RELEASE=len(released)))
        problems = self.timing.committed_problems(point, self.gap_units)
        self.check(label + " genuine ACK commit and full compiled gap", [], problems, point=point)
        original_seq += len(native)
        observed_seq += len(payload)
        self.exchange(label + " translated master ACK", self.packet(16, client, observed_seq),
                      self.packet(16, client, original_seq))
        self.cases.append(dict(read=k, app_ctrl=native[11], outcome=outcome, link_bytes=lengths, slot=slot,
                               decision=choice, response_wire_hex=payload.hex()))
        return client, original_seq, observed_seq

    def run(self, fixtures):
        self.configure()
        if self.gen_preset is not None:
            self.preset_generation()
        client, original_seq = 1100000, 1150000
        self.exchange("SYN", self.packet(2, client, mss=1460))
        self.exchange("SYN ACK", self.packet(18, original_seq, client + 1, reverse=True, mss=1460), reverse=True)
        client, original_seq = client + 1, original_seq + 1
        self.exchange("initial ACK", self.packet(16, client, original_seq))
        state = (client, original_seq, original_seq)
        first_transport = fixtures[0][10] & 0x3F
        for k in range(self.reads):
            native = reencode(fixtures[k % len(fixtures)], 0xC0 | (k & 0x0F), first_transport + k)
            corrupt = k == self.corrupt_tail
            if corrupt:  # flip the last data byte of the final FT3 block; its CRC no longer matches
                native = native[:-3] + bytes([native[-3] ^ 0x01]) + native[-2:]
            state = self.long_transaction(k, legacy.integrity_read_frame(k), native, state, corrupt)
        outcomes = {case["outcome"] for case in self.cases} - {"corrupt_forwarded"}
        self.check("both patterns drawn over the session", {"single", "split"}, outcomes)
        client, original_seq, observed_seq = state
        self.exchange("FIN", self.packet(17, client, observed_seq), self.packet(17, client, original_seq))
        self.exchange("FIN ACK", self.packet(17, original_seq, client + 1, reverse=True),
                      self.packet(17, observed_seq, client + 1, reverse=True), True)
        self.exchange("final ACK", self.packet(16, client + 1, observed_seq + 1),
                      self.packet(16, client + 1, original_seq + 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--relay", choices=tuple(sdk.RELAYS), required=True)
    parser.add_argument("--native-observations", type=Path, required=True)
    parser.add_argument("--model-repo", type=Path, required=True)
    parser.add_argument("--reads", type=int, default=20)
    parser.add_argument("--gen-preset", type=lambda v: int(v, 0), default=None)
    parser.add_argument("--corrupt-tail", type=int, default=None, help="READ index whose final block CRC is broken")
    args = parser.parse_args()
    out, source, binding, inputs, pins = sdk.private_model(args.model_repo)
    import model_drive_composite as helpers
    import model_log_view as clock
    import model_response_ready as timing
    import read_policy_expect as tcp
    import wire_check

    config = sdk.read_json(inputs)["matched_integrity"]
    decision_register = config["decision_register"]
    if decision_register not in DECISION_REGISTERS or config["link_shapes"] != [[167], [154, 20]]:
        raise ValueError("Wrong integrity policy profile")
    report = helpers.Report(os.environ["PROG"], hardware=False, relay=args.relay, binding=binding,
                            source_sha256=sdk.digest(source), inputs_sha256=sdk.digest(inputs),
                            compiler_artifact_sha256=pins, driver_sha256=sdk.digest(__file__),
                            native_observations_sha256=sdk.digest(args.native_observations),
                            decision_register=decision_register, reads=args.reads, gen_preset=args.gen_preset,
                            corrupt_tail=args.corrupt_tail,
                            namespace=os.readlink("/proc/self/ns/net"))
    gate = None
    try:
        gate = LongSession(args.relay, report, helpers, tcp, wire_check, decision_register, output=out,
                           clock=clock, timing=timing, reads=args.reads, gen_preset=args.gen_preset,
                           corrupt_tail=args.corrupt_tail)
        gate.run(native_replies(args.native_observations, args.relay))
    except Exception:
        report.add("exception", "none", traceback.format_exc(), ok=False)
    report.record["sdk_cases"] = [] if gate is None else gate.cases
    return 0 if report.finish(out / "long_session_report.json") else 1


if __name__ == "__main__":
    sys.exit(main())
