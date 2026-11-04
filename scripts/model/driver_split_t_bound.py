"""Private compiled-T diagnostic for immutable N request-tag admission.

Run only through the isolated model launcher, with PORT_MAP unset. This injects
private events directly into T. N admission, x reconstruction, E commitment,
receiver acceptance and TCP progress are not qualified by this diagnostic.
The unchanged E rejects the new reserved marker, so prepared-response release
claims below use actual T ingress actions/state, not master-port delivery.
"""
import hashlib
import json
import os
import struct
import sys
import time
from pathlib import Path

T_IN, HELD, MASTER, RELAY = 180, 182, 9, 64
MAGIC, SPLIT_ROLE, UNIT_NS = 0x4c53, 16, 256
REGISTERS = ("cur_epoch_reg", "gen_alloc_reg", "ack_done_reg", "resp_done_reg",
             "child_seen0_reg", "child_seen1_reg", "ack_commit_at_reg",
             "ack_commit_gen_reg", "request_tag_reg")


def opaque(label):
    return bytes.fromhex("00000000000100000000000288b5") + label.encode().ljust(50, b".")


def tev(epoch, kind, stage, label, request_tag=0, reserved=0, wgen=0):
    return struct.pack("!IIIBBH", epoch, wgen, request_tag, kind, stage, reserved) + opaque(label)


def prepared(epoch, child, request_tag, label):
    return tev(epoch, 11, child, label, request_tag=request_tag, reserved=MAGIC)


def request(epoch, request_tag, label, duplicate=False):
    # Genuine wire ACK has already been normalized by E before this private handoff.
    return tev(epoch, 16 if duplicate else 9, 128, label, wgen=request_tag)


def acknowledgement(epoch, request_tag, label):
    return tev(epoch, 10, 128, label, request_tag=request_tag)


def retained(epoch, generation, child, request_tag, label, role=SPLIT_ROLE):
    return (struct.pack("!BBHI", role, child, generation, epoch)
            + prepared(epoch, child, request_tag, label))


def delta(later, earlier):
    return ((later - earlier) & 0xffffffff) * UNIT_NS


def main():
    if os.environ.get("PORT_MAP"):
        raise ValueError("private T diagnostic requires PORT_MAP unset")
    from model_driver import Model
    from model_drive_composite import Reflector
    import model_log_view as view
    from driver_two_piece import cell, set_cell

    out = Path(os.environ["OUT"])
    source = Path(__file__).resolve().parents[2] / "p4/response_only_split_t_bound.p4"
    source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    binding_path = out / "model_config_binding.json"
    binding = json.loads(binding_path.read_text())
    if (binding.get("schema") != "private-model-config-v1"
            or binding.get("source_sha256") != source_sha):
        raise ValueError("compiler/model binding must name this exact candidate source")
    report = dict(schema="lin-private-t-request-binding-v1", hardware=False,
                  scope="T actions/state only; no N/x/E or TCP qualification",
                  source_sha256=source_sha,
                  driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  command=sys.argv, compiler_model_binding=binding,
                  compiler_model_binding_sha256=hashlib.sha256(binding_path.read_bytes()).hexdigest(),
                  prepared_master_delivery="unqualified: unchanged E rejects reserved 0x4c53",
                  upstream_request_admission="unqualified: N must reject stale committed E6 before kind9",
                  cases=[])
    path = out / "split_t_bound_diagnostic.json"
    m = Model(ports=[MASTER, RELAY, T_IN, HELD], settle=.2)
    reflector = Reflector(HELD)
    reflector.start()
    log = view.log_path()
    if log is None:
        raise ValueError("compiled ingress actions and clock evidence are required")
    row, start = None, None

    def records(path, offset):
        # Rejected parser inputs need not execute the clock action. Keep them,
        # rather than filtering away precisely the malformed-marker cases.
        rows = view.records_since(path, offset)
        return [dict(r, t_units=None if r["t_units"] is None else r["t_units"] & ~1)
                for r in rows if r["pipe"] == 1]

    def snapshot():
        return {name: cell(m, name)[1] for name in REGISTERS}

    def check(name, condition):
        row["assertions"][name] = bool(condition)
        if not condition:
            raise AssertionError(name)

    def begin(label, epoch, generation, enabled=1, d_ms=5):
        nonlocal row, start
        row = dict(case=label, epoch=epoch, initial_generation=generation,
                   enabled=enabled, D_ms=d_ms, assertions={})
        report["cases"].append(row)
        for name in REGISTERS:
            initial = (epoch if name == "cur_epoch_reg" else generation if name == "gen_alloc_reg"
                       else 0xffffffff if name.startswith("child_") or name == "ack_commit_gen_reg" else 0)
            set_cell(m, name, initial)
        gap = ((d_ms * 1000000 + 511) // 512) * 2
        m.set_default("p1.t_Ingress.params", "t_Ingress.set_params",
                      dict(gap=gap, budget=240000, enabled=enabled))
        row["configured_gap_units"] = gap
        m.drain([MASTER, RELAY])
        start = view.size(log)
        row["model_log_start_offset"] = start
        return gap

    def send(port, frame):
        return m.exchange(port, frame, [MASTER, RELAY], timeout=.05, quiet=.005)

    def has_action(rows, action):
        return [r for r in rows if "t_Ingress." + action in r["actions"]]

    def wait_until(predicate, label):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(.01)
        raise AssertionError("timeout: " + label)

    def send_request(epoch, tag, label, expected_gen):
        offset = view.size(log)
        send(T_IN, request(epoch, tag, label))
        wait_until(lambda: cell(m, "gen_alloc_reg")[1] == expected_gen
                   and cell(m, "request_tag_reg")[1] == tag, "new request binding")
        check(label + " immutable tag stored by actual request", cell(m, "request_tag_reg")[1] == tag)
        check(label + " compiled store action", bool(has_action(records(log, offset), "store_request_tag")))

    def reject(label, port, frame):
        before = snapshot()
        offset = view.size(log)
        got = send(port, frame)
        wait_until(lambda: any(r["port"] == port and bytes.fromhex(r["frame"]).startswith(frame)
                               for r in records(log, offset)), "rejected input observed")
        _size, idle = view.wait_idle(log, quiet=.03, timeout=2)
        check(label + " model finishes the rejected input", idle)
        check(label + " preserves every T bank", snapshot() == before)
        rows = records(log, offset)
        admitted = any(has_action(rows, action) for action in
                       ("admit_request", "admit_split_response", "release_split_response",
                        "passthrough_split_response", "release_ack_commit"))
        check(label + " no admission or release action", not admitted)
        check(label + " no master or relay output", not got[MASTER] and not got[RELAY])
        row.setdefault("rejected_inputs", []).append(dict(label=label, port=port, frame_hex=frame.hex(),
                                                        ingress_records=rows))

    try:
        for number, (d_ms, order) in enumerate((d, order) for d in (5, 10, 15, 20)
                                              for order in ("first_before_second", "second_before_first")):
            epoch, base = 100 + number, 1000 + number * 4
            old_tag, tag = 0x110000 + number, 0x220000 + number
            gap = begin(order, epoch, base, d_ms=d_ms)
            row.update(order=order, N_request_tag=tag, superseded_N_request_tag=old_tag)
            # Deliberately inject two private requests; this tests T binding, not N busy admission.
            send_request(epoch, old_tag, "request_A", base + 1)
            send_request(epoch, tag, "request_B", base + 2)
            generation = base + 2
            row["generation"] = generation
            reject("late old tag with new T generation", T_IN, prepared(epoch, 128, old_tag, "old"))
            reject("stale response epoch", T_IN, prepared(epoch - 1, 128, tag, "old_epoch"))
            reject("late old-tag ACK", T_IN, acknowledgement(epoch, old_tag, "old_ack"))
            reject("stale held T generation", HELD, retained(epoch, generation - 1, 128, tag, "old_gen"))
            if number == 0:
                bad = (
                    ("unreserved split child", T_IN, tev(epoch, 11, 128, "no_scope", request_tag=tag)),
                    ("wrong reserved marker", T_IN, tev(epoch, 11, 128, "wrong_scope", request_tag=tag, reserved=MAGIC ^ 1)),
                    ("marker with legacy stage", T_IN, tev(epoch, 11, 0, "stage0", request_tag=tag, reserved=MAGIC)),
                    ("zero response tag", T_IN, prepared(epoch, 128, 0, "zero")),
                    ("request reserved marker", T_IN, tev(epoch, 9, 128, "req_scope", wgen=tag, reserved=MAGIC)),
                    ("request child129", T_IN, tev(epoch, 9, 129, "req129", wgen=tag)),
                    ("zero request tag", T_IN, request(epoch, 0, "req0")),
                    ("zero duplicate request tag", T_IN, request(epoch, 0, "reqdup0", duplicate=True)),
                    ("zero ACK tag", T_IN, acknowledgement(epoch, 0, "ack0")),
                    ("ACK child129", T_IN, tev(epoch, 10, 129, "ack129", request_tag=tag)),
                    ("wrong duplicate request tag", T_IN, request(epoch, old_tag, "dup_old", duplicate=True)),
                    ("old retained N tag", HELD, retained(epoch, generation, 128, old_tag, "held_old")),
                    ("zero retained N tag", HELD, retained(epoch, generation, 128, 0, "held0")),
                    ("stale retained epoch", HELD, retained(epoch - 1, generation, 128, tag, "held_epoch")),
                    ("held child mismatch", HELD, struct.pack("!BBHI", SPLIT_ROLE, 129, generation, epoch)
                     + prepared(epoch, 128, tag, "mismatch")),
                    ("held wrong marker", HELD, struct.pack("!BBHI", SPLIT_ROLE, 128, generation, epoch)
                     + tev(epoch, 11, 128, "held_scope", request_tag=tag, reserved=MAGIC ^ 1)),
                    ("held wrong kind", HELD, struct.pack("!BBHI", SPLIT_ROLE, 128, generation, epoch)
                     + tev(epoch, 10, 128, "held_kind", request_tag=tag, reserved=MAGIC)),
                    ("held legacy stage", HELD, struct.pack("!BBHI", SPLIT_ROLE, 128, generation, epoch)
                     + tev(epoch, 11, 0, "held_stage0", request_tag=tag, reserved=MAGIC)),
                    ("legacy held role cannot select new format", HELD, retained(epoch, generation, 128, tag, "role15", role=15)),
                )
                for args in bad:
                    reject(*args)
            before = snapshot()
            duplicate_offset = view.size(log)
            send(T_IN, request(epoch, tag, "request_B_retry", duplicate=True))
            check("matching request retry does not allocate or rewrite state", snapshot() == before)
            check("matching request retry checks stored tag",
                  bool(has_action(records(log, duplicate_offset), "match_request_duplicate")))
            ack_label = "ack%d" % number
            if order == "second_before_first":
                m.send(T_IN, prepared(epoch, 129, tag, "last%d" % number))
                send(T_IN, acknowledgement(epoch, tag, ack_label))
                check("second and ACK cannot commit before first ready",
                      cell(m, "ack_commit_gen_reg")[1] == 0xffffffff
                      and cell(m, "resp_done_reg")[1] != generation)
                m.send(T_IN, prepared(epoch, 128, tag, "first%d" % number))
            elif number % 4 == 0:
                send(T_IN, acknowledgement(epoch, tag, ack_label))
                check("ACK-first waits for prepared first", cell(m, "ack_commit_gen_reg")[1] == 0xffffffff)
                m.send(T_IN, prepared(epoch, 128, tag, "first%d" % number))
            else:
                m.send(T_IN, prepared(epoch, 128, tag, "first%d" % number))
                send(T_IN, acknowledgement(epoch, tag, ack_label))
            if order == "first_before_second":
                wait_until(lambda: cell(m, "resp_done_reg")[1] == (generation | 0x10000), "first release")
                check("first releases without waiting for final child", cell(m, "child_seen1_reg")[1] == 0xffffffff)
                before = snapshot()
                offset = view.size(log)
                send(T_IN, prepared(epoch, 128, tag, "first_retry%d" % number))
                check("pending first replay preserves state and anchor", snapshot() == before)
                check("pending first replay uses compiled replay action",
                      bool(has_action(records(log, offset), "passthrough_split_response")))
                row["anchor_before_late_final"] = cell(m, "ack_commit_at_reg")[1]
                time.sleep(.025)
                row["late_final_model_log_offset"] = view.size(log)
                m.send(T_IN, prepared(epoch, 129, tag, "last%d" % number))
            wait_until(lambda: cell(m, "resp_done_reg")[1] == generation, "two-piece completion")
            rows = records(log, start)
            ack = has_action(rows, "release_ack_commit")
            released = has_action(rows, "release_split_response")
            check("one genuine ACK commit", len(ack) == 1)
            check("exactly two compiled child releases", len(released) == 2)
            check("compiled child release order", [bytes.fromhex(r["frame"])[1] for r in released] == [128, 129])
            for child, rec in zip((128, 129), released):
                frame = bytes.fromhex(rec["frame"])
                fields = struct.unpack("!IIIBBH", frame[8:24])
                check("retained%d has explicit disjoint role and current generation" % child,
                      struct.unpack("!BBHI", frame[:8]) == (SPLIT_ROLE, child, generation, epoch))
                check("retained%d preserves full prepared scope/tag" % child,
                      fields == (epoch, 0, tag, 11, child, MAGIC))
            offsets = [delta(r["t_units"], ack[0]["t_units"]) for r in released]
            check("both releases meet single ACK+D threshold", all(n >= gap * UNIT_NS for n in offsets))
            check("immutable N tag survives completion", cell(m, "request_tag_reg")[1] == tag)
            if order == "first_before_second":
                # Earlier adversarial injections include rejected held child-1
                # records. Unsigned clock subtraction must not turn a pre-ACK
                # record into an eligible return of this newly admitted child.
                late_rows = records(log, row["late_final_model_log_offset"])
                row["late_final_ingress_records"] = late_rows
                held_last = [r for r in late_rows if r["port"] == HELD
                             and bytes.fromhex(r["frame"])[:2] == bytes([SPLIT_ROLE, 129])]
                eligible = [r for r in held_last if delta(r["t_units"], ack[0]["t_units"]) >= gap * UNIT_NS]
                check("late final keeps original ACK anchor",
                      cell(m, "ack_commit_at_reg")[1] == row["anchor_before_late_final"] == ack[0]["t_units"])
                check("late final releases at first eligible held return",
                      bool(eligible) and "t_Ingress.release_split_response" in eligible[0]["actions"])
            row.update(ack_commit_units=ack[0]["t_units"], release_offsets_ns=offsets,
                       inter_piece_gap_ns=delta(released[1]["t_units"], released[0]["t_units"]),
                       ingress_records=rows)
            for child in (128, 129):
                reject("completed retained duplicate%d" % child, HELD,
                       retained(epoch, generation, child, tag, "retained_dup"))
                before = snapshot()
                offset = view.size(log)
                send(T_IN, prepared(epoch, child, tag, "fresh_replay"))
                check("completed fresh replay%d preserves state" % child, snapshot() == before)
                check("completed fresh replay%d uses compiled replay action" % child,
                      bool(has_action(records(log, offset), "passthrough_split_response")))
            path.write_text(json.dumps(report, indent=2) + "\n")

        begin("timing_off_binding_and_legacy_clear", 500, 5000, enabled=0)
        send_request(500, 0x334455, "disabled_request", 5000)
        before, offset = snapshot(), view.size(log)
        send(T_IN, prepared(500, 128, 0x334455, "disabled_response"))
        check("size-only prepared response does not alter T banks", snapshot() == before)
        check("size-only prepared response preserves export path",
              bool(has_action(records(log, offset), "passthrough_split_response")))
        send(T_IN, tev(500, 9, 0, "legacy_request"))
        check("legacy request clears prepared-response binding", cell(m, "request_tag_reg")[1] == 0)
        reject("old prepared response after legacy request", T_IN, prepared(500, 128, 0x334455, "after_clear"))
        row["ingress_records"] = records(log, start)

        begin("generation_exhaustion", 600, 0xfffe)
        send(T_IN, request(600, 0x445566, "exhausted"))
        check("generation caps rather than wraps", cell(m, "gen_alloc_reg")[1] == 0xffff)
        check("exhausted request never binds its tag", cell(m, "request_tag_reg")[1] == 0)
        reject("response after exhausted request", T_IN, prepared(600, 128, 0x445566, "exhausted_response"))
        row["ingress_records"] = records(log, start)

        begin("epoch_open_seal_and_reopen_guards", 700, 7000)
        send(T_IN, tev(701, 14, 0, "open701"))
        wait_until(lambda: cell(m, "cur_epoch_reg")[1] == 701, "new OPEN epoch")
        check("valid OPEN advances generation once", cell(m, "gen_alloc_reg")[1] == 7001)
        reject("duplicate live OPEN", T_IN, tev(701, 14, 0, "open701dup"))
        for invalid in (0, 0x7fffffff, 0x80000000, 0x800002bd):
            reject("invalid OPEN epoch%d" % invalid, T_IN, tev(invalid, 14, 0, "open_invalid"))
        send(T_IN, tev(701, 13, 1, "close701"))
        wait_until(lambda: cell(m, "cur_epoch_reg")[1] == (701 | 0x80000000), "sealed epoch")
        check("RESET advances generation once", cell(m, "gen_alloc_reg")[1] == 7002)
        # This specifically checks the parser's signed epoch-delta construction:
        # a sealed lifetime must not reopen on the same or an older OPEN.
        reject("duplicate sealed OPEN", T_IN, tev(701, 14, 0, "reopen701"))
        reject("older sealed OPEN", T_IN, tev(700, 14, 0, "reopen700"))
        reject("response from sealed lifetime", T_IN, prepared(701, 128, 0x556677, "sealed_response"))
        send(T_IN, tev(702, 14, 0, "open702"))
        wait_until(lambda: cell(m, "cur_epoch_reg")[1] == 702, "strictly newer reconnect")
        check("genuine reconnect advances generation once", cell(m, "gen_alloc_reg")[1] == 7003)
        check("OPEN/RESET cannot retain an old request tag", cell(m, "request_tag_reg")[1] == 0)
        row["ingress_records"] = records(log, start)
        report["passed"] = True
    except Exception as exc:
        if row is not None and start is not None:
            row["ingress_records_at_failure"] = records(log, start)
        report.update(passed=False, error="%s: %s" % (type(exc).__name__, exc))
        raise
    finally:
        report["reflector"] = reflector.summary()
        report["port_errors"] = m.port_errors
        path.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
