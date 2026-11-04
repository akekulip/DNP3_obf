"""Diagnostic compiled T-only two-child gate inside launch_model.sh's namespace.

This injects private prepared events directly into T. It does NOT qualify N/x/E,
DNP3 receiver acceptance, TCP stream mappings, or physical timing. Do not put it
in the 17-driver qualifying gate or rename its output as end-to-end evidence.
PORT_MAP must be unset: parameters below are explicit 256ns units for this
private diagnostic, not a supported-profile or initialization bypass.
"""
import hashlib
import json
import os
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from model_driver import Model
from model_drive_composite import Reflector
import model_log_view as view
import reset_application_check as rac

UNIT_NS = 256
T_IN, HELD, MASTER = 180, 182, 9
REGISTERS = ("cur_epoch_reg", "gen_alloc_reg", "ack_done_reg", "resp_done_reg",
             "child_seen0_reg", "child_seen1_reg",
             "ack_commit_at_reg", "ack_commit_gen_reg")


def opaque(tag):
    return bytes.fromhex("00000000000100000000000288b5") + tag.encode().ljust(50, b".")


def tev(epoch, kind, stage, tag):
    return struct.pack("!IIIBBH", epoch, 0, 0, kind, stage, 0) + opaque(tag)


def cell(m, name):
    data = m.register_read("p1.t_Ingress." + name, 0, pipe=1)
    fields = [(key, value) for key, value in data.items() if isinstance(value, list)]
    if len(fields) != 1 or len(fields[0][1]) != 1:
        raise ValueError("ambiguous T register readback: %r" % data)
    return fields[0][0], fields[0][1][0]


def set_cell(m, name, value):
    field, _old = cell(m, name)
    m.register_write("p1.t_Ingress." + name, 0, {field: value}, pipe=1)
    if cell(m, name)[1] != value:
        raise AssertionError("initialization readback differs for " + name)


def records(path, offset):
    rows = rac.ingress_records(view.lines_since(path, offset))
    return [dict(row, t_units=row["t_units"] & ~1) for row in rows
            if row["pipe"] == 1 and row.get("t_units") is not None]


def delta(later, earlier):
    return ((later - earlier) & 0xffffffff) * UNIT_NS


def main():
    if os.environ.get("PORT_MAP"):
        raise ValueError("private T diagnostic requires PORT_MAP unset; qualifying profile remains unchanged")
    out = Path(os.environ["OUT"])
    report = dict(schema="lin-private-t-two-child-v1", hardware=False,
                  scope="private T prepared-event diagnostic only; N/x/E and TCP are unqualified",
                  driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), cases=[])
    binding_path = out / "model_config_binding.json"
    binding = json.loads(binding_path.read_text())
    if binding.get("schema") != "private-model-config-v1" or not binding.get("source_sha256"):
        raise ValueError("verified compiler/model binding is required")
    report["compiler_model_binding"] = binding
    report["compiler_model_binding_sha256"] = hashlib.sha256(binding_path.read_bytes()).hexdigest()
    path = out / "two_piece_T_diagnostic.json"
    m = Model(ports=[MASTER, T_IN, HELD], settle=0.2)
    reflector = Reflector(HELD)
    reflector.start()
    log = view.log_path()
    if log is None:
        raise ValueError("compiled ingress clock/action evidence is required")
    try:
        for number, (d_ms, order) in enumerate((d, order) for d in (5, 10, 15, 20)
                                              for order in ("first_before_second", "second_before_first")):
            epoch, generation = 100 + number, 1000 + number
            row = dict(D_ms=d_ms, order=order, epoch=epoch, generation=generation,
                       assertions={}, source="compiled model ingress actions and BFRT readback")
            report["cases"].append(row)
            def check(name, condition):
                row["assertions"][name] = bool(condition)
                if not condition:
                    raise AssertionError(name)
            for name in REGISTERS:
                value = (epoch if name == "cur_epoch_reg" else generation if name == "gen_alloc_reg"
                         else 0xffffffff if name.startswith("child_") or name == "ack_commit_gen_reg" else 0)
                set_cell(m, name, value)
            gap = ((d_ms * 1000000 + 511) // 512) * 2
            m.set_default("p1.t_Ingress.params", "t_Ingress.set_params",
                          dict(gap=gap, budget=240000, enabled=1))
            row["configured_gap_units"] = gap
            m.drain([MASTER])
            start = view.size(log)
            row['model_log_start_offset'] = start
            received = []
            def collect_until(tag):
                end = time.monotonic() + 15
                while time.monotonic() < end:
                    got = m.capture([MASTER], timeout=.05, quiet=.001)[MASTER]
                    received.extend(got)
                    if any(frame.startswith(opaque(tag)) for frame in received):
                        return
                raise AssertionError("no compiled output for " + tag)
            ack_tag, first_tag, last_tag = ("ack%d" % number, "first%d" % number, "last%d" % number)
            if order == "second_before_first":
                m.send(T_IN, tev(epoch, 11, 129, last_tag))
                m.send(T_IN, tev(epoch, 10, 0, ack_tag))
                premature = m.capture([MASTER], timeout=.05, quiet=.005)[MASTER]
                check("ACK and second wait for first prepared child", not premature)
                m.send(T_IN, tev(epoch, 11, 128, first_tag))
            else:
                m.send(T_IN, tev(epoch, 11, 128, first_tag))
                m.send(T_IN, tev(epoch, 10, 0, ack_tag))
            collect_until(first_tag)
            check("genuine private ACK released", any(f.startswith(opaque(ack_tag)) for f in received))
            if order == "first_before_second":
                check("first released without second", not any(f.startswith(opaque(last_tag)) for f in received))
                check("transaction pending after first", cell(m, "resp_done_reg")[1] == (generation | 0x10000))
                # A TCP retransmission can arrive while the final child is still missing.
                before = {name: cell(m, name)[1] for name in REGISTERS}
                replay = m.exchange(T_IN, tev(epoch, 11, 128, first_tag), [MASTER], timeout=.05, quiet=.005)[MASTER]
                check("first replay progresses while final pending", len(replay) == 1 and replay[0].startswith(opaque(first_tag)))
                check("pending first replay preserves state and ACK anchor",
                      before == {name: cell(m, name)[1] for name in REGISTERS})
                row["pending_first_replay_frame_hex"] = [f.hex() for f in replay]
                # Deliberately late second; retaining D must not introduce a second D anchor.
                time.sleep(.025)
                row['anchor_before_late_final'] = cell(m, 'ack_commit_at_reg')[1]
                m.send(T_IN, tev(epoch, 11, 129, last_tag))
            collect_until(last_tag)
            check("both pieces complete transaction", cell(m, "resp_done_reg")[1] == generation)
            visible = [next(tag for tag in (ack_tag, first_tag, last_tag) if f.startswith(opaque(tag)))
                       for f in received if any(f.startswith(opaque(tag)) for tag in (ack_tag, first_tag, last_tag))]
            check("ACK then first then second output order", visible == [ack_tag, first_tag, last_tag])
            rows = records(log, start)
            ack = [r for r in rows if "t_Ingress.release_ack_commit" in r["actions"]]
            released = [r for r in rows if "t_Ingress.release_split_response" in r["actions"]]
            check("one genuine ACK commit action", len(ack) == 1)
            check("two split release actions", len(released) == 2)
            children = [bytes.fromhex(r["frame"])[1] for r in released]
            check("compiled child release order", children == [128, 129])
            offsets = [delta(r["t_units"], ack[0]["t_units"]) for r in released]
            row.update(ack_commit_units=ack[0]["t_units"], release_offsets_ns=offsets,
                       inter_piece_gap_ns=delta(released[1]["t_units"], released[0]["t_units"]),
                       ingress_records=rows, output_frame_hex=[f.hex() for f in received])
            check("one shared ACK+D threshold", all(t >= gap * UNIT_NS for t in offsets))
            if order == "first_before_second":
                last_admitted = [r for r in rows if "t_Ingress.admit_response" in r["actions"]
                                 and len(bytes.fromhex(r["frame"])) >= 16
                                 and bytes.fromhex(r["frame"])[13] == 129]
                check("one late final-child admission observed", len(last_admitted) == 1)
                late_delay = delta(released[1]["t_units"], last_admitted[0]["t_units"])
                row["late_final_admission_to_release_ns"] = late_delay
                row['admission_to_release_below_D'] = late_delay < gap * UNIT_NS
                # The software reflector can take longer than D for one pass.
                # Report that latency rather than calling it a new delay anchor.
                # Test the shared anchor and the first actually eligible return.
                held_last = [r for r in rows if r['port'] == HELD
                             and bytes.fromhex(r['frame'])[:2] == bytes([15, 129])]
                eligible = [r for r in held_last
                            if delta(r['t_units'], ack[0]['t_units']) >= gap * UNIT_NS]
                check('late final keeps original genuine ACK anchor',
                      cell(m, 'ack_commit_at_reg')[1] == row['anchor_before_late_final']
                      == ack[0]['t_units'])
                check('late final releases on first eligible held return',
                      bool(eligible) and 't_Ingress.release_split_response' in eligible[0]['actions'])
            # Retained duplicates are dropped, not counted or committed twice.
            for child, tag in ((128, first_tag), (129, last_tag)):
                before = {name: cell(m, name)[1] for name in REGISTERS}
                duplicate = struct.pack("!BBHI", 15, child, generation, epoch) + opaque(tag)
                got = m.exchange(HELD, duplicate, [MASTER], timeout=.05, quiet=.005)
                check("held duplicate%d has no output" % child, not got[MASTER])
                check("held duplicate%d preserves state" % child,
                      before == {name: cell(m, name)[1] for name in REGISTERS})
            # Fresh retransmissions of both completed children retain their prepared identity.
            row["completed_replay_frame_hex"] = {}
            for child, tag in ((128, first_tag), (129, last_tag)):
                before = {name: cell(m, name)[1] for name in REGISTERS}
                got = m.exchange(T_IN, tev(epoch, 11, child, tag), [MASTER], timeout=.05, quiet=.005)[MASTER]
                check("completed replay%d progresses" % child, len(got) == 1 and got[0].startswith(opaque(tag)))
                check("completed replay%d preserves state and ACK anchor" % child,
                      before == {name: cell(m, name)[1] for name in REGISTERS})
                row["completed_replay_frame_hex"][str(child)] = [f.hex() for f in got]
            path.write_text(json.dumps(report, indent=2) + "\n")
        report["passed"] = True
    except Exception as exc:
        if report['cases'] and 'start' in locals():
            report['cases'][-1]['ingress_records_at_failure'] = records(log, start)
        report.update(passed=False, error="%s: %s" % (type(exc).__name__, exc))
        raise
    finally:
        report["reflector"] = reflector.summary()
        path.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
