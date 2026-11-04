"""Private compiled-T ACK-bank reduction diagnostic, not a full-path gate.

Run inside the model launcher's private namespace with PORT_MAP unset.
--reference runs exactly the same cases against c72, including its real
ack_commit_gen_reg. The candidate never aliases or fabricates that bank.
"""
import argparse
import ast
import difflib
import hashlib
import json
import os
import struct
import sys
import time
from pathlib import Path

T_IN, HELD, MASTER, RELAY = 180, 182, 9, 64
UNIT_NS = 256
COMMON_BANKS = ("cur_epoch_reg", "gen_alloc_reg", "ack_done_reg", "resp_done_reg",
                "child_seen0_reg", "ack_commit_at_reg")


def validation_changes(root):
    """Return explicit validation-only edits; never change the source checkout."""
    changes = {}
    counts = {"scripts/model/model_response_ready.py": 4,
              "scripts/model/model_control_timing.py": 1,
              "scripts/model/model_dup.py": 1,
              "scripts/model/model_rearm.py": 1,
              "scripts/model/model_summary.py": 1,
              "scripts/hardware/readback.py": 1}
    for name, expected in counts.items():
        original = (root / name).read_text()
        if original.count("ack_commit_gen_reg") != expected:
            raise ValueError("validation source changed; review adaptation: " + name)
        text = original
        if name.endswith("model_response_ready.py"):
            # Use the real surviving association bank. Its independent
            # completion-transition checks remain intact below this loop.
            old = "for register, expected in (('ack_commit_at_reg', commit), ('ack_commit_gen_reg', generation)):"
            new = "for register, expected in (('ack_commit_at_reg', commit), ('ack_done_reg', generation)):"
            if text.count(old) != 1:
                raise ValueError("ACK association assertion changed")
            text = text.replace(old, new)
            old = "('gen_alloc_reg','cur_epoch_reg','ack_commit_at_reg','ack_commit_gen_reg')"
            new = "('gen_alloc_reg','cur_epoch_reg','ack_commit_at_reg','ack_done_reg')"
            if text.count(old) != 1:
                raise ValueError("ACK lane observation changed")
            text = text.replace(old, new)
        if name.endswith("readback.py"):
            text = text.replace("ack_commit_at_reg=0, ack_commit_gen_reg=0xffffffff, resp_done_reg=0",
                                "ack_commit_at_reg=0, resp_done_reg=0")
        else:
            text = text.replace("('ack_commit_at_reg', 'ack_commit_gen_reg')", "('ack_commit_at_reg',)")
            text = text.replace(",'ack_commit_gen_reg'", "").replace(", 'ack_commit_gen_reg'", "")
        if "ack_commit_gen_reg" in text:
            raise ValueError("unreviewed removed-bank consumer remains: " + name)
        ast.parse(text, filename=name, feature_version=(3, 8))
        changes[name] = (original, text)
    return changes


def write_gate_patch(root, destination):
    changes = validation_changes(root)
    patch, entries = [], []
    for name, (old, new) in changes.items():
        patch.extend(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                         fromfile="a/" + name, tofile="b/" + name))
        entries.append(dict(path=name,
                            original_file_sha256=hashlib.sha256((root / name).read_bytes()).hexdigest(),
                            original_normalized_sha256=hashlib.sha256(old.encode()).hexdigest(),
                            adapted_sha256=hashlib.sha256(new.encode()).hexdigest()))
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes("".join(patch).encode("utf-8"))
    manifest = dict(schema="lin-ack-compact-validation-patch-v1", hardware=False,
                    instruction="Apply only to an isolated candidate validation copy; keep c72 reference unchanged",
                    changes="Remove obsolete inventory/readback; associate timestamp with actual ack_done observations",
                    no_BFRT_alias=True, files=entries,
                    patch_sha256=hashlib.sha256(destination.read_bytes()).hexdigest())
    destination.with_suffix(destination.suffix + ".json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def opaque(label):
    return bytes.fromhex("00000000000100000000000288b5") + label.encode().ljust(50, b".")


def tev(epoch, kind, label, stage=0):
    return struct.pack("!IIIBBH", epoch, 0, 0, kind, stage, 0) + opaque(label)


def held(epoch, generation, role, label):
    return struct.pack("!BBHI", role, 0, generation, epoch) + opaque(label)


def delta(later, earlier):
    return ((later - earlier) & 0xffffffff) * UNIT_NS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", action="store_true", help="run identical cases against pinned c72 source")
    parser.add_argument("--write-gate-patch", metavar="PATH", help="write a validation-copy patch and hashes, without BFRT or mutation of canonical scripts")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    if args.write_gate_patch:
        write_gate_patch(root, args.write_gate_patch)
        return
    if os.environ.get("PORT_MAP"):
        raise ValueError("private T diagnostic requires PORT_MAP unset")
    from model_driver import Model
    from model_drive_composite import Reflector
    from driver_two_piece import cell, set_cell
    import model_log_view as view

    source = root / ("p4/response_only.p4" if args.reference else "p4/response_only_ack_compact.p4")
    out = Path(os.environ["OUT"])
    binding_path = out / "model_config_binding.json"
    binding = json.loads(binding_path.read_text())
    source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    if binding.get("schema") != "private-model-config-v1" or binding.get("source_sha256") != source_sha:
        raise ValueError("compiler/model binding must match the selected exact source")
    banks = COMMON_BANKS + (("ack_commit_gen_reg",) if args.reference else ())
    report = dict(schema="lin-private-t-ack-bank-v1", hardware=False,
                  scope="private T events/output/state only; no N/x/E, receiver or TCP qualification",
                  reference_c72=args.reference, source_sha256=source_sha, command=sys.argv,
                  driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  compiler_model_binding=binding,
                  compiler_model_binding_sha256=hashlib.sha256(binding_path.read_bytes()).hexdigest(),
                  bank_mapping={"ack_commit_gen_reg": "present original" if args.reference else "removed, never aliased"},
                  cases=[])
    path = out / "ack_compact_T_diagnostic.json"
    m = Model(ports=[MASTER, RELAY, T_IN, HELD], settle=.2)
    log = view.log_path()
    if log is None:
        raise ValueError("compiled ingress action/clock evidence required")
    reflector = Reflector(HELD)
    reflector.start()
    row, start = None, None

    def snapshot():
        return {name: cell(m, name)[1] for name in banks}

    def rows_since(offset):
        return [dict(r, t_units=None if r["t_units"] is None else r["t_units"] & ~1)
                for r in view.records_since(log, offset) if r["pipe"] == 1]

    def actions(rows, name):
        return [r for r in rows if "t_Ingress." + name in r["actions"]]

    def check(name, condition):
        row["assertions"][name] = bool(condition)
        if not condition:
            raise AssertionError(name)

    def wait_until(predicate, name):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(.01)
        raise AssertionError("timeout: " + name)

    def begin(name, epoch, generation, enabled=1, d_ms=5, clock=0, response_done=0):
        nonlocal row, start
        row = dict(case=name, epoch=epoch, initial_generation=generation, enabled=enabled,
                   D_ms=d_ms, assertions={})
        report["cases"].append(row)
        for name in banks:
            value = (epoch if name == "cur_epoch_reg" else generation if name == "gen_alloc_reg"
                     else 0xffffffff if name in ("child_seen0_reg", "ack_commit_gen_reg")
                     else clock if name == "ack_commit_at_reg"
                     else response_done if name == "resp_done_reg" else 0)
            set_cell(m, name, value)
        gap = ((d_ms * 1000000 + 511) // 512) * 2
        m.set_default("p1.t_Ingress.params", "t_Ingress.set_params",
                      dict(gap=gap, budget=240000, enabled=enabled))
        m.drain([MASTER, RELAY])
        start = view.size(log)
        row.update(model_log_start_offset=start, configured_gap_units=gap,
                   initialized_bank_values=snapshot())
        return gap

    def exchange(port, frame):
        return m.exchange(port, frame, [MASTER, RELAY], timeout=.05, quiet=.005)

    def reject(name, port, frame):
        before, offset = snapshot(), view.size(log)
        got = exchange(port, frame)
        wait_until(lambda: any(r["port"] == port and bytes.fromhex(r["frame"]).startswith(frame)
                               for r in rows_since(offset)), "rejected input observed")
        _size, idle = view.wait_idle(log, quiet=.03, timeout=2)
        check(name + " processing completes", idle)
        check(name + " no bank changes", snapshot() == before)
        check(name + " no master output", not got[MASTER])
        row.setdefault("rejected_inputs", []).append(dict(name=name, frame_hex=frame.hex(),
                                                        port=port, ingress_records=rows_since(offset)))

    def finish():
        row["final_bank_values"] = snapshot()
        row["ingress_records"] = rows_since(start)
        path.write_text(json.dumps(report, indent=2) + "\n")

    def stop_retained(epoch):
        # Genuine private RESET makes already-retained old-epoch traffic stale.
        exchange(T_IN, tev(epoch, 13, "cleanup_reset", stage=1))
        wait_until(lambda: cell(m, "cur_epoch_reg")[1] == epoch | 0x80000000, "sealed cleanup epoch")
        _size, idle = view.wait_idle(log, quiet=.03, timeout=3)
        check("old retained traffic drains after genuine RESET", idle)

    try:
        table_names = sorted(m.info.table_dict)
        has_removed_bank = any(name.endswith(".ack_commit_gen_reg") for name in table_names)
        report["ack_commit_gen_BFRT_table_present"] = has_removed_bank
        if has_removed_bank != args.reference:
            raise AssertionError("actual BFRT layout differs from declared bank removal")

        begin("zero_generation_no_ACK", 100, 0, clock=1, response_done=123)
        m.send(HELD, held(100, 0, 15, "zero_response"))
        wait_until(lambda: len([r for r in rows_since(start) if r["port"] == HELD]) >= 2, "zero-generation held returns")
        got = m.capture([MASTER], timeout=.05, quiet=.005)[MASTER]
        check("zero generation cannot use initialized ack_done", not got and cell(m, "resp_done_reg")[1] == 123)
        check("zero generation cannot move ACK timestamp", cell(m, "ack_commit_at_reg")[1] == 1)
        stop_retained(100)
        finish()

        begin("positive_generation_no_ACK", 101, 1001, clock=1)
        m.send(T_IN, tev(101, 11, "no_ack_response"))
        wait_until(lambda: cell(m, "child_seen0_reg")[1] == 1001, "response ready without ACK")
        got = m.capture([MASTER], timeout=.05, quiet=.005)[MASTER]
        check("ready response never releases against stale timestamp without ACK",
              not got and cell(m, "resp_done_reg")[1] != 1001)
        check("no ACK leaves completion association absent", cell(m, "ack_done_reg")[1] != 1001)
        check("no ACK leaves old timestamp unchanged", cell(m, "ack_commit_at_reg")[1] == 1)
        stop_retained(101)
        finish()

        for n, (d_ms, order) in enumerate((d, order) for d in (5, 10, 15, 20)
                                        for order in ("ACK_first", "response_first")):
            epoch, base = 200 + n, 2000 + n * 2
            generation = base + 1
            gap = begin(order, epoch, base, d_ms=d_ms)
            exchange(T_IN, tev(epoch, 9, "request%d" % n))
            wait_until(lambda: cell(m, "gen_alloc_reg")[1] == generation, "request allocates generation")
            row["generation"] = generation
            ack, response = "ack%d" % n, "response%d" % n
            if order == "ACK_first":
                got = exchange(T_IN, tev(epoch, 10, ack))
                check("ACK waits for response-ready state", not got[MASTER] and cell(m, "ack_done_reg")[1] != generation)
                check("unready ACK cannot move timestamp", cell(m, "ack_commit_at_reg")[1] == 0)
                m.send(T_IN, tev(epoch, 11, response))
            else:
                got = exchange(T_IN, tev(epoch, 11, response))
                check("response waits for genuine ACK", not got[MASTER] and cell(m, "resp_done_reg")[1] != generation)
                m.send(T_IN, tev(epoch, 10, ack))
            received = []
            def completed_output():
                received.extend(m.capture([MASTER], timeout=.05, quiet=.001)[MASTER])
                return any(f.startswith(opaque(response)) for f in received)
            wait_until(completed_output, "response output")
            check("ACK then response actual output", [f[:len(opaque(ack))] for f in received] == [opaque(ack), opaque(response)])
            wait_until(lambda: cell(m, "resp_done_reg")[1] == generation, "response bank completion")
            trace = rows_since(start)
            ack_release, response_release = actions(trace, "release_ack_commit"), actions(trace, "release_response_counted")
            check("one ACK commit and one response release", len(ack_release) == len(response_release) == 1)
            anchor = ack_release[0]["t_units"]
            check("actual ACK bank associates current generation", cell(m, "ack_done_reg")[1] == generation)
            check("timestamp equals actual ACK commit clock", cell(m, "ack_commit_at_reg")[1] == anchor)
            check("response release respects ACK+D", delta(response_release[0]["t_units"], anchor) >= gap * UNIT_NS)
            row.update(ack_commit_units=anchor, response_offset_ns=delta(response_release[0]["t_units"], anchor),
                       master_frame_hex=[f.hex() for f in received])
            for label, port, packet in (("fresh duplicate ACK", T_IN, tev(epoch, 10, "duplicate_ack")),
                                        ("held duplicate ACK", HELD, held(epoch, generation, 14, "held_duplicate_ack")),
                                        ("stale held ACK generation", HELD, held(epoch, generation - 1, 14, "stale_gen_ack")),
                                        ("stale held ACK epoch", HELD, held(epoch - 1, generation, 14, "stale_epoch_ack"))):
                reject(label, port, packet)
            check("duplicates never restart D", cell(m, "ack_commit_at_reg")[1] == anchor)
            finish()

        begin("timing_off", 400, 4000, enabled=0)
        before = snapshot()
        got = exchange(T_IN, tev(400, 11, "timing_off_response"))
        check("disabled timing preserves T banks", snapshot() == before)
        check("disabled timing forwards native response", len(got[MASTER]) == 1 and got[MASTER][0].startswith(opaque("timing_off_response")))
        finish()

        begin("OPEN_RESET_sealed_exhaustion", 500, 5000)
        exchange(T_IN, tev(501, 14, "open501"))
        wait_until(lambda: cell(m, "cur_epoch_reg")[1] == 501 and cell(m, "gen_alloc_reg")[1] == 5001, "valid OPEN")
        reject("duplicate OPEN", T_IN, tev(501, 14, "duplicate_open"))
        for invalid in (0, 0x7fffffff, 0x80000000):
            reject("invalid OPEN%d" % invalid, T_IN, tev(invalid, 14, "invalid_open"))
        exchange(T_IN, tev(501, 13, "reset501", stage=1))
        wait_until(lambda: cell(m, "cur_epoch_reg")[1] == 501 | 0x80000000, "sealed lifetime")
        check("RESET advances generation once", cell(m, "gen_alloc_reg")[1] == 5002)
        reject("sealed same OPEN", T_IN, tev(501, 14, "sealed_open"))
        reject("sealed older OPEN", T_IN, tev(500, 14, "older_open"))
        exchange(T_IN, tev(502, 14, "open502"))
        wait_until(lambda: cell(m, "cur_epoch_reg")[1] == 502 and cell(m, "gen_alloc_reg")[1] == 5003, "new reconnect")
        reject("old-epoch retained ACK after reconnect", HELD, held(501, 5003, 14, "late_old_ack"))
        finish()

        begin("generation_saturation", 600, 0xfffe)
        got = exchange(T_IN, tev(600, 9, "exhausted_request"))
        check("request saturates without forwarding", cell(m, "gen_alloc_reg")[1] == 0xffff and not got[RELAY])
        got = exchange(T_IN, tev(600, 9, "still_exhausted"))
        check("generation never wraps", cell(m, "gen_alloc_reg")[1] == 0xffff and not got[RELAY])
        check("exhaustion cannot create ACK association", cell(m, "ack_done_reg")[1] == 0)
        finish()
        report["passed"] = True
    except Exception as exc:
        if row is not None and start is not None:
            row["ingress_records_at_failure"] = rows_since(start)
        report.update(passed=False, error="%s: %s" % (type(exc).__name__, exc))
        raise
    finally:
        report["reflector"] = reflector.summary()
        report["port_errors"] = m.port_errors
        path.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
