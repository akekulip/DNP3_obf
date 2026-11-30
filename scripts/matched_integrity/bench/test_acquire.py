"""Offline checks for mixed-session scheduling and witness capture validation."""
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from acquire import read_evidence, write_json
import matched_probe as probe


def protected_application(split, equalization):
    def block(group, variation, first, values, qualifier=0):
        index_width = qualifier + 1
        stop = first + len(values) - 1
        header = bytes((group, variation, qualifier)) + first.to_bytes(index_width, "little")
        return header + stop.to_bytes(index_width, "little") + b"".join(values)

    analog = [i.to_bytes(2, "little") for i in range(21)] + equalization
    app = (b"\xc0\x81\x00\x00" + block(1, 2, 0, [b"\x01"] * 16) + block(10, 2, 0, [b"\x01"] * 32)
           + block(30, 4, 0, analog[:22] if split else analog)
           + block(1, 2, 1024, [b"\x01"], 1) + block(10, 2, 1024, [b"\x01"], 1))
    return app + (block(30, 4, 22, analog[-1:]) if split else block(30, 4, 1024, [b"\x00\x00"], 1))


class GuardedAcquisition(unittest.TestCase):
    def test_schedule_covers_both_batches_and_crosses_wrap_between_crob_operations(self):
        triplets = probe.sequence_triplets()
        self.assertEqual(len(triplets), 10)
        self.assertEqual([seq for triplet in triplets for seq in triplet], list(range(16)) + list(range(14)))
        self.assertEqual(triplets[4:6], ((12, 13, 14), (15, 0, 1)))

    def test_one_layout_for_both_relays_with_751_equalization(self):
        for split, sizes, action in ((False, [167], "ADD"), (True, [154, 20], "SPLIT")):
            with self.subTest(action=action):
                sel751 = protected_application(split, [b"\x00\x00", b"\x00\x00"])
                sel787 = protected_application(split, [b"\x12\x00", b"\x34\x00"])
                a = probe.validate_reply(sel751, sizes, "sel751", "both")
                b = probe.validate_reply(sel787, sizes, "sel787", "both")
                self.assertEqual(a["action"], action)
                self.assertEqual(b["action"], action)
                self.assertEqual([probe.legacy.point_layout(o) for o in a["objects_as_received"]],
                                 [probe.legacy.point_layout(o) for o in b["objects_as_received"]])
                with self.assertRaisesRegex(ValueError, "equalization value"):
                    probe.validate_reply(sel787, sizes, "sel751", "both")

    def test_statistics_refuse_omitted_duplicate_or_nonzero_drop_counts(self):
        stats = "1 packet captured\n1 packet received by filter\n0 packets dropped by kernel\n"
        before = dict.fromkeys(probe.COUNTERS, 0)
        probe.check_stats(probe.parse_stats(stats), 1, before, before)
        for unreliable in (stats.replace("0 packets dropped by kernel\n", ""), stats + "0 packets dropped by kernel\n"):
            with self.assertRaisesRegex(ValueError, "complete, unambiguous"):
                probe.parse_stats(unreliable)
        with self.assertRaisesRegex(ValueError, "capture drops"):
            probe.check_stats(probe.parse_stats(stats.replace("0 packets", "1 packet")), 1, before, before)
        with self.assertRaisesRegex(ValueError, "receive drops/errors"):
            probe.check_stats(probe.parse_stats(stats), 1, before, {**before, "rx_missed_errors": 1})

    def test_both_captures_are_ready_before_probe_and_stop_when_probe_fails(self):
        events = []

        def launch(argv, stdout, stderr, **kwargs):
            interface = argv[argv.index("-i") + 1]
            events.append(("start", interface))
            stdout.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                         + struct.pack("<IIII", 1, 0, 60, 60) + bytes(60))
            stderr.write(b"1 packet captured\n1 packet received by filter\n0 packets dropped by kernel\n")
            return interface

        with TemporaryDirectory() as temp, patch.object(probe.subprocess, "Popen", side_effect=launch), \
                patch.object(probe, "interface_counters", return_value=dict.fromkeys(probe.COUNTERS, 0)), \
                patch.object(probe, "wait_for_capture", side_effect=lambda interface, _: events.append(("ready", interface))), \
                patch.object(probe, "stop_capture", side_effect=lambda interface: events.append(("stop", interface)) or 0), \
                patch.object(probe, "run_captured_workload", side_effect=lambda *_: events.append(("run",)) or 1), \
                patch.object(probe.time, "sleep"):
            reports = probe.capture_pair(Path(temp), ["unit-test-command"])
            self.assertTrue(all(not r["ok"] and r["packet_count"] == 1 for r in reports.values()))
            self.assertTrue(Path(temp, "witness.pcap").is_file())
        self.assertEqual(events, [
            ("start", probe.MASTER_INTERFACE), ("start", probe.WITNESS_INTERFACE),
            ("ready", probe.MASTER_INTERFACE), ("ready", probe.WITNESS_INTERFACE),
            ("run",), ("stop", probe.MASTER_INTERFACE), ("stop", probe.WITNESS_INTERFACE),
        ])

    def test_rejected_topology_does_not_touch_either_interface(self):
        with TemporaryDirectory() as temp, \
                patch.object(probe, "preflight", side_effect=ValueError("wrong port")), \
                patch.object(probe, "offload_capture_context") as offload, \
                patch.object(probe, "capture_pair") as capture:
            output = Path(temp) / "evidence"
            with self.assertRaisesRegex(ValueError, "wrong port"):
                probe.run_vision(SimpleNamespace(relay="sel751", output_dir=output))
            offload.assert_not_called()
            capture.assert_not_called()
            receipt = json.loads((output / "capture_offloads.json").read_bytes())
            self.assertEqual(receipt["interfaces_attempted"], [])
            self.assertTrue(receipt["restore_ok"])

    def receipt_fixture(self, directory):
        rows, command_pairs, offloads = [], [], {}
        for index, (read_seq, select_seq, operate_seq) in enumerate(probe.sequence_triplets()):
            rows.append({"attempt": index + 1, "batch": index // probe.BATCH_SIZE + 1, "app_sequence": read_seq,
                         "request_hex": probe.legacy.integrity_read_frame(read_seq).hex(),
                         "schedule_offset_s": index * probe.CADENCE_S, "actual_start_offset_s": index * probe.CADENCE_S,
                         "status": "accepted", "action": "ADD", "frame_lengths": [167]})
            command_pairs.append([{"operation": name, "app_seq": seq, "ok": True}
                                  for name, seq in (("SELECT", select_seq), ("OPERATE", operate_seq))])
        write_json(directory / "observations.json", {
            "ok": True, "socket_teardown_complete": True, "mode": "both", "relay": "sel751", "master_port": 60103,
            "batch_count": 2, "batch_size": 5, "cadence_s": 2, "rows": rows, "command_pairs": command_pairs,
        })
        counters = dict.fromkeys(probe.COUNTERS, 0)
        for name, interface in probe.INTERFACES.items():
            settings = {"features": {"gro": False, "lro": False}}
            offload = dict(interface=interface, before=settings, during=settings, after=settings, restore_ok=True)
            offloads[name] = offload
            write_json(directory / f"{name}_offloads.json", offload)
            pcap = directory / f"{name}.pcap"
            pcap.write_bytes(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                             + struct.pack("<IIII", 1, 0, 60, 60) + bytes(60))
            packet_count, sha = probe.inspect_pcap(pcap)
            log = "1 packet captured\n1 packet received by filter\n0 packets dropped by kernel\n"
            pcap.with_suffix(".pcap.stderr").write_text(log)
            write_json(pcap.with_suffix(".pcap.json"), {
                "ok": True, "tcpdump_exit": 0, "workload_exit": 0, "errors": [], "interface": interface,
                "tcpdump_argv": probe.capture_argv(interface), "sha256": sha, "packet_count": packet_count,
                "tcpdump_stats": probe.parse_stats(log), "interface_counters_before": counters,
                "interface_counters_after": counters,
            })
        write_json(directory / "capture_offloads.json", {"restore_ok": True, "interfaces": offloads})

    def test_gambit_refuses_changed_witness_filter_or_capture(self):
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            self.receipt_fixture(directory)
            self.assertEqual(read_evidence(directory, "both", "sel751", 60103)["outcomes"], ["ADD"] * 10)
            witness = directory / "witness.pcap.json"
            original = json.loads(witness.read_bytes())
            write_json(witness, {**original, "tcpdump_argv": original["tcpdump_argv"] + ["tcp", "port", "20000"]})
            with self.assertRaisesRegex(ValueError, "Unfiltered capture command"):
                read_evidence(directory, "both", "sel751", 60103)
            write_json(witness, original)
            raw = directory / "witness.pcap"
            with raw.open("ab") as stream:
                stream.write(b"\x00")
            with self.assertRaisesRegex(RuntimeError, "incomplete pcap record"):
                read_evidence(directory, "both", "sel751", 60103)


if __name__ == "__main__":
    unittest.main()
