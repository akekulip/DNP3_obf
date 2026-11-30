"""Exercise the paired register and witness gates without connecting to a switch."""
from copy import deepcopy
from types import SimpleNamespace
import unittest

import matched_installer
import modes_installer as modes


REGISTER = matched_installer.DECISION_REGISTER
PREFIX = REGISTER[3:]
INPUTS = {"supported_profile": {"profile_version": "matched-integrity-v1"},
          "read_images": {"134": 167, "140": 167},
          "matched_integrity": {"decision_register": REGISTER, "link_shapes": [[167], [154, 20]],
                                "live_payload": True}}
BFRT = {"tables": [{"name": REGISTER, "table_type": "Register", "size": 16,
                    "data": [{"singleton": {"name": f"{PREFIX}.{field}",
                                            "type": {"type": "bytes", "width": 8}}}
                             for field in ("app", "choice")]}]}


def decision(app, choice):
    return {f"{PREFIX}.app": [app], f"{PREFIX}.choice": [choice]}


class FakeSwitch:
    def __init__(self, mode="both"):
        self.size, self.timed = modes.MODES[mode]
        self.slots = {0: decision(0, 0), 8: decision(0, 0)}
        self.sw_read = set()
        self.mirror = {"action_name": "$normal", **dict(modes.witness_op()["data"])}

    def must_get(self, name, pipe, key):
        if name == REGISTER:
            assert pipe == 1
            assert key[0][0] == "$REGISTER_INDEX"
            return self.slots[key[0][1]]
        if name == modes.MIRROR:
            assert key == [("$sid", 101, None)]
            return self.mirror
        assert name == modes.FWD
        return {"action_name": "r_Egress.fwd_conn", "enable": self.size}

    def get(self, name, pipe, key):
        assert name == modes.PAD
        return {"action_name": "x_Egress.p1_pad_ok"} if self.size else None

    def default_get(self, name, pipe):
        assert name == modes.PARAMS
        return {"action_name": "t_Ingress.set_params", "enabled": self.timed, "gap": 19534}


class InstallerOffline(unittest.TestCase):
    def test_bfrt_pair_schema(self):
        self.assertEqual(matched_installer.decision_register(INPUTS, BFRT), REGISTER)
        for schema_error in ("name", "width", "duplicate"):
            wrong = deepcopy(BFRT)
            fields = wrong["tables"][0]["data"]
            if schema_error == "name":
                fields[1]["singleton"]["name"] = f"{PREFIX}.f1"
            elif schema_error == "width":
                fields[1]["singleton"]["type"]["width"] = 16
            else:
                fields.append(fields[1])
            with self.subTest(schema_error=schema_error), self.assertRaises(ValueError):
                matched_installer.decision_register(INPUTS, wrong)

    def test_end_of_run_decisions_from_two_hardware_slots(self):
        sw = FakeSwitch()
        sw.slots = {0: decision(0xC3, 3), 8: decision(0xC8, 2)}
        self.assertEqual(modes.decision_pairs(sw, REGISTER),
                         {"0": {"app": 0xC3, "choice": 3}, "8": {"app": 0xC8, "choice": 2}})
        sw.sw_read.add(REGISTER)
        with self.assertRaisesRegex(ValueError, "did not come from the ASIC"):
            modes.decision_pairs(sw, REGISTER)

    def test_missing_or_inconsistent_hardware_pair_fails(self):
        for pair in ({}, {f"{PREFIX}.f1": [0]}, decision(0, 2), decision(0xC0, 1), decision(1, 2),
                     {**decision(0, 0), f"{PREFIX}.app": [0, 0]}):
            sw = FakeSwitch()
            sw.slots[0] = pair
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                modes.decision_pairs(sw, REGISTER)

    def test_mode_receipt_requires_zero_slots_and_enabled_passive_witness(self):
        for mode in modes.MODES:
            sw = FakeSwitch(mode)
            args = SimpleNamespace(experiment_mode=mode, relay_ip="192.168.10.7",
                                   master_ip="192.168.10.1", master_port=60103, relay_port=20000)
            receipt = modes.confirm(sw, args, REGISTER, 19534)
            self.assertEqual(receipt["fresh_decision_slots"], {"0": {"app": 0, "choice": 0},
                                                               "8": {"app": 0, "choice": 0}})
            self.assertEqual(receipt["witness_mirror"],
                             {"session": 101, "direction": "INGRESS", "ingress_port": 64,
                              "capture_port": 10, "max_packet_len": 16384,
                              "enabled": True, "from_hardware": True})
            for bad_field, bad_value in (("$direction", "EGRESS"), ("$max_pkt_len", 100),
                                         ("$ucast_egress_port", 9), ("$session_enable", False)):
                with self.subTest(mode=mode, bad_field=bad_field):
                    good = sw.mirror[bad_field]
                    sw.mirror[bad_field] = bad_value
                    with self.assertRaisesRegex(ValueError, "failed ASIC readback"):
                        modes.confirm(sw, args, REGISTER, 19534)
                    sw.mirror[bad_field] = good
            sw.sw_read.add(modes.MIRROR)
            with self.assertRaisesRegex(ValueError, "failed ASIC readback"):
                modes.confirm(sw, args, REGISTER, 19534)
            sw.sw_read.clear()
            sw.slots[8] = decision(0xC4, 2)
            with self.assertRaisesRegex(ValueError, "failed ASIC readback"):
                modes.confirm(sw, args, REGISTER, 19534)


if __name__ == "__main__":
    unittest.main()

