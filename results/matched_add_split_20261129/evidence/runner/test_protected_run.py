"""Exercise recorded-input SDK validation and guarded orchestration without a network."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import protected_run
from check_receipts import HERE, application, native_response
from matched_probe import ACTIONS, legacy
from matched_installer import DECISION_REGISTERS, decision_register
from qualified import validate_case
from wire_builders import build_frame


class Offline(unittest.TestCase):
    def test_compiled_decision_register(self):
        for selected in DECISION_REGISTERS:
            meta = {"matched_integrity":{"decision_register":selected,"link_shapes":[[167],[154,20]]},
                    "read_images":{"134":167,"140":167},
                    "supported_profile":{"profile_version":"matched-integrity-v1"}}
            row = {"table_type":"Register","name":selected,"size":16}
            self.assertEqual(decision_register(meta, {"tables":[row]}), selected)
            for changed in ({"name":"missing"}, {"table_type":"MatchAction_Direct"}, {"size":15}):
                with self.assertRaises(ValueError):
                    decision_register(meta, {"tables":[dict(row, **changed)]})

    def test_witness_inputs(self):
        for relay, shapes in ACTIONS.items():
            fixture = HERE.parents[2]/"integrity_read_hardware_20261121/native"/relay/"evidence/observations.json"
            for row in json.loads(fixture.read_bytes())["rows"]:
                request, native_hex = row["request_hex"],row["response_hex"]
                native = native_response(bytes.fromhex(native_hex))
                case = {"relay":relay,"outcome":"native_bypass","request_hex":request,
                        "native_wire_hex":native_hex,"response_wire_hex":native_hex}
                self.assertEqual(validate_case(case),(relay,"native_bypass"))
                for sizes, actions in shapes.items():
                    app=application(native,actions)
                    seq=native[0].user_data[0]&63
                    if len(sizes)==1:
                        parts=[(192|seq,app)]
                    else:
                        parts=[(64|seq,app[:-7]),(128|((seq+1)&63),app[-7:])]
                    response=b"".join(build_frame(bytes((ts,))+part,1,0,68) for ts,part in parts)
                    expected="single" if len(sizes)==1 else "split"
                    case.update(outcome=expected,response_wire_hex=response.hex())
                    self.assertEqual(validate_case(case),(relay,expected))
                    case.update(response_wire_hex=(response[:-1]+bytes([response[-1]^1])).hex())
                    with self.assertRaises(ValueError):
                        validate_case(case)

    def run_fake(self, scenario):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            stage=root/"staging"
            stage.mkdir()
            candidate={"program":"case4_response_path","conf":"reference.conf"}
            commands=[]
            owner=root/"owner.json"
            def write(path, value):
                path.write_text(json.dumps(value))
            def ssh(log,host,*args,check=True):
                cmd=" ".join(map(str,args))
                commands.append(cmd)
                if scenario=="preflight" and cmd.startswith("python3 -B") and "--build-out" in cmd:
                    raise RuntimeError("rejected preflight")
                if "bringup_teardown.py" in cmd:
                    return SimpleNamespace(returncode=0,stdout="UNDONE and read back")
                return SimpleNamespace(returncode=0,stdout="")
            def scp(_,dest):
                selected = "p1.t_Ingress.matched_decisions" if scenario == "wrong_register" else "p1.x_Egress.matched_decisions"
                write(dest,{"decision_register":selected,"timing_enabled":0,
                            "p1_size_row_present":True,"fresh_decision_slots":[[0]]*16})
            bench=SimpleNamespace(ssh=ssh,scp=scp,atomic_json=write,SWITCH="bench",VISION="master",PARENT="nic",
                AUX="/aux",SDE="/sdk",PRODUCTION_LAUNCH="original",RELAYS={"sel751":"relay1","sel787":"relay2"},
                switch_state=lambda:candidate)
            def capture(*unused):
                self.assertNotEqual(scenario,"wrong_register")
                evidence=root/"protected/sel751/evidence"
                evidence.mkdir(parents=True)
                write(evidence/"capture_offloads.json",{"restore_ok":True})
                if scenario=="capture_failure":
                    raise ValueError("incomplete capture")
                return {"rows":5}
            with patch.object(protected_run,"capture_relay",side_effect=capture):
                inputs=(SimpleNamespace(output=root,deps=Path("archived"),decision_register="p1.x_Egress.matched_decisions"), "sel751",60103,stage,
                        candidate,"/stage",("/image","candidate.conf",[]),owner,bench)
                if scenario=="ok":
                    protected_run.run_arm(*inputs)
                else:
                    with self.assertRaises((RuntimeError,ValueError)):
                        protected_run.run_arm(*inputs)
            self.assertFalse(json.loads(owner.read_text())["active"])
            self.assertTrue(json.loads((stage/"sel751/restore.json").read_text())["ok"])
            active=any("--enable-pktgen" in cmd for cmd in commands)
            self.assertEqual(active,scenario!="preflight")
            self.assertEqual(any("restored.log" in cmd for cmd in commands),scenario!="preflight")
            self.assertTrue(all("--t-enabled 0" in cmd for cmd in commands if "--build-out" in cmd))

    def test_teardown(self):
        for scenario in ("ok","capture_failure","preflight","wrong_register"):
            with self.subTest(scenario=scenario):
                self.run_fake(scenario)


if __name__=="__main__":
    unittest.main()
