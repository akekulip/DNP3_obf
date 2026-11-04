"""split_receiver_gate's checks fail closed (fail-closed harness rule): each tampering of the committed evidence
(results/devices/split_receiver_20261104) is refused with its own reason, and rebase keeps every relay object octet."""
import json
from pathlib import Path
import shutil
import sys
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / 'scripts/model')]
import split_receiver_gate as gate  # noqa: E402

EVIDENCE = ROOT / 'results/devices/split_receiver_20261104'


class SplitReceiverGateTest(unittest.TestCase):
    def copy(self, case, tmp):
        target = Path(tmp) / case
        shutil.copytree(EVIDENCE / case, target)
        return target

    def test_the_committed_cases_verify(self):
        for case in ('SEL-751_split', 'SEL-787_split'):
            self.assertEqual(gate.verify_case(EVIDENCE / case, gate.SPLIT)['link_frames'], [147, 147])

    def tamper(self, edit, needle, frames=gate.SPLIT):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            case = self.copy('SEL-787_split', tmp)
            edit(case)
            with self.assertRaises(ValueError) as caught:
                gate.verify_case(case, frames)
            self.assertIn(needle, str(caught.exception))

    def test_a_changed_master_value_is_refused(self):
        def edit(case):
            log = case / 'endpoint/master.log'
            lines = log.read_text().splitlines()
            i = max(n for n, line in enumerate(lines) if line.startswith('{'))
            record = json.loads(lines[i])
            key = next(k for k in record['scans'][0]['points'] if k.startswith('ai:') and int(k[3:]) < 1024)
            record['scans'][0]['points'][key][0] += 1
            lines[i] = json.dumps(record)
            log.write_text('\n'.join(lines) + '\n')
        self.tamper(edit, 'master value differs')

    def test_a_padding_range_other_than_the_one_sent_is_refused(self):
        def edit(case):
            path = case / 'endpoint/proxy.jsonl'
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            for row in rows:
                if row['event'] == 'fragment':
                    row['insertions'][0]['last_index'] -= 1
            path.write_text(''.join(json.dumps(r) + '\n' for r in rows))
        self.tamper(edit, 'padding points differ')

    def test_another_planned_split_is_refused(self):
        self.tamper(lambda case: None, 'link frames', frames=(150, 144))

    def test_a_master_task_that_did_not_succeed_is_refused(self):
        def edit(case):
            log = case / 'endpoint/master.log'
            lines = log.read_text().splitlines()
            i = max(n for n, line in enumerate(lines) if line.startswith('{'))
            record = json.loads(lines[i])
            record['tasks'] = {'FAILURE_RESPONSE': 1}
            lines[i] = json.dumps(record)
            log.write_text('\n'.join(lines) + '\n')
        self.tamper(edit, 'did not complete')

    def test_rebase_keeps_every_relay_object_octet(self):
        relay = json.loads((ROOT / gate.DEVICES['SEL-787']).read_text())
        native = bytes.fromhex(relay['identity']['natives']['integrity']['native_hex'])
        fragment = json.loads(next(line for line in (EVIDENCE / 'SEL-787_split/endpoint/proxy.jsonl').read_text()
                                   .splitlines() if '"fragment"' in line))
        gate_native = bytes.fromhex(fragment['native_hex'][0])
        rebased = gate.rebase(native, gate_native)
        relay_app, rebased_app = gate.planner._decode(native)['app'], gate.planner._decode(rebased)['app']
        self.assertEqual(rebased_app[4:], relay_app[4:])
        self.assertEqual(rebased_app[:4], gate.planner._decode(gate_native)['app'][:4])
        self.assertEqual(len(rebased), len(native))


if __name__ == '__main__':
    unittest.main()
