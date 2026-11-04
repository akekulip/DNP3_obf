"""The candidate gate cannot silently reuse observations for changed actions."""
import contextlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

try:
    from .run_ack_compact_validation import derive_observations, sha
except ImportError:
    from run_ack_compact_validation import derive_observations, sha


ROOT = Path(__file__).resolve().parents[1]


@contextlib.contextmanager
def fixture():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for relative in ('p4/response_only.p4', 'p4/response_only_ack_compact.p4',
                         'scripts/model/action_observations.json', 'scripts/model/telemetry_from_log.py'):
            target = work / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        evidence = work / 'evidence'
        evidence.mkdir()
        yield work, evidence


class ObservationDerivationTests(unittest.TestCase):
    def test_rebinds_only_source_identity_and_checks_all_observed_actions(self):
        with fixture() as (work, evidence):
            path = work / 'scripts/model/action_observations.json'
            original = json.loads(path.read_text())
            record = derive_observations(work, evidence)
            derived = json.loads(path.read_text())
            self.assertEqual(record['unchanged_action_body_sha256'], original['action_body_sha256'])
            self.assertNotEqual(original['source_sha256'], derived['source_sha256'])
            derived['source_sha256'] = original['source_sha256']
            self.assertEqual(derived, original)
            self.assertEqual(record['source_sha256'], sha(work / 'p4/response_only_ack_compact.p4'))
            self.assertTrue((evidence / 'candidate.p4.diff').is_file())

    def test_rejects_changed_observed_action(self):
        with fixture() as (work, evidence):
            path = work / 'p4/response_only_ack_compact.p4'
            text = path.read_text()
            old = 'action release_ack_commit() {'
            self.assertEqual(text.count(old), 1)
            path.write_text(text.replace(old, old + '\n/* changed observed action */', 1))
            with self.assertRaisesRegex(ValueError, 'observed action changed'):
                derive_observations(work, evidence)

    def test_rejects_removed_observed_action(self):
        with fixture() as (work, evidence):
            path = work / 'p4/response_only_ack_compact.p4'
            text = path.read_text()
            path.write_text(text.replace('action release_ack_commit()', 'action renamed_ack_commit()', 1))
            with self.assertRaisesRegex(ValueError, 'observed action changed or removed'):
                derive_observations(work, evidence)

    def test_rejects_wrong_reference_binding(self):
        with fixture() as (work, evidence):
            path = work / 'scripts/model/action_observations.json'
            data = json.loads(path.read_text())
            data['source_sha256'] = '0' * 64
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'does not bind'):
                derive_observations(work, evidence)

    def test_rejects_changed_unmapped_helper_even_when_wrappers_match(self):
        with fixture() as (work, evidence):
            path = work / 'p4/response_only_ack_compact.p4'
            text = path.read_text()
            old = 'action release_ack() {'
            self.assertEqual(text.count(old), 1)
            path.write_text(text.replace(old, old + '\n/* helper change outside mapped wrapper */', 1))
            with self.assertRaisesRegex(ValueError, 'not the approved ACK reduction source'):
                derive_observations(work, evidence)


if __name__ == '__main__':
    unittest.main()
