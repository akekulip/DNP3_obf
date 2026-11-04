"""Lock an annotation-only READ-padding probe to the actual x17 checkpoint."""
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / 'results/builds/lin_split_x_17'
BASELINE = BUILD / 'source/response_only_split_x.p4'
PROBE = ROOT / 'p4/response_only_split_x_padding_focus.p4'
X17_SHA256 = '7bb5f0dd80c2b47aaf6061127eae25bf97d6df671fd13454744c34203314eebb'
ANNOTATION = (
    b'@pa_no_pack("p1","egress",'
    b'"hdr.ip.checksum.$deparse_original_csum",'
    b'"hdr.ip.checksum.$deparse_updated_csum_0",'
    b'"hdr.tcp.checksum.$deparse_original_csum",'
    b'"hdr.tcp.checksum.$deparse_updated_csum_0",'
    b'"hdr.tcp.checksum.$deparse_updated_csum_1",'
    b'"hdr.tcp.checksum.$deparse_updated_csum_2",'
    b'"hdr.tcp.checksum.$deparse_updated_csum_3",'
    b'"hdr.tcp.checksum.$deparse_updated_csum_4",'
    b'"eg_intr_md_for_dprsr.drop_ctl")\n'
)


class ReadPaddingFocusTests(unittest.TestCase):
    def test_immutable_snapshot_and_original_source_match_x17(self):
        for source in (BASELINE, ROOT / 'p4/response_only_split_x.p4'):
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), X17_SHA256)

    def test_only_one_annotation_is_added_before_x_control(self):
        baseline = BASELINE.read_bytes()
        probe = PROBE.read_bytes()
        self.assertEqual(baseline.count(b'control x_Egress('), 1)
        self.assertEqual(probe.count(ANNOTATION), 1)
        self.assertEqual(probe, baseline.replace(
            b'control x_Egress(', ANNOTATION + b'control x_Egress(', 1))
        # Exact removal compares all parser/actions/tables/checksum tuples and N/T/E.
        self.assertEqual(probe.replace(ANNOTATION, b'', 1), baseline)

    def test_constraint_fields_are_grounded_in_actual_x17_allocation(self):
        fields = re.findall(rb'"([^"]+)"', ANNOTATION)
        self.assertEqual(fields[:2], [b'p1', b'egress'])
        self.assertEqual(len(fields[2:]), 9)
        self.assertEqual(len(set(fields[2:])), 9)
        allocation = (BUILD / 'out/p1/response_only_split_x.bfa').read_bytes()
        for field in fields[2:]:
            self.assertIn(b'  ' + field + b': {', allocation)
        self.assertIn(b'eg_intr_md_for_dprsr.drop_ctl: {  stage 1..12: B17(4..6)', allocation)
        self.assertIn(b'hdr.ip.checksum.$deparse_original_csum: {  stage 5..12: B17(7)', allocation)
        placement = (BUILD / 'out/p1/logs/table_placement_6.log').read_text()
        self.assertIn(
            'action dependency between tbl_response_only_split_x2452 and table '
            'egresshdr.ip.checksum_encode_update_condition_6 due to PHV allocation '
            'advances stage to 4', placement)

    def test_previous_compile_is_explicitly_a_failed_resource_gate(self):
        manifest = json.loads((BUILD / 'manifest.json').read_text())
        self.assertEqual(manifest['exit_code'], 0)
        self.assertEqual(manifest['resources']['pipes']['p1']['stages']['egress'], 5)
        self.assertGreater(manifest['resources']['pipes']['p1']['stages']['egress'], 4)


if __name__ == '__main__':
    unittest.main()
