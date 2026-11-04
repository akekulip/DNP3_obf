"""Row parity: the control plane's profile rows (scripts/model/profile_rows.py from device_profile.json) equal the
const entries they replace, read from the last const-entry source (lin/lean/lean_b8.p4). No compiler or model."""
import importlib.util
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/model'))
import profile_rows  # noqa: E402

SOURCE = (ROOT / 'lin/lean/lean_b8.p4').read_text()
CONTROLS = {'p0.n_Ingress': 'control n_Ingress', 'p1.x_Egress': 'control x_Egress('}


def const_rows(table):
    """[(key names in order, [values...], action)] of a const table; masks are dropped (all are full masks here)."""
    control, name = table.rsplit('.', 1)
    text = SOURCE[SOURCE.index(CONTROLS[control]):]
    start = re.search(r'table %s\s*\{' % name, text).end() - 1
    depth = 0
    for end in range(start, len(text)):
        depth += (text[end] == '{') - (text[end] == '}')
        if depth == 0:
            break
    body = text[start:end + 1]
    keys = re.findall(r'([\w.\[\]:]+)\s*:\s*(?:exact|ternary)\s*;', body.split('actions')[0])
    entries = body[body.index('const entries'):]
    entries = entries[:entries.index('}')]
    out = []
    for values, action in re.findall(r'\(([^()]*)\)\s*:\s*(\w+)\(\)', entries):
        nums = [int(v.split('w', 1)[1].split('&&&')[0].strip(), 0) for v in re.split(r',\s*', values.strip())]
        out.append((keys, nums, action))
    return out


class ProfileRows(unittest.TestCase):
    def test_rows_equal_the_const_entries(self):
        built = profile_rows.rows()
        tables = sorted({t for t, *_ in built})
        self.assertEqual(len(tables), 7)
        for table in tables:
            mine = [(tuple(k for k, _ in key), [v[0] if isinstance(v, tuple) else v for _, v in key],
                     action.split('.', 1)[1]) for t, key, action, _, _ in built if t == table]
            theirs = const_rows(table)
            self.assertEqual(len(mine), len(theirs), table)
            for (mkeys, mvals, mact), (tkeys, tvals, tact) in zip(mine, theirs):
                self.assertEqual(list(mkeys), tkeys, table)
                self.assertEqual(mvals, tvals, table)
                self.assertEqual(mact, tact, table)



class Gating(unittest.TestCase):
    """Which builds the control plane writes to, and refusal when it cannot tell."""
    V = ROOT / 'results/lin_runs/validation/gate_c72_ref_01/results/builds/c72_ref/response_only.p4'
    ENDPOINTS = None

    def setUp(self):
        import os
        from types import SimpleNamespace
        self.saved = {k: os.environ.pop(k, None) for k in ('PORT_MAP', 'LIN_PROFILE_SOURCE')}
        self.master = SimpleNamespace(ip_int=1, port=1, dev_port=9)
        self.outstation = SimpleNamespace(ip_int=2, port=20000, dev_port=64)
        import cp
        self.cp = cp

    def tearDown(self):
        import os
        for k, v in self.saved.items():
            if v is not None:
                os.environ[k] = v

    def test_c72_compiles_its_rows_in_and_gets_none(self):
        if not self.V.exists():
            self.skipTest('c72 gate copy absent')
        self.assertEqual(profile_rows.runtime_tables(self.V), set())
        self.assertEqual(self.cp.e_parser_rows(self.master, self.outstation, 48, source=self.V), [])

    def test_runtime_build_gets_every_row(self):
        src = ROOT / 'lin/lean/lean_b11.p4'
        self.assertEqual(len(profile_rows.runtime_tables(src)), 7)
        self.assertEqual(len(profile_rows.n_rows(source=src)) + len(profile_rows.x_rows(source=src)), 10)
        ports = sorted(k[0][1][0] for _t, k, *_ in self.cp.e_parser_rows(self.master, self.outstation, 48, source=src))
        self.assertEqual(ports, [9, 48, 64])

    def test_no_build_source_refuses(self):
        with self.assertRaises(RuntimeError):
            profile_rows.runtime_tables()
        with self.assertRaises(RuntimeError):
            self.cp.e_parser_rows(self.master, self.outstation, 48)

    def test_unrecognised_dispatch_refuses(self):
        import tempfile
        text = (ROOT / 'lin/lean/lean_b11.p4').read_text().replace('provenance_ports', 'renamed_ports', 1)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'renamed.p4'
            path.write_text(text)
            with self.assertRaises(RuntimeError):      # the dispatch names a set no longer declared
                self.cp.e_parser_rows(self.master, self.outstation, 48, source=path)


class Schema(unittest.TestCase):
    """Built rows against the compiled BFRT schema of a runtime-profile build (match kinds, masks, priorities)."""
    BFRT = ROOT / 'results/builds/lean_b11/out/bfrt.json'

    def test_rows_fit_the_compiled_tables(self):
        import json
        if not self.BFRT.exists():
            self.skipTest('b11 not compiled here')
        tables = {t['name']: t for t in json.loads(self.BFRT.read_text())['tables']}
        for table, key, action, _data, priority in profile_rows.rows():
            t = tables[table]
            kinds = {k['name']: k['match_type'] for k in t['key']}
            has_priority = '$MATCH_PRIORITY' in kinds
            kinds.pop('$MATCH_PRIORITY', None)
            self.assertEqual([k for k, _ in key], [k['name'] for k in t['key'] if k['name'] != '$MATCH_PRIORITY'], table)
            for name, value in key:
                self.assertEqual(isinstance(value, tuple), kinds[name] == 'Ternary', (table, name))
            self.assertEqual(priority is not None, has_priority, table)
            self.assertIn(action, [a['name'] for a in t['action_specs']], table)


if __name__ == '__main__':
    unittest.main()
