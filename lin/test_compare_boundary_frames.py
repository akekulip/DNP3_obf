"""compare_boundary_frames.explain accepts only the declared c72 -> boundary differences (real c72 frame, built
candidate frames). Skips when the c72 reference gate is absent."""
import glob
import json
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / 'lin'), str(ROOT / 'scripts/model')]
import compare_boundary_frames as cbf  # noqa: E402

REF = glob.glob(str(ROOT) + '/results/lin_runs/validation/gate_c72_ref_0*/results/models/*/model_policy_c72*/*_results.json')


def fix_checksums(out, ip, tcp):
    out[ip + 10:ip + 12] = b'\0\0'
    out[ip + 10:ip + 12] = (0xffff - cbf.ones(bytes(out[ip:tcp]))).to_bytes(2, 'big')
    length = int.from_bytes(out[ip + 2:ip + 4], 'big')
    out[tcp + 16:tcp + 18] = b'\0\0'
    segment = bytes(out[tcp:ip + length])
    pseudo = bytes(out[ip + 12:ip + 20]) + bytes([0, 6]) + len(segment).to_bytes(2, 'big')
    out[tcp + 16:tcp + 18] = (0xffff - cbf.ones(pseudo + segment)).to_bytes(2, 'big')
    return out


def boundary_frame(ref_hex, native, shift, ack_shift=0):
    f, ip, tcp, data = cbf.parse(ref_hex)
    new = cbf.rp.construct(native, cbf.NEW[len(native)])
    out = bytearray(f[:data] + new)
    out[ip + 2:ip + 4] = (int.from_bytes(f[ip + 2:ip + 4], 'big') + len(new) - len(f[data:])).to_bytes(2, 'big')
    out[tcp + 4:tcp + 8] = ((int.from_bytes(f[tcp + 4:tcp + 8], 'big') + shift) & 0xffffffff).to_bytes(4, 'big')
    out[tcp + 8:tcp + 12] = ((int.from_bytes(f[tcp + 8:tcp + 12], 'big') + ack_shift) & 0xffffffff).to_bytes(4, 'big')
    return bytes(fix_checksums(out, ip, tcp))


@unittest.skipUnless(REF, 'c72 reference gate absent')
class Explain(unittest.TestCase):
    def setUp(self):
        cases = cbf.case_records(REF[0])
        case = next(c for n, c in cases.items() if n.endswith('_mixed_response') and cbf.received(c).get('9'))
        self.ref = cbf.received(case)['9'][0]
        self.native = cbf.payload(case['sent'])
        self.assertEqual(cbf.payload(self.ref), cbf.rp.construct(self.native, cbf.C72[91]))

    def test_declared_difference_is_explained(self):
        for shift in (0, 152, 136, 2 * 152 + 136):
            self.assertIsNone(cbf.explain(self.ref, boundary_frame(self.ref, self.native, shift).hex(), self.native))

    def test_anything_else_is_not(self):
        good = boundary_frame(self.ref, self.native, 152)
        for name, offset in (('payload octet', len(good) - 3), ('ttl', 14 + 8), ('tcp window', 14 + 20 + 14)):
            bad = bytearray(good)
            bad[offset] ^= 1
            bad = fix_checksums(bad, 14, 34)                     # only the named field is wrong
            self.assertIsNotNone(cbf.explain(self.ref, bad.hex(), self.native), name)
        self.assertIsNotNone(cbf.explain(self.ref, boundary_frame(self.ref, self.native, 151).hex(), self.native))
        self.assertIsNotNone(cbf.explain(self.ref, boundary_frame(self.ref, self.native, 0, 152).hex(), self.native))
        master_side = bytearray(bytes.fromhex(self.ref))          # same frame, but not from the outstation port
        master_side[34:36] = (54321).to_bytes(2, 'big')
        master_side = fix_checksums(master_side, 14, 34).hex()
        self.assertIsNotNone(cbf.explain(master_side, boundary_frame(master_side, self.native, 152).hex(), self.native))
        bad = bytearray(good)
        bad[14 + 20 + 16] ^= 1                                   # tcp checksum
        self.assertIsNotNone(cbf.explain(self.ref, bad.hex(), self.native))
        # no native in the case: recovered from c72's image, but only when that image round-trips exactly
        self.assertIsNone(cbf.explain(self.ref, boundary_frame(self.ref, self.native, 0).hex(), None))
        not_c72 = bytearray(bytes.fromhex(self.ref))
        not_c72[-5] ^= 1                                         # a native point octet: no longer a c72 image
        not_c72 = fix_checksums(not_c72, 14, 34).hex()
        self.assertIsNone(cbf.native_of_c72_image(cbf.payload(not_c72)))
        self.assertIsNotNone(cbf.explain(not_c72, boundary_frame(self.ref, self.native, 0).hex(), None))


if __name__ == '__main__':
    unittest.main()


class Pairing(unittest.TestCase):
    """Case pairing without a gate: repeated names, rename collisions, the N envelope, parameterized drivers."""
    def write(self, cases):
        import tempfile
        handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False)
        json.dump(dict(cases=cases), handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return handle.name

    def test_repeated_names_are_all_kept(self):
        path = self.write([dict(name='x', received={}, ok='True'), dict(name='x', received={'9': ['00']}, ok='True')])
        self.assertEqual(sorted(cbf.case_records(path)), ['x', 'x#2'])

    def test_rename_maps_lengths_and_refuses_merges(self):
        path = self.write([dict(name='READ141_before_d142', received={}, ok='True')])
        self.assertEqual(list(cbf.case_records(path, rename=True)), ['READ293_before_d294'])
        merged = self.write([dict(name='w142', received={}, ok='True'), dict(name='w158', received={}, ok='True')])
        with self.assertRaises(ValueError):                      # 142 (141+1) and 158 both become 294
            cbf.case_records(merged, rename=True)

    def test_parameterized_counts_every_case(self):
        path = self.write([dict(name='a', received={}, ok='True'), dict(name='b', ok='False')])
        self.assertEqual([c['name'] for c in cbf.all_cases(path) if c['ok'] != 'True'], ['b'])


@unittest.skipUnless(REF, 'c72 reference gate absent')
class Envelope(unittest.TestCase):
    def setUp(self):
        cases = cbf.case_records(REF[0])
        case = next(c for n, c in cases.items() if n.endswith('_mixed_response') and cbf.received(c).get('9'))
        self.inner = bytes.fromhex(case['sent'])                 # a relay frame; inside the envelope here
        self.env = bytes.fromhex('00000001' '00004eca' '00000000' 'e1000000')

    def frame(self, env):
        return (env + self.inner).hex()

    def test_only_work_generation_may_shift(self):
        port = cbf.ACK_RETURN_PORT
        shifted = self.env[:4] + (0x4eca + 152).to_bytes(4, 'big') + self.env[8:]
        self.assertIsNone(cbf.explain(self.frame(self.env), self.frame(shifted), None, port))
        epoch = (2).to_bytes(4, 'big') + self.env[4:]
        self.assertIsNotNone(cbf.explain(self.frame(self.env), self.frame(epoch), None, port))
        odd = self.env[:4] + (0x4eca + 151).to_bytes(4, 'big') + self.env[8:]
        self.assertIsNotNone(cbf.explain(self.frame(self.env), self.frame(odd), None, port))
