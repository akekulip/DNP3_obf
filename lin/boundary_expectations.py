#!/usr/bin/env python3
"""Write the model expectations of the boundary READ images from the planner manifests.

usage: boundary_expectations.py [--manifests DIR]   (default evidence/boundary_01)

Writes tests/fixtures/vectors/constants_two_read_relay_boundary.json (the shapes read_policy_expect.construct and
check_read_image use) and p4/profile_boundary.json (p4/profile_template.json with the READ image fields replaced;
the gate copies it as the workspace's profile_template.json). The c72 files are read, never written. Exit 1 if
read_policy_expect.construct does not reproduce every manifest image byte for byte.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / 'tests/fixtures/vectors'
NAMES = {'mixed': 'mixed_g1v2_g30v1_91', 'integrity': 'integrity_134'}
PROFILE_KEYS = {'mixed': 'mixed', 'integrity': 'full'}       # profile_template.json calls the integrity shape 'full'
OUT_CONSTANTS = VECTORS / 'constants_two_read_relay_boundary.json'
OUT_PROFILE = ROOT / 'p4/profile_boundary.json'


def shape(c72, manifest):
    sw, (ins,) = manifest['switch'], manifest['insertions']
    image = bytes.fromhex(manifest['output_hex'])
    prefix_user = image[10:10 + sw['prefix_octets'] - 10]          # link header, then data blocks with CRCs
    user = b''.join(prefix_user[k:k + 16] for k in range(0, len(prefix_user), 18))
    out = {k: v for k, v in c72.items() if k not in ('block0_tail', 'rest', 'verified_samples')}
    out.update(target=sw['image_total'], added=sw['prefix_octets'], padding_points=ins['point_count'],
               padding_indices=[ins['first_index'], ins['last_index']],
               padding_object='g%dv%d q0x%02x (16-bit start/stop), every point %s' % (
                   ins['group'], ins['variation'], ins['qualifier'], ins['synthetic_point_hex']),
               padding_group=ins['group'], padding_variation=ins['variation'],
               padding_point_hex=ins['synthetic_point_hex'], frames_out=sw['frames'],
               prefix_frame_len=sw['prefix_octets'], prefix_link_len=sw['prefix_link_len'],
               prefix_user_len=sw['prefix_user_octets'], padobj_head=user[5:sw['prefix_user_octets']].hex(),
               padobj_header=ins['header_hex'], continuation_hex=sw['continuation_slot_hex'],
               link_crc_delta=sw['link_crc_delta'], verified_by='evidence/boundary_01/decode_check.json')
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifests', type=Path, default=ROOT / 'evidence/boundary_01')
    args = parser.parse_args()
    c72 = json.loads((VECTORS / 'constants_two_read_relay.json').read_text())
    manifests = {k: json.loads((args.manifests / ('manifest_%s.json' % k)).read_text()) for k in NAMES}
    constants = copy.deepcopy(c72)
    constants['shapes'] = {NAMES[k]: shape(c72['shapes'][NAMES[k]], manifests[k]) for k in NAMES}
    targets = [constants['shapes'][NAMES[k]]['target'] for k in NAMES]
    constants.update(profile='relay two-READ-target boundary (mixed 91 -> %d, integrity 134 -> %d): one TCP segment, '
                             'two link frames; SEL-751 outstation' % tuple(targets),
                     policy_targets=targets, planner='lin/padding_planner.py placement=prefix',
                     planner_sha256=hashlib.sha256((ROOT / 'lin/padding_planner.py').read_bytes()).hexdigest(),
                     note='Dr. Lin procedure (inventory, target above one maximal link frame, existing types first); '
                          'manifests %s' % args.manifests.relative_to(ROOT))
    constants.pop('encoder_sha256', None)                          # c72's reference encoder did not make these

    sys.path[:0] = [str(ROOT / 'scripts/model'), str(ROOT / 'lin')]
    import padding_planner as planner
    import read_policy_expect as rp
    templates = json.loads((VECTORS / 'two_read_templates_relay.json').read_text())['variants']
    for vname, variant in templates.items():       # the switch oracle equals the planner on every captured native
        for cls, item in variant['classes'].items():
            native, c = bytes.fromhex(item['native']), constants['shapes'][NAMES[cls]]
            want = planner.plan_padding(native, c['target'], placement='prefix')['output_hex']
            if rp.construct(native, c).hex() != want:
                print('read_policy_expect.construct differs from the planner: %s/%s' % (vname, cls), file=sys.stderr)
                return 1
    OUT_CONSTANTS.write_text(json.dumps(constants, indent=2) + '\n')

    profile = json.loads((ROOT / 'p4/profile_template.json').read_text())
    images = {str(manifests[k]['native_total']): manifests[k]['switch']['image_total'] for k in NAMES}
    note = 'READ91->%d and134->%d (boundary: two link frames, one TCP segment)' % tuple(targets)
    for holder, key in ((profile, 'scope'), (profile['supported_profile'], '_note')):
        assert 'READ91->141 and134->158' in holder[key]
        holder[key] = holder[key].replace('READ91->141 and134->158', note)
    profile['image_len'] = targets[0]
    enc = profile['supported_profile']['encoding']
    enc['read_output_octets'] = targets
    enc['read_images'] = images
    enc['read_construction'] = 'prefix (%s: mixed_g1v2_g30v1_91, integrity_134)' % OUT_CONSTANTS.relative_to(ROOT)
    for k in NAMES:
        enc['image_ipv4_octets'][k] = manifests[k]['switch']['image_ip_len']
    profile['read_images'] = images
    for k in NAMES:
        s, sw = constants['shapes'][NAMES[k]], manifests[k]['switch']
        profile['read_shapes'][PROFILE_KEYS[k]].update(
            target=s['target'], frames_out=s['frames_out'], added=s['added'], padding_points=s['padding_points'],
            padding_indices=s['padding_indices'], prefix_link_len=s['prefix_link_len'])
        profile['output_lengths']['READ'][PROFILE_KEYS[k]] = s['target']
    raw = (json.dumps(constants, indent=2) + '\n').encode()
    profile['policy'].update(constants_file=str(OUT_CONSTANTS.relative_to(ROOT)),
                             constants_sha256=hashlib.sha256(raw).hexdigest(), policy_targets=targets)
    profile['read_growth'] = constants['shapes'][NAMES['mixed']]['added']
    OUT_PROFILE.write_text(json.dumps(profile, indent=2) + '\n')
    print('wrote', OUT_CONSTANTS.relative_to(ROOT), 'and', OUT_PROFILE.relative_to(ROOT), 'targets', targets)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
