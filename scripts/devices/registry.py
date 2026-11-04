"""Device registry: a campaign block names one device profile file (devices/<vendor>_<mac>.json, written by
profile_devices.py); every device-specific value comes from it (docs/DEFENDED_TWO_RELAY_STEP2_PLAN.md, T1).

Standard library only, so the same file can be deployed to Vision and the switch. A config that names no device keeps
the legacy SEL-751 identity in endpoint_profiles; a config that names one binds it by sha256.
"""
import hashlib
import json
from pathlib import Path

SCHEMA = 'device-profile-v1'
IDENTITY_FIELDS = ('ip', 'mac', 'link_address', 'ack_case', 'natives', 'object_map')


def load(path):
    """The device profile at path, validated; refuses a malformed or non-defendable one."""
    path = Path(path)
    device = json.loads(path.read_text())
    if device.get('schema') != SCHEMA:
        raise ValueError('%s is not a %s file' % (path, SCHEMA))
    identity = device.get('identity') or {}
    missing = [k for k in IDENTITY_FIELDS if k not in identity]
    if missing:
        raise ValueError('%s: identity lacks %s' % (path, ', '.join(missing)))
    if identity['ack_case'] != 'A':
        raise ValueError('%s: ACK case %s; the timing defence needs a separate ACK (case A)' % (path, identity['ack_case']))
    if device.get('defendable') is not True:
        raise ValueError('%s: profile is not defendable: %s' % (path, '; '.join(device.get('problems') or [])))
    if 'profile' not in device or 'images' not in device:
        raise ValueError('%s: profile or images missing' % path)
    return device


def for_config(cfg, root):
    """The device a config names (cfg['device'] = {file, sha256}), checked against the file's sha256 and the config's
    outstation endpoint; None when the config names no device."""
    named = cfg.get('device')
    if named is None:
        return None
    if set(named) != {'file', 'sha256'}:
        raise ValueError('config device must be {file, sha256}')
    rel = Path(named['file'])
    if rel.is_absolute() or rel.parts[:1] != ('devices',) or '..' in rel.parts:
        raise ValueError('config device file must be a path inside devices/: %s' % named['file'])
    path = Path(root) / rel
    devices = (Path(root) / 'devices').resolve()
    if devices not in path.resolve().parents:
        raise ValueError('config device file resolves outside devices/: %s' % path.resolve())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != named['sha256']:
        raise ValueError('device file %s sha256 %s differs from the bound %s' % (rel, digest, named['sha256']))
    device = load(path)
    endpoints = cfg.get('endpoints') or {}
    identity = device['identity']
    if endpoints.get('outstation_ip') != identity['ip'] or endpoints.get('read_dst') != identity['link_address']:
        raise ValueError('config outstation %s/address %s differs from device %s/address %s' % (
            endpoints.get('outstation_ip'), endpoints.get('read_dst'), identity['ip'], identity['link_address']))
    return device


def read_schemas(device):
    """The READ response contracts this device answers, in dnp3_codec.READ_SCHEMAS form
    {workload: {(group, variation): range(start, stop + 1)}}:
    - mixed comes from the campaign's mixed request ranges (the response returns exactly what was asked);
    - integrity comes from the device's class 0 object map (the integrity READ polls classes 1-3, then 0);
    - legacy keeps dnp3_codec's single-READ contract unchanged."""
    mixed = {(r['group'], r['variation']): range(r['start'], r['stop'] + 1)
             for r in device['profile']['read']['request_ranges']}
    integrity = {(o['group'], o['variation']): range(o['start'], o['stop'] + 1)
                 for o in device['identity']['object_map']}
    return {'legacy': {(10, 2): range(23)}, 'mixed': mixed, 'integrity': integrity}


def natives(device):
    """Native wire octets per class: {mixed, integrity, SELECT, OPERATE}."""
    n = device['identity']['natives']
    return dict(mixed=n['mixed']['wire_octets'], integrity=n['integrity']['wire_octets'],
                SELECT=n['select_operate']['wire_octets'], OPERATE=n['select_operate']['wire_octets'])
