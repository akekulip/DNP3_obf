#!/usr/bin/env python3
"""Build a runtime profile for every DNP3 device on the relay leg (docs/DEFENDED_TWO_RELAY_PLAN.md, step 1).

  python3 scripts/devices/profile_devices.py probe --output devices/      # contacts the lab (read-only)
  python3 scripts/devices/profile_devices.py build OBSERVATIONS.json --output DIR       # offline

`probe` holds the testbed lock (ownership inactive and safe) and records the switch's loaded program. It runs
probe_agent.py on Vision over the relay leg (192.168.10.0/24 only, Philip 4 Nov), under an outer `timeout` and the
agent's own deadline, so the remote probe ends while the lock is still held. It saves the raw observations and builds
the profiles from them.

probe_agent's docstring lists everything the agent sends. It does no control, but its CONFIRMs clear event
responses from a relay's buffer. The READ workloads are the campaign's, from scripts/model/device_profile.json.

Each device gets devices/<vendor>_<mac>.json. It keeps device_profile.json's schema, which profile_rows.py serializes
into the switch's profile tables, with the measured response sizes and first object. An `identity` block holds IP,
MAC, link address, ACK case, object map and natives. An `images` block holds Dr. Lin's padding plan
(lin/padding_planner.py, prefix placement, value 0x00) to the common targets (mixed 293, integrity 294), whose
`switch` fields are the action data b13's runtime image tables need. A device whose ACK piggybacks, whose session is
refused, or whose responses change size is profiled but marked not defendable, with the reason.
"""
import argparse
import copy
import fcntl
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / 'lin'), str(ROOT / 'scripts/model')]
import probe_agent  # noqa: E402
from profile_rows import TCP_IP_HEADERS  # noqa: E402      # IPv4 20 + TCP 20 + timestamps 12, the N/x parsers'

WORKLOAD = ROOT / 'scripts/model/device_profile.json'
TARGETS = {'mixed': 293, 'integrity': 294}               # common per class for every device (Philip, 4 Nov)
VENDORS = {'00:30:a7': 'schweitzer'}
SIZES = {(1, 2): 1, (2, 1): 1, (2, 2): 7, (10, 2): 1, (11, 1): 1, (11, 2): 7, (20, 1): 5, (20, 2): 3, (20, 5): 4,
         (20, 6): 2, (21, 1): 5, (21, 2): 3, (30, 1): 5, (30, 2): 3, (30, 3): 4, (30, 4): 2, (30, 5): 5, (32, 1): 5,
         (32, 2): 3, (40, 1): 5, (40, 2): 3, (40, 3): 5}
PACKED = {(1, 1), (10, 1), (80, 1)}
HOSTS = json.loads((ROOT / 'scripts/hardware/lab.json').read_text())['common']['hosts']
LAB = dict(vision=HOSTS['vision'], switch=HOSTS['switch'],
           lock=Path.home() / '.local/state/dnp3-evaluation/tofino1-testbed')
PADDING_OCTET = 0x00                                     # Dr. Lin: synthetic points read 0, not ONLINE
REMOTE_TIMEOUT_S = 600                                   # outer bound; the agent's own deadline is 480 s


def object_headers(app):
    """Object headers of a response's application bytes after the 4-octet header (start-stop qualifiers only)."""
    out, p = [], 4
    while p < len(app):
        g, v, q = app[p:p + 3]
        p += 3
        if q not in (0x00, 0x01):
            raise ValueError('qualifier 0x%02x in a static response' % q)
        w = 1 if q == 0x00 else 2
        if p + 2 * w > len(app):
            raise ValueError('object header runs past the fragment')
        start, stop = (struct.unpack('<BB' if w == 1 else '<HH', app[p:p + 2 * w]))
        p += 2 * w
        if stop < start:
            raise ValueError('object range stop %d below start %d' % (stop, start))
        count = stop - start + 1
        if (g, v) in PACKED:
            size = (count + 7) // 8
        elif (g, v) in SIZES:
            size = SIZES[(g, v)] * count
        else:
            raise ValueError('object g%dv%d has no known size' % (g, v))
        out.append(dict(group=g, variation=v, qualifier='0x%02x' % q, start=start, stop=stop))
        p += size
    if p != len(app):
        raise ValueError('objects overrun the fragment')
    return out


def native(fragments_per_read):
    """The workload's native response: (wire bytes, application bytes, problems) from the probe's repeated READs."""
    problems, natives = [], []
    for fragments in fragments_per_read:
        if len(fragments) != 1:
            problems.append('%d fragments in one response (one expected)' % len(fragments))
            continue
        f = fragments[0]
        if not f['crc_ok']:
            problems.append('a response frame fails its CRC')
        natives.append((bytes.fromhex(f['frames_hex']), bytes.fromhex(f['app_hex'])))
    if not natives:
        return None, None, problems or ['no response']
    if len({len(w) for w, _ in natives}) != 1:
        problems.append('response size changes between READs: %s' % sorted({len(w) for w, _ in natives}))
    wire, app = natives[0]
    if app[1:2] != b'\x81':
        problems.append('function 0x%02x where 0x81 RESPONSE is expected' % app[1])
    if len(app) >= 4 and app[3] & 0x07:
        problems.append('IIN2 error bits 0x%02x (function, object or parameter not supported)' % (app[3] & 0x07))
    return wire, app, problems


def ack_case(exchanges):
    kinds = {x['kind'] for x in exchanges}
    if kinds == {'separate'}:
        return 'A'                                           # separate ACK: T can release at ACK commit + D
    if 'piggybacked' in kinds:
        return 'B'
    return 'unknown'


def select_operate_size(workload):
    """Wire octets of the SELECT/OPERATE response, derived, not sent: it echoes the request's CROB objects (g12v1,
    qualifier 0x17: one index octet plus 11 CROB octets each) after the 4-octet response header."""
    obj = workload['select_operate']['object']
    user = 1 + 4 + 4 + obj['count'] * (1 + 11)               # transport, header + IIN, object header, CROBs
    return 10 + user + 2 * -(-user // 16)


def build_profile(obs, workload, planner=None, profiled=None):
    """One device's profile from its observation; profile=None when the device admitted no DNP3 session. profiled:
    the observation's date (build passes it), so rebuilding the same observation gives the same file."""
    if planner is None:
        import padding_planner as planner
    mac = obs.get('mac', '')
    identity = dict(ip=obs['ip'], mac=mac, vendor=VENDORS.get(mac[:8], 'unknown'), tcp=obs.get('tcp'),
                    link_address=obs.get('link_address'))
    problems = []
    if obs.get('tcp') != 'accepted':
        return dict(schema='device-profile-v1', identity=identity, defendable=False,
                    problems=['no TCP session (%s)' % obs.get('tcp')])
    if obs.get('link_address') is None:
        reason = ('device closed the session %.1f ms after accepting it (master address not allowed?)'
                  % obs['closed_by_device_ms']) if 'closed_by_device_ms' in obs else 'no link address answered'
        return dict(schema='device-profile-v1', identity=identity, defendable=False, problems=[reason])
    reads = obs.get('reads', {})
    if 'closed_by_device_ms' in obs:
        problems.append('device closed the session %.1f ms after accepting it' % obs['closed_by_device_ms'])
    if obs.get('stopped_at_deadline'):
        problems.append('the probe stopped at its deadline before every READ was sent')
    exchanges = obs.get('exchanges', [])
    sent = sum(len(reads.get(name, [])) for name in ('class0', 'mixed', 'integrity'))
    identity['ack_case'] = ack_case(exchanges)
    if identity['ack_case'] != 'A':
        problems.append('ACK case %s: T releases at the separate ACK, which this device does not send'
                        % identity['ack_case'])
    identity['tcp_profile'] = obs.get('tcp_profile')
    if identity['tcp_profile'] is None:
        problems.append('no TCP profile recorded (the observation predates probe_agent.tcp_profile)')
    else:
        layouts = sorted(identity['tcp_profile'].get('data_headers') or {})
        if layouts != [str(TCP_IP_HEADERS)]:
            problems.append('data segments carry %s octets of IPv4+TCP headers; the N/x parsers require %d '
                            '(IPv4 20 + TCP 20 + timestamps 12)' % ('/'.join(layouts) or 'no', TCP_IP_HEADERS))
    if len(exchanges) != sent:
        problems.append('%d exchanges classified for %d READs sent' % (len(exchanges), sent))
    _w, class0, p0 = native(reads.get('class0', []))
    problems += ['class 0: ' + p for p in p0]
    try:
        identity['object_map'] = object_headers(class0) if class0 else []
    except ValueError as error:
        identity['object_map'] = []
        problems.append('class 0 object map: %s' % error)
    profile = copy.deepcopy(workload)
    profile['device'] = '%s %s at %s (profiled %s)' % (identity['vendor'], mac, obs['ip'],
                                                       profiled or time.strftime('%Y-%m-%d'))
    natives, images, responses = {}, {}, []
    for name in ('mixed', 'integrity'):
        wire, app, p = native(reads.get(name, []))
        problems += ['%s: %s' % (name, x) for x in p]
        if wire is None:
            continue
        frames, rest = probe_agent.parse_frames(wire)
        natives[name] = dict(wire_octets=len(wire), frames=[f['raw'][2] - 5 for f in frames], native_hex=wire.hex())
        if len(frames) != 1 or rest:
            problems.append('%s: native spans %d link frames (one expected)' % (name, len(frames)))
            continue
        responses.append(dict(name=name, user_octets=len(frames[0]['user'])))
        if name == 'mixed':
            try:
                first = object_headers(app)[0]
            except (ValueError, IndexError) as error:
                problems.append('mixed: first object: %s' % error)
                continue
            profile['read']['response_first_object'] = dict(group=first['group'], variation=first['variation'],
                                                            qualifier=first['qualifier'], start=first['start'],
                                                            stop=first['stop'])
        plan = planner.plan_padding(wire, TARGETS[name], placement='prefix', padding_octet=PADDING_OCTET)
        images[name] = dict(target=TARGETS[name], padding_octet=PADDING_OCTET, status=plan['status'],
                            construction=plan.get('construction'), switch=plan.get('switch'), reason=plan.get('reason'))
        if plan['status'] != 'valid':
            problems.append('%s: no prefix image %d -> %d (%s)' % (name, len(wire), TARGETS[name], plan.get('reason')))
    profile['read']['responses'] = responses
    natives['select_operate'] = dict(wire_octets=select_operate_size(workload),
                                     derived='the response echoes the guarded CROB request; no SELECT was sent')
    identity['natives'] = natives
    return dict(schema='device-profile-v1', identity=identity, defendable=not problems, problems=problems,
                profile=profile, images=images, targets=TARGETS)


def file_name(result):
    mac = result['identity']['mac'].replace(':', '') or result['identity']['ip'].replace('.', '_')
    return '%s_%s.json' % (result['identity']['vendor'], mac)


def build(observations, output, workload=None, source=None):
    """One device file per observed device. source: the observations file, recorded in each profile with its sha256
    so a freeze can bind it."""
    import hashlib
    workload = workload or json.loads(WORKLOAD.read_text())
    origin = None if source is None else dict(observations=str(Path(source).resolve().relative_to(ROOT)),
                                              sha256=hashlib.sha256(Path(source).read_bytes()).hexdigest())
    output.mkdir(parents=True, exist_ok=True)
    index = []
    names = set()
    for obs in observations['observations']:
        result = build_profile(obs, workload, profiled=(observations.get('started') or '')[:10] or None)
        if origin is not None:
            result['source'] = origin
        name = file_name(result)
        if name in names:
            raise SystemExit('two devices map to %s (the same MAC on two addresses?)' % name)
        names.add(name)
        (output / name).write_text(json.dumps(result, indent=1) + '\n')
        index.append(dict(file=name, ip=result['identity']['ip'], mac=result['identity']['mac'],
                          defendable=result['defendable'], problems=result['problems']))
    (output / 'index.json').write_text(json.dumps(dict(source=observations.get('started'),
                                                       switch=observations.get('switch'), devices=index), indent=1) + '\n')
    return index


def provenance(argv=None):
    """What produced an observation file: the command, the checkout's HEAD and whether the tool files differ from it,
    and the sha256 of the agent, this profiler and the READ workload."""
    import hashlib
    files = [HERE / 'probe_agent.py', Path(__file__).resolve(), WORKLOAD]
    git = ['git', '-C', str(ROOT)]
    head = subprocess.run(git + ['rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(git + ['status', '--porcelain', '--'] + [str(f) for f in files], capture_output=True,
                           text=True).stdout.split('\n')
    return dict(command=' '.join(argv if argv is not None else sys.argv), git_head=head,
                tool_files_modified=[line[3:] for line in dirty if line.strip()],
                sha256={str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest() for f in files})


def probe(output):
    """Hold the testbed lock while the agent runs on Vision; save raw observations, then build."""
    workload = json.loads(WORKLOAD.read_text())
    config = dict(workloads=dict(mixed=workload['read']['request_ranges'], integrity=workload['read']['request_full']))
    agent = 'CONFIG_JSON = %r\n' % json.dumps(config) + (HERE / 'probe_agent.py').read_text()
    ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8']
    with open(LAB['lock'] / 'active.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)        # raises if a campaign holds the testbed
        state = json.loads((LAB['lock'] / 'ownership.json').read_text())
        if state.get('active') or state.get('unsafe_restoration'):
            raise SystemExit('testbed has an owner or an unverified restoration: %s' % state)
        switch = subprocess.run(ssh + [LAB['switch'], 'pgrep -af bf_switchd | grep -v pgrep'], capture_output=True,
                                timeout=30)                      # read-only: which program the relay leg crosses
        run = subprocess.run(ssh + [LAB['vision'], 'timeout -s TERM %d sudo -n /usr/bin/python3 -' % REMOTE_TIMEOUT_S],
                             input=agent.encode(), capture_output=True, timeout=REMOTE_TIMEOUT_S + 60)
    if run.returncode:
        raise SystemExit('probe agent failed (rc %d): %s' % (run.returncode, run.stderr.decode()[-500:]))
    observations = json.loads(run.stdout)
    observations['switch'] = dict(bf_switchd=switch.stdout.decode().strip(), rc=switch.returncode)
    observations['provenance'] = provenance()
    output.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime('%Y%m%dT%H%M%S')
    path = output / ('observations_%s.json' % stamp)
    path.write_text(json.dumps(observations, indent=1) + '\n')
    return build(observations, output, workload, source=path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('probe')
    p.add_argument('--output', type=Path, default=ROOT / 'devices')
    b = sub.add_parser('build')
    b.add_argument('observations', type=Path)
    b.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    index = probe(args.output) if args.command == 'probe' else build(json.loads(args.observations.read_text()), args.output,
                                                                     source=args.observations)
    for row in index:
        print('%-15s %-17s %s %s' % (row['ip'], row['mac'], 'defendable' if row['defendable'] else 'NOT defendable',
                                     '; '.join(row['problems'])))
    if not index:
        print('no DNP3 device found on the relay leg')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
