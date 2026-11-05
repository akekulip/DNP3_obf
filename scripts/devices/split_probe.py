#!/usr/bin/env python3
"""S2 of docs/B13_PLAN.md ("Split questions for Monday"): each relay's own large READ response, captured in full.

  python3 scripts/devices/split_probe.py --output results/hardware/split/s2_<date>_NN [--reads 20] [--dry-run]

Read-only. The remote program is scripts/devices/probe_agent.py unchanged, except that its final `main()` call is
replaced by split_main() below, for one relay at a time. On the wire it sends only what probe_agent sends: a TCP
connect, Request Link Status, READ requests, an application CONFIRM for a response that sets CON, a graceful close.
Two tcpdumps on Vision's master NIC record the exchange exactly as the evaluation trials do (vision_run.py:130:
`--immediate-mode -Q in|out -s0 -U -n`, filter `tcp port 20000 and host <relay>`); both pcaps come back with their
SHA-256. Like profile_devices.py probe it holds the testbed lock with ownership inactive and safe, and records the
switch's loaded program (read-only pgrep).
READs per relay: class 0 once (probe_agent), then N x LARGE and N x the campaign's integrity READ (the control).
"""
import argparse
import base64
import fcntl
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GUARD = "\nif __name__ == '__main__':\n    main()\n"
# g1v2 + g10v2 + g30v4 + g30v1 + g30v2, all points: 287 / 307 application octets from the relays' object maps,
# more than one link frame carries (249), so 292 + 55 / 292 + 77 predicted (docs/B13_PLAN.md S2)
LARGE = [dict(group=1, variation=2, qualifier='0x06'), dict(group=10, variation=2, qualifier='0x06'),
         dict(group=30, variation=4, qualifier='0x06'), dict(group=30, variation=1, qualifier='0x06'),
         dict(group=30, variation=2, qualifier='0x06')]
DEVICES = ('devices/schweitzer_0030a7024ca2.json', 'devices/schweitzer_0030a7232fea.json')
LOCK = Path.home() / '.local/state/dnp3-evaluation/tofino1-testbed'
REMOTE_TIMEOUT_S = 300

REMOTE_MAIN = r'''

def split_main():
    import base64, hashlib, os, signal, subprocess
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(json.loads(CONFIG_JSON))
    ip, dumps, started = cfg['relay_ip'], {}, True
    for direction in ('out', 'in'):
        path = '/tmp/split_probe_%s_%s.pcap' % (cfg['label'], direction)
        if os.path.exists(path):
            os.unlink(path)
        dumps[direction] = (path, subprocess.Popen(
            ['tcpdump', '--immediate-mode', '-i', cfg['interface'], '-Q', direction, '-s0', '-U', '-n', '-w', path,
             'tcp port %d and host %s' % (cfg['port'], ip)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
    time.sleep(2.0)
    for path, proc in dumps.values():
        started = started and proc.poll() is None and os.path.exists(path)
    obs = probe_device(cfg, ip, time.time() + cfg['deadline_s']) if started else dict(ip=ip, tcp='not probed: tcpdump')
    time.sleep(1.0)
    result = dict(schema='split-probe-v1', config=cfg, tcpdump_started=started, observation=obs, pcaps={})
    for direction, (path, proc) in dumps.items():
        proc.send_signal(signal.SIGINT)
        try:
            err = proc.communicate(timeout=10)[1]
        except subprocess.TimeoutExpired:
            proc.kill()
            err = proc.communicate()[1]
        data = open(path, 'rb').read() if os.path.exists(path) else b''
        if os.path.exists(path):
            os.unlink(path)
        result['pcaps'][direction] = dict(sha256=hashlib.sha256(data).hexdigest(), b64=base64.b64encode(data).decode(),
                                          tcpdump_stderr=err.decode(errors='replace')[-1000:])
    print(json.dumps(result))


if __name__ == '__main__':
    split_main()
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def relays():
    """(name, ip, device file) per profiled relay, from the device files."""
    out = []
    for path in DEVICES:
        identity = json.loads((ROOT / path).read_text())['identity']
        out.append(('sel751' if identity['ip'] == '192.168.10.7' else 'sel787', identity['ip'], path))
    return out


def config(ip, label, reads):
    workload = json.loads((ROOT / 'scripts/model/device_profile.json').read_text())['read']
    return dict(relay_ip=ip, label=label, workloads=dict(large=LARGE, integrity=workload['request_full']),
                reads_per_workload=reads, pause_s=0.2, deadline_s=180)


def remote_program(cfg):
    agent = (HERE / 'probe_agent.py').read_text()
    if agent.count(GUARD) != 1 or not agent.endswith(GUARD):
        raise ValueError('probe_agent.py does not end with its main() guard; refusing to build the remote program')
    return 'CONFIG_JSON = %r\n' % json.dumps(cfg) + agent[:-len(GUARD)] + REMOTE_MAIN


def run(output, reads, dry_run=False):
    hosts = json.loads((ROOT / 'scripts/hardware/lab.json').read_text())['common']['hosts']
    plans = [(name, ip, device, config(ip, name, reads)) for name, ip, device in relays()]
    if dry_run:
        for name, ip, device, cfg in plans:
            print('%s %s %s: %d READs (class 0 + %d large + %d integrity), remote program %d octets' % (
                name, ip, device, 1 + 2 * reads, reads, reads, len(remote_program(cfg))))
        return None
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8']
    record = dict(schema='split-probe-record-v1', command=sys.argv, started=time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                  git_head=subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True,
                                          text=True).stdout.strip(),
                  tool_sha256=sha(Path(__file__).read_bytes()), agent_sha256=sha((HERE / 'probe_agent.py').read_bytes()),
                  relays={})
    with open(LOCK / 'active.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)            # raises if a campaign holds the testbed
        state = json.loads((LOCK / 'ownership.json').read_text())
        record['ownership_before'] = state
        if state.get('active') or state.get('unsafe_restoration'):
            raise SystemExit('testbed has an owner or an unverified restoration: %s' % state)
        switch = subprocess.run(ssh + [hosts['switch'], 'pgrep -af bf_switchd | grep -v pgrep'], capture_output=True,
                                text=True, timeout=30)
        record['switch_program'] = dict(rc=switch.returncode, bf_switchd=switch.stdout.strip())
        for name, ip, device, cfg in plans:
            run_ = subprocess.run(ssh + [hosts['vision'], 'timeout -s TERM %d sudo -n /usr/bin/python3 -' % REMOTE_TIMEOUT_S],
                                  input=remote_program(cfg).encode(), capture_output=True, timeout=REMOTE_TIMEOUT_S + 60)
            entry = dict(ip=ip, device=device, rc=run_.returncode, stderr=run_.stderr.decode(errors='replace')[-2000:])
            if run_.returncode == 0:
                result = json.loads(run_.stdout)
                for direction, pcap in result.pop('pcaps').items():
                    data = base64.b64decode(pcap['b64'])
                    if sha(data) != pcap['sha256']:
                        raise SystemExit('%s %s.pcap: SHA-256 changed in transfer' % (name, direction))
                    (output / name).mkdir(exist_ok=True)
                    (output / name / ('%s.pcap' % direction)).write_bytes(data)
                    entry.setdefault('pcaps', {})[direction] = dict(sha256=pcap['sha256'], octets=len(data),
                                                                   tcpdump_stderr=pcap['tcpdump_stderr'])
                (output / name / 'observation.json').write_text(json.dumps(result, indent=1) + '\n')
                entry['tcpdump_started'] = result['tcpdump_started']
            record['relays'][name] = entry
            time.sleep(1.0)
        record['ownership_after'] = json.loads((LOCK / 'ownership.json').read_text())
    record['finished'] = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    (output / 'record.json').write_text(json.dumps(record, indent=1) + '\n')
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--reads', type=int, default=20)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args(argv)
    record = run(args.output, args.reads, args.dry_run)
    if record:
        for name, entry in record['relays'].items():
            print('%s rc %d tcpdump %s pcaps %s' % (name, entry['rc'], entry.get('tcpdump_started'),
                                                     {d: p['octets'] for d, p in entry.get('pcaps', {}).items()}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
