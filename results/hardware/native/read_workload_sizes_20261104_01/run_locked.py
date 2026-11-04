"""Hold the testbed lock (ownership inactive and safe) while read_sizes.py runs on Vision; save its output here."""
import fcntl, json, subprocess, time
from pathlib import Path
root = Path.home() / '.local/state/dnp3-evaluation/tofino1-testbed'
out = Path(__file__).resolve().parent
with open(root / 'active.lock', 'a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    state = json.loads((root / 'ownership.json').read_text())
    assert not state.get('active') and not state.get('unsafe_restoration'), state
    started = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    run = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', 'decps@10.10.54.19',
                          'sudo -n /usr/bin/python3 -'], stdin=open(out / 'read_sizes.py'), capture_output=True, timeout=1500)
    (out / 'sizes.json').write_bytes(run.stdout)
    (out / 'stderr.txt').write_bytes(run.stderr)
    (out / 'run.json').write_text(json.dumps(dict(started=started, ended=time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                                                  rc=run.returncode, host='vision 10.10.54.19',
                                                  lock='active.lock held; ownership inactive and safe'), indent=1))
    print('rc', run.returncode, 'bytes', len(run.stdout), run.stderr.decode()[-300:])
