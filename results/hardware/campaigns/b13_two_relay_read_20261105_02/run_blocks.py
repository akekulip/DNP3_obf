"""Run the b13_two_relay_read manifest blocks in order with their exact argv (stdin /dev/null); stop at the first
non-zero exit (1 block failed, restore verified; 2 restore NOT verified: stop all hardware; 3 freeze check failed)."""
import json, subprocess, sys, time
from pathlib import Path
C = Path(__file__).resolve().parent
log = open(C / 'run_blocks.log', 'a')
for step in json.loads((C / 'manifest.json').read_text())['steps']:
    start = time.strftime('%H:%M:%S')
    with open(C / ('run_%s.out' % step['id']), 'w') as out:
        rc = subprocess.run(step['argv'], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT).returncode
    log.write('%s %s -> %s rc %d\n' % (step['id'], start, time.strftime('%H:%M:%S'), rc)); log.flush()
    if rc != 0:
        log.write('STOPPED at %s (rc %d)\n' % (step['id'], rc)); log.flush()
        sys.exit(rc)
log.write('DONE all blocks rc 0\n')
