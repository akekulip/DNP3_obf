"""historical_template.c72_template() must never write p4/profile_template.json: a model gate reading that file may run
concurrently (4 Nov 2026: a test run swapped it under b13_gate_20261104_03 and every driver's preflight refused)."""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/hardware'))
import historical_template as ht  # noqa: E402


def on_disk():
    """The file's bytes read below open(), so no redirect can reach them."""
    fd = os.open(str(ht.TEMPLATE), os.O_RDONLY)
    try:
        return b''.join(iter(lambda: os.read(fd, 1 << 16), b''))
    finally:
        os.close(fd)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def test_the_context_redirects_reads_and_leaves_the_file_alone():
    current = on_disk()
    assert digest(current) != ht.C72_TEMPLATE_SHA256
    with ht.c72_template():
        assert digest(ht.TEMPLATE.read_bytes()) == ht.C72_TEMPLATE_SHA256
        assert digest(ht.TEMPLATE.read_text().encode()) == ht.C72_TEMPLATE_SHA256
        with open(str(ROOT / 'p4/../p4/profile_template.json'), 'rb') as f:
            assert digest(f.read()) == ht.C72_TEMPLATE_SHA256
        assert on_disk() == current
        child = subprocess.run([sys.executable, '-c', 'import sys, hashlib; sys.path.insert(0, "tests/hardware"); '
                                'import historical_template as h; h.redirect_from_env(); '
                                'print(hashlib.sha256(h.TEMPLATE.read_bytes()).hexdigest())'],
                               cwd=ROOT, capture_output=True, text=True, check=True)
        assert child.stdout.strip() == ht.C72_TEMPLATE_SHA256
    assert ht.TEMPLATE.read_bytes() == current == on_disk()
    assert ht.ENV not in os.environ and open is __import__('io').open
