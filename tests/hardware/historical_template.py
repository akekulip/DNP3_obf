"""The package template as it stood while c72 was canonical, for tests of builds packaged under it.

Since 4 Nov 2026 p4/profile_template.json is b13's (Philip: make b13 canonical); c72, c74, c75 and their diagnostic
mirrors all record template sha256 0d5a2ac3... (the version at C72_TEMPLATE_COMMIT), so profile.verify_package no
longer matches them in place. c72_template() puts exactly that template back for the duration of a test (sha256
checked against the recorded value) and restores the current one afterwards, so their tests check the same things as
before. Only p4/profile_template.json is touched, and only inside the context."""
import contextlib
import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / 'p4/profile_template.json'
C72_TEMPLATE_COMMIT = 'b2634701d'
C72_TEMPLATE_SHA256 = '0d5a2ac3db498af92e0b02004ab2f99432935d812a820d570775502ca33e7569'


@contextlib.contextmanager
def c72_template():
    old = subprocess.run(['git', '-C', str(ROOT), 'show', C72_TEMPLATE_COMMIT + ':p4/profile_template.json'],
                         capture_output=True, check=True).stdout
    if hashlib.sha256(old).hexdigest() != C72_TEMPLATE_SHA256:
        raise AssertionError('the template at %s is not the one the c72-era builds record' % C72_TEMPLATE_COMMIT)
    current = TEMPLATE.read_bytes()
    TEMPLATE.write_bytes(old)
    try:
        yield
    finally:
        TEMPLATE.write_bytes(current)
