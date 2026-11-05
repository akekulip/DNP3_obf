"""The package template as it stood while c72 was canonical, for tests of builds packaged under it.

Since 4 Nov 2026 p4/profile_template.json is b13's (Philip: make b13 canonical); c72, c74, c75 and their diagnostic
mirrors all record template sha256 0d5a2ac3... (the version at C72_TEMPLATE_COMMIT), so profile.verify_package no
longer matches them in place. Inside c72_template() every open() of p4/profile_template.json in this process (and so
Path.read_bytes/read_text, shutil) reads a private copy of exactly that template (sha256 checked against the recorded
value), so their tests check the same things as before. The file itself is never written: a model gate reading it may
run concurrently (b13_gate_20261104_03 was refused when an earlier version of this context swapped the file). A
subprocess harness opts in with redirect_from_env()."""
import builtins
import contextlib
import hashlib
import io
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / 'p4/profile_template.json'
C72_TEMPLATE_COMMIT = 'b2634701d'
C72_TEMPLATE_SHA256 = '0d5a2ac3db498af92e0b02004ab2f99432935d812a820d570775502ca33e7569'
ENV = 'HISTORICAL_TEMPLATE_FILE'


def redirect(copy):
    """Open copy wherever this process opens p4/profile_template.json. Returns the function that undoes it."""
    real, target = io.open, os.path.realpath(str(TEMPLATE))

    def opener(file, *args, **kwargs):
        if isinstance(file, (str, bytes, os.PathLike)) and os.path.realpath(os.fsdecode(file)) == target:
            file, args = copy, args[:6]
            kwargs.pop('opener', None)          # Python 3.8 pathlib passes an opener bound to the original path
        return real(file, *args, **kwargs)

    builtins.open = io.open = opener

    def undo():
        builtins.open = io.open = real
    return undo


def redirect_from_env():
    """In a subprocess started inside c72_template(): apply the same redirect."""
    if os.environ.get(ENV):
        redirect(os.environ[ENV])


@contextlib.contextmanager
def c72_template():
    old = subprocess.run(['git', '-C', str(ROOT), 'show', C72_TEMPLATE_COMMIT + ':p4/profile_template.json'],
                         capture_output=True, check=True).stdout
    if hashlib.sha256(old).hexdigest() != C72_TEMPLATE_SHA256:
        raise AssertionError('the template at %s is not the one the c72-era builds record' % C72_TEMPLATE_COMMIT)
    with tempfile.TemporaryDirectory() as private:
        copy = os.path.join(private, 'profile_template.json')
        with open(copy, 'wb') as f:
            f.write(old)
        undo = redirect(copy)
        os.environ[ENV] = copy
        try:
            yield
        finally:
            undo()
            os.environ.pop(ENV, None)
