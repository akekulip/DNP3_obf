"""The freeze gate as it stood while c72 was canonical, for tests of the retained c72 diagnostic definitions.

Since c74 became canonical, c72_diag_mirror is no longer admitted: its identity binds the c72 canonical source and the
generator at C72_GENERATOR_COMMIT. use_c72_context() points the gate's canonical source at results/builds/c72 and its
generator at that exact generator (sha256-checked against the identity), so a test can still prepare and freeze the
c72 diagnostic definitions exactly as before. Nothing in the repository is written."""
import copy
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
C72_DIAG = ROOT / 'results/builds/c72_diag_mirror'
C72_SOURCE = 'results/builds/c72/response_only.p4'
C72_GENERATOR_COMMIT = 'c78363905'      # "Add the c72_diag_mirror diagnostic build and its model evidence"


def use_c72_context(monkeypatch, tmp_dir):
    import freeze_gate
    generator = subprocess.run(['git', '-C', str(ROOT), 'show', C72_GENERATOR_COMMIT + ':scripts/build_diag_mirror.py'],
                               capture_output=True, check=True).stdout
    recorded = json.loads((C72_DIAG / 'diag_mirror.json').read_text())['generator_sha256']
    if hashlib.sha256(generator).hexdigest() != recorded:
        raise AssertionError('the c72 generator at %s is not the one c72_diag_mirror records' % C72_GENERATOR_COMMIT)
    path = Path(tmp_dir) / 'build_diag_mirror_c72.py'
    path.write_bytes(generator)
    monkeypatch.setattr(freeze_gate, 'CANONICAL_P4', C72_SOURCE)
    monkeypatch.setattr(freeze_gate, 'DIAG_GENERATOR', str(path))
    return path


# c72's READ padding objects: G1V2 points at reserved indices from 1024, 26 for READ mixed and 4 for READ integrity.
# Since 4 Nov 2026 matrix.prepare names each build's objects in its configs (read_padding_objects); configs written
# before then, and matrix.py revisions from before then, do not.
C72_READ_PADDING_OBJECTS = {'mixed': dict(group=1, variation=2, first=1024, last=1049),
                            'integrity': dict(group=1, variation=2, first=1024, last=1027)}


def with_read_padding_objects(cfg):
    """A c72 config written before 4 Nov as matrix.prepare writes it now: each build gains C72_READ_PADDING_OBJECTS
    directly after read_padding. A build that already names objects must name exactly these."""
    for name, build in list(cfg['builds'].items()):
        if 'read_padding_objects' in build:
            if build['read_padding_objects'] != C72_READ_PADDING_OBJECTS:
                raise AssertionError('build %s names padding objects other than c72\'s' % name)
            continue
        items = list(build.items())
        at = [key for key, _ in items].index('read_padding') + 1
        cfg['builds'][name] = dict(items[:at] + [('read_padding_objects', copy.deepcopy(C72_READ_PADDING_OBJECTS))]
                                   + items[at:])
    return cfg


def as_prepared_now(snapshot):
    """{path: bytes} from a matrix.py revision before 4 Nov, with every config rewritten by with_read_padding_objects
    (the only change since); every other file is compared byte for byte as it was."""
    out = {}
    for path, data in snapshot.items():
        if path.startswith('configs/') and path.endswith('.json'):
            data = (json.dumps(with_read_padding_objects(json.loads(data)), indent=2) + '\n').encode()
        out[path] = data
    return out
