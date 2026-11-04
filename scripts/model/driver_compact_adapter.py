"""Validation-only adaptation for SBO-in-x candidates (compact19+); never applied to the c72 reference.

compact19 releases a held SELECT/OPERATE response through t_Ingress.release_compact_response and forwards an
unheld one through t_Ingress.passthrough_compact_forward. They are the compact-provenance twins of
release_response_counted and passthrough_tev_forward: the same verdict rows with hdr.ceth valid, writing
hdr.cprov (tag 0xf7, the same epoch, kind 0xe3) instead of hdr.tev. The drivers read T actions from the model
log by name (repeat_clock_proof, model_response_ready, model_dup, model_rearm, model_contention), so a compact
release is invisible to them. This adapter makes the two shared log parsers record the canonical name next to
the compact name. It adds a name; it never removes one, so negative checks ("must not enter
release_response_counted") still fire if a compact release occurs where it must not.
"""
import ast
import difflib
import hashlib
from pathlib import Path

ALIASES = {'t_Ingress.release_compact_response': 't_Ingress.release_response_counted',
           't_Ingress.passthrough_compact_forward': 't_Ingress.passthrough_tev_forward'}
SITES = {
    'scripts/model/reset_application_check.py': (
        "                current[owner_pipe]['actions'].append(a.group(1))\n",
        "                current[owner_pipe]['actions'].append(a.group(1))\n"
        "                if a.group(1) in COMPACT_ALIASES:  # validation-only: driver_compact_adapter.py\n"
        "                    current[owner_pipe]['actions'].append(COMPACT_ALIASES[a.group(1)])\n"),
    'scripts/model/model_response_ready.py': (
        "                    self.current[owner]['actions'].append(action.group(1))\n",
        "                    self.current[owner]['actions'].append(action.group(1))\n"
        "                    if action.group(1) in self.rac.COMPACT_ALIASES:  # validation-only: driver_compact_adapter.py\n"
        "                        self.current[owner]['actions'].append(self.rac.COMPACT_ALIASES[action.group(1)])\n"),
}
TABLE_ANCHOR = ("ACTION = re.compile(r'Execute (?:Default )?Action: ([nt]_Ingress\\.\\w+)')\n")


def validation_changes(root):
    root = Path(root)
    changes = {}
    for name, (old, new) in SITES.items():
        original = (root / name).read_text()
        if original.count(old) != 1:
            raise ValueError('validation source changed; review adaptation: ' + name)
        text = original.replace(old, new)
        if name.endswith('reset_application_check.py'):
            if text.count(TABLE_ANCHOR) != 1:
                raise ValueError('ACTION pattern changed; review adaptation')
            text = text.replace(TABLE_ANCHOR, TABLE_ANCHOR + 'COMPACT_ALIASES = %r  # validation-only\n' % ALIASES)
        ast.parse(text, filename=name, feature_version=(3, 8))
        changes[name] = (original, text)
    return changes


def write_gate_patch(root, destination):
    changes = validation_changes(root)
    patch, entries = [], []
    for name, (old, new) in changes.items():
        patch.extend(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                          fromfile='a/' + name, tofile='b/' + name))
        entries.append(dict(path=name,
                            original_file_sha256=hashlib.sha256((Path(root) / name).read_bytes()).hexdigest(),
                            adapted_sha256=hashlib.sha256(new.encode()).hexdigest()))
    destination = Path(destination)
    destination.write_bytes(''.join(patch).encode('utf-8'))
    return dict(schema='lin-compact-validation-patch-v1', hardware=False, aliases=ALIASES,
                instruction='Apply only to an isolated SBO-in-x candidate validation copy; never to the c72 reference',
                files=entries)
