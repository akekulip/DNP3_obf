#!/usr/bin/env python3
"""Offline compile probe for b14 (b13 without SELECT/OPERATE): compile a P4 source, optionally with b13's T-pass re-cut.

  python3 scripts/devices/b14_compile_probe.py SOURCE OUTDIR [--recut] [--w1] [--same-as REF_OUT]

SOURCE is compiled by the local SDE 9.13.2 bf-p4c into OUTDIR/out (OUTDIR/source and OUTDIR/out must not exist yet;
OUTDIR may already hold derivation.json). With --recut, SOURCE is first patched exactly as
scripts/devices/b13_t_recut_probe.py patches b12 (its patch() and the layouts its main() builds: frame 1 of 147
octets prepended by x, then each relay's native integrity frame, re-cut in T's own ingress pass), so the re-cut
measured on b12 can be measured again on b13 and on the SBO-free b14. With --w1, SOURCE first gets only the compiler
workaround W1 of scripts/devices/derive_b14_nosbo.py (used on b13 to show W1 changes no hardware). With --same-as, the
compiled p0/p1 .bfa files are compared with REF_OUT's after blanking run_id and the source-line numbers in compiler
table names (tbl_response_onlyNNNN); the differing line counts go into manifest.json. Nothing else is changed; no
model, no hardware.
The compiler runs under nice -n 19 (a hardware campaign may share this host).
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
COMPILER = '/home/philip/bf-sde-9.13.2/install/bin/bf-p4c'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def recut_patch(text):
    """b13_t_recut_probe's patch with the layouts its main() computes (FRAME1 = 147: '--native-only' not given)."""
    assert '--native-only' not in sys.argv
    sys.path[:0] = [str(HERE)]
    import b13_t_recut_probe as probe
    layouts = {}
    for name, rel in probe.recut.DEVICES.items():
        native = bytes.fromhex(json.loads((ROOT / rel).read_text())['identity']['natives']['integrity']['native_hex'])
        layouts[name] = probe.recut.layout(native)
        assert probe.recut.model(native, layouts[name]) == layouts[name]['planner_frame2']
    assert probe.FRAME1 == 147
    return probe.patch(text, layouts), dict(recut_probe_sha256=sha(probe.__file__),
                                            recut_layout_sha256=sha(probe.recut.__file__), frame1_octets=probe.FRAME1)


def w1_patch(text):
    sys.path[:0] = [str(HERE)]
    import derive_b14_nosbo as derive
    s = derive.Source(text)
    derive.w1(s)
    return s.text, dict(w1_generator_sha256=sha(derive.__file__))


def bfa_diff(out, ref):
    """Lines that differ between OUT's and REF's p0/p1 .bfa after blanking run_id and line-numbered table names."""
    import difflib
    import re
    norm = lambda f: [re.sub(r'response_only\d+', 'response_onlyN', re.sub(r'run_id: "[0-9a-f]+"', 'run_id: X', l))
                      for l in Path(f).read_text().split('\n')]
    result = {}
    for pipe in ('p0', 'p1'):
        a, b = norm(Path(ref, pipe, 'response_only.bfa')), norm(Path(out, pipe, 'response_only.bfa'))
        result[pipe] = sum(1 for l in difflib.unified_diff(a, b, lineterm='', n=0)
                           if l[:1] in '+-' and not l.startswith(('+++', '---')))
    return dict(same_as=str(Path(ref).resolve().relative_to(ROOT)), bfa_normalized_diff_lines=result)


def main():
    argv = sys.argv[1:]
    ref = None
    if '--same-as' in argv:
        i = argv.index('--same-as')
        ref, argv = argv[i + 1], argv[:i] + argv[i + 2:]
    args = [a for a in argv if not a.startswith('--')]
    if len(args) != 2:
        sys.exit(__doc__)
    source_in, out = Path(args[0]).resolve(), Path(args[1]).resolve()
    recut = '--recut' in sys.argv
    w1 = '--w1' in sys.argv
    (out / 'source').mkdir(parents=True, exist_ok=False)
    assert not (out / 'out').exists()
    text = source_in.read_text()
    extra = {}
    if w1:
        text, more = w1_patch(text)
        extra.update(more)
    if recut:
        text, more = recut_patch(text)
        extra.update(more)
    source = out / 'source/response_only.p4'
    source.write_text(text)
    command = ['nice', '-n', '19', COMPILER, '--target', 'tofino', '--arch', 'tna', '-g', '-o', str(out / 'out'),
               str(source)]
    start = time.monotonic()
    done = subprocess.run(command, capture_output=True, text=True, timeout=7200)
    (out / 'compile.log').write_text(done.stdout + done.stderr)
    if ref and done.returncode == 0:
        extra.update(bfa_diff(out / 'out', ref))
    (out / 'manifest.json').write_text(json.dumps(dict(
        command=command, exit_code=done.returncode, elapsed_seconds=round(time.monotonic() - start, 3),
        compiler_sha256=sha(COMPILER), input=str(source_in.relative_to(ROOT)), input_sha256=sha(source_in),
        recut=recut, w1=w1, source_sha256=sha(source), generator_sha256=sha(__file__), **extra), indent=1) + '\n')
    print('compile exit %d in %.0f s; log %s' % (done.returncode, time.monotonic() - start, out / 'compile.log'))
    return done.returncode


if __name__ == '__main__':
    sys.exit(main())
