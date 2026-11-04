"""Prepare the exact source-0 endpoint; --build compiles it, never runs it."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'evidence/archive/full_read_endpoint/endpoint/FullReadGate.cpp'
ORIGINAL_SHA256 = '352310bfbcb54831b36119b84369dcd836f122d1afcd938cfb6b4021a710c5f1'
CONFIGURED_SHA256 = 'd3ca01a354e8550a841a1f8d5c89ed5263176e795dbc43de691ee094cdafeaae'
INPUTS = ROOT / 'evidence/archive/source0_build_inputs'
RETRIEVAL_SHA256 = '2295a9faafb2d17399b7693161cda972fb9aed4b797d0537a7a94d24afd5c932'
HEADER_SHA256 = 'e1070d8de2e60fac3eb6e4e640eeed9bf857531f819732ac680f54407923d2d2'
LIBRARY_SHA256 = 'b7fe21bdbe57896da3b658cd18ca8a7d6fd57d43bb19953efb0c0ba3ea5380bd'
CHANGES = (
    (b'config.link.LocalAddr = 10; config.link.RemoteAddr = 1;',
     b'config.link.LocalAddr = 0; config.link.RemoteAddr = 1;'),
    (b'config.link.LocalAddr = 1; config.link.RemoteAddr = 10;',
     b'config.link.LocalAddr = 1; config.link.RemoteAddr = 0;'),
)


def configured_source(original):
    if hashlib.sha256(original).hexdigest() != ORIGINAL_SHA256:
        raise ValueError('retained endpoint source hash differs')
    configured = original
    for before, after in CHANGES:
        if configured.count(before) != 1:
            raise ValueError('link-address configuration is not unique')
        configured = configured.replace(before, after)
    if hashlib.sha256(configured).hexdigest() != CONFIGURED_SHA256:
        raise ValueError('source-0 endpoint has changes beyond the two pinned addresses')
    return configured


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build_inputs():
    if sha(INPUTS / 'retrieval.json') != RETRIEVAL_SHA256:
        raise ValueError('retained build retrieval identity differs')
    inputs = json.loads((INPUTS / 'retrieval.json').read_text())
    for name, entry in inputs.items():
        if sha(INPUTS / name) != entry['sha256']:
            raise ValueError('retained build input identity differs: ' + name)
    return {name: entry['sha256'] for name, entry in inputs.items()}


def build_settings():
    build_inputs()
    flags = (INPUTS / 'build/CMakeFiles/full_read_gate.dir/flags.make').read_text()
    values = {key: shlex.split(re.search(r'^%s = (.*)$' % key, flags, re.M).group(1))
              for key in ('CXX_FLAGS', 'CXX_DEFINES', 'CXX_INCLUDES')}
    link = shlex.split((INPUTS / 'build/CMakeFiles/full_read_gate.dir/link.txt').read_text())
    retained = json.loads((INPUTS / 'manifest.json').read_text())
    library = str(PurePosixPath(retained['binary']).parent / link[-1])
    compile_command = ([link[0]] + values['CXX_FLAGS'] + values['CXX_DEFINES'] + values['CXX_INCLUDES']
                       + ['-c', 'FullReadGate.cpp', '-o', 'FullReadGate.cpp.o'])
    link_command = [link[0]] + link[1:]
    link_command[link_command.index('CMakeFiles/full_read_gate.dir/FullReadGate.cpp.o')] = 'FullReadGate.cpp.o'
    link_command[-1] = library
    return [compile_command, link_command], library


def prepare(output=None):
    original = SOURCE.read_bytes()
    configured = configured_source(original)
    inputs = build_inputs()
    commands, library = build_settings()
    patch = ''.join(difflib.unified_diff(
        original.decode().splitlines(True), configured.decode().splitlines(True),
        fromfile='retained/FullReadGate.cpp', tofile='source0/FullReadGate.cpp'))
    manifest = dict(schema='lin-source0-endpoint-configuration-v1',
                    original_source_sha256=ORIGINAL_SHA256,
                    configured_source_sha256=CONFIGURED_SHA256,
                    changed_lines=[150, 176],
                    patch_sha256=hashlib.sha256(patch.encode()).hexdigest(),
                    helper_sha256=sha(__file__), header_sha256=HEADER_SHA256,
                    build_inputs_sha256=inputs, retrieval_sha256=RETRIEVAL_SHA256,
                    commands=commands, library=library, library_sha256=LIBRARY_SHA256,
                    compilation=False, receiver_execution=False, hardware=False)
    if output is not None:
        output = Path(output)
        output.mkdir(parents=True, exist_ok=False)
        (output / 'FullReadGate.cpp').write_bytes(configured)
        (output / 'DecoyGateCommandHandler.h').write_bytes((INPUTS / 'source/DecoyGateCommandHandler.h').read_bytes())
        (output / 'configuration.patch').write_bytes(patch.encode())
        (output / 'configuration_manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def build(output):
    if sys.platform != 'linux':
        raise ValueError('configured endpoint compilation requires Linux')
    commands, library = build_settings()
    retained = json.loads((INPUTS / 'manifest.json').read_text())
    if sha(library) != LIBRARY_SHA256 or sha(retained['binary']) != retained['binary_sha256']:
        raise ValueError('retained library/binary identity differs')
    output = Path(output).resolve()
    manifest = prepare(output)
    manifest.update(compilation=True, compiler_sha256=sha(commands[0][0]), build_logs_sha256={})
    for name, command in zip(('compile.log', 'link.log'), commands):
        with (output / name).open('wb') as log:
            result = subprocess.run(command, cwd=str(output), stdout=log, stderr=subprocess.STDOUT)
        manifest['build_logs_sha256'][name] = sha(output / name)
        manifest['exit_code'] = result.returncode
        (output / 'configuration_manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        if result.returncode:
            return manifest
    if (sha(library) != LIBRARY_SHA256 or sha(retained['binary']) != retained['binary_sha256']
            or sha(output / 'FullReadGate.cpp') != CONFIGURED_SHA256
            or sha(output / 'DecoyGateCommandHandler.h') != HEADER_SHA256):
        raise ValueError('source or retained artifacts changed during configured build')
    manifest.update(binary_sha256=sha(output / 'full_read_gate'), object_sha256=sha(output / 'FullReadGate.cpp.o'))
    (output / 'configuration_manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def verify_build(configuration, binary):
    configuration = Path(configuration).resolve()
    manifest = json.loads(configuration.read_text())
    expected = prepare()
    if any(manifest.get(key) != expected[key] for key in expected if key != 'compilation'):
        raise ValueError('endpoint configuration/source/build identity differs')
    output = configuration.parent
    if (sha(output / 'FullReadGate.cpp') != CONFIGURED_SHA256
            or sha(output / 'DecoyGateCommandHandler.h') != HEADER_SHA256
            or sha(output / 'configuration.patch') != expected['patch_sha256']):
        raise ValueError('configured source/header/patch identity differs')
    if manifest.get('compilation') is not True or manifest.get('exit_code') != 0:
        raise ValueError('endpoint configuration requires a successful configured build')
    if (Path(binary).resolve() != output / 'full_read_gate'
            or sha(binary) != manifest.get('binary_sha256')
            or sha(output / 'FullReadGate.cpp.o') != manifest.get('object_sha256')
            or manifest.get('compiler_sha256') != sha(expected['commands'][0][0])
            or sha(expected['library']) != LIBRARY_SHA256):
        raise ValueError('configured binary/compiler/library identity differs')
    logs = manifest.get('build_logs_sha256', {})
    if set(logs) != {'compile.log', 'link.log'} or any(sha(output / name) != digest for name, digest in logs.items()):
        raise ValueError('configured build log identity differs')
    return dict(manifest, configuration_sha256=sha(configuration))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='new isolated directory; existing paths are refused')
    parser.add_argument('--build', action='store_true', help='compile/link on Linux; no endpoint execution')
    args = parser.parse_args(argv)
    if args.build and args.output is None:
        parser.error('--build requires --output')
    manifest = build(args.output) if args.build else prepare(args.output)
    print(json.dumps(manifest, indent=2))
    return manifest.get('exit_code', 0)


if __name__ == '__main__':
    raise SystemExit(main())
