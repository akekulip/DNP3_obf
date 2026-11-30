"""Copy a verified candidate and retain a pin for its existing compiler preprocessor output."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def stage(candidate, destination):
    manifest_path = candidate / "compile_local" / "manifest.json"
    compiled = manifest_path.parent / "out"
    manifest = json.loads(manifest_path.read_bytes())
    pins = manifest["artifact_sha256"]
    source = candidate / "response_only.p4"
    if (manifest["exit_code"] != 0 or digest(source) != manifest["source_sha256"]
            or any(digest(compiled / name) != expected for name, expected in pins.items())):
        raise ValueError("Original compiled candidate does not match its manifest")
    preprocessed = "response_only.p4pp"
    if preprocessed in pins:
        raise ValueError("Candidate already contains the required compiler pin")
    preprocessed_sha = digest(compiled / preprocessed)
    shutil.copytree(candidate, destination)
    staged_manifest = destination / manifest_path.relative_to(candidate)
    shutil.copyfile(staged_manifest, staged_manifest.with_name("manifest.original.json"))
    pins[preprocessed] = preprocessed_sha
    staged_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    if (digest(destination / source.relative_to(candidate)) != manifest["source_sha256"]
            or any(digest(staged_manifest.parent / "out" / name) != expected
                   for name, expected in pins.items())):
        raise ValueError("Staged program does not match original compiler bytes")
    print("Original manifest SHA-256", digest(manifest_path))
    print("Staged manifest SHA-256", digest(staged_manifest))
    print("Preprocessed artifact SHA-256", preprocessed_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    stage(args.candidate.resolve(strict=True), args.destination.resolve())


if __name__ == "__main__":
    main()
