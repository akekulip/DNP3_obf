"""Regenerate the hardware-qualified matched-integrity P4 from its committed base and check every hash.

Chain (all inputs committed):
  p4/matched_integrity/calibrated_reference.p4                     sha256 f7866d19...
    -> build_live_integrity.build()   live-value ADD/SPLIT rewrite   sha256 26a6682f...
    -> build_candidate.candidate()    native SELECT/OPERATE admission sha256 f3a16d8a... (p4/matched_integrity/response_only.p4)

build_live_integrity.py and build_candidate.py are byte copies of the generators that produced the sealed source.
build_matched_integrity.py holds their four text helpers; it was rewritten on 2026-11-29 because the original module
was not on this machine, and it is proven only by this script reproducing the sealed hashes.

Usage: python -I scripts/matched_integrity/regenerate.py [--output PATH]
Exit status 0 when all three hashes and the committed sealed file match, 1 otherwise.
"""
import argparse
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / "scripts/hardware/active_harness")]
import build_candidate  # noqa: E402
import build_live_integrity  # noqa: E402

BASE = ROOT / "p4/matched_integrity/calibrated_reference.p4"
SEALED = ROOT / "p4/matched_integrity/response_only.p4"
EXPECTED = {
    "base": "f7866d192645fed792b11b0eae431194eed7151b5ed5eb859a13264acf411d73",
    "live": "26a6682f6c1401680c8cde3df61b6bfa61f041cb6c1e6c7a7382d451a98d4b36",
    "sealed": "f3a16d8aea86d5dcea456f9936fdd31f2584387a2ee4b7bf590d0688a3b7e278",
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def regenerate(base_text):
    """Return (live, sealed) source text generated from the base source text."""
    live = build_live_integrity.build(base_text)
    return live, build_candidate.candidate(live)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write the regenerated sealed source here")
    args = parser.parse_args(argv)
    base = BASE.read_text(encoding="utf-8")
    live, sealed = regenerate(base)
    got = {"base": sha256(base.encode()), "live": sha256(live.encode()), "sealed": sha256(sealed.encode())}
    committed = sha256(SEALED.read_bytes())
    for stage, digest in got.items():
        print(f"{stage:7s} {digest} {'ok' if digest == EXPECTED[stage] else 'MISMATCH, expected ' + EXPECTED[stage]}")
    print(f"committed sealed file {committed} {'ok' if committed == EXPECTED['sealed'] else 'MISMATCH'}")
    if args.output:
        args.output.write_text(sealed, encoding="utf-8", newline="\n")
    return 0 if got == EXPECTED and committed == EXPECTED["sealed"] else 1


if __name__ == "__main__":
    sys.exit(main())
