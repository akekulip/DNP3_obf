#!/usr/bin/env python3
"""Record local software/static tests, without promoting them to P4 qualification.

Expected failures remain failures of acceptance. The command writes a new
evidence directory and returns nonzero for failures, errors, skips, expected
failures or unexpected successes. Compiler/model/receiver gates are separate.
"""
import argparse
import datetime
import hashlib
import io
import json
from pathlib import Path
import platform
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]


def input_hashes():
    return {
        str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
        for folder in ("lin", "p4", "scripts", "tests", "evidence/archive")
        for p in sorted((ROOT / folder).rglob("*"))
        if p.is_file() and p.suffix in (".py", ".json", ".p4")
    }


def run(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    before = input_hashes()
    sys.path.insert(0, str(ROOT / "lin"))
    suite = unittest.defaultTestLoader.discover(str(ROOT / "lin"), pattern="test_*.py")
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    log = stream.getvalue()
    (output / "unittest.log").write_text(log, encoding="utf-8")
    after = input_hashes()
    changed = sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))
    report = {
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "command": sys.argv,
        "python": sys.version,
        "platform": platform.platform(),
        "scope": "software unit and static source checks; not target execution",
        "hardware": False,
        "tests_run": result.testsRun,
        "failures": [{"test": str(t), "traceback": e} for t, e in result.failures],
        "errors": [{"test": str(t), "traceback": e} for t, e in result.errors],
        "skipped": [{"test": str(t), "reason": e} for t, e in result.skipped],
        "expected_failures": [{"test": str(t), "traceback": e} for t, e in result.expectedFailures],
        "unexpected_successes": [str(t) for t in result.unexpectedSuccesses],
        "input_sha256": before,
        "input_sha256_after": after,
        "inputs_changed_during_run": changed,
        "log_sha256": hashlib.sha256(log.encode("utf-8")).hexdigest(),
    }
    report["all_exercised_contracts_passed"] = bool(
        result.testsRun and result.wasSuccessful() and not result.skipped
        and not result.expectedFailures and not result.unexpectedSuccesses
        and not changed
    )
    (output / "unit_evidence.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("scope", "tests_run", "all_exercised_contracts_passed")}, indent=2))
    print(log)
    return 0 if report["all_exercised_contracts_passed"] else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new evidence directory")
    raise SystemExit(run(parser.parse_args().output))
