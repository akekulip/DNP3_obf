"""Record IPv4/TCP identifiers from the full one-Tofino master captures.

Run on Gambit with scapy installed. The existing strict PCAP parser supplies
the identifiers; this wrapper binds them to the hardware audit's capture hash
and transaction count so the result cannot be confused with another campaign.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/matched_integrity"))
from audit_pcaps import read_capture  # noqa: E402


def evaluate(hardware):
    arms = {}
    for mode in ("off", "both"):
        for relay in ("sel751", "sel787"):
            folder = hardware / mode / relay
            audit = json.loads((folder / "audit.json").read_text())
            pcap = folder / "evidence/integrity.pcap"
            digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
            if digest != audit["capture_sha256"]["master"]:
                raise ValueError(f"{mode}/{relay}: capture hash differs")
            relay_ip, packets, transactions, ids = read_capture(pcap)
            if packets != audit["capture_packet_counts"]["master"] or len(transactions) != 30:
                raise ValueError(f"{mode}/{relay}: strict parser count differs")
            arms[f"{mode}/{relay}"] = {"capture_sha256": digest, "relay_ip": relay_ip,
                                        "packet_count": packets, "identifiers": ids}
    return {"schema": "matched-transport-identifiers-v1", "arms": arms}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hardware", type=Path,
                        default=ROOT / "results/matched_safety_hardware_20261129")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.hardware)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    for key, arm in result["arms"].items():
        print(key, arm["identifiers"])


if __name__ == "__main__":
    main()
