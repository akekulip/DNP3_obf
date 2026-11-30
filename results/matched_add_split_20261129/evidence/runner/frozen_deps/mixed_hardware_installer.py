"""Adapt the existing hardware installer to the mixed READ-only BFRT schema."""

import json
from pathlib import Path
import re
import sys


LEGACY_COMMAND_TABLES = {
    "p0.n_Ingress.data_connection",
    "p0.n_Ingress.profile",
    "p0.n_Ingress.response_profile",
}
NATIVE_FRAME_BYTES = {71, 78, 97, 106, 108, 124, 162, 178}


def read_ports(build_out, timing_contract, read_base, native_frames=NATIVE_FRAME_BYTES, state='mixed_provenance'):
    preprocessed = (Path(build_out) / "response_only.p4pp").read_text()
    provenance = re.search(
        r"state\s+provenance\s*\{\s*pkt\.extract\(hdr\.prov\);\s*"
        r"transition\s+select\(hdr\.prov\.reserved\)\s*\{([^}]+)\}", preprocessed)
    continuation = re.search(
        rf"state\s+{re.escape(state)}\s*\{{\s*"
        r"transition\s+select\(hdr\.prov\.kind,\s*eg\.egress_port\)\s*\{([^}]+)\}",
        preprocessed)
    branches = "16w0:eth;" + "".join(f"16w{n}:{state};" for n in sorted(native_frames))
    if (not provenance or re.sub(r"\s+", "", provenance[1]) != branches + "default:reject;"
            or not continuation or re.sub(r"\s+", "", continuation[1]) !=
            "(8w0xe3,9w9):eth;(8w11,9w9):eth;default:reject;"):
        return {}, ["mixed READ provenance differs from the reviewed egress cases"]
    ports, errors = read_base(build_out, timing_contract=timing_contract)
    if not errors:
        if ports["e_ports"] != "runtime":
            return {}, ["mixed READ must select the reciprocal ports through the E parser value set"]
        ports["e_relay_departure"] = "runtime"
    return ports, errors


def main(argv, *, profile_version="mixed-read-one-frame-v1", native_frames=NATIVE_FRAME_BYTES,
         targets=(186, 292), provenance='mixed_provenance', const_tables=()):
    from bringup_composite import baseline_ports, build_argument, configure, installer

    out = Path(build_argument(argv))
    configure(out)  # Retain the stock source, compiler, ABI, and image pin checks.
    inputs = json.loads((out / "profile" / "response_only.inputs.json").read_text())
    if inputs["supported_profile"]["profile_version"] != profile_version:
        raise ValueError("only the qualified mixed READ profile may use this installer")
    read_images = inputs["read_images"]
    if set(map(int, read_images)) != native_frames or len(set(read_images.values())) != 1 or not set(read_images.values()) <= set(targets):
        raise ValueError("unexpected native or target frame lengths")
    names = {table["name"] for table in json.loads((out / "bfrt.json").read_text())["tables"]}
    old_plan = installer.plan

    def mixed_plan(args, ports):
        return [row for row in old_plan(args, ports)
                if row.get("table") not in (LEGACY_COMMAND_TABLES - names) | set(const_tables)]

    installer.plan = mixed_plan
    installer.build_ports.read = lambda directory, timing_contract=None: read_ports(
        directory, timing_contract, baseline_ports.read, native_frames, provenance)
    installer.rows.RELAY_IPS = ("192.168.10.7", "192.168.10.8")
    return installer.main(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
