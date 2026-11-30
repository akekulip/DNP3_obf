"""Generate source-bound profile inputs for the mixed READ SDK and hardware candidate."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from mixed_sdk_driver import GAP_NS, TARGETS, fixtures


def action_body(text, name):
    match = re.search(r"\baction\s+" + re.escape(name) + r"\s*\([^)]*\)\s*\{", text)
    if match is None:
        raise ValueError(f"Missing required compiled T action {name}")
    start = stop = match.end()
    depth = 1
    while depth:
        depth += (text[stop] == "{") - (text[stop] == "}")
        stop += 1
    return text[start:stop - 1]


def documents(source, vector_path, target, *, native_lengths=None, label="Mixed G1/G10/G30",
              profile_version="mixed-read-one-frame-v1", policy="mixed-read-sdk-v1", fixture_reader=fixtures):
    raw = source.read_bytes()
    text = source.read_text(encoding="utf-8")
    document = json.loads(vector_path.read_bytes())
    expected = document["targets"][str(target)]["cases"]
    native_octets = (sorted(set(native_lengths)) if native_lengths is not None
                     else sorted(int(row["native_frame_bytes"]) for row in expected.values()))
    images = {str(size): target for size in native_octets}
    for relay in ("sel751", "sel787"):
        if set(fixture_reader(vector_path, relay, target)) != set(expected):
            raise ValueError("Profile cases differ from the verified captured vectors")
    if native_lengths is None and len(images) != 8:
        raise ValueError("The profile requires eight distinct native single-frame lengths")

    timing = text[text.index("control t_Ingress("):text.index("control t_IngressDeparser(")]
    action_expectations = {
        "admit_request": ("t_RELAY_PORT", "t_CLONE_SESSION_ID"),
        "hold_ack": ("t_ROLE_ACK_HELD", "t_HELD_RETURN"),
        "admit_response": ("t_ROLE_RESP_HELD", "t_HELD_RETURN"),
        "release_ack_commit": ("release_ack();",),
        "release_response_counted": ("release_response();",),
    }
    hashes = {}
    for name, markers in action_expectations.items():
        body = action_body(timing, name)
        if any(marker not in body for marker in markers):
            raise ValueError(f"Unexpected semantics for T action {name}")
        hashes["t_Ingress." + name] = sha256(body.encode()).hexdigest()
    for size in native_octets:
        body = action_body(timing, f"pad{size}")
        if f"hdr.ip.len = 16w{target + 52};" not in body or f"hdr.tev.t0q = 32w{size};" not in body:
            raise ValueError(f"Selected source does not implement {size} B to {target} B")

    observations = {
        "schema": "current-model-action-observations-v1",
        "source": source.name,
        "source_sha256": sha256(raw).hexdigest(),
        "action_body_sha256": hashes,
        "actions": {
            "t_Ingress.release_ack_commit": ["p1.t_Ingress.outcomes", 2],
            "t_Ingress.release_response_counted": ["p1.t_Ingress.outcomes", 3],
        },
        "egress_results": {},
    }
    clock_source = "global_tstamp[39:8] & ~1"
    scope = f"{label} READ replies, {target} B per link frame and 5 ms after genuine ACK commit"
    template = {
        "milestone": "current",
        "scope": scope,
        "supported_profile": {
            "candidate": {},
            "profile_version": profile_version,
            "reset_restart_required": True,
            "t_child_count": 1,
            "endpoint_profile": "sel751",
            "tcp_profile": "sel751_ts",
            "endpoint_profile_note": "Shared timestamped TCP envelope. Separate SEL-751 and SEL-787 model arms.",
            "timing_contract": "response_ready_ack_d_no_j_v3",
            "clock": {"t_unit_ns": 256, "t_grid_ns": 512, "t_source": clock_source},
            "timing_ns": {"D_release_budget": GAP_NS},
            "ports": {"master_dev": 9, "relay_dev": 64, "n_ack_return": 48, "t_in": 180,
                      "held_return": 182, "recirc": 68, "stat_ports": "9,64"},
            "encoding": {
                "native_input_octets": {"READ": native_octets},
                "read_output_octets": [target],
                "read_images": images,
                "target_application_octets": TARGETS[target],
                "tcp_header_octets": 32,
                "syn_tcp_header_octets": 40,
                "synack_tcp_header_octets": 44,
                "ipv4_ihl": 5,
                "timestamp_option_prefix": "0101080a",
            },
            "switch_telemetry": False,
        },
        "t_time": {"unit_ns": 256, "grid_ns": 512, "source": clock_source},
        "t_lifetime_encoding": "sealed_low31",
        "read_images": images,
        "port_map": {"relay_port": 64, "n_ack_return": 48, "t_in": 180, "held_return": 182},
        "mixed_read": {
            "model_gate": policy,
            "vectors_sha256": sha256(vector_path.read_bytes()).hexdigest(),
            "cases": sorted(expected),
        },
    }
    return template, observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("vectors", type=Path)
    parser.add_argument("target", type=int, choices=sorted(TARGETS))
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    args = parser.parse_args()
    template, observations = documents(args.source, args.vectors, args.target)
    for path, document in [(args.template, template), (args.observations, observations)]:
        with path.open("x", encoding="utf-8") as destination:
            destination.write(json.dumps(document, indent=2) + "\n")


if __name__ == "__main__":
    main()
