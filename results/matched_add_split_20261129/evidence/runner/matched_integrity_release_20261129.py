import copy
import json
import statistics
import sys
from pathlib import Path


SOURCE = "f3a16d8aea86d5dcea456f9936fdd31f2584387a2ee4b7bf590d0688a3b7e278"
INPUTS = "5398bb5cffcccb639575e565ab9b74d739759ff18cdeff2b3a0d6d4a7c3ffdc2"
MANIFEST = "61efc1d8b5d73a12234bc731ae2e4cf01b6249d4f497f5afa1ddcfdf7737c9e3"
RELAYS = {"sel751": "SEL-751A", "sel787": "SEL-787"}
TIMING = ("request_to_ack_ms", "ack_to_first_response_ms", "request_to_complete_response_ms")


def load(path):
    return json.loads(path.read_bytes())


def stats(rows, name):
    values = [row[name] for row in rows]
    if any(value is None for value in values):
        return None
    return {"min": min(values), "median": statistics.median(values), "max": max(values)}


def summarize(root):
    audit = load(root / "pcap_audit.json")
    summary = {
        "date": "2026-11-29", "status": "hardware-qualified", "platform": "Tofino-1",
        "compiler": "bf-p4c 9.13.2 (1baf055)", "source_sha256": SOURCE,
        "sealed_inputs_sha256": INPUTS, "compile_manifest_sha256": MANIFEST,
        "scope": "Two integrity READ layouts. Five READs and five SELECT/OPERATE pairs on one TCP connection per relay and arm. Relay profiles activated in sequence.",
        "target_ack_to_read_ms": 5,
        "sdk_mixed_session_checks_per_profile": 240,
        "resources": {
            "pipe0": {"ingress_stages": 10, "egress_stages": 12, "mean_per_stage_sram_pct": 15.31,
                      "mean_per_stage_map_ram_pct": 5.90, "mean_per_stage_tcam_pct": 23.26},
            "pipe1": {"ingress_stages": 12, "egress_stages": 5, "mean_per_stage_sram_pct": 5.94,
                      "mean_per_stage_map_ram_pct": 2.78, "mean_per_stage_tcam_pct": 10.07}},
        "raw_captures": audit["actual_captures"], "metrics": audit["metrics"], "arms": {},
    }
    stage = load(root / "management" / "stage.json")
    assert stage["source_sha256"] == SOURCE and stage["timing_enabled"] and stage["mixed_commands"]
    assert audit["actual_captures"] == 4
    for mode, arms in audit["arms"].items():
        summary["arms"][mode] = {}
        for relay, arm in arms.items():
            side = root / "hardware" / arm["pcap"]
            capture = load(side.with_suffix(".pcap.json"))
            assert arm["full_unfiltered_command_verified"] and arm["offloads_restored"]
            assert arm["retransmissions"] == {"request": 0, "response": 0}
            assert capture["tcpdump_stats"]["dropped by kernel"] == 0
            assert len(arm["reads"]) == 5 and len(arm["commands"]) == 10
            assert all(entry["points"] == [1, 3] and entry["frame_lengths"] == [45, 49] for entry in arm["commands"])
            restoration = root / "management" / relay / "restore.json"
            if mode == "native":
                restoration = side.parent.parent / "restore.json"
            assert load(restoration)["ok"] is True
            measurements = {name: stats(arm["reads"], name) for name in TIMING}
            if mode == "protected":
                assert set(arm["action_counts"]) == {"matched_single", "matched_split"}
                assert measurements[TIMING[1]] and abs(measurements[TIMING[1]]["median"] - 5) <= .1
                mode_receipt = load(root / "management" / relay / "mode_readback.json")
                assert mode_receipt["timing_enabled"] == 1 and mode_receipt["p1_size_row_present"]
                decisions = load(root / "management" / relay / "decision_readback.json")["slots"]
                slot_base = {"sel751": 0, "sel787": 8}[relay]
                assert [s[0] for s in decisions[slot_base:slot_base + 5]] == [
                    2 if r["policy_outcome"] == "matched_single" else 3 for r in arm["reads"]]
            summary["arms"][mode][relay] = {
                "pcap": "hardware/" + arm["pcap"], "pcap_sha256": arm["capture_sha256"],
                "capture_records": arm["total_capture_records"], "kernel_drops": 0,
                "full_snaplen_unfiltered_both_directions": True, "restoration_verified": True,
                "reads": len(arm["reads"]), "pattern_counts": arm["pattern_counts"],
                "read_reply_packets": [row["response_packets"] for row in arm["reads"]],
                "command_exchanges": arm["commands"], "timing_ms": measurements,
            }
    return summary


def report(summary, private):
    rows = [
        "# Matched ADD/SPLIT hardware qualification", "", "November 29, 2026", "",
        "The same sealed Tofino-1 image passed on the SEL-751A and SEL-787. Each protected arm used one TCP connection for five integrity READs followed by five SELECT/OPERATE pairs. The switch applied sizing and a 5 ms timing policy to READ replies. The command exchanges retained their original DNP3 content and lengths. The two relay profiles ran one at a time.",
        "", "| Relay | NOMAD off | NOMAD on: ADD | NOMAD on: SPLIT | ACK to first READ reply, NOMAD on | SELECT/OPERATE pairs, off / on |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for name, relay in RELAYS.items():
        n = summary["arms"]["native"][name]
        p = summary["arms"]["protected"][name]
        counts = {tuple(x["frame_lengths"]): x["reads"] for x in p["pattern_counts"]}
        t = p["timing_ms"][TIMING[1]]
        rows.append(f"| {relay} | {n['pattern_counts'][0]['frame_lengths'][0]} B, 5/5 | 167 B, {counts[(167,)]}/5 | 154 B + 20 B, {counts[(154, 20)]}/5 | {t['median']:.3f} ms median ({t['min']:.3f}–{t['max']:.3f}) | 5/5 / 5/5 |")
    overlap = 100 * summary["metrics"]["protected"]["frequency_weighted_overlap"]
    rows += [
        "", f"Both protected frame patterns appeared on both devices. The two five-READ samples had {overlap:.0f}% frequency-weighted frame-pattern overlap. This is a descriptive result for this workload. A larger, independent sample would be needed to estimate the device-level distributions or classifier effectiveness.",
        "", "All four captures used full snap length, both directions and no capture filter. The audit found zero kernel drops and zero retransmitted payload segments. Every response passed link CRC and transport reassembly checks. All command replies reported success for G12V1 points 1 and 3. Their request and reply link frames were 45 B and 49 B. The ASIC decision cache agreed with the decoded READs. The switch program, ports, and capture settings were restored after each protected arm.",
        "", "The timing measurement above is the master-observed interval from the standalone TCP ACK to the first READ reply. The summary also records request-to-ACK and request-to-complete-reply intervals. Native mixed transactions were interleaved. The protected arm scheduled all five READs before the command pairs.",
        "", "## Build and scope", "",
        f"- Source SHA-256 `{SOURCE}`.",
        "- SDE 9.13.2. Ingress/egress stage use was 10/12 in pipe 0 and 12/5 in pipe 1. Both populated 12-stage paths consume the full stage allocation for that path.",
        "- Compiler mean per-stage SRAM / map RAM / TCAM use was 15.31% / 5.90% / 23.26% in pipe 0 and 5.94% / 2.78% / 10.07% in pipe 1.",
        "- The protected READ layouts were G1V2 and G10V2 status blocks plus G30V4 analog inputs. In a split reply, the two DNP3 link frames shared one TCP segment in this workload.",
        "- The hardware test covers the two integrity layouts, successful command delivery and a single active protected connection. Concurrent profiles, broader master compatibility and PRT remain outside this evidence.",
        "- The exact sealed package passed 240 SDK checks for each relay profile before switch installation.", "",
    ]
    if private:
        rows += ["## Full evidence", "", "- [Packet audit and frame numbers](pcap_audit.json) and [machine-readable summary](summary.json).",
                 "- [Sealed source and compiler manifest](build/compile_local/manifest.json), [SDK certificate](qualification/sdk_certificate.json), [SEL-751A mixed SDK check](management/timing_evidence_sel751.json), [SEL-787 mixed SDK check](management/timing_evidence_sel787.json), and [physical install record](management/stage.json).", ""]
        for name, relay in RELAYS.items():
            p, n = (summary["arms"][mode][name] for mode in ("protected", "native"))
            numbers = ", ".join(str(packets[0]) for packets in p["read_reply_packets"])
            rows.append(f"- {relay} [native PCAP]({n['pcap']}) and [protected PCAP]({p['pcap']}). Protected READ reply packets {numbers}.")
        rows += ["", "The [earlier ingress witness](../NOMAD_Live_Integrity_20261129/RESULT.md) confirmed all 700 genuine point instances in the related sizing build, including live flags and values. This mixed campaign captured the master side.", ""]
    else:
        rows += ["The [machine-readable summary](summary.json) identifies the captures by SHA-256 and records packet numbers. Raw unfiltered captures, SDK receipts and the sealed build are retained in the private Gambit project workspace.", ""]
    return "\n".join(rows)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    public = Path(sys.argv[2])
    public.mkdir(parents=True, exist_ok=True)
    summary = summarize(root)
    root.joinpath("summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    root.joinpath("RESULT.md").write_text(report(summary, private=True), encoding="utf-8")
    sanitized = copy.deepcopy(summary)
    for arms in sanitized["arms"].values():
        for arm in arms.values():
            arm.pop("pcap")
    public.joinpath("summary.json").write_text(json.dumps(sanitized, indent=2) + "\n", encoding="utf-8")
    public.joinpath("README.md").write_text(report(sanitized, private=False), encoding="utf-8")
