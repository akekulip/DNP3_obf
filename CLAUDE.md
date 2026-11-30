# Current DNP3 operating rules

## Current lab implementation · November 30, 2026

The current one-Tofino fixed-profile lab image is `p4/matched_integrity/metadata_candidate.p4` (SHA-256 `7ac58866…`). Generate it from the sealed matched source using `scripts/matched_integrity/build_metadata.py`; its [hardware and SDK record](results/matched_metadata_hardware_20261130/README.md) is indexed by `results/current.json`. It validates the incoming TCP checksum, bounds held ACK/reply expiry, and normalizes protected atomic IPv4 IDs. Its admission covers two captured integrity READ layouts, and it inserts synthetic points. The unchanged production-master and device-indistinguishability claims are **not** established. The preceding `safety_candidate.p4` and older `response_only.p4` are historical evidence. The bullets below naming `p4/response_only.p4` and the guarded SEL-751 profile apply to the earlier fixed-target line (c72, b13).

Read `PLAN.md` and `HANDOVER.md`. This file holds stable rules, not a second status history.

- Fixed-target line editable dataplane source: `p4/response_only.p4`. Build inputs are immutable snapshots of this file.
- Use explicit candidate/build identities. Never pick a candidate merely because its directory sorts last.
- Fixed-target line endpoint/profile: guarded SEL-751, response-ready ACK followed by D-delayed response, no OPERATE J.
- The four arms use one binary with runtime T/padding settings. Timing parameters remain gap/budget/enabled.
- No CLRT precision criterion. Report CLRT by class; keep piggyback exchanges separate.
- The fingerprinting adversary (Formby et al.) classifies the DEVICE or device type from CLRT/PRT. The operation
  (READ/SELECT/OPERATE) is plaintext and is only a conditioning variable. Never build, plot or report a classifier whose
  target is the operation as the threat model; check the label set first (Philip, 2026-11-04).
- Nothing from memory (Philip, 2026-11-04): "do not manufacture or report anything from memory. Remember everything
  will be peer reviewed and reproduced." Every number, setting name, file:line, behaviour or method in code, docs,
  commits or reports must trace to a command run (output saved), a file read (cited path:line), or an external source
  actually opened. Memory, training knowledge and subagent summaries are leads to re-check, never evidence. Anything
  unchecked is omitted or marked UNVERIFIED with the check that settles it. Artifacts record command, input sha256
  and outputs; figures and tables come from committed scripts on committed data.
- Derive CROB status from captured bytes; a delivered TIMEOUT is transport evidence and application failure.
- Receiver captures do not prove switch-emission boundaries, departure timing or physical-event protection.
- `Archive/`, old plans, recovered memory and dated reports are historical data, not current authority.
- Work on main. Preserve Git history. The user authorized updating Gambit/GitHub with the current one-Tofino code and evidence; do not rewrite history.
- Use explicit staging paths. Author and committer: akekulip <akekulip@gmail.com>; no co-author trailers.
- Preserve unrelated work and private agent/runtime state. Do not execute historical cleanup scripts.
- Follow existing guarded ownership, freeze, point restrictions and independent restoration procedures.
- The current user approved one fresh ten-block SEL-751 matrix only after the final candidate meets PLAN gates.
  Guarded points remain {1,3}. Stop writes on unsafe restoration/ownership; no rerun-until-pass campaigns.
- Keep manuscript content and used figure bytes unchanged during relocation; use the protected-text gate.
- Keep WORKING_NOTES.md as a short current-task journal with links to results, not another authority narrative.

Current-source questions are resolved from code, compiled artifacts and bound run evidence. A paper symbol or old
agent attribution does not create a requirement. Each expensive experiment must state its observable, mechanism,
and falsifying check before running.
