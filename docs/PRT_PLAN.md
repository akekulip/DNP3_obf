# PRT measurement: deferred (Philip, 4 Nov 2026: "we can do only CLRT for now and consider PRT later")

Formby et al. (NDSS 2016, Sec. IV-B) measure the operation time, which the paper calls PRT. It runs from the OPERATE
command to the unsolicited response reporting the event change (their method 1), or to the event's SER timestamp
(method 2, which needs synchronized clocks). Their devices were two latching relays wired to an SEL-751A's outputs.

**State on 4 Nov.**
- Both relays expose binary outputs 0–31 (`results/hardware/native/relay_maps_20261104_01/`).
- Philip: every point on both relays is safe; none triggers a physical event.
- Neither relay currently sends unsolicited responses, and no events were pending.
- With nothing wired to the outputs, PRT here would measure each relay's internal command-to-event-report path, not a
  mechanical operation.

**What it needs at the relays.** The two requirements follow from Formby's method (unsolicited responses, Sec. IV-B,
read from the paper on 4 Nov). The relay setting names are **UNVERIFIED**: they came from memory, not from a source.
Before any change at a relay, read the real names and values from the relay's `SHO P 1` output or the SEL-787 /
SEL-751 instruction manuals, and record them here with that source.
- Unsolicited reporting on for the DNP session. The setting name is UNVERIFIED (`UNSOL1` was given from memory).
- A class for binary events. The setting name is UNVERIFIED (`ECLASSB1` was given from memory).
- An event for the operated point. If an OPERATE on binary output 1 produces none, that bit may need to be added to
  the DNP binary-input map.

**Planned run (needs Philip's sign-off before anything is sent).**
1. Per relay: Enable Unsolicited (FC 20). The response shows whether the settings are in place. Then Disable
   Unsolicited (FC 21).
2. 64 SELECT+OPERATE pairs per relay on point 1 (inside the SEL-751's guarded set {1,3}), alternating latch on and
   latch off, at least 2 s apart, with the relays interleaved.
   - PRT is OPERATE request to the unsolicited event report, at Vision's NIC (method 1).
   - The OPERATE response's CLRT is recorded too.
   - Every unsolicited response is confirmed. The run ends with point 1 off and unsolicited disabled.
3. The same two Formby analyses as for CLRT: naive Bayes on 200-bin signatures (`device_fingerprint.py`), and the
   full-covariance GMM on (mean, variance) (`device_clustering.py`).

## Standing rule: nothing from memory (Philip, 2026-11-04)

"Do not manufacture or report anything from memory. Remember everything will be peer reviewed and reproduced."
- Every number, setting name, file:line, behaviour or method in a deliverable traces to a command run in the session
  (its output saved in the repo), a file read (cited path:line), or an external source actually opened.
- Memory notes, training knowledge and subagent summaries are leads, re-checked before use; never evidence.
- Anything unchecked is omitted or marked UNVERIFIED, with the check that would settle it.
- Every artifact records its command, its inputs (sha256) and its outputs. Figures and tables come from committed
  scripts on committed data, never typed in.
