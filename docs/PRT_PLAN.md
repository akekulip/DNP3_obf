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

**What it needs at the relays.** Setting names are from the SEL-7xx family, unverified on these models; check with
`SHO P 1`.
- Unsolicited reporting on for DNP session 1 (`UNSOL1 = Y`).
- A class for binary events (`ECLASSB1 = 1`).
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
