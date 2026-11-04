# DNP3 object maps of the SEL-751 and SEL-787 (4 Nov 2026, read-only, testbed lock held)

`read_maps.py` sent, per relay, one class 0 READ and one READ of event classes 1–3, and would have confirmed any
response that set CON. Output: `maps.json` (full application bytes).

- **Class 0:** the same shape on both relays.
  - Binary inputs g1v2: points 0–15. Point 0 is on (flags 0x81); the rest are off and online.
  - Binary output status g10v2: points 0–31, all off and online.
  - Analog inputs g30v4: 21 points on the SEL-751, 23 on the SEL-787.
  - IIN `80 00` (device restart).
- **Class 1–3:** a null response on both, so no events are pending.
- **Unsolicited:** none on connection or during the session.

So an OPERATE on CROB points 0–31 should change g10 status. Formby's PRT (OPERATE to the unsolicited event report)
additionally needs both relays to report that change as an event, and to send it unsolicited.
