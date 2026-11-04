# SEL-787 first DNP3 contact (4 Nov 2026, read-only, Philip approved)

The SEL-787 sits at 192.168.10.8 (MAC `00:30:a7:23:2f:ea`), on the relay-leg switch behind Tofino dp64. Vision
(192.168.10.1) reaches it through the production program `case4_response_path`.

- `sel787_probe.py`: the script run 01 used. It sends only a TCP connect, Request Link Status (FC 9), class 0 READ
  (g60v1, qualifier 06), an application CONFIRM if a response sets CON, and a close.
- `report.json`, `run.json`, `stderr.txt`: run 01. The testbed `active.lock` was held and ownership was inactive and
  safe.
  - TCP 20000 accepted the connection.
  - The relay then closed it itself 2.3 ms after its SYN-ACK, before any DNP3 frame was sent. That is the SEL-751's
    old signature for a master IP it does not allow.
- `probe_v2.py`: the next run's script, not yet run. It sends the same frames as run 01.
  - Its capture records both directions, which run 01 missed for Vision's own segments.
  - For each READ it reports whether the relay's first acknowledging segment is a bare ACK (separate; CLRT measured)
    or carries the response (piggybacked).
  - It is ready to run once the relay's DNP3 session admits master 192.168.10.1 (`DNPIP1`).
