# Runtime device profiles (step 1 of docs/DEFENDED_TWO_RELAY_PLAN.md)

`scripts/devices/profile_devices.py probe --output devices/` discovers every DNP3 device on the relay leg
(192.168.10.0/24, over Vision's 25G link behind the Tofino) and profiles each one. It is read-only, and it holds the
testbed lock. `scripts/devices/probe_agent.py` lists everything it sends. The output:

- `observations_<time>.json`: the raw first contact with every device. That covers the ARP answers, the link-status
  scan, every READ response's bytes and the captured TCP segments, classified as separate or piggybacked ACKs.
- `<vendor>_<mac>.json`: one profile per device.
  - `profile`: `scripts/model/device_profile.json`'s schema with the device's measured response sizes and first
    object. `scripts/model/profile_rows.py` serializes it into the switch's profile tables.
  - `identity`: IP, MAC, link address, ACK case, class 0 object map, and the native responses.
  - `images`: Dr. Lin's padding plan to the common targets, mixed 293 and integrity 294 (padding 0x00). The
    `switch` fields are the action data for b13's runtime image tables.
  - `defendable`, with `problems` naming the reason when it is false.
- `index.json`: one line per device, plus the switch's loaded `bf_switchd` program, which the relay leg crosses
  (read-only `pgrep` on the switch).

The reviewed run on 4 Nov 2026 found the following (`observations_20261104T155525.json`; the earlier
`observations_20261104T154132.json` came from the pre-review code). The switch was on production
`case4_response_path`. The SELECT/OPERATE response size, 49, is derived from the guarded CROB request, which it
echoes; no SELECT is sent.

| Device | IP | MAC | Link | ACK | Natives (mixed, integrity) | Integrity image |
|---|---|---|---|---|---|---|
| SEL-751 | 192.168.10.7 | 00:30:a7:02:4c:a2 | 0 | separate | 91, 134 | 160 + 134 |
| SEL-787 | 192.168.10.8 | 00:30:a7:23:2f:ea | 0 | separate | 91, 140 | 154 + 140 |

The SEL-751's built profile serializes to exactly the rows of today's `device_profile.json`.

Timestamps in the observations are Vision's kernel software receive times. The NIC's adaptive interrupt
coalescing (about 50 us) quantizes gaps below about 0.1 ms. The profile uses them only to classify ACKs as
separate or piggybacked, which is a millisecond-scale distinction.

These files live here, not in `scripts/model/` or `tests/fixtures/vectors/`, on purpose: every JSON file in those
two folders enters every model-gate closure.
