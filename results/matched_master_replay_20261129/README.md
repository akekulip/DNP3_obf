# What an OpenDNP3 replay master received

This is an **offline localhost replay** of the DNP3 link bytes from the 29 Nov
one-Tofino hardware captures. The switch and relays were not contacted for this
test. Each of the four arms ran in a separate Python process on Gambit with
Python 3.8.10 and pydnp3 0.1.0 (OpenDNP3 2.x binding). The existing
`scripts/analysis/opendnp3_wrap_check.py` replay server and master were reused.
This is a test master configured to suppress startup scans and to ignore the
captured device-restart indication; it is not the unchanged operator master.
Only a response's application sequence nibble and its first data-block CRC
changed where the live OpenDNP3 scan used a different sequence. The replay
reports list every changed byte and the original capture packet numbers.

| Captured arm | READ tasks accepted | Added-point callbacks | Transport/link errors |
| --- | ---: | ---: | ---: |
| SEL-751A, off | 10/10 | 0 | 0 |
| SEL-787, off | 10/10 | 0 | 0 |
| SEL-751A, protected | 10/10 | 46 | 0 |
| SEL-787, protected | 10/10 | 24 | 0 |

The protected replies were valid to this independent master. **The added
points were delivered to its application callback.** The callback received
G1V2 and G10V2 index 1024 on every protected READ; it also received the
SEL-751A's invented G30V4 indices 21 and 22, and G30V4 index 1024 on ADD.
No master point database, alarm rules, or historian was configured in this
replay. It does not establish what a deployed master application will store,
ignore, alarm on, or reject. It contradicts the assumption that an
"unconfigured master" necessarily discards these points before application
code sees them.

An additional replay made the OpenDNP3 master request **only G1V2 point 0**
on each scan, while the local outstation replayed the retained protected READ
reply bytes. All 10 scans per relay completed successfully, with zero recorded
link or transport errors. The same 46 and 24 added-point callbacks arrived,
along with the unrequested G10V2 and G30V4 objects. The two
`explicit_both_*.json` reports bind every reply to the original PCAP packet
numbers and record the live request policy. This directly tests an
unrequested-point case for OpenDNP3; it still does not show how an operator
application with a configured database treats those callbacks.

The [observer audit](observer.json) joins the hardware audit and replay reports
by capture hash and packet number. For a single READ, the empirical frame
pattern distributions were `6 ADD / 4 SPLIT` and `4 ADD / 6 SPLIT`, with total
variation 0.20 and an in-sample optimal size-pattern accuracy of 0.60. This is
descriptive: each protected arm is one connection with ten READs. It is not a
held-out estimate of future classifier accuracy or equal random probabilities.

The same protected captures do not flatten all timing intervals. Median
request-to-ACK was 3.365 ms versus 5.195 ms for READ, and median SELECT
ACK-to-reply was 1.082 ms versus 2.374 ms (SEL-751A / SEL-787). These are
ten observations per relay and operation on one connection, not a trained
device-fingerprinting result. The [observer audit](observer.json) records all
three intervals for READ, SELECT and OPERATE.

The master callbacks show a stronger remaining identifier. In all ten
protected SEL-751A READs, G30V4 points 21 and 22 were `(0, 0)`; in all ten
SEL-787 READs they were genuine `(10, 60)`. A plaintext observer separates
all 20 observed replies by those values, even when frame patterns coincide.
Under the requirement to preserve genuine values and leave both endpoints
unchanged, a switch at the outstation cannot hide a distinguishing genuine
value from a passive observer who sees the same plaintext bytes as the master.
This is an observation-model limit, not a target-size problem.

The [transport identifier audit](transport_identifiers.json) independently
re-decoded the full master PCAPs and checked their SHA-256 hashes against the
hardware audit. The relay IP addresses are different, as expected on this
bench; they cannot be treated as a model feature in a meaningful fingerprinting
test. The protected SEL-751A packets had TCP timestamp values
congruent to 14 modulo 30; SEL-787 had 0 modulo 30. Their SYN-ACK IPv4 IDs
were 511 and 49297. This is descriptive evidence from one connection per
relay. It shows that a passive observer using TCP/IP fields still has device
information even if a size-only feature overlaps. The metadata candidate is
separate from the hardware-tested image and is not counted as a fix here.

To reproduce on Gambit, from the repo root, run each replay in its own process:

```bash
for relay in sel751 sel787; do
  for mode in off both; do
    python3 -B scripts/analysis/matched_master_replay.py \
      --relay "$relay" --mode "$mode" \
      --output "results/matched_master_replay_20261129/matched_master_${mode}_${relay}.json"
  done
done
for relay in sel751 sel787; do
  python3 -B scripts/analysis/matched_master_replay.py \
    --relay "$relay" --mode both --request-policy explicit \
    --output "results/matched_master_replay_20261129/explicit_both_${relay}.json"
done
python3 scripts/analysis/matched_observer_audit.py \
  --output results/matched_master_replay_20261129/observer.json
python3 scripts/analysis/matched_transport_audit.py \
  --output results/matched_master_replay_20261129/transport_identifiers.json
```

The master replay is evidence of protocol acceptance and callback delivery.
The separate hardware report in
[`results/matched_safety_hardware_20261129/README.md`](../matched_safety_hardware_20261129/README.md)
is evidence of what the one Tofino emitted. The two evidence classes are kept
separate.
