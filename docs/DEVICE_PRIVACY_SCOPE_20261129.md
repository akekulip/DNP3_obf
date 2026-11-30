# Device privacy is a distributional test

The objective is to make the relay model hard to infer from a passive trace of
the **same request workload**. No single target frame size is required. For a
specified observer feature set, the test compares the conditional distributions
of entire response events from the SEL-751A and SEL-787. The event includes
the frame-length sequence, response completion, and timing intervals; successive
events on one TCP connection are not independent samples.

For two equally likely relay models and one observed feature value, the best
possible classifier has balanced accuracy `(1 + TV(P751, P787)) / 2`, where TV
is total variation distance between the two feature distributions. This is a
definition of the *population* limit, not an estimate from a ten-READ trace.
The [current audit](../results/matched_master_replay_20261129/observer.json)
finds empirical TV 0.20 for one READ's link-frame pattern, yielding **0.60
in-sample** best-pattern accuracy. With only one protected connection and ten
READs per relay, that number cannot establish future indistinguishability.
The observed 5 ms ACK-to-first-response interval is also only one timing feature:
request-to-ACK, request-to-complete, and SELECT/OPERATE timing remain different.

The [30 November one-Tofino rerun](../results/matched_metadata_hardware_20261130/README.md)
closed the tested TCP-checksum, held-packet fallback, and IPv4 ID implementation
gaps. All 63 protected relay-origin packets per arm now have DF and IPv4 ID
zero. It did not close the observer gap: protected request-to-ACK medians were
7.711 versus 2.782 ms, TCP timestamp residues remain 14 versus 0 modulo 30,
and genuine plaintext values remain visible. Ten READs per relay still cannot
estimate privacy on independent sessions. Its frame-pattern counts alone give
empirical TV 0.10 and in-sample one-READ accuracy 0.55; these numbers do not
include the still-separating timing, metadata, or DNP3 content.

## Which observer can be defended?

| Observer sees | Current evidence | Consequence |
| --- | --- | --- |
| Frame lengths/count and event timing | Both protected arms produce ADD and SPLIT; the ACK-to-first-READ gap is tight. Other intervals differ. | Evaluate on held-out *connections* after defining the full feature set. Do not infer privacy from one overlapping length. |
| Plaintext DNP3 objects and values | Every protected SEL-751A READ reports G30V4 points 21–22 as `(0, 0)`; the SEL-787 reports genuine `(10, 60)`. | These captures identify the relay model even when lengths match. |
| TCP/IP fields | The [hash-bound full-PCAP audit](../results/matched_master_replay_20261129/transport_identifiers.json) finds distinct relay IP addresses, TCP timestamp residues modulo 30 of 14 and 0, and SYN-ACK IPv4 IDs of 511 and 49297 (SEL-751A / SEL-787). | A model-fingerprinting study must define whether source addresses are known identities and exclude them from model features; timestamp and ID behavior still needs measurement. |

With one switch at the outstation, unchanged endpoints, and genuine values
delivered to the master, a passive observer on the same plaintext path sees
those values too. If a genuine measurement uniquely distinguishes the two
devices, no choice of ADD/SPLIT probability or frame size can make the full
plaintext traces indistinguishable. This is a boundary of the stated
architecture, not a gap that a larger target can fix. A size/timing-side-channel
claim is possible, but it must say which fields the observer uses.

## Receiver compatibility gate

The one-Tofino captures preserve each genuine point. A replay-configured
OpenDNP3 test master accepted all 20 protected READs when it used the captured integrity
request. It also accepted all 20 when it explicitly requested **G1V2 point 0
only**. In that explicit-range replay, all 70 added-point callbacks reached
the application handler. Thus protocol acceptance is established for this
stack under the replay settings; automatic ignoring of unrequested points is false at the callback
boundary. Database, alarm, and historian behavior of an operator master remain
untested. Until that receiver test passes, synthetic points cannot be called
plug and play.

## Next acceptance criteria

1. Keep one physical Tofino at the outstation and leave the master and both
   relays unchanged. A passive ingress mirror is capture only.
2. State the observer's feature set before tuning the policy. Evaluate relay
   model prediction on held-out TCP connections and independent capture
   sessions, with the same READ workload and command cadence for each relay.
   Report frame patterns, all three READ intervals, SELECT/OPERATE intervals,
   TCP/IP metadata, and confidence intervals. Split training and testing by
   connection or session, never by packets from the same connection.
3. Test any candidate size policy with a configured master. Require every
   genuine point and flag once, no unexpected point state, no alarms or
   historian writes caused by protection, and successful READ/SELECT/OPERATE.
4. For physical response timing, measure the feedback transition after an
   actual command; successful command replies alone do not establish PRT.
5. Keep padding free of new measurement indices for a plug-and-play claim.
   The [16 no-synthetic-point OpenDNP3 replays](../results/representation_master_20261130/README.md)
   demonstrate an offline qualifier-width option; they do not establish P4
   resource fit or configured-master database behavior.

These are separate evidence gates. Passing a checksum, decoder, SDK model, or
local replay does not substitute for a protected hardware run or an operator
master compatibility result.
