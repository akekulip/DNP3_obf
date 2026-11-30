# What an unchanged DNP3 master does with added points

The current hardware image adds ONLINE G1V2 and G10V2 point 1024 to protected integrity READ replies. It also adds zero-valued G30V4 points 21–22 to the SEL-751A's reply. Those indices are new measurements from the master's perspective. The lab's custom master accepts this profile, but that result does **not** establish that an unchanged production master ignores the added points.

An integrity READ asks broadly for class data, rather than naming every static point index. Master implementations still decide what to do with each received index. The [OpenDNP3 master guide](https://github.com/dnp3/opendnp3-guide/blob/master/docs/api/masters.md#isoehandler) passes every decoded indexed value to an application handler. The [Ignition DNP3 driver guide](https://www.docs.inductiveautomation.com/docs/7.9/opc-ua-and-device-connections/dnp/dnp3#browsing-dnp3-points) says it maps supported returned points into its OPC namespace after an integrity poll. A configured master could instead discard, log, or reject an unknown index. This is a receiver policy, not a DNP3 guarantee. An outstation IIN error about an invalid **request** does not answer what a master does with an extra point in a valid **response**.

The repository's older test master deliberately distinguishes padding indices at or above 1024 from genuine points ([validator](../scripts/hardware/active_harness/dnp3_codec.py)). This makes it useful for checking the current test image, but unsuitable as the sole plug-and-play interoperability test. The inserted SEL-751A G30V4 points 21–22 need particular care: they sit next to genuine points, so a master cannot identify them by the reserved 1024 range.

An [offline replay of the actual one-Tofino captures](../results/matched_master_replay_20261129/README.md) into OpenDNP3 accepted all 40 READs. Its SOE application callback received every added point, including indices 1024 and SEL-751A G30V4 21–22. This verifies protocol acceptance for one independent master, while showing that the library does not discard the extra points before its application handler. It does not predict a configured control-room application's database or alarm behavior.

In a separate explicit-range replay, that master asked for G1V2 point 0 only.
All 20 protected tasks still succeeded, and its callback received the 70
added points across the two relays as well as objects from other groups. The
master did **not** automatically suppress unrequested points before the
application callback. This is an observed library behavior, not a claim that
every master stores or displays the extra points.

## A no-synthetic-point size probe

IEEE 1815-2012 Tables 4-7 and 4-8 list both qualifier `0x00` (8-bit start/stop) and qualifier `0x01` (16-bit start/stop) for static objects. Replacing one `0x00` range with `0x01` adds two header bytes without changing the group's variation, point indices, point count, values, or flags. Both are preferred static-response encodings in the standard. Actual master support still has to be checked.

Run `python scripts/analysis/representation_padding_probe.py` in a checkout containing the committed 29 November native observations. It reads ten native READs from each relay, recodes only the SEL-751A G1V2 and G10V2 range headers, rebuilds and CRC-checks the link frame, and compares every decoded point and raw value. The current repository READ validator accepts the recoded applications. The recorded result is:

| Relay | Native application / link | Recoded application / link | Added measurements |
| --- | ---: | ---: | ---: |
| SEL-751A | 109 / 134 B | 113 / 140 B | 0 |
| SEL-787 | 113 / 140 B | 113 / 140 B | 0 |

This is an **offline representation experiment**, not an implementation in P4 and not a production-master test. It equalizes link size for this one integrity READ. A DNP3-parsing observer can still distinguish the qualifier choices, point counts, and plaintext values. A size-only observer sees equal 140 B frames in this example. Its overhead is four application bytes plus the link-layer CRC block boundary, or six link bytes, on the SEL-751A.

On 30 November, the [eight-mask receiver replay](../results/representation_master_20261130/README.md)
tested each relay's captured native READ with every combination of G1V2,
G10V2, and G30V4 qualifier widths. All 16 READs completed in OpenDNP3 with
the original point indices and values and zero link/transport errors. No
synthetic point was delivered. This establishes receiver acceptance only for
the replayed test stack. Uniformly drawing from all eight masks does not make
the relay size distributions equal, and the current Tofino image still uses
synthetic ADD/SPLIT points. The no-synthetic-point rewrite has not been
compiled or run on hardware.

## Receiver test required before a plug-and-play claim

Use an unchanged master and unchanged relay configuration. Compare (1) native response, (2) the current synthetic-point ADD/SPLIT response, and (3) the representation-only response. For each, record task outcome, point map before and after, alarms, historian writes, response parsing errors, and whether all genuine values and flags were delivered once. Include an explicit-range READ as well as an integrity READ. A custom parser or Wireshark decoding alone cannot establish production compatibility.

If the master exposes or rejects added measurements, the current synthetic-point policy does not meet the plug-and-play requirement. Encoding-only changes and SPLIT remain candidates, but their size and fingerprinting effects need separate qualification. With plaintext DNP3 and unchanged endpoints, a passive parser can still see genuine point indices and values; a claim of complete device indistinguishability cannot follow from size matching alone.
