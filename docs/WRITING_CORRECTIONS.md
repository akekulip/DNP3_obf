# Separately reviewable paper and presentation corrections

These drafts do not edit the paper or presentation. They preserve the current deck, footers, ordering, hidden slides and animations. Source details belong in the separate evidence report, not in a spoken script.

## Overview paragraph for the paper

We transform a response through protocol-defined units before applying timing control. The offline construction procedure first identifies the response's existing object types, qualifiers, index ranges and point widths. It then searches for an exact encoded target using those types, introducing another approved static type only when an existing-type construction cannot reach that target. The output preserves the original measurement octets and rebuilds transport segmentation, link framing and CRCs. These protocol dependencies constrain the construction; the units are not interchangeable bytes. Timing control subsequently applies one threshold relative to a matching genuine ACK commitment. This separation supports independent timing-only, size-only and combined configurations.

## Implementation correction

The physical two-pipe placement differs from the chronological response path. Pipe 0 contains N ingress and E egress, while pipe 1 contains T ingress and x egress. The supported response path is N → x → T → E. In c72, x already pads the supported READ responses before T, whereas E reframes SELECT/OPERATE responses after T. The offline candidate therefore targets control-response preparation in x while retaining final stream commitment and replay decisions in E. It also adds a bounded two-piece READ profile; neither this broader profile nor a new stage/resource result can be claimed until its receiver, compiler and model gates pass.

## Split-response correction

A DNP3 application fragment can span several complete link frames and existing TCP pieces. The initial offline profile preserves the archived native pieces of 292 and 85 bytes and constructs prepared pieces of 316 and 93 bytes. It retains one application header and permits an original point value to continue across complete link frames. It does not move original application bytes between the input TCP children. Both children share one ACK-to-release threshold; the second child does not receive another D. A late second piece contributes directly to response-completion timing. Confirmation-dependent application-fragment series and arbitrary TCP cuts within link frames remain outside this initial P4 profile.

## Evaluation correction

The central evaluation is the movement and spread of CLRT distributions around configured targets. READ, SELECT and OPERATE identify workload groups from a single SEL-751; their classification accuracy is not a substitute for evaluating device timing signatures. Eight-exchange mean–variance windows show that the combined configuration moves the groups' timing centres toward D. The original plots use separate panel scales and descriptive two-standard-deviation ellipses, which must not be interpreted as confidence regions. These single-relay results demonstrate timing reshaping and do not establish multi-device identification performance.

Latency and traffic are measured costs. Absolute pooled request-to-completion percentiles must remain distinct from the mean paired block-percentile differences in the original added-latency figure. The original polling-rate figure describes achieved workload cadence per connection. Payload, captured-frame and estimated wire-occupancy increases use separate denominators. No new hardware precision or capacity claim follows from the offline model or software endpoints.

## Natural spoken paragraphs

“There is one correction I want to make to the implementation picture. The physical pipe numbers are not the order in which the response is processed. Our READ padding already happens before timing control. The remaining change is to prepare the control response earlier as well, while leaving the final stream decision where it belongs.”

“Dr. Lin's procedure starts with the objects that are already in the response. We work out the increase we need and look for a valid construction using those object types first. If that cannot reach the target, we consider another approved type. The extra bytes must be declared by the protocol, and the framing and CRCs must match the result.”

“The split response is an important case. One application response can arrive in two TCP pieces, and a measurement can continue across the link-frame boundary. We need to preserve those original bytes, pad both pieces and keep one timing threshold for the response. We are not giving the second piece another delay.”

“Here we are looking at CLRT. The colours tell us which workload produced each timing window. They do not turn the experiment into a device classifier. The useful result is that the protected timing centres move towards the value we configure, even though the relay's native operations have different timing.”

“Each point summarizes eight exchanges. The centre is a mean, which is different from the medians we showed earlier. The ellipses describe spread, and the two panels use different scales. So I would compare the values on the axes before comparing the apparent widths.”

“There is a cost to moving the response timing. The latency figure keeps the full delay sweep and its uncertainty. The polling figure then shows what the sequential workload achieved on one connection. That is the workload's cadence, rather than a claim about the switch's forwarding capacity.”

“For a split response, the first arriving piece and the completed response are different observations. In our archived software trace, the second piece often arrived about forty-one milliseconds after the first. We can see an acknowledgement between them, but we have not established the cause of that gap. We need to keep completion timing visible so that the first piece alone does not make the result look better than it is.”

“The current figures come from the retained c72 hardware measurements. The new construction is being checked offline. I will keep those two kinds of evidence separate, because passing a compiler or model check does not establish fresh hardware timing performance.”

## Claims to hold until their gates pass

- The new planner's reserved-index policy is a fixture policy, not proof that an unchanged receiver ignores or accepts those indices.
- The structural 377→409 construction is not receiver acceptance, correct TCP progress, or a compiled P4 result.
- Moving reconstruction before T must preserve E's nongrant and replay behavior; connection enablement alone is insufficient authority.
- A shared D is an eligibility threshold, not a guarantee that a late complete response finishes at D.
- Known connection-start, control-response recovery/wrap and window/keepalive limitations remain visible.
- No new physical testbed traffic or hardware qualification is part of this phase.
