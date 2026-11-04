# Private T diagnostic evidence

This diagnostic injects prepared private events directly into compiled T. It
does not exercise N/x/E, DNP3 reconstruction, TCP mapping, real endpoint
progress, or hardware timing. The qualifying 17-driver gate remains separate.

The first T implementation compiled but used nine p1 ingress stages and failed
the eight-stage gate. The second and third checkpoints use the existing
completion bank for the pending-first phase. The third source
`340885b1ddb808c3646b9089cebcdb11a7bc05ff9200dc3b1abc5614efabebc1`
compiled with SDE 9.13.2 at p0 ingress/egress 10/10 and p1 8/4.

## First model run: failed diagnostic

`results/models/lin_T_private_01/two_piece_T_diagnostic.json` records a failed
first case (D=5 ms). The final-child admission-to-release delay was
17,499,648 ns, violating the diagnostic's original assertion that it be less
than D. This run remains failed. Its complete SDK log is retained, and
`evidence/t_private_01.parsed_ingress.json` was derived from that log without
changing it.

The trace contains one matching genuine ACK commitment at clock unit 44,941,406.
The first response releases at 44,995,116. The late final child is admitted at
46,289,062 and releases on its first held return at 46,357,420. Units are 256 ns.
That return itself took 17.5 ms through the software model/host reflector. The
upper latency assertion therefore mixes the threshold policy with traversal
time. This observation does not qualify a latency bound or prove how silicon
would schedule the packet.

## Revised diagnostic contract

The revised driver reports admission-to-release latency and whether it is
below D as observations. It checks that the original ACK timestamp remains
unchanged and that the final child releases on the first observed held return
eligible under that original threshold. It retains the one-commit count,
shared-threshold, release-order, pending/completed replay and state-preservation
checks. All raw ingress observations are written before timing assertions,
and failure paths preserve the available trace.

These checks combine compiled execution with source checks of the single
anchor's use. Where traversal already exceeds D, release timing alone cannot
distinguish a hypothetical new D from the original D. No model result should
be described as hardware timing precision, an upper latency bound, or complete
two-piece qualification.
