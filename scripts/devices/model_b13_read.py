#!/usr/bin/env python3
"""Diagnostic model run of b13 (docs/B13_PLAN.md step 1): both profiled relays' real READ responses through b13.

Launched by scripts/devices/run_b13_diag.py (launch_model.sh + record_closure.py, as the gate launches drivers). Not
an admissible gate run: b13 is not the canonical package. One connection; for each relay, mixed then integrity,
twice, with the relay's captured native bytes re-sequenced to the master's request. Expected wire bytes are the
planner's prefix image (lin/padding_planner.py); for the SEL-751's shapes the planner must also equal b12's own
construction (read_policy_expect.construct). The SEL-787's own profile rows are added to the SEL-751 rows that
configure() installs: its integrity rows, with x's read_profile row selecting b13's pad_full787. Every response
must leave as one exact frame (PacketGate.exchange) and the master's ACK of the image must map back to the native.
"""
import hashlib
import json
import os
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODEL = ROOT / 'scripts/model'
sys.path[:0] = [str(MODEL), str(ROOT / 'scripts/checks'), str(ROOT / 'scripts/hardware'), str(ROOT / 'lin')]
import model_packets as mp  # noqa: E402
import model_policy as pol  # noqa: E402
import padding_planner as planner  # noqa: E402
import profile_rows  # noqa: E402

DEVICES = {'SEL-751': ROOT / 'devices/schweitzer_0030a7024ca2.json',
           'SEL-787': ROOT / 'devices/schweitzer_0030a7232fea.json'}
TARGET = {'mixed': 293, 'integrity': 294}
X_INTEGRITY_ACTION = {134: 'x_Egress.pad_full', 140: 'x_Egress.pad_full787'}     # b13's x actions by native size


def extra_rows(device, live):
    """The device's profile rows that the default (SEL-751) profile does not already install, x's integrity row
    mapped to b13's action for the device's integrity native."""
    default = set(map(repr, profile_rows.rows()))
    action = X_INTEGRITY_ACTION[device['identity']['natives']['integrity']['wire_octets']]
    out = []
    for table, key, act, data, prio in profile_rows.rows(device['profile']):
        if table in live and repr((table, key, act, data, prio)) not in default:
            out.append((table, key, action if act == 'x_Egress.pad_full' else act, data, prio))
    return out


class B13ReadGate(pol.PolicyGate):
    def configure(self):
        super().configure()
        live = profile_rows.runtime_tables()
        for name, path in DEVICES.items():
            for table, key, action, data, prio in extra_rows(json.loads(path.read_text()), live):
                self.m.add(table, dict(key), action, dict(data), prio)
                self.report.add('installed_%s_%s' % (name, table), action, action)    # a record, not a check

    def device_read(self, name, device, cls, cseq, nsq, wsq, k):
        request, _ = self.two_read_frames(cls, k, k & 63)            # the master's captured READ request
        native = pol.resequence(bytes.fromhex(device['identity']['natives'][cls]['native_hex']), 0,
                                0xC0 | (k & 15), dst=0x0100, src=0x0000)
        plan = planner.plan_padding(native, TARGET[cls], placement='prefix', padding_octet=0)
        self.add(name + '_plan', 'valid', plan['status'])
        image = bytes.fromhex(plan['output_hex'])
        if len(native) in mp.rp.SHAPES:                               # b12's construction for the SEL-751 shapes
            self.add(name + '_planner_equals_b12_construct', mp.rp.construct(native).hex(), image.hex())
        qlen = len(request)
        self.exchange(name + '_request', self.v.packet(24, cseq, wsq, payload=request),
                      self.v.packet(24, cseq, nsq, payload=request))
        self.exchange(name + '_server_ack', self.rs.ack_packet(seq=nsq, ack=cseq + qlen),
                      self.rs.ack_packet(seq=wsq, ack=cseq + qlen), reverse=True)
        got = self.exchange(name + '_response', self.v.packet(24, nsq, cseq + qlen, reverse=True, payload=native),
                            self.v.packet(24, wsq, cseq + qlen, reverse=True, payload=image), reverse=True)
        wire = mp.tcp_payload(got)
        self.add(name + '_frames', [len(f) for f in planner.split_frames(image)],
                 [len(f) for f in planner.split_frames(wire)])
        self.exchange(name + '_mapped_ack', self.v.packet(16, cseq + qlen, wsq + len(image)),
                      self.v.packet(16, cseq + qlen, nsq + len(native)))
        return cseq + qlen, nsq + len(native), wsq + len(image)

    def run_b13(self, rounds=2):
        cseq, nsq, wsq = self.handshake(100, 900, 'base_')
        k = 0
        for r in range(rounds):
            for dname, path in DEVICES.items():
                device = json.loads(path.read_text())
                for cls in ('mixed', 'integrity'):
                    cseq, nsq, wsq = self.device_read('r%d_%s_%s' % (r, dname, cls), device, cls, cseq, nsq, wsq, k)
                    k += 1
        self.close(cseq, nsq, wsq, 'close')


def model_main():
    h = mp.load('_b13_helpers', MODEL / 'model_drive_composite.py')
    cp = mp.load('_b13_cp', MODEL / 'cp.py')
    out = Path(os.environ['OUT'])
    report = h.Report(os.environ['PROG'], physical=False, scope='b13 diagnostic: both relays READ, prefix images',
                      driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    gate = None
    try:
        gate = B13ReadGate(report, h.Model(ports=[], enable=False), h, cp)
        gate.configure()
        gate.run_b13()
    except Exception:
        report.add('exception', 'none', traceback.format_exc(), ok=False)
    if gate is not None:
        import pcaptk
        for name, packets in gate.captures.items():
            pcaptk.write_pcap(str(out / (name + '.pcap')), packets)
    return 0 if report.finish(out / 'packet_results.json') else 1


if __name__ == '__main__':
    raise SystemExit(model_main())
