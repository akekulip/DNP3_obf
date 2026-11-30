"""Validate a compiled matched-integrity program inside the isolated Tofino SDK model."""

import argparse
import json
import os
from pathlib import Path
import sys
import traceback

import mixed_sdk_driver as sdk
from matched_probe import legacy, validate_reply
from qualified import PLAN, decoded, mutate_fixture, validate_case


DECISION_REGISTERS = {'p1.t_Ingress.matched_decisions', 'p1.x_Egress.matched_decisions'}
CONSTANTS = {'p0.n_Ingress.read_request_full_profile', 'p0.n_Ingress.read_response_profile'}


def native_fixtures(path, relay):
    evidence = sdk.read_json(path)
    rows = evidence['rows']
    if not evidence['ok'] or evidence['relay'] != relay or len(rows) != 5:
        raise ValueError('Expected the five successful fresh native observations for this relay')
    cases = []
    for sequence, row in enumerate(rows):
        request = bytes.fromhex(row['request_hex'])
        native = bytes.fromhex(row['response_hex'])
        lengths, app = decoded(native)
        validate_reply(app, lengths, relay, 'native')
        if request != legacy.integrity_read_frame(sequence) or app[0] != 0xc0 + sequence:
            raise ValueError('Captured integrity READ or application sequence differs')
        cases.append((sequence, request, native))
    return cases


class ModelChecks:
    def __init__(self, relay, report, helpers, tcp, wire_check, decision_register):
        self.relay_id = relay
        self.report = report
        self.decision_register = decision_register
        self.h, self.tcp, self.wire_check = helpers, tcp, wire_check
        tcp.configure_helpers(helpers)
        self.model = helpers.Model(ports=[], enable=False)
        ip, mac = sdk.RELAYS[relay]
        self.master = helpers.MASTER
        self.relay = helpers.rp.Endpoint(ip, helpers.OUTSTATION.port, helpers.OUTSTATION.dev_port)
        self.relay_mac = bytes.fromhex(mac)
        self.ports = [self.master.dev_port, self.relay.dev_port]
        self.cases = []

    def check(self, label, expected, actual, **details):
        if not self.report.add(label, expected, actual, **details):
            raise ValueError(label)

    def configure(self):
        h, model = self.h, self.model
        cp = h.cp
        master, relay, lap = self.master, self.relay, h.PM.n_ack_return
        model.enable_ports(self.ports + h.FRONT_LOOPS)
        model.enable_ports([p for p in h.LOOP_PORTS if p not in h.FRONT_LOOPS])
        self.reflectors = [h.Reflector(p) for p in h.FRONT_LOOPS]
        for reflector in self.reflectors:
            reflector.start()
        nrows = (cp.n_ports_rows(master.dev_port, relay.dev_port, master.ip_int, relay.ip_int, n_ack_return=lap)
                 + cp.n_connection_rows(relay, master, n_ack_return=lap) + cp.n_read_rows(relay, master))
        rows = [('p0.n_' + t, k, 'n_' + a, d, p) for t,k,a,d,p in nrows]
        rows += [('p0.r_' + t, k, 'r_' + a, d, p) for t,k,a,d,p in
                 cp.e_conn_rows(0, relay, master, pad_enable=True, n_ack_return=lap)]
        rows += cp.e_parser_rows(master, relay, n_ack_return=lap) + cp.p1_pad_rows(relay, master, True)
        names = set(model.info.table_name_list_get())
        skip = sdk.CONTROL_ONLY | CONSTANTS | ({'p0.n_Ingress.data_connection'} - names)
        for table, keys, action, data, priority in rows:
            if table not in skip:
                model.add(table, dict(keys), action, dict(data), priority)
        mirror = model.table('$mirror.cfg', raw=True)
        gc = h.gc
        mirror.entry_add(model.target, [mirror.make_key([gc.KeyTuple('$sid', h.SID)])],
                         [mirror.make_data([gc.DataTuple('$direction', str_val='INGRESS'),
                                            gc.DataTuple('$ucast_egress_port', h.PKTGEN_RETURN),
                                            gc.DataTuple('$ucast_egress_port_valid', bool_val=True),
                                            gc.DataTuple('$session_enable', bool_val=True)], '$normal')])
        model.set_default('p1.t_Ingress.params', 't_Ingress.set_params',
                          dict(gap=sdk.GAP_NS, budget=240000, enabled=0))

    def packet(self, flags, seq, ack=0, reverse=False, **kwargs):
        master, relay = self.master, self.relay
        pair = (master.ip_int, relay.ip_int, master.port, relay.port)
        frame = self.h.vectors.packet(flags, seq, ack, reverse=reverse, tuple4=pair, **kwargs)
        master_mac = bytes.fromhex('3cfdfecc5dc0')
        addresses = master_mac + self.relay_mac if reverse else self.relay_mac + master_mac
        return addresses + frame[12:]

    def discharge(self, label, sent, reverse):
        source, destination = (self.relay, self.master) if reverse else (self.master, self.relay)
        self.tcp.advance_timestamp()
        result = self.model.exchange(source.dev_port, sent, self.ports, timeout=3, quiet=.05)
        self.check(label + ' public packet counts', [0,1],
                   [len(result[source.dev_port]), len(result[destination.dev_port])], sent_frame=sent, public=result)
        received = result[destination.dev_port][0]
        self.check(label + ' IP and TCP checksums', [True,True],
                   list(self.wire_check.ip_tcp_checksum({'frame':received})[:2]))
        return received

    def match(self, label, sent, expected, observed):
        expected = self.tcp.preserve_options(sent, expected)
        self.check(label + ' exact Ethernet/IP/TCP/data', True, self.h.same_frame(observed, expected, sent),
                   expected_frame=expected, received_frame=observed)

    def exchange(self, label, sent, expected=None, reverse=False):
        self.match(label, sent, sent if expected is None else expected, self.discharge(label, sent, reverse))

    def decision_field(self, slot):
        raw = self.model.register_read(self.decision_register, slot, pipe=1)
        (key, values), = ((k,v) for k,v in raw.items() if k.endswith('.f1'))
        if isinstance(values, list):
            if not values or len(set(values)) != 1:
                raise ValueError('Ambiguous pipe-1 decision readback: ' + repr(raw))
            values = values[0]
        return key,values

    def decision(self, slot):
        return self.decision_field(slot)[1]

    def preseed(self, slot, value):
        key, _ = self.decision_field(slot)
        self.model.register_write(self.decision_register, slot, {key:value}, pipe=1)
        self.check('model-only forced slot ' + str(slot), value, self.decision(slot))

    def response(self, label, native, state):
        client, original_seq, observed_seq = state
        sent = self.packet(24, original_seq, client, reverse=True, payload=native)
        observed = self.discharge(label, sent, True)
        payload = observed[self.tcp.tcp_payload_offset(observed):14+int.from_bytes(observed[16:18], 'big')]
        self.match(label, sent, self.packet(24, observed_seq, client, reverse=True, payload=payload), observed)
        return payload

    def transaction(self, sequence, request, native, method, state):
        client, original_seq, observed_seq = state
        slot = sequence + (8 if self.relay_id == 'sel787' else 0)
        tag = '{} {}'.format(method, sequence)
        preset = {'forced_single':2, 'forced_split':3, 'changed_single':2, 'changed_split':3}.get(method)
        if preset is not None:
            self.preseed(slot, preset)
        if method == 'unforced_rng':
            self.check(tag + ' starts empty', 0, self.decision(slot))
        prior = self.decision(slot)
        self.exchange(tag + ' READ', self.packet(24,client,observed_seq,payload=request),
                      self.packet(24,client,original_seq,payload=request))
        client += len(request)
        self.exchange(tag + ' relay ACK', self.packet(16,original_seq,client,reverse=True),
                      self.packet(16,observed_seq,client,reverse=True), True)
        state = (client, original_seq, observed_seq)
        payload = self.response(tag, native, state)
        lengths, _ = decoded(payload)
        outcome = {(167,):'single', (154,20):'split', (len(native),):'native_bypass'}[tuple(lengths)]
        self.check(tag + ' first DNP3 transport sequence', native[10] & 0x3f, payload[10] & 0x3f)
        expected = 'native_bypass' if method == 'guard_miss' else {2:'single',3:'split'}.get(preset, outcome)
        self.check(tag + ' wire outcome', expected, outcome)
        if method != 'guard_miss' and outcome == 'native_bypass':
            raise ValueError(tag + ' unexpectedly bypassed a matched input')
        case = dict(relay=self.relay_id, outcome=outcome, method=method, sequence=sequence,
                    request_hex=request.hex(), native_wire_hex=native.hex(), response_wire_hex=payload.hex())
        validate_case(case)
        commit = self.decision(slot)
        self.check(tag + ' commit matches observed bytes', prior if method == 'guard_miss' else
                   {'single':2,'split':3}[outcome], commit)
        replay = self.response(tag + ' retransmission', native, state)
        self.check(tag + ' retransmission payload', payload.hex(), replay.hex())
        self.check(tag + ' retransmission decision', commit, self.decision(slot))
        original_seq += len(native)
        observed_seq += len(payload)
        self.exchange(tag + ' master ACK', self.packet(16,client,observed_seq), self.packet(16,client,original_seq))
        self.cases.append(dict(case, slot=slot,decision=commit))
        return client, original_seq, observed_seq

    def run(self, fixtures):
        self.configure()
        self.check('fresh decision slots', [0]*16, [self.decision(i) for i in range(16)])
        client, original_seq = 1100000, 1150000
        self.exchange('SYN', self.packet(2,client,mss=1460))
        self.exchange('SYN ACK', self.packet(18,original_seq,client+1,reverse=True,mss=1460),reverse=True)
        client, original_seq = client+1, original_seq+1
        self.exchange('initial ACK', self.packet(16,client,original_seq))
        state = (client,original_seq,original_seq)
        for method, sequence in PLAN:
            _, request, native = fixtures[sequence]
            if method in ("changed_single", "changed_split", "guard_miss"):
                native = mutate_fixture(native, self.relay_id, method)
            state = self.transaction(sequence, request, native, method, state)
        client, original_seq, observed_seq = state
        self.exchange('FIN', self.packet(17,client,observed_seq), self.packet(17,client,original_seq))
        self.exchange('FIN ACK', self.packet(17,original_seq,client+1,reverse=True),
                      self.packet(17,observed_seq,client+1,reverse=True), True)
        self.exchange('final ACK', self.packet(16,client+1,observed_seq+1), self.packet(16,client+1,original_seq+1))
        self.check('loopback EtherTypes', {}, self.h.loop_type_violations(self.reflectors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--relay', choices=tuple(sdk.RELAYS), required=True)
    parser.add_argument('--native-observations', type=Path, required=True)
    parser.add_argument('--model-repo', type=Path, required=True)
    args = parser.parse_args()
    out, source, binding, inputs, pins = sdk.private_model(args.model_repo)
    import model_drive_composite as helpers
    import read_policy_expect as tcp
    import wire_check
    config = sdk.read_json(inputs)
    decision_register = config['matched_integrity']['decision_register']
    if (not tcp.TCP_TIMESTAMPS or not tcp.SEL751 or decision_register not in DECISION_REGISTERS
            or config['matched_integrity']['link_shapes'] != [[167],[154,20]]):
        raise ValueError('Wrong compiled TCP or integrity policy profile')
    report = helpers.Report(os.environ['PROG'], hardware=False, relay=args.relay, binding=binding,
                            source_sha256=sdk.digest(source), inputs_sha256=sdk.digest(inputs),
                            compiler_artifact_sha256=pins, driver_sha256=sdk.digest(__file__),
                            native_observations_sha256=sdk.digest(args.native_observations), decision_register=decision_register,
                            namespace=os.readlink('/proc/self/ns/net'))
    try:
        gate = ModelChecks(args.relay, report, helpers, tcp, wire_check, decision_register)
        gate.run(native_fixtures(args.native_observations,args.relay))
        report.record['sdk_cases'] = gate.cases
    except Exception:
        report.add('exception','none',traceback.format_exc(),ok=False)
    return 0 if report.finish(out/'matched_model_report.json') else 1


if __name__ == '__main__':
    sys.exit(main())
