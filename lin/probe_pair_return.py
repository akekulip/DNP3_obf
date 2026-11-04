#!/usr/bin/env python3
"""Generate a compiler capability probe; never a deployable runtime candidate."""
import argparse
import hashlib
from pathlib import Path


PIN = 'dfa2d933d4f7b3c14f489028391886e65e4a556c5c9fca0ed5c5eb08867a45b0'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reference', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    raw = args.reference.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PIN:
        raise ValueError('probe requires the exact failed paired-bank checkpoint')
    source = raw.decode()
    declaration = 'struct t_metadata_t {'
    assert source.count(declaration) == 1
    source = source.replace(declaration, '''struct t_probe_return_t {
    bit<16> generation;
    bit<1> bad;
}
struct t_metadata_t {
    t_probe_return_t probe_return;''')
    start = source.index('control t_Ingress(')
    end = source.index('control t_IngressDeparser(', start)
    control = '''// Compiler capability probe only: no timing or protocol implementation here.
control t_Ingress(inout t_header_t hdr, inout t_metadata_t md,
                in ingress_intrinsic_metadata_t ig_intr_md,
                in ingress_intrinsic_metadata_from_parser_t ig_prsr_md,
                inout ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md,
                inout ingress_intrinsic_metadata_for_tm_t ig_tm_md) {
    Register<t_generation_binding_t, bit<1>>(1, {1, 1}) probe_pair;
    RegisterAction<t_generation_binding_t, bit<1>, t_probe_return_t>(probe_pair) probe_read = {
        void apply(inout t_generation_binding_t value, out t_probe_return_t rv) {
            rv.generation = value.generation[15:0];
            if (value.request_tag == hdr.tev.t0q) { rv.bad = 0; }
            else { rv.bad = 1; }
        }
    };
    action inspect_pair() { md.probe_return = probe_read.execute(0); }
    table probe_access { actions = { inspect_pair; } default_action = inspect_pair(); size = 1; }
    action expose_return() {
        hdr.tev.wgen = (bit<32>)md.probe_return.generation;
        hdr.tev.stage = (bit<8>)md.probe_return.bad;
    }
    table probe_expose { actions = { expose_return; } default_action = expose_return(); size = 1; }
    apply {
        ig_tm_md.ucast_egress_port = 9w9;
        ig_dprsr_md.mirror_type = 0;
        probe_access.apply();
        probe_expose.apply();
    }
}

'''
    source = '// OFFLINE COMPILER CAPABILITY PROBE. NOT A QUALIFIED CANDIDATE.\n' + source[:start] + control + source[end:]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8', newline='\n') as output:
        output.write(source)
    print(hashlib.sha256(args.output.read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
