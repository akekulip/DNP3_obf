"""Restore bounded native command transport in an isolated candidate only."""

import hashlib
import json
from pathlib import Path
import sys


def replace_one(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f'Expected one source anchor: {before}')
    return text.replace(before, after)


def candidate(source):
    edits = (
        ('(4w4,4w5,8w6,16w79):rx_ip_flags;',
         '(4w4,4w5,8w6,16w79):rx_ip_flags;\n'
         '         (4w4,4w5,8w6,16w97):native_ip_flags;\n'
         '         (4w4,4w5,8w6,16w101):ts_read_response_ip_flags;'),
        ('     tc.subtract(hdr.tail);', '     tc.subtract({hdr.tail,8w0});'),
        ('     tc.subtract(hdr.cstatus);', '     tc.subtract({hdr.cstatus,8w0});'),
        (' size=346;\n const default_action=NoAction();\n const entries={',
         ' size=349;\n const default_action=NoAction();\n const entries={\n'
         '     (8w5,_,32w0x50000&&&32w0xffff0000,0,0,_,_,_,_,_,_,_):first_select();\n'
         '     (8w7,_,32w0x50000&&&32w0xffff0000,0,0,_,_,_,_,_,_,_):first_operate();\n'
         '     (8w6,_,32w0x50000&&&32w0xffff0000,0,0,_,_,_,_,_,_,_):first_event_code(8w6);'),
        ('(2w2,8w5,32w2,8w0,_,_,_,_):owner_phase(16w9);',
         '(2w2,8w5,32w2,8w0,_,_,_,_):owner_phase(16w5);'),
        ('     (2w2,8w6,32w2,8w0,_,8w0,8w0,8w0):owner_phase(16w10);\n', ''),
        ('(2w2,8w7,32w2,8w0,_,_,_,_):owner_phase(16w12);',
         '(2w2,8w7,32w2,8w0,_,_,_,_):owner_phase(16w5);'),
        ('(32w3,8w0,8w7,_,_,32w0,_,_):commit_before_t(8w12);',
         '(32w3,8w0,8w7,_,_,32w0,_,_):terminal_ack();'),
        ('(32w3,8w0,8w5,_,_,32w0,_,_):commit_before_t(8w9);',
         '(32w3,8w0,8w5,_,_,32w0,_,_):terminal_ack();'),
        ('(32w3,8w0,8w6,_,_,32w0,_,_):emit_tev(16w0x0b00);',
         '(32w3,8w0,8w6,_,_,32w0,_,_):terminal_strip();'),
        ('action terminal_ack(){terminal_strip();hdr.event.phase=8w228;',
         'action terminal_ack(){terminal_strip();hdr.t0.setInvalid();hdr.event.phase=8w228;'),
        ('   if(m.packet_kind==8w9||m.packet_kind==8w11){\n'
         '    read_connection.apply();',
         '   if(m.packet_kind==8w5||m.packet_kind==8w6||m.packet_kind==8w7||m.packet_kind==8w9||m.packet_kind==8w11){\n'
         '    read_connection.apply();'),
        ('    }else{\n        read_response_profile.apply();\n        read_shallow_admit_t.apply();\n    }',
         '    }else if(m.packet_kind==8w11){\n'
         '        read_response_profile.apply();read_shallow_admit_t.apply();\n'
         '    }else if(m.packet_kind==8w6){\n'
         '        response_profile.apply();response_crct_t.apply();response_status_crc_t.apply();\n'
         '    }else{profile.apply();input_tail_t.apply();}'),
    )
    for before, after in edits:
        source = replace_one(source, before, after)
    return source


def main():
    baseline, out = map(Path, sys.argv[1:])
    baseline_source = (baseline / 'response_only.p4').read_text()
    source = candidate(baseline_source).encode()
    inputs = json.loads((baseline / 'response_only.inputs.json').read_text())
    if inputs['source_sha256'] != hashlib.sha256(baseline_source.encode()).hexdigest():
        raise ValueError('Inputs do not bind baseline source')
    inputs['source_sha256'] = hashlib.sha256(source).hexdigest()
    out.mkdir()
    (out / 'response_only.p4').write_bytes(source)
    (out / 'response_only.inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')


if __name__ == '__main__':
    main()
