"""Candidate rows: baseline N rows plus qualified reverse commits at relay E."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_path = Path(__file__).resolve().parent / 'cp_base.py'
_spec = importlib.util.spec_from_file_location('rearm_baseline_cp', _path)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

# Preserve all baseline exports for installer and driver compatibility.
for _name in dir(base):
    if not _name.startswith('_'):
        globals()[_name] = getattr(base, _name)

_spec = importlib.util.spec_from_file_location('profile_rows', Path(__file__).resolve().parent / 'profile_rows.py')
profile_rows = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(profile_rows)


def n_read_rows(outstation, master, request_dst=0x0000, request_src=0x0100):
    """N's READ-lane rows plus N's device-profile rows (profile_rows.py, from device_profile.json). Every installer
    calls this once per program, so the profile tables are written exactly once."""
    return base.n_read_rows(outstation, master, request_dst, request_src) + profile_rows.n_rows()

def e_conn_rows(slot, outstation, master, pad_enable=True, n_ack_return=None):
    rows = base.e_conn_rows(slot, outstation, master, pad_enable, n_ack_return)
    reverse = next(row for row in rows if row[2] == 'Egress.rev_conn')
    table, keys, action, data, priority = reverse
    commit = (table, tuple((name, outstation.dev_port if name == 'eg.egress_port' else value)
                          for name, value in keys), action, data, priority)
    if commit not in rows:
        rows.append(commit)
    return rows


def p1_pad_rows(outstation, master, pad_enable=True):
    """Pipe-1 egress size enable for builds with the read_complete_01 pipe-1 READ padder (their inputs.json
    declares policy.p1_read_pad_conn_table): one p1_conn row for the outstation -> master connection, installed
    exactly when E's fwd_conn row enables padding (pad_enable), so a size-off arm or a native connection is
    never padded in pipe 1. Also x's device-profile rows (profile_rows.x_rows), which matter only where p1_conn
    enables padding. Fully qualified (pipe-1 table), unlike e_conn_rows."""
    if not pad_enable:
        return []
    key = (('hdr.ip.src', outstation.ip_int), ('hdr.ip.dst', master.ip_int),
           ('hdr.tcp.sport', outstation.port), ('hdr.tcp.dport', master.port))
    return [('p1.x_Egress.p1_conn', key, 'x_Egress.p1_pad_ok', (), None)] + profile_rows.x_rows()


def e_parser_rows(master, outstation, n_ack_return=None, source=None):
    """E's parser value set: the ports whose departures carry N's provenance header (master, outstation, N's ACK
    lap). Decided from E's parser itself: a literal-port dispatch (c72) gets no rows, a dispatch through a
    declared value set gets its rows, and anything else refuses (an unwritten set would bypass the mapper).
    Fully qualified; a parser value set has no action."""
    import re
    text = profile_rows.build_text(source)
    parser = text[text.index('parser r_EgParser('):text.index('control r_Egress(')]
    dispatch = re.findall(r'transition\s+select\(eg\.egress_port\)\s*\{\s*(\w+)\s*:\s*provenance;', parser)
    if len(dispatch) != 1:
        raise RuntimeError('E parser: expected one egress-port dispatch to provenance, found %d' % len(dispatch))
    if re.fullmatch(r'9w\d+', dispatch[0]):
        return []
    if not re.search(r'value_set<bit<9>>\(\d+\)\s+%s\s*;' % dispatch[0], parser):
        raise RuntimeError('E parser dispatches on %r, which is neither a literal port nor a value set' % dispatch[0])
    ports = sorted({master.dev_port, outstation.dev_port, base._lap(n_ack_return)})
    return [('p0.r_EgParser.' + dispatch[0], (('f1', (port, 0x1ff)),), None, (), None) for port in ports]
