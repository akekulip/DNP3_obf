#!/usr/bin/env python3
"""Derive p4/response_only_b14_nosbo.p4 from b13: b13 with its unused SELECT/OPERATE (SBO) code removed.

  python3 scripts/devices/derive_b14_nosbo.py

Step 2 of docs/B13_PLAN.md ("remove SBO, then try the common split on the resources that frees"). b13 serves READ only
(SEL-751, SEL-787); its SBO code is compiled in but receives no rows and no traffic. This script deletes only state,
tables, actions, registers, hashes, headers, metadata, parser paths and const rows that SBO alone uses, and records
every removal with its reason in results/builds/b14_nosbo_probe/derivation.json.

Removal rules (anything not matched by a rule is kept):
  S1 parser paths that only SBO-shaped frames reach: N IPv4 length 97 (SELECT/OPERATE request, 45-octet DNP3) and 101
     (SELECT/OPERATE response, 49 octets); x IPv4 length 101 / link LEN 0x26; E link LEN 0x15 (x's prepared SBO
     first frame) and 0x26; T event kinds OPERATE (12) and OPERATE_DUP (15); N return-lap event codes 5, 6, 7, 16.
  S2 headers and metadata written or read only by removed code.
  S3 tables, actions, registers, register actions and hashes applied only under SBO conditions.
  S4 const rows of shared tables whose key names an SBO kind: N packet kinds 5 (SELECT), 6 (SBO response),
     7 (OPERATE), 13 (command-bearing FIN/RST of length 97); N event kinds 5, 6, 7 and 16 (16 is written only by
     first_event_code(8w16) on kind-6 rows); T kinds OPERATE/OPERATE_DUP; E provenance kind 12 (OPERATE), prepared
     LEN 0x15, ctl_shape 1, SBO native length 49 (-49); and rows whose action data names T's OPERATE events.
  S5 key columns that only removed rows used (every kept row has the wildcard there, or the removed field's only
     remaining value); the field itself is removed by S2.
One addition, W1 (a compiler workaround, not a removal): '     tc.subtract(8w0);' after the TCP-checksum subtract in N
states read_request_full and read_request_mx. Without it bf-p4c 9.13.2 rejects the SBO-free N parser with "Before
instruction tc.subtract in state read_tcp, checksum tc_0 operates on either an odd or an even number of bytes,
depending on path through the parser" (results/builds/b14_nosbo_probe/attempt_01/compile.log). Cause: state finish is
entered with tc at 44 octets from ack/close and at 71/69 octets from the two READ-request states (17/15-octet
headers), in b13 as well; the compiler records that mismatch in one error set per checksum for the whole parser
(RewriteParserChecksums, extract_parser.cpp) and reports it at every later subtract in its topological order.
Removing the IPv4-length-97 path changed that order, so the SYN states now follow finish. A zero constant only
advances the compiler's offset bookkeeping (no checksum primitive is emitted), so both READ requests reach finish at
an even offset. Evidence that it changes no hardware: b13 with W1 alone compiles to .bfa files equal to b13's after
blanking run_id and the line-numbered compiler table names (results/builds/b13_w1_check/manifest.json).
Kept on purpose: rows keyed only on owner phases that SBO reaches (they need a state-machine argument, not a key),
N event kind 12 (its producer rows are keyed on kind 12 themselves; not proven SBO-only), E's -61/61 rows (stale
residue per docs/EFFICIENCY_AUDIT.md, not SBO), the two-field application_state register (its read_identity half is
READ state; only the SBO register actions go).

Checks before writing: the input is b13's recorded source; no removed identifier remains in code; and the output
equals b13 minus deleted lines plus a listed set of rewritten lines (difflib), so READ code is otherwise byte-identical.
"""
import difflib
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
B13 = ROOT / 'p4/response_only_b13.p4'
B13_SHA256 = '2fcc678c2caa1e6b78eee2d25beb162db175c88fa9876b8669c286bad3524375'   # results/builds/b13 source
OUT = ROOT / 'p4/response_only_b14_nosbo.p4'
LEDGER = ROOT / 'results/builds/b14_nosbo_probe/derivation.json'


def strip_comments(text):
    """Blank comments with spaces (same length, newlines kept) so code indices equal text indices."""
    blank = lambda m: re.sub(r'[^\n]', ' ', m.group(0))
    return re.sub(r'//[^\n]*', blank, re.sub(r'/\*.*?\*/', blank, text, flags=re.S))


class Source:
    def __init__(self, text):
        self.text = text
        self.ledger = []
        self.rewritten = set()      # new lines that are not verbatim b13 lines

    # ---------- spans ----------
    def braces(self, at):
        """Index just past the brace that closes the first '{' at or after `at` (comments skipped)."""
        code = strip_comments(self.text)
        i = code.index('{', at)
        depth = 0
        while True:
            c = code[i]
            depth += (c == '{') - (c == '}')
            i += 1
            if depth == 0:
                return i

    def scope(self, header):
        assert self.text.count(header) == 1, header
        start = self.text.index(header)
        return start, self.braces(start)

    def find(self, pattern, scope, count=1):
        lo, hi = self.scope(scope) if scope else (0, len(self.text))
        hits = [m for m in re.finditer(pattern, self.text[lo:hi])]
        assert len(hits) == count, (pattern, scope, len(hits))
        return [(lo + m.start(), lo + m.end()) for m in hits]

    def line_start(self, i):
        return self.text.rindex('\n', 0, i) + 1

    def line_end(self, i):
        return self.text.index('\n', i) + 1

    def log(self, pipe, kind, name, reason, **extra):
        self.ledger.append(dict(pipe=pipe, kind=kind, name=name, reason=reason, **extra))

    def cut_span(self, a, b):
        """Remove [line_start(a), b) and, when only whitespace follows b on its line, that line's rest."""
        a = self.line_start(a)
        rest_end = self.line_end(b - 1) if self.text[b:self.line_end(b - 1)].strip() == '' else b
        removed = self.text[a:rest_end]
        self.text = self.text[:a] + self.text[rest_end:]
        return removed

    # ---------- removals ----------
    def cut_decl(self, pipe, scope, kind, name, reason):
        """Remove a braced declaration: table/action/state/header/control-local RegisterAction."""
        if kind == 'RegisterAction':
            pattern = r'RegisterAction<[^()\n]*>\(\w+\)\s+' + re.escape(name) + r'\s*=\s*\{'
        elif kind == 'action':
            pattern = r'\baction\s+' + re.escape(name) + r'\s*\('
        else:
            pattern = r'\b' + kind + r'\s+' + re.escape(name) + r'\s*\{'
        [(a, _)] = self.find(pattern, scope)
        b = self.braces(a)
        if kind == 'RegisterAction':
            assert self.text[b] == ';', name
            b += 1
        before = self.text[self.line_start(a):a]
        assert re.fullmatch(r'\s*(@stage\(\d+\)\s*)?', before), (name, before)
        removed = self.cut_span(a, b)
        self.log(pipe, kind, name, reason, lines=removed.count('\n'))

    def cut_lines(self, pipe, scope, stripped, kind, reason, count=1, name=None):
        """Remove whole lines whose stripped text equals `stripped`."""
        hits = self.find(r'(?m)^[ \t]*' + re.escape(stripped) + r'[ \t]*\n', scope, count)
        for a, b in reversed(hits):
            self.text = self.text[:a] + self.text[b:]
        self.log(pipe, kind, name or stripped, reason, lines=count)

    def cut_range(self, pipe, scope, first, last, kind, name, reason):
        """Remove from the line holding `first` through the line holding `last` (each unique in scope)."""
        [(a, _)] = self.find(re.escape(first), scope)
        [(_, b)] = self.find(re.escape(last), scope)
        assert a < b, name
        removed = self.cut_span(a, b)
        self.log(pipe, kind, name, reason, lines=removed.count('\n'))

    def cut_braced(self, pipe, scope, first, kind, name, reason):
        [(a, _)] = self.find(re.escape(first), scope)
        removed = self.cut_span(a, self.braces(a))
        self.log(pipe, kind, name, reason, lines=removed.count('\n'))

    def replace(self, pipe, scope, old, new, kind, name, reason, verbatim_lines=()):
        """Rewrite text; every resulting line not in b13 is registered for the diff check."""
        [(a, b)] = self.find(re.escape(old), scope)
        self.text = self.text[:a] + new + self.text[b:]
        for line in new.split('\n'):
            if line.strip() and line not in verbatim_lines:
                self.rewritten.add(self.full_line(a, line))
        self.log(pipe, kind, name, reason)

    def full_line(self, near, fragment):
        i = self.text.index(fragment, self.line_start(near)) if fragment else near
        return self.text[self.line_start(i):self.line_end(i) - 1]

    # ---------- tables ----------
    def table_span(self, scope, table):
        [(a, _)] = self.find(r'\btable\s+' + re.escape(table) + r'\s*\{', scope)
        return a, self.braces(a)

    def keys(self, scope, table):
        a, b = self.table_span(scope, table)
        body = strip_comments(self.text[a:b])
        k = re.search(r'\bkey\s*=\s*\{', body)
        inner = body[k.end():body.index('}', k.end())]
        return [f.rsplit(':', 1)[0].strip() for f in inner.split(';') if f.strip()]

    def rows(self, pipe, scope, table, drop, reason, drop_keys=(), remaining=('_',), drop_actions=()):
        """Drop const rows for which drop(row: dict field->value, action) is true; then drop key columns."""
        names = self.keys(scope, table)
        a, b = self.table_span(scope, table)
        ent = self.text.index('const entries', a)
        assert ent < b, table
        lo = self.text.index('{', ent) + 1
        hi = self.braces(ent) - 1
        out, dropped, kept = [], [], 0
        for line in self.text[lo:hi].split('\n'):
            s = line.strip()
            if not s:
                out.append(line)
                continue
            row, action, colon = parse_row(s)
            assert len(row) == len(names), (table, s)
            values = dict(zip(names, row))
            if drop(values, action):
                dropped.append(s)
                continue
            kept += 1
            if drop_keys:
                for k in drop_keys:
                    assert re.sub(r'\s', '', values[k]) in remaining, (table, k, s)
                sep = ', ' if ', ' in s.split(':')[0] else ','
                cols = [v for n, v in zip(names, row) if n not in drop_keys]
                head = '(' + sep.join(cols) + ')' if len(cols) > 1 or s.startswith('(') else cols[0]
                new = line[:len(line) - len(line.lstrip())] + head + colon + action
                out.append(new)
                self.rewritten.add(new)
            else:
                out.append(line)
        assert dropped, (table, 'no rows matched')
        self.text = self.text[:lo] + '\n'.join(out) + self.text[hi:]
        self.resize(scope, table, len(dropped))
        for k in drop_keys:
            self.drop_key(scope, table, k)
        for act in drop_actions:
            self.drop_from_actions(scope, table, act)
        self.log(pipe, 'const rows', table, reason, rows_removed=len(dropped), rows_kept=kept,
                 keys_removed=list(drop_keys), actions_unlisted=list(drop_actions), removed=dropped)

    def resize(self, scope, table, n):
        a, b = self.table_span(scope, table)
        [m] = list(re.finditer(r'\bsize\s*=\s*(\d+)', self.text[a:b]))
        new = m.group(0).replace(m.group(1), str(int(m.group(1)) - n))
        i = a + m.start()
        self.text = self.text[:i] + new + self.text[a + m.end():]
        self.rewritten.add(self.full_line(i, ''))

    def drop_key(self, scope, table, key):
        a, b = self.table_span(scope, table)
        body = self.text[a:b]
        m = re.search(r'(?m)^[ \t]*' + re.escape(key) + r'\s*:\s*\w+;[ \t]*\n', body)
        if m:
            self.text = self.text[:a + m.start()] + self.text[a + m.end():]
            return
        [m] = list(re.finditer(r' ' + re.escape(key) + r'\s*:\s*\w+;', body))
        i = a + m.start()
        self.text = self.text[:i] + self.text[a + m.end():]
        self.rewritten.add(self.full_line(i, ''))

    def drop_from_actions(self, scope, table, action):
        a, b = self.table_span(scope, table)
        body = self.text[a:b]
        m = re.search(r'(?m)^[ \t]*' + re.escape(action) + r';[ \t]*\n', body)
        if m:
            self.text = self.text[:a + m.start()] + self.text[a + m.end():]
            return
        [m] = list(re.finditer(r'(?<=[{;\s])' + re.escape(action) + r';', body))
        i = a + m.start()
        self.text = self.text[:i] + self.text[a + m.end():]
        self.rewritten.add(self.full_line(i, ''))


def parse_row(s):
    if s.startswith('('):
        depth, i = 0, 0
        for i, c in enumerate(s):
            depth += (c == '(') - (c == ')')
            if depth == 0:
                break
        tup, rest = s[1:i], s[i + 1:]
        cols, depth, cur = [], 0, ''
        for c in tup:
            depth += (c == '(') - (c == ')')
            if c == ',' and depth == 0:
                cols.append(cur.strip())
                cur = ''
            else:
                cur += c
        cols.append(cur.strip())
    else:
        head, rest = s.split(':', 1)
        cols, rest = [head.strip()], ':' + rest
    m = re.match(r'\s*:\s*', rest)
    assert m, s
    return cols, rest[m.end():].strip(), m.group(0)     # values, action, separator as written


def v(x):
    return re.sub(r'\s', '', x)


def w1(s):
    """Compiler workaround W1 (module docstring): a zero octet after each READ-request TCP-checksum subtract."""
    for st, h in (('read_request_full', 'rd_req_full'), ('read_request_mx', 'rd_req_mx')):
        old = ' state %s{\n     pkt.extract(hdr.%s);\n     tc.subtract(hdr.%s);\n' % (st, h, h)
        s.replace('N', 'parser n_IgParser(', old, old + '     tc.subtract(8w0);\n', 'compiler workaround', st,
                  'W1: bf-p4c 9.13.2 parser-checksum parity check; a zero constant emits no checksum primitive, so finish '
                  'is reached at one parity (44 octets from ack/close, 72/70 from the READ requests)',
                  verbatim_lines=old.split('\n'))


def derive(src):
    s = Source(src)
    NP, NI = 'parser n_IgParser(', 'control n_Ingress('
    EP, EI = 'parser r_EgParser(', 'control r_Egress('
    TP, TI = 'parser t_IngressParser(', 'control t_Ingress('
    XP, XI, XD = 'parser x_EgParser(', 'control x_Egress(', 'control x_EgDeparser('

    # ================= N: pipe-0 ingress =================
    sbo_kind = {'8w5', '8w6', '8w7'}
    s.cut_lines('N', NP, '(4w4,4w5,8w6,16w97):native_ip_flags;', 'parser path', 'S1: IPv4 length 97 = SELECT/OPERATE request')
    s.cut_lines('N', NP, '(4w4,4w5,8w6,16w101):ts_read_response_ip_flags;', 'parser path',
                'S1: IPv4 length 101 = SELECT/OPERATE response (49 octets)')
    for st in ('native_ip_flags', 'native_tcp', 'native_tcp_ts', 'native_command_reject', 'native_dl', 'native_block',
               'native_tail', 'select_finish', 'operate_finish', 'ts_read_response_ip_flags', 'ts_read_response_tcp',
               'ts_read_response_opt', 'read_response_dl', 'response_or_read', 'rtail37'):
        s.cut_decl('N', NP, 'state', st, 'S1: reachable only from the IPv4-length 97/101 transitions')
    for code in ('0105', '0106', '0107', '0205', '0206', '0207', '0305', '0306', '0307', '0110', '0210', '0310'):
        target = 'read_t0' if code.endswith('07') else 'origin'
        s.cut_lines('N', NP, '16w0x%s:%s;' % (code, target), 'parser path',
                    'S1: return-lap event code %d is written only by SBO first_event rows' % int(code[2:], 16))
    s.cut_lines('N', NP, 'm.response=(bit<1>)(8w0);', 'parser init', 'S2: m.response is set only by state rtail37')
    for h in ('n_tail_h', 'n_rtail_h', 'n_cstatus_h'):
        s.cut_decl('N', None, 'header', h, 'S2: SELECT/OPERATE request tail / response tail / status block')
    for f in ('n_tail_h tail;', 'n_rtail_h rtail;', 'n_cstatus_h cstatus;'):
        s.cut_lines('N', 'struct n_headers_t{', f, 'header instance', 'S2: extracted only by removed parser states')
    for f in ('bit<1> response;', 'bit<16> decoy_index;', 'bit<8> decoy_code;', 'bit<8> decoy_repeat;',
              'bit<32> decoy_on;', 'bit<32> decoy_off;', 'bit<32> compare_real_links;', 'bit<8> diff_real_links;',
              'bit<32> compare_real_tcp_dst;', 'bit<8> diff_real_tcp_dst;', 'bit<32> compare_real_tcp_ports;',
              'bit<32> compare_native_start;', 'bit<32> compare_native_end;', 'bit<8> diff_native_end;',
              'bit<32> compare_server_start;', 'bit<32> compare_application;', 'bit<16> diff_application;'):
        s.cut_lines('N', 'struct n_meta_t{', f, 'metadata', 'S2: written/read only by removed SBO tables and actions')
    for p in ('@pa_solitary("ingress","m.diff_real_links")', '@pa_solitary("ingress", "m.diff_real_tcp_dst")',
              '@pa_solitary("ingress", "m.diff_native_end")'):
        s.cut_lines('N', None, p, 'pragma', 'S2: names a removed metadata field')
    w1(s)

    r3 = 'S3: applied only when m.packet_kind is 5, 6 or 7'
    s.cut_decl('N', NI, 'action', 'configure', 'S3: action of data_connection (sets m.enabled and the decoy CROB fields)')
    s.cut_decl('N', NI, 'table', 'data_connection', r3)
    s.cut_decl('N', NI, 'table', 'profile', r3 + ' (SELECT/OPERATE request profile keyed on hdr.tail)')
    s.cut_decl('N', NI, 'action', 'input_tail', 'S3: action of input_tail_t')
    s.cut_decl('N', NI, 'action', 'tail_crc_bad', 'S3: action of input_tail_t')
    s.cut_decl('N', NI, 'table', 'input_tail_t', r3 + ' (request tail CRC)')
    s.cut_decl('N', NI, 'table', 'response_profile', r3 + ' (SBO response profile keyed on hdr.rtail)')
    s.cut_range('N', NI, '/* SELECT/OPERATE response tail blocks', 'Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_rtail;',
                'hash', 'hash_rtail', 'S3: CRC of the SBO response tail; used only by response_crct')
    s.cut_decl('N', NI, 'action', 'response_crct', 'S3: action of response_crct_t')
    s.cut_decl('N', NI, 'table', 'response_crct_t', r3)
    s.cut_lines('N', NI, 'Hash<bit<16>>(HashAlgorithm_t.CUSTOM,poly) hash_status;', 'hash',
                'S3: CRC of the SBO status block; used only by response_status_crc', name='hash_status')
    s.cut_decl('N', NI, 'action', 'response_status_crc', 'S3: action of response_status_crc_t')
    s.cut_decl('N', NI, 'table', 'response_status_crc_t', r3)
    s.rows('N', NI, 'crc_t', lambda r, a: r['m.packet_kind'] in sbo_kind, 'S4: packet kinds 5/6/7')
    s.rows('N', NI, 'client_t', lambda r, a: r['m.kind'] in sbo_kind, 'S4: event kinds 5/7')
    s.rows('N', NI, 'server_t', lambda r, a: r['m.kind'] in sbo_kind | {'8w16'}, 'S4: event kinds 6/16')
    s.rows('N', NI, 'next_seq_t', lambda r, a: r['m.packet_kind'] in sbo_kind, 'S4: packet kinds 5/6/7',
           drop_actions=('next_control', 'next_response'))
    s.cut_decl('N', NI, 'action', 'next_control', 'S3: used only by next_seq_t rows for packet kinds 5/7')
    s.cut_decl('N', NI, 'action', 'next_response', 'S3: used only by the next_seq_t row for packet kind 6')
    s.rows('N', NI, 'sequence_diff', lambda r, a: r['m.packet_kind'] in sbo_kind, 'S4: packet kinds 5/6/7',
           drop_actions=('diff_response',))
    s.cut_decl('N', NI, 'action', 'diff_response', 'S3: used only by the sequence_diff row for packet kind 6')
    s.rows('N', NI, 'owner_command', lambda r, a: r['m.kind'] in sbo_kind | {'8w16'},
           'S4: event kinds 5/6/7/16; S5: the status/IIN key columns were used only by a kind-6 row',
           drop_keys=('hdr.rtail.status', 'hdr.cstatus.status', 'hdr.first.b4'))
    s.rows('N', NI, 'first_event', lambda r, a: r['m.kind'] in sbo_kind,
           'S4: event kinds 5/6/7; S5: the application/real-link/TCP/native-end/response columns were used only by them',
           drop_keys=('m.diff_application', 'm.diff_real_links', 'm.diff_real_tcp_dst', 'm.diff_native_end',
                      'm.response'), drop_actions=('first_select', 'first_operate'))
    s.cut_decl('N', NI, 'action', 'first_select', 'S3: used only by first_event rows for event kind 5')
    s.cut_decl('N', NI, 'action', 'first_operate', 'S3: used only by first_event rows for event kind 7')
    paired = (('pair_real_links_native_start', ('write_real_links', 'read_real_links', 'write_native_start'),
               ('store_real_links', 'store_native_start', 'compare_real_links'), 'real_links_t'),
              ('pair_real_tcp_dst_real_tcp_ports', ('write_real_tcp_dst', 'read_real_tcp_dst'),
               ('store_real_tcp_dst', 'compare_real_tcp_dst'), 'real_tcp_dst_t'),
              ('pair_native_end_server_start', ('write_native_end', 'read_native_end'),
               ('store_native_end', 'compare_native_end'), 'native_end_t'))
    for reg, ras, acts, table in paired:
        s.cut_lines('N', NI, 'Register<n_object_pair_t,bit<1>>(1,{0,0}) %s;' % reg, 'register',
                    'S3: SBO transaction identity, accessed only by %s' % table, name=reg)
        for ra in ras:
            s.cut_decl('N', NI, 'RegisterAction', ra, 'S3: register action of ' + reg)
        for act in acts:
            s.cut_decl('N', NI, 'action', act, 'S3: action of ' + table)
        s.cut_decl('N', NI, 'table', table, r3)
    for act, table in (('compare_response_inputs', 'compare_response_inputs_t'),
                       ('compare_operate_inputs', None), ('compare_operate_store_inputs', 'compare_operate_inputs_t'),
                       ('compare_select_inputs', 'compare_select_inputs_t')):
        s.cut_decl('N', NI, 'action', act, 'S3: fills the SBO compare_* metadata')
        if table:
            s.cut_decl('N', NI, 'table', table, r3)
    for ra in ('write_control_state', 'check_control_state'):
        s.cut_decl('N', NI, 'RegisterAction', ra, 'S3: SBO half (crob) of application_state; used only for kinds 5/6/7')
    for act in ('store_control_state', 'compare_control_state', 'control_state_delta'):
        s.cut_decl('N', NI, 'action', act, 'S3: SBO application-state action')
    s.cut_decl('N', NI, 'table', 'control_state_delta_t', 'S3: applied only for event kinds 5/6/7')
    s.rows('N', NI, 'application_state_t', lambda r, a: r['m.kind'] in sbo_kind, 'S4: event kinds 5/6/7',
           drop_actions=('store_control_state', 'compare_control_state'))
    s.rows('N', NI, 'committed_t', lambda r, a: r['hdr.event.code'] in ('8w12', '8w15'),
           'S4: commit of T kinds OPERATE (12) / OPERATE_DUP (15)')
    s.rows('N', NI, 'continuation_t',
           lambda r, a: (r['m.kind'] in sbo_kind | {'8w16'} or r['m.packet_kind'] in sbo_kind
                         or a in ('commit_before_t(8w12);', 'commit_before_t(8w15);')),
           'S4: event kinds 5/6/7/16, packet kind 5, or action data T OPERATE/OPERATE_DUP (READ duplicates are '
           'matched by the earlier direction-1 packet-kind-9 row)')
    s.rows('N', NI, 'busy_t', lambda r, a: r['m.kind'] in sbo_kind, 'S4: event kinds 5/6/7')
    s.rows('N', NI, 'guard', lambda r, a: r['m.packet_kind'] in sbo_kind or r['m.kind'] in sbo_kind | {'8w16'},
           'S4: packet kinds 5/6/7 or event kinds 5/6/7/16')
    s.rows('N', NI, 'network', lambda r, a: r['m.kind'] in sbo_kind | {'8w16'}, 'S4: event kinds 5/6/7/16')
    s.replace('N', NI, '   if(m.packet_kind==8w5||m.packet_kind==8w6||m.packet_kind==8w7){\n'
              '    data_connection.apply();if((bit<8>)m.response==8w1){response_profile.apply();}else{profile.apply();}\n'
              '    if((bit<8>)m.response==8w1){\n'
              '        response_crct_t.apply();\n'
              '        response_status_crc_t.apply();\n'
              '    }else{\n'
              '        input_tail_t.apply();\n'
              '    }\n'
              '   }else if(m.packet_kind==8w9||m.packet_kind==8w11){\n',
              '   if(m.packet_kind==8w9||m.packet_kind==8w11){\n',
              'apply', 'SBO profile/CRC branch', 'S3: the packet-kind 5/6/7 branch; READ keeps its own branch')
    s.cut_range('N', NI, '  else if(m.packet_kind==8w13){',
                '/* command-bearing FIN/RST: rejected, never bypasses the mechanism */', 'apply', 'packet kind 13 deny',
                'S4: packet kind 13 is set only by state native_command_reject (IPv4 length 97)')
    s.cut_range('N', NI, '    if(m.packet_kind==8w5||m.packet_kind==8w6||m.packet_kind==8w7){\n     if((bit<8>)m.response',
                '             compare_operate_inputs_t.apply();\n         }\n     }\n    }', 'apply',
                'SBO compare inputs', 'S3: compare_*_inputs_t are applied only for packet kinds 5/6/7')
    s.cut_range('N', NI, '    if(m.packet_kind==8w5||m.packet_kind==8w6||m.packet_kind==8w7){\n     real_links_t',
                'native_end_t.apply();\n    }', 'apply', 'SBO paired-register calls',
                'S3: real_links_t/real_tcp_dst_t/native_end_t are applied only for packet kinds 5/6/7')
    s.cut_range('N', NI, '    if(m.stage==2w0&&m.work_phase==32w4&&(m.kind==8w5||m.kind==8w6||m.kind==8w7)){',
                '        control_state_delta_t.apply();\n    }', 'apply', 'control_state_delta_t call', 'S3')

    # ================= E: pipe-0 egress =================
    s.cut_lines('E', EP, '8w0x15:read_pp;   // SELECT/OPERATE first frame, prepared by x', 'parser path',
                "S1: link LEN 0x15 = x's prepared SBO first frame")
    s.cut_lines('E', EP, '8w0x26:accept;', 'parser path', 'S1: LEN 0x26 = SBO native response (same as default)')
    s.replace('E', 'struct r_meta_t {', 'bit<1> read_shape; bit<1> ctl_shape;', 'bit<1> read_shape;', 'metadata',
              'ctl_shape', 'S2: set only by action ctl_shape')
    s.replace('E', EP, 'm.read_shape = 0; m.ctl_shape = 0;', 'm.read_shape = 0;', 'parser init', 'ctl_shape', 'S2')
    s.replace('E', None, '@pa_solitary("egress","m.read_shape") @pa_solitary("egress","m.ctl_shape")',
              '@pa_solitary("egress","m.read_shape")', 'pragma', 'm.ctl_shape', 'S2: names a removed field')
    s.rows('E', EI, 'read_profile', lambda r, a: r['hdr.dl.len'] == '8w0x15', 'S4: prepared SBO first frame (LEN 0x15)',
           drop_actions=('ctl_shape',))
    s.cut_decl('E', EI, 'action', 'ctl_shape', 'S3: used only by the removed read_profile row')
    s.rows('E', EI, 'leff_t', lambda r, a: r['hdr.dl.len'] == '8w0x15', 'S4: prepared SBO first frame (LEN 0x15)')
    s.rows('E', EI, 'lifecycle_access', lambda r, a: r['hdr.prov.kind'] == '8w12', 'S4: provenance kind 12 = T OPERATE')
    s.rows('E', EI, 'ina_img_t', lambda r, a: r['m.ctl_shape'] == '1', 'S4: ctl_shape 1 (60-octet SBO image); S5',
           drop_keys=('m.ctl_shape',), remaining=('0',))
    s.rows('E', EI, 'acct_t', lambda r, a: r['m.ctl_shape'] == '1', 'S4: SBO native length 49 with ctl_shape 1; S5',
           drop_keys=('m.ctl_shape',))
    s.rows('E', EI, 'fwd_prep_t', lambda r, a: r['m.ctl_shape'] == '1', 'S4: ctl_shape 1; S5',
           drop_keys=('m.ctl_shape',), drop_actions=('fwd_prep_ctl',))
    s.cut_decl('E', EI, 'action', 'fwd_prep_ctl', 'S3: used only by the removed fwd_prep_t row')
    s.rows('E', EI, 'classify_fwd',
           lambda r, a: r['m.ctl_shape'] == '1' or r['m.front_ret'] == '32w49' or v(r['m.q']) == '32w0xffffffcf',
           'S4: ctl_shape 1, or the SBO native length 49 (front_ret 49, q = -49); S5', drop_keys=('m.ctl_shape',),
           drop_actions=('out_zero_img_60',))
    s.cut_decl('E', EI, 'action', 'out_zero_img_60', 'S3: used only by the removed q = -49 row (49 -> 60 SBO image)')
    s.rows('E', EI, 'classify_rev', lambda r, a: r['m.s_end[7:0]'] == '8w49', 'S4: SBO native length 49')

    # ================= T: pipe-1 ingress =================
    s.cut_lines('T', TP, '(12, 0) : opaque_ethernet;', 'parser path',
                'S1: tev kind 12 = OPERATE (parse_tev and parse_clone_tev)', count=2)
    s.cut_lines('T', TP, '(t_KIND_OPERATE_DUP, 0) : opaque_ethernet;', 'parser path', 'S1: tev kind 15 = OPERATE_DUP')
    s.replace('T', None, 'const bit<8> t_KIND_OPERATE = 12; const bit<8> t_KIND_RESET = 13; const bit<8> t_KIND_OPEN = 14;',
              'const bit<8> t_KIND_RESET = 13; const bit<8> t_KIND_OPEN = 14;', 'constant', 't_KIND_OPERATE',
              'S2: no remaining use')
    s.cut_lines('T', None, '// An identical OPERATE TCP retry: suppress while a response is retained; never clone or rearm.',
                'comment', 'S2: comment of t_KIND_OPERATE_DUP', name='t_KIND_OPERATE_DUP comment')
    s.cut_lines('T', None, 'const bit<8> t_KIND_OPERATE_DUP = 15;', 'constant', 'S2: no remaining use')
    op = 't_KIND_OPERATE'
    s.rows('T', TI, 'gen_access', lambda r, a: r['md.event_kind'] == op, 'S4: OPERATE')
    s.rows('T', TI, 'child_seen0_access', lambda r, a: r['md.event_kind'] == op + '_DUP', 'S4: OPERATE_DUP')
    s.rows('T', TI, 'response_completion_access', lambda r, a: r['md.event_kind'] == op + '_DUP', 'S4: OPERATE_DUP')
    s.rows('T', TI, 'tin_verdict', lambda r, a: r['md.event_kind'] in (op, op + '_DUP'), 'S4: OPERATE/OPERATE_DUP',
           drop_actions=('passthrough_operate_dup',))
    s.cut_lines('T', TI, '// The duplicate leaves as an OPERATE passthrough: E accepts only provenance kinds it knows.',
                'comment', 'S3: comment of passthrough_operate_dup', name='passthrough_operate_dup comment')
    s.cut_decl('T', TI, 'action', 'passthrough_operate_dup', 'S3: used only by the removed OPERATE_DUP rows')

    # ================= x: pipe-1 egress =================
    s.cut_range('x', None, "/* SELECT/OPERATE response: the native frame's block 0 parses",
                'header x_ctl_seg3_h { bit<8> off_lo; bit<8> status; bit<16> crc; }', 'header',
                'x_ctl_tail_h/x_ctl_status_h/x_ctl_seg2_h/x_ctl_seg3_h', 'S2: SBO native tail and prepared second frame')
    for f in ('x_ctl_tail_h ctn;', 'x_ctl_status_h cstatus;', 'x_dl_h cd2;', 'x_ctl_seg2_h cs2;', 'x_ctl_seg3_h cs3;'):
        s.cut_lines('x', 'struct x_headers_t {', f, 'header instance', 'S2: SBO tail (parsed) / second frame (built)')
    for f in ('bit<16> in_ct;', 'bit<16> in_rt;', 'bit<16> cs2_crc;', 'bit<16> cs3_crc;', 'bit<1> ctl;'):
        s.cut_lines('x', 'struct x_meta_t {', f, 'metadata', 'S2: SBO residues, second-frame CRCs and the ctl flag')
    s.cut_lines('x', XP, 'm.ctl = 0;', 'parser init', 'S2')
    s.replace('x', XP, ' 16w192: ip_frag; 16w101: ip_frag;', ' 16w192: ip_frag;', 'parser path', 'ip_len 101',
              'S1: IPv4 length 101 = SBO response')
    s.cut_lines('x', XP, '8w0x26: dl_start;', 'parser path', 'S1: link LEN 0x26 = SBO response')
    s.replace('x', XP, 'transition select(hdr.dl.len) { 8w0x26: ctl_tail; default: accept; }', 'transition accept;',
              'parser path', 'b0 -> ctl_tail', 'S1: LEN 0x26 no longer reaches b0')
    s.cut_decl('x', XP, 'state', 'ctl_tail', 'S1: SBO tail blocks 1-2')
    s.cut_range('x', XI, '/* SELECT/OPERATE: native 49 B (one frame, three blocks)',
                'table prepare_ctl_t { actions = { prepare_ctl; } size = 1; const default_action = prepare_ctl(); }',
                'tables+hashes', 'hash_in_ct/in_rt/cs3/cs2; in_ct_t, in_rt_t, crc_cs3_t, crc_cs2_t, ctl_profile, '
                'prepare_ctl_t and their actions (pad_ctl, prepare_ctl)', 'S3: the SBO two-frame reframe')
    s.cut_range('x', XI, '            if (hdr.ctn.isValid()) {', '            } else {', 'apply', 'SBO branch',
                'S3: hdr.ctn is valid only for SBO frames; the READ else-branch body is kept verbatim')
    s.replace('x', XI, '                    if (m.full == 1w0) { prefix_mx_t.apply(); } else if (m.full787 == 1w1) { '
              'prefix_full787_t.apply(); } else { prefix_full_t.apply(); }\n                }\n            }\n        }\n',
              '                    if (m.full == 1w0) { prefix_mx_t.apply(); } else if (m.full787 == 1w1) { '
              'prefix_full787_t.apply(); } else { prefix_full_t.apply(); }\n                }\n        }\n',
              'apply', 'closing brace of the removed else', 'S3', verbatim_lines=(
                  '                    if (m.full == 1w0) { prefix_mx_t.apply(); } else if (m.full787 == 1w1) { '
                  'prefix_full787_t.apply(); } else { prefix_full_t.apply(); }', '                }', '        }'))
    s.replace('x', XD, 'Checksum() ip_new; Checksum() tcp_mx; Checksum() tcp_ctl;', 'Checksum() ip_new; Checksum() tcp_mx;',
              'checksum', 'tcp_ctl', 'S3: TCP checksum of the SBO image')
    s.cut_braced('x', XD, '        if (m.ctl == 1w1) {', 'deparser', 'tcp_ctl update', 'S3')
    for e in ('ctn', 'cstatus', 'cd2', 'cs2', 'cs3'):
        s.cut_lines('x', XD, 'pkt.emit(hdr.%s);' % e, 'deparser emit', 'S2: removed header instance')
    return s


ABSENT = r'''n_tail_h n_rtail_h n_cstatus_h hdr\.tail\b hdr\.rtail hdr\.cstatus native_ip_flags native_tcp native_dl
native_block native_tail native_command_reject select_finish operate_finish read_response_dl response_or_read rtail37
ts_read_response data_connection \bconfigure\b decoy_ input_tail tail_crc_bad \bresponse_profile hash_rtail response_crct
hash_status response_status_crc next_control next_response diff_response first_select first_operate real_links
real_tcp_dst native_end_t native_start server_start compare_response_inputs compare_operate compare_select
control_state m\.response\b m\.compare_(real|native|server|application) m\.diff_ \bprofile\.apply ctl_shape fwd_prep_ctl
out_zero_img_60 t_KIND_OPERATE passthrough_operate_dup x_ctl_ \bctn\b \bcd2\b \bcs2\b \bcs3\b in_ct in_rt cs2_crc cs3_crc
m\.ctl\b hash_cs ctl_profile prepare_ctl pad_ctl crc_cs ctl_tail tcp_ctl 16w97 16w101'''.split()


def check(before, s):
    code = strip_comments(s.text)
    left = [p for p in ABSENT if re.search(p, code)]
    assert not left, ('removed identifiers still in code', left)
    a, b = before.split('\n'), s.text.split('\n')
    bad = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op in ('replace', 'insert'):
            bad += [line for line in b[j1:j2] if line not in s.rewritten and line.strip()]
    assert not bad, ('lines neither in b13 nor registered as rewrites', bad[:10])
    deleted = sum(i2 - i1 for op, i1, i2, _, _ in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
                  if op in ('delete', 'replace'))
    return dict(b13_lines=len(a), out_lines=len(b), b13_lines_removed_or_rewritten=deleted,
                rewritten_lines=sorted(s.rewritten), absent_identifier_patterns=len(ABSENT))


def main():
    before = B13.read_text()
    sha = hashlib.sha256(before.encode()).hexdigest()
    assert sha == B13_SHA256, ('input is not b13', sha)
    s = derive(before)
    summary = check(before, s)
    OUT.write_text(s.text)
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    LEDGER.write_text(json.dumps(dict(
        input=str(B13.relative_to(ROOT)), input_sha256=sha, output=str(OUT.relative_to(ROOT)),
        output_sha256=hashlib.sha256(s.text.encode()).hexdigest(),
        generator=str(Path(__file__).resolve().relative_to(ROOT)),
        generator_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        check=summary, removals=s.ledger), indent=1) + '\n')
    rows = sum(e.get('rows_removed', 0) for e in s.ledger)
    print('%s: %d -> %d lines, %d removal records (%d const rows), %d rewritten lines; ledger %s'
          % (OUT.relative_to(ROOT), summary['b13_lines'], summary['out_lines'], len(s.ledger), rows,
             len(s.rewritten), LEDGER.relative_to(ROOT)))


if __name__ == '__main__':
    sys.exit(main())
