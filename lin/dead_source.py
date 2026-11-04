#!/usr/bin/env python3
"""List declarations in a P4 file that nothing references (candidates for deletion).

Usage: dead_source.py FILE.p4
Scope-aware: names declared inside a control or parser are counted within that block; top-level names over the
whole file. Reports tables never applied, actions/RegisterActions/Hash/Register/const/metadata-struct fields
with no use besides their declaration. It is a candidate list: every deletion is then checked with
lin/compiled_equivalence.py, which proves the compiled program unchanged.
"""
import re
import sys
from pathlib import Path

DECL = [
    ('table', re.compile(r'\btable\s+(\w+)\s*\{')),
    ('action', re.compile(r'\baction\s+(\w+)\s*\(')),
    ('register_action', re.compile(r'\bRegisterAction<[^;{]*?>\s*\([^)]*\)\s*(\w+)\s*=')),
    ('register', re.compile(r'\bRegister<[^;]*?>\s*\([^;]*?\)\s*(\w+)\s*;')),
    ('hash', re.compile(r'\bHash<[^;]*?>\s*\([^;]*?\)\s*(\w+)\s*;')),
    ('crc_poly', re.compile(r'\bCRCPolynomial<[^;]*?>\s*\([^;]*?\)\s*(\w+)\s*;')),
    ('const', re.compile(r'^\s*const\s+[\w<>]+\s+(\w+)\s*=', re.M)),
]


def strip_comments(text):
    text = re.sub(r'/\*.*?\*/', lambda m: ' ' * len(m.group(0)), text, flags=re.S)
    return re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group(0)), text)


def blocks(text):
    out = []
    for m in re.finditer(r'^(?:control|parser)\s+(\w+)\s*\(', text, re.M):
        brace = text.index('{', m.end())
        # skip the parameter list: find the body brace after the closing parenthesis
        depth, pos = 0, m.end() - 1
        while True:
            c = text[pos]
            depth += {'(': 1, ')': -1}.get(c, 0)
            pos += 1
            if depth == 0:
                break
        brace = text.index('{', pos)
        depth, end = 1, brace + 1
        while depth:
            depth += {'{': 1, '}': -1}.get(text[end], 0)
            end += 1
        out.append((m.group(1), m.start(), end))
    return out


def uses(name, text):
    return len(re.findall(r'(?<![\w.])%s\b' % re.escape(name), text))


def main():
    text = strip_comments(Path(sys.argv[1]).read_text().replace('\r\n', '\n'))
    regions = blocks(text)
    report = []
    for kind, rx in DECL:
        for m in rx.finditer(text):
            name = m.group(1)
            owner = next(((n, s, e) for n, s, e in regions if s <= m.start() < e), None)
            scope = text[owner[1]:owner[2]] if owner else text
            count = uses(name, scope)
            if kind == 'table':
                dead = not re.search(r'\b%s\.apply\s*\(' % re.escape(name), scope)
            else:
                dead = count <= 1
            if dead:
                report.append((owner[0] if owner else '(top)', kind, name, text.count('\n', 0, m.start()) + 1))
    # metadata struct fields: struct ... { type name; ... } used as m.<f> / md.<f>
    for m in re.finditer(r'struct\s+(\w+)\s*\{([^}]*)\}', text):
        if not m.group(1).endswith(('meta_t', 'metadata_t')):
            continue
        for f in re.findall(r'[\w<>]+\s+(\w+)\s*;', m.group(2)):
            if len(re.findall(r'\b(?:m|md|meta)\.%s\b' % re.escape(f), text)) == 0:
                report.append((m.group(1), 'meta_field', f, text.count('\n', 0, m.start()) + 1))
    for owner, kind, name, line in sorted(report, key=lambda r: (r[0], r[1], r[3])):
        print('%-24s %-16s %-36s line %d' % (owner, kind, name, line))
    print('total', len(report))


if __name__ == '__main__':
    main()
