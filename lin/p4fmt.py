#!/usr/bin/env python3
"""Lay out long P4 lines one statement per line (usage: p4fmt.py IN.p4 OUT.p4 [WIDTH]).

Only whitespace changes: lines longer than WIDTH (default 110) are split after ';' and around '{' '}' at
parenthesis depth 0, outside comments and strings, indented by brace depth. Preprocessor lines are untouched.
Prove the result with lin/compiled_equivalence.py.
"""
import sys
from pathlib import Path

STEP = '    '


def split(line):
    indent = line[:len(line) - len(line.lstrip())]
    out, cur, depth, paren, i = [], '', 0, 0, 0
    text = line.strip()

    def flush():
        nonlocal cur
        if cur.strip():
            out.append(indent + STEP * max(depth, 0) + cur.strip())
        cur = ''

    while i < len(text):
        c = text[i]
        if text.startswith('/*', i):
            j = text.find('*/', i + 2)
            j = len(text) if j < 0 else j + 2
            cur += text[i:j]
            i = j
            continue
        if text.startswith('//', i):
            cur += text[i:]
            break
        if c == '"':
            j = text.find('"', i + 1)
            cur += text[i:j + 1]
            i = j + 1
            continue
        if c == '(':
            paren += 1
        elif c == ')':
            paren -= 1
        if paren == 0 and c == ';':
            cur += c
            flush()
        elif paren == 0 and c == '{':
            cur += c
            flush()
            depth += 1
        elif paren == 0 and c == '}':
            flush()
            depth -= 1
            cur = '}'
            rest = text[i + 1:].lstrip()
            if not rest.startswith(('else', ';', ')', ',')):
                flush()
        else:
            cur += c
        i += 1
    flush()
    return out


def main():
    src, dst = sys.argv[1], sys.argv[2]
    width = int(sys.argv[3]) if len(sys.argv) > 3 else 110
    lines = []
    for line in Path(src).read_text().split('\n'):
        if len(line) <= width or line.lstrip().startswith('#'):
            lines.append(line)
        else:
            lines.extend(split(line))
    Path(dst).write_text('\n'.join(lines))
    print('lines', len(lines), 'longest', max(len(l) for l in lines))


if __name__ == '__main__':
    main()
