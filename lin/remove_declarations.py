#!/usr/bin/env python3
"""Delete named, unreferenced P4 declarations from a copy of a source file.

Usage: remove_declarations.py IN.p4 OUT.p4 SPEC.json
SPEC: {"remove": [{"kind": "table|action|state|const|meta_field|hash|register_action", "name": "...",
                   "scope": "<control/parser/struct name or (top)>"}]}
Each declaration is located inside its scope, removed with its full brace/semicolon extent, and a line left
blank is dropped. Refuses when a name is not found exactly once in its scope. The output is meant to be proven
compile-equivalent with lin/compiled_equivalence.py.
"""
import json
import re
import sys
from pathlib import Path


def block_span(text, start):
    """End index after the brace block that begins at the first '{' at or after start."""
    brace = text.index('{', start)
    depth, pos = 1, brace + 1
    while depth:
        depth += {'{': 1, '}': -1}.get(text[pos], 0)
        pos += 1
    return pos


def scope_span(text, scope):
    if scope == '(top)':
        return 0, len(text)
    m = re.search(r'^(?:control|parser|struct)\s+%s\b' % re.escape(scope), text, re.M)
    if not m:
        raise SystemExit('scope not found: ' + scope)
    if text[m.start():].startswith('struct'):
        return m.start(), block_span(text, m.start())
    depth, pos = 0, text.index('(', m.end())
    while True:
        depth += {'(': 1, ')': -1}.get(text[pos], 0)
        pos += 1
        if depth == 0:
            break
    return m.start(), block_span(text, pos)


PATTERNS = {
    'table': r'(?:@\w+\([^)]*\)\s*)*\btable\s+%s\s*\{',
    'state': r'\bstate\s+%s\s*\{',
    'action': r'\baction\s+%s\s*\([^)]*\)\s*\{',
    'register_action': r'\bRegisterAction<[^;{]*?>\s*\([^)]*\)\s*%s\s*=\s*\{',
    'hash': r'\bHash<[^;]*?>\s*\([^;]*?\)\s*%s\s*;',
    'const': r'\bconst\s+[\w<>]+\s+%s\s*=[^;]*;',
    'meta_field': r'[\w<>]+\s+%s\s*;',
}


def remove(text, item):
    lo, hi = scope_span(text, item['scope'])
    rx = re.compile(PATTERNS[item['kind']] % re.escape(item['name']))
    found = list(rx.finditer(text, lo, hi))
    if len(found) != 1:
        raise SystemExit('%s %s found %d times in %s' % (item['kind'], item['name'], len(found), item['scope']))
    m = found[0]
    if item['kind'] in ('table', 'action', 'state'):
        end = block_span(text, m.start())
    elif item['kind'] == 'register_action':
        end = block_span(text, m.start())
        end = text.index(';', end) + 1
    else:
        end = m.end()
    start = m.start()
    # drop the whole line if nothing else remains on it
    line_start = text.rfind('\n', 0, start) + 1
    line_end = text.find('\n', end)
    line_end = len(text) if line_end < 0 else line_end
    if not text[line_start:start].strip() and not text[end:line_end].strip():
        return text[:line_start] + text[line_end + 1:]
    return text[:start] + text[end:].lstrip(' ') if text[end:end + 1] == ' ' else text[:start] + text[end:]


def main():
    source, target, spec = sys.argv[1:4]
    text = Path(source).read_text()
    for item in json.loads(Path(spec).read_text())['remove']:
        text = remove(text, item)
    Path(target).write_text(text)
    print('removed', len(json.loads(Path(spec).read_text())['remove']), 'declarations')


if __name__ == '__main__':
    main()
