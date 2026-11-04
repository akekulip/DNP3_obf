#!/usr/bin/env python3
"""List parser states not reachable from `start` (usage: parser_reach.py FILE.p4)."""
import re
import sys
from pathlib import Path


def body(text, brace):
    depth, pos = 1, brace + 1
    while depth:
        depth += {'{': 1, '}': -1}.get(text[pos], 0)
        pos += 1
    return text[brace + 1:pos - 1]


def main():
    text = re.sub(r'/\*.*?\*/|//[^\n]*', ' ', Path(sys.argv[1]).read_text(), flags=re.S)
    for m in re.finditer(r'^parser\s+(\w+)\s*\(', text, re.M):
        block = body(text, text.index('{', text.index(')', m.end())))
        states = {}
        for s in re.finditer(r'\bstate\s+(\w+)\s*\{', block):
            states[s.group(1)] = set(re.findall(r'(?::\s*|\btransition\s+)(\w+)\s*;', body(block, s.end() - 1)))
        seen, todo = set(), ['start']
        while todo:
            s = todo.pop()
            if s in seen or s not in states:
                continue
            seen.add(s)
            todo.extend(states[s] - {'accept', 'reject'})
        dead = sorted(set(states) - seen)
        print('%s: %d states, unreachable %d %s' % (m.group(1), len(states), len(dead), dead))


if __name__ == '__main__':
    main()
