"""Text helpers used by build_live_integrity.py (reconstructed; proven by byte-identical regeneration)."""


def p4(data):
    """Bytes as a sized P4 literal, e.g. b'\\x01\\x02' -> 16w0x0102."""
    return f"{8 * len(data)}w0x{data.hex()}"


def replace_one(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f"Expected one source anchor: {before}")
    return text.replace(before, after)


def action(name, lines):
    return f" action {name}() {{\n" + "".join(f"    {line}\n" for line in lines) + " }\n"


def exact_table(name, keys, rows):
    names = list(dict.fromkeys(row[1] for row in rows))
    entries = "".join(f"      {key}: {act}({', '.join(args)});\n" for key, act, args in rows)
    return (f" table {name} {{\n    key = {{ {keys} }}\n    actions = {{ {'; '.join(names)}; NoAction; }}\n"
            f"    size = {len(rows)}; const default_action = NoAction();\n    const entries = {{\n{entries}    }}\n }}\n")
