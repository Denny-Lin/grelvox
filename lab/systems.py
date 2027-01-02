"""What belongs to one release of Ubuntu or Debian alone. The program and the scripts read the same files: src/systems/list.h
says what each line means. A line that this does not know ends it, for a misspelled one must not look like none."""

import os
import re
import types

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "systems")
# {word: what its parts are}. Each file has each of these lines once.
ONCE = {
    "NAME": ("family", "number", "code"),
    "RELEASED": ("released",),
    "UPDATES_UNTIL": ("until",),
    "REPAIRS": ("repairs",),
    "BACKPORT": ("backport",),
    "OWN_SSH": ("ssh_end", "ssh"),
    "OWN_MARK": ("mark",),
    "GREETING": ("greeting",),
    "OWN_POSTFIX": ("own_postfix",),
}
PART = r'"(?:[^"\\]|\\\\)*"|\w+'
LINE = re.compile(r"\t(\w+)\(((?:%s)(?:, (?:%s))*)\)" % (PART, PART))


def lines(name):
    """The lines of a file without the comments"""
    with open(os.path.join(FOLDER, name), encoding="utf-8") as file:
        return [line.rstrip() for line in re.sub(r"/\*.*?\*/", "", file.read(), flags=re.S).split("\n") if line.strip()]


def value(part):
    """What the compiler makes of it. The name of a rule stays a name."""
    return (
        part[1:-1].replace("\\\\", "\\")
        if part[0] == '"'
        else int(part) if part.isdigit() else {"true": True, "false": False}.get(part, part)
    )


def read(name):
    """One system. "borders": {rule: (last package with the old answer, first one with the new)}, "repaired": {(source, CVE): version}"""
    out = {"borders": {}, "repaired": {}}
    rows = lines(name)
    if len(rows) < 2 or (rows[0], rows[-1]) != ("SYSTEM(", ")"):
        raise ValueError("%s: it does not begin with SYSTEM( or does not end with )" % name)
    for line in rows[1:-1]:
        found = LINE.fullmatch(line)
        word, parts = (found[1], [value(part) for part in re.findall(PART, found[2])]) if found else ("", [])
        if len(parts) == len(ONCE.get(word, ())) > 0:
            into, new = out, dict(zip(ONCE[word], parts))
        elif word == "BORDER" and len(parts) == 3:
            into, new = out["borders"], {parts[0]: (parts[1], parts[2])}
        elif word == "REPAIRED" and len(parts) == 3:
            into, new = out["repaired"], {(parts[0], parts[1]): parts[2]}
        else:
            raise ValueError("%s: nothing knows this line: %s" % (name, line))
        if new.keys() & into.keys():
            raise ValueError("%s: this stands there twice: %s" % (name, line))
        into.update(new)
    for word, parts in ONCE.items():
        if parts[0] not in out:
            raise ValueError("%s: it has no %s" % (name, word))
    return types.SimpleNamespace(**out)


def load():
    """{code name: system}, in the order of the list"""
    out = {}
    for line in lines("list.h"):
        found = re.fullmatch(r'#include "([\w.-]+)"', line)
        if not found:
            raise ValueError("list.h: nothing knows this line: %s" % line)
        system = read(found[1])
        if system.code in out:
            raise ValueError("%s: another file has the same code name" % found[1])
        out[system.code] = system
    return out
