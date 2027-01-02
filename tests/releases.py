"""Looks whether the program and the scripts read the same from the files of the systems (src/systems/), whether they notice a
mistake there, and whether something of another system was left in a file that began as a copy. Ends with 1 if not.

  python3 tests/releases.py tests/dump
"""

import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(HERE, "lab"))
import ask  # noqa: E402
import see  # noqa: E402
from order import older  # noqa: E402

RULES = [rule[:3] for rule in see.MARKS + see.LIBRARIES]
OUTDATED = (
    "  OUTDATED  %s has had no free updates since %s. Holes found later are not listed here: install a newer release"
)
FILE = "ubuntu-22.04.h"
MISTAKES = {  # what: (file, what stands there, what comes instead, who has to notice it)
    "no mistake": (FILE, "SYSTEM(", "SYSTEM(", "nobody"),
    "a misspelled rule": (FILE, "BORDER(NGINX_HEADS,", "BORDER(NGINX_HEADZ,", "both"),
    "an unknown line": (FILE, "\tBACKPORT(", "\tBACKPORTS(", "both"),
    "a border with one version": (FILE, '"1.18.0-6ubuntu14.12", ', "", "both"),
    "a border that stands there twice": (
        FILE,
        "\tBORDER(NGINX_HEADS,",
        '\tBORDER(NGINX_HEADS, "1", "2")\n\tBORDER(NGINX_HEADS,',
        "both",
    ),
    "a comment without an end": (FILE, "\tBACKPORT(", "\t/* BACKPORT(", "both"),
    "a line that is missing": (FILE, '\tBACKPORT("~bpo22.04")\n', "", "the scripts"),
    "a file that is not there": ("list.h", '"%s"' % FILE, '"ubuntu-22.05.h"', "both"),
    "a system that stands there twice": (
        "list.h",
        '#include "%s"' % FILE,
        '#include "%s"\n#include "%s"' % (FILE, FILE),
        "the scripts",
    ),
}


def expected():
    """What tests/dump has to print"""
    for i, (_, source, question) in enumerate(RULES):
        yield "rule %d %s %s" % (i, source, question)
    for port in sorted({*ask.LATE, *see.SAFE, *see.MAIN}):
        yield "port %d %d %d %d" % (port, ask.LATE.get(port, 0), see.SAFE.get(port, port), see.MAIN.get(port, port))
    for code, its in see.SYSTEMS.items():
        yield from (
            "%s %s" % (its.family, its.number),
            its.family,
            its.number,
            code,
            its.released,
            its.until,
            its.backport,
        )
        yield from (pattern + see.CHANGED.replace(r"\Z", r"\z") for pattern in (its.ssh_end, its.ssh))
        yield from ("(?i:%s)(?!.*%s)" % (its.mark, see.MARK), its.greeting, str(int(its.own_postfix)))
        yield "at least %d repairs" % its.repairs
        for version in ("1.0-1", "1.0-1+esm1", "1.0-1~esm1"):  # on a computer that has such a package
            yield OUTDATED % ("%s %s" % (its.family, its.number), its.until) + (
                ", or get Ubuntu Pro" if its.family == "Ubuntu" and "esm" not in version else ""
            )
        yield from (
            "border %d %s %s" % (i, *its.borders[name]) for i, (name, _, _) in enumerate(RULES) if name in its.borders
        )


def noticed(file, old, new):
    """Who ends with a mistake: the compiler, the scripts, both or nobody"""
    with tempfile.TemporaryDirectory() as folder:
        for part in ("src", "lab"):
            shutil.copytree(
                os.path.join(HERE, part),
                os.path.join(folder, part),
                ignore=shutil.ignore_patterns("*.o", "__pycache__"),
            )
        path = os.path.join(folder, "src", "systems", file)
        with open(path) as before:
            text = before.read()
        if text.count(old) != 1:
            return None
        with open(path, "w") as after:
            after.write(text.replace(old, new))
        compiler = [
            os.environ.get("CC", "cc"),
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsyntax-only",
            os.path.join(folder, "src", "rules.c"),
        ]
        ends = tuple(
            subprocess.run(command, stderr=subprocess.DEVNULL).returncode != 0
            for command in (compiler, [sys.executable, "-B", os.path.join(folder, "lab", "see.py")])
        )
        return {
            (True, True): "both",
            (True, False): "the compiler",
            (False, True): "the scripts",
            (False, False): "nobody",
        }[ends]


def only(code, pattern, *shapes):
    """Whether the pattern finds these shapes of a version with the number or name of this system, and with those of no other one"""
    return all(
        bool(re.search(pattern, shape % {"number": its.number, "code": other})) == (other == code)
        for other, its in see.SYSTEMS.items()
        for shape in shapes
    )


def right_days(its, folder="/usr/share/distro-info"):
    """Whether Ubuntu and Debian tell the same days, as far as the computer knows them"""
    path = os.path.join(folder, its.family.lower() + ".csv")
    if not os.path.exists(path):
        return True
    with open(path) as file:
        rows = [row for row in csv.DictReader(file) if row["series"] == its.code]
    last = "eol" if its.family == "Ubuntu" else "eol-lts"
    return all(
        (row["release"] or its.released) == its.released and (row.get(last) or its.until) == its.until for row in rows
    )


def main():
    with open(os.path.join(HERE, "docs", "grelvox.1")) as file:
        manual = re.search(r"It knows .*", file.read())[0]
    with open(os.path.join(HERE, "tests", "net.py")) as file:
        shown = file.read()
    with open(os.path.join(HERE, "data", "released.json")) as file:
        released = json.load(file)
    with open(os.path.join(HERE, "data", "sources.txt")) as file:
        sources = set(file.read().split())
    with open(os.path.join(HERE, ".github", "workflows", "readme.yml")) as file:
        tried = file.read()
    with open(os.path.join(HERE, "src", "systems", "list.h")) as file:
        listed = set(re.findall(r'#include "([^"]+)"', file.read()))
    checks = {
        "the program and the scripts read the same": subprocess.run(sys.argv[1], stdout=subprocess.PIPE, check=True)
        .stdout.decode()
        .split("\n")[:-1]
        == list(expected())
    }
    checks["each file of a system stands in the list"] = {
        file for file in os.listdir(os.path.join(HERE, "src", "systems")) if file.endswith(".h")
    } == listed | {"list.h"}
    for what, (*change, who) in MISTAKES.items():
        checks["%s: noticed by %s" % (what, who)] = noticed(*change) == who
    for code, its in see.SYSTEMS.items():
        end = "%(number)s.1" if its.family == "Ubuntu" else "%(number)s+1"
        others = [other.mark for name, other in see.SYSTEMS.items() if name != code]
        checks.update(
            {
                code + ": " + what: fine
                for what, fine in {
                    "the days are those of distro-info": right_days(its),
                    "the days": re.fullmatch(r"(\d{4}-\d\d-\d\d ){2}", "%s %s " % (its.released, its.until)) is not None
                    and its.released < its.until,
                    "the sign of newer packages": only(code, re.escape(its.backport), "~bpo" + end),
                    "the packages of SSH": only(
                        code,
                        its.ssh + see.CHANGED,
                        "1-1~bpo" + end,
                        *(
                            ["1-1ubuntu0.%(number)s.1"]
                            if its.family == "Ubuntu"
                            else ["1-1+deb%(number)su1", "1-1~deb%(number)su1"]
                        )
                    ),
                    "the end of its packages of SSH": its.family == "Ubuntu"
                    or only(code, its.ssh_end + see.CHANGED, "+deb%(number)su1"),
                    "the mark of other packages": only(
                        code,
                        "(?i:" + its.mark + ")",
                        "-1~%(code)s",
                        "-1~deb%(number)su1" if its.family == "Debian" else "-1~%(number)s.1",
                    ),
                    "its name is known as one (MARK in src/rules.h and lab/see.py)": re.search(see.MARK, "-1~" + code)
                    is not None,
                    "the greeting": its.family in its.greeting,
                    "it stands behind the older ones of its family": [
                        other
                        for other in see.SYSTEMS.values()
                        if other.family == its.family and other.released > its.released
                    ]
                    == [
                        other
                        for other in list(see.SYSTEMS.values())[list(see.SYSTEMS).index(code) + 1 :]
                        if other.family == its.family
                    ],
                    "each border goes up": all(older(*border) for border in its.borders.values()),
                    "no border of another system": not any(
                        re.search(mark, version)
                        for mark in others
                        for border in its.borders.values()
                        for version in border
                    ),
                    "a test has an SSH server with it": re.search(r'(?m)^SHOWN = [^}]*"%s": b"' % code, shown)
                    is not None,
                    "data/released.json has all packages for it": released.get(code, {}).keys() == sources,
                    "the README is tried on it": '"%s:%s"' % (its.family.lower(), its.number) in tried,
                    "the manual names it": re.search(r"\b%s\b.*\b%s\b" % (its.family, re.escape(its.number)), manual)
                    is not None,
                }.items()
            }
        )
    for what, fine in checks.items():
        print("ok   " if fine else "WRONG", what)
    sys.exit(not all(checks.values()))


if __name__ == "__main__":
    main()
