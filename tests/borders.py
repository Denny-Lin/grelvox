"""Compares each BORDER in src/systems with what the computers of the lab have and how they answer.

  python3 tests/borders.py WORK [ANSWERS]

WORK is the folder of a scan, ANSWERS a file with answers, if not its raw.json.

The program and lab/see.py read the same files, so comparing them does not show a wrong border. Here the package that is
really installed decides: one that answers like the packages before a repair must be older than the first repaired one, and
one that answers like a repaired one must be newer than the last old one. Ends with 1 if one does not fit. Each line also
says between which packages the computers saw the change, for that is how exactly the border was tested.

Where a release has no BORDER yet and the computers saw the change, a line with NEW says how it would look. Read the answers
before you take it: the fewer computers there are, the wider it is.
"""

import collections
import functools
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
import score  # noqa: E402
import see  # noqa: E402
from order import older  # noqa: E402


packages = functools.cache(score.installed)


@functools.cache
def behind(work, name, port):
    """{source: version} of the packages that answer at this port"""
    here = packages(work, name)
    return (
        {source: here[source] for source in score.behind_port(port, name[3].strip("-"), here)}
        if port in score.PORTS
        else {}
    )


def signs(work, path):
    """(mark, system, installed version, "before" or "after", computer) of each answer that tells something"""
    names = score.read_names(work)
    for answer in score.read_json(path):
        name = names[answer["ip"]]
        system = score.CODENAMES.get(name[:3])
        if not system or not answer.get("answers"):
            continue
        answer = see.shorter(answer)
        text, port = see.shown(answer)[1], see.MAIN.get(answer["port"], answer["port"])
        for mark in see.MARKS:
            yield mark[0], system, behind(work, name, port).get(mark[1]), see.sign(mark, answer, text), name
        for rule in see.LIBRARIES:
            if any(re.fullmatch(rule[3], source) for source in behind(work, name, port)):
                yield rule[0], system, packages(work, name).get(rule[1]), see.library_sign(rule, answer), name


def main():
    seen, wrong = collections.defaultdict(lambda: {"before": set(), "after": set()}), 0
    work, path = sys.argv[1], (sys.argv + [os.path.join(sys.argv[1], "raw.json")])[2]
    for border, system, version, which, name in signs(work, path):
        if not version or not which:
            continue
        last, first = see.SYSTEMS[system].borders.get(border, (None, None))
        if (
            first
            and version not in seen[system, border][which]
            and not (older(version, first) if which == "before" else older(last, version))
        ):
            wrong += 1
            print(
                "WRONG %s %s: %s has %s and answers like those %s the repair (%s, %s)"
                % (system, border, name, version, which, last, first)
            )
        seen[system, border][which].add(version)
    if not seen:
        sys.exit("WRONG: no answer tells anything about a border")
    order = functools.cmp_to_key(lambda a, b: older(b, a) - older(a, b))
    for (system, border), versions in sorted(seen.items()):
        if border not in see.SYSTEMS[system].borders and versions["before"] and versions["after"]:
            last, first = max(versions["before"], key=order), min(versions["after"], key=order)
            if older(last, first):
                print('NEW %s: BORDER(%s, "%s", "%s")' % (system, border, last, first))
    for system, about in see.SYSTEMS.items():
        for border, (last, first) in about.borders.items():
            old, new = seen[system, border]["before"], seen[system, border]["after"]
            if old or new:
                print(
                    "%-9s %-24s %s .. %s, seen %s .. %s"
                    % (
                        system,
                        border,
                        last,
                        first,
                        max(old, key=order, default="nothing"),
                        min(new, key=order, default="nothing"),
                    )
                )
    print("%d borders, %d do not fit" % (sum(len(about.borders) for about in see.SYSTEMS.values()), wrong))
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
