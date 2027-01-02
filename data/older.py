"""Lets an older program use the new patch data, because people do not update the program each day.

  python3 -I data/older.py PROGRAM ANSWERS.json NEW.json.gz [FILE-BEFORE.json.gz]

It must take the file, and for each system it must not find much less in the same answers than with the file before. It
must take that one too, or there is nothing to compare with.
"""

import collections
import json
import os
import subprocess
import sys
import tempfile


def findings(program, answers, data):
    """{system: how many the program finds}, or None if it refuses the data"""
    with tempfile.TemporaryDirectory() as folder:
        out = os.path.join(folder, "result.json")
        done = subprocess.run(
            [program, "-q", "--data", data, "--recheck", answers, "-o", out], stdout=subprocess.DEVNULL
        )
        # 3: some computers of old answers were not finished
        if done.returncode not in (0, 3) or not os.path.exists(out):
            return None
        with open(out) as file:
            result = json.load(file)
    systems = {host["host"]: host["system"] for host in result["hosts"]}
    return dict(collections.Counter(systems[one["host"]] for one in result["findings"]))


def fault(now, before):
    """What is wrong with the findings, or an empty word"""
    if now is None:
        return "the older program cannot use the new patch data"
    if before is None:
        return "the older program cannot use the file before, so nothing was compared"
    if not now:
        return "the older program finds nothing with the new patch data"
    less = [system for system in before if now.get(system, 0) < before[system] * 0.9]
    return "the older program finds less for " + ", ".join(less) if less else ""


def main():
    program, answers, new, *old = sys.argv[1:]
    now = findings(program, answers, new)
    before = findings(program, answers, old[0]) if old else {}
    print("With the new patch data the older program finds", now, "and with the file before", before)
    if fault(now, before):
        sys.exit("WRONG: " + fault(now, before))


if __name__ == "__main__":
    main()
