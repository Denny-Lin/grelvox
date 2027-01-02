"""Says whether a run of the lab is complete. Its jobs may fail without the run itself failing, so that sends no mail; the
answers of such a run are good for a look, but not as the ones that the program is measured with.

  gh api ".../actions/runs/ID/jobs" --jq '.jobs[] | [.name, .conclusion] | @tsv' | python3 -I tests/lab_run.py ANSWERS

ANSWERS is the folder with what the jobs "scan" and "windows" left: answers-web and so on. Ends with 1 if something lacks.
"""

import json
import os
import re
import sys


def read_jobs(lines):
    """{group of computers: how its job ended}"""
    jobs = (line.rstrip("\n").split("\t") for line in lines if line.strip())
    return {found[1]: end for name, end in jobs if (found := re.fullmatch(r"(?:scan|windows) \((.+)\)", name))}


def count_answers(folder):
    """How many questions have an answer"""
    try:
        with open(os.path.join(folder, "raw.json")) as file:
            return sum(any(one.get("answers", [])) for one in json.load(file))
    except (OSError, ValueError):
        return 0


def lacking(group, end, folder):
    """What one group of computers lacks, or an empty word"""
    if end != "success":
        return "%s: its job ended with %s" % (group, end or "nothing")
    path = os.path.join(folder, "not-built")
    if os.path.exists(path):
        with open(path) as file:
            return "%s: not built: %s" % (group, ", ".join(file.read().split()))
    return "" if count_answers(folder) else "%s: no answers" % group


def main():
    jobs = read_jobs(sys.stdin)
    lacks = [lacking(group, end, os.path.join(sys.argv[1], "answers-" + group)) for group, end in sorted(jobs.items())]
    lacks = [one for one in lacks if one] if jobs else ["no job with computers"]
    for one in lacks:
        print("INCOMPLETE", one)
    print("%d groups of computers, %d incomplete" % (len(jobs), len(lacks)))
    sys.exit(bool(lacks))


if __name__ == "__main__":
    main()
