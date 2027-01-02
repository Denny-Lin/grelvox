"""Says whether a run of the lab is complete. Its jobs may fail without the run itself failing, so that sends no mail; the
answers of such a run are good for a look, but not as the ones that the program is measured with.

  gh api ".../actions/runs/ID/jobs" --jq '.jobs[] | [.name, .conclusion] | @tsv' | python3 -I tests/lab_run.py ANSWERS

ANSWERS is the folder with what the jobs "scan" and "windows" left: answers-web and so on. Each computer that the files here
name must be there and have answered. Ends with 1 if something lacks.
"""

import collections
import json
import os
import re
import sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(*path):
    with open(os.path.join(*path)) as file:
        return file.read()


def wanted():
    """{group: its computers} of the lab as it is here. Windows has one, which gives itself a name."""
    groups = collections.defaultdict(set)
    for line in re.search(r"hosts='\n(.*?)\n'", read(HERE, "lab", "hosts.sh"), re.S)[1].split("\n"):
        groups[line.split()[-1]].add(line.split()[0])
    for name in re.search(r"\bos: \[(.+)\]", read(HERE, ".github", "workflows", "lab.yml"))[1].split(", "):
        groups[name] = set()
    return groups


def read_jobs(lines):
    """{group of computers, or "patches" for the job that gets the patch data: how the job ended}"""
    jobs = (line.rstrip("\n").split("\t") for line in lines if line.strip())
    return {
        found[1] or name: end
        for name, end in jobs
        if (found := re.fullmatch(r"patches|(?:scan|windows) \((.+)\)", name))
    }


def read_computers(folder):
    """{computer: how many questions it answered}"""
    lines = [line.split()[:2] for line in read(folder, "hosts").splitlines()]
    if any(len(set(names)) < len(names) for names in zip(*lines)):
        raise ValueError("an address or a name stands there two times")
    names = dict(lines)
    answered = collections.Counter(
        one["ip"] for one in json.loads(read(folder, "raw.json")) if any(one.get("answers", []))
    )
    return {name: answered[ip] for ip, name in names.items()}


def lacking(computers, end, folder):
    """What one group of computers lacks, or an empty word"""
    if end != "success":
        return "its job ended with %s" % (end or "nothing") if end is not None else "the run has no such job"
    if os.path.exists(os.path.join(folder, "not-built")):
        return "not built: " + ", ".join(read(folder, "not-built").split())
    try:
        there = read_computers(folder)
    except (OSError, ValueError) as error:
        return "its answers cannot be read: %s" % (getattr(error, "strerror", None) or "broken")
    silent = sorted(name for name in computers | there.keys() if not there.get(name))
    return "no answer from " + ", ".join(silent) if silent else "" if there else "no computer"


def main():
    groups, jobs, lacks = wanted(), read_jobs(sys.stdin), 0
    if jobs.get("patches") != "success":
        lacks += 1
        print("INCOMPLETE patches: the job ended with", jobs.get("patches") or "nothing")
    for group, computers in sorted(groups.items()):
        said = lacking(computers, jobs.get(group), os.path.join(sys.argv[1], "answers-" + group))
        if said:
            lacks += 1
            print("INCOMPLETE %s: %s" % (group, said))
    print(
        "%d groups with %d computers and the patch data are wanted, and %d of them are incomplete"
        % (len(groups), sum(len(one) or 1 for one in groups.values()), lacks)
    )
    sys.exit(bool(lacks))


if __name__ == "__main__":
    main()
