"""Compares what the program says with the packages that are really installed on the computers of the lab.

  python3 tests/truth.py PATCHES LEVEL WORK...

LEVEL is the folder below each WORK with the results. Ends with 1 if an update counts as certainly or likely missing
that is not missing, if more than one of a hundred inferred ones is wrong, if it finds less than half of what is missing,
or if a computer is silent, not finished or called mixed.
"""

import base64
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
import score  # noqa: E402
import see  # noqa: E402

# The news server turns strangers away, and everybody while the computer has too much to do. The program has to say so.
BUSY = "port 119 turns us away"


def is_busy(raw, ip):
    return any(
        a["ip"] == ip
        and a["port"] == 119
        and a.get("answers")
        and base64.b64decode(a["answers"][0]).startswith((b"400 load at ", b"502 You have no permission"))
        for a in raw
    )


patches = json.load(open(sys.argv[1]))
total = collections.Counter()
for work in sys.argv[3:]:
    names = dict(line.split()[:2] for line in open(os.path.join(work, "hosts")))
    here = os.path.join(work, sys.argv[2])
    truth = score.truths(work, patches)
    for name, label in (("result.json", "usual ports"), ("result-lab.json", "all ports of the lab")):
        path = os.path.join(here, name)
        if not os.path.exists(path):
            print("MISSING", path)
            total["no file"] += 1
            continue
        result = json.load(open(path))
        count = total if name == "result-lab.json" else collections.Counter()
        said = collections.defaultdict(dict)
        for one in result["findings"]:
            host = names[one["host"]]
            system = score.CODENAMES.get(host[:3])
            rows = [x.split() for x in open(os.path.join(work, "truth", host))]
            installed = {x[1]: x[2] for x in rows if len(x) == 3}
            about = patches.get(system, {}).get(one["source_package"])
            version = installed.get(one["source_package"])
            missing = bool(about and version and see.misses(about, one["cve"], version))
            word = "fixed" if one["probably_fixed"] else one["certainty"]
            said[host, one["port"], one["source_package"]][one["cve"]] = word
            if word in ("certain", "likely", "inferred") and not missing or word == "fixed" and missing:
                total["wrong " + word] += 1
                if total["wrong " + word] < 15:
                    print("WRONG", label, host, one["port"], one["source_package"], version, one["cve"], word)
        for (host, port), sources in truth.items():
            for source, (_, missing, _, _) in sources.items():
                mine = said.get((host, port, source), {})
                count["missing"] += len(missing)
                count.update(mine.get(c, "not named") for c in missing)
        raw = json.load(open(os.path.join(here, name.replace("result", "raw"))))
        unfinished = [
            names[h["host"]] + ": " + h["not_finished_because"]
            for h in result["hosts"]
            if not h["finished"] and not (h["not_finished_because"] == BUSY and is_busy(raw, h["host"]))
        ]
        code = os.path.join(here, name.replace("result", "code").replace(".json", ""))
        if open(code).read().split() != ["0" if all(h["finished"] for h in result["hosts"]) else "3"]:
            print("WRONG", label, "ends with", open(code).read())
            total["wrong end"] += 1
        mixed = [names[h["host"]] for h in result["hosts"] if h["mixed"]]  # each of them has one release only
        if mixed:
            print("WRONG", label, "called mixed:", mixed)
            total["called mixed"] += len(mixed)
        silent = [names[h["host"]] for h in result["hosts"] if not h["answered"]] + sorted(
            set(names) - {h["host"] for h in result["hosts"]}
        )
        total["silent or not finished"] += not result["complete"]
        total["silent or not finished"] += len(unfinished) + len(silent)
        print(
            os.path.basename(work),
            label,
            dict(count) if count is not total else "",
            "unfinished:",
            unfinished,
            "no answer:",
            silent,
        )
print(sys.argv[2], dict(total))
if total["missing"]:
    sure = total["certain"] + total["likely"]
    print(
        "%s: sure %.1f %%, with inferred %.1f %%"
        % (sys.argv[2], 100 * sure / total["missing"], 100 * (sure + total["inferred"]) / total["missing"])
    )
found = total["certain"] + total["likely"] + total["inferred"]
faults = {
    "a wrong certain or likely one": total["wrong certain"] + total["wrong likely"],
    "too many wrong inferred ones": total["wrong inferred"] * 100 > found,
    "no result": total["no file"],
    "nothing to compare": not total["missing"],
    "finds too little": found * 2 < total["missing"],
    "silent or not finished": total["silent or not finished"],
    "the number at the end does not fit": total["wrong end"],
    "called mixed": total["called mixed"],
}
for name, there in faults.items():
    if there:
        print("WRONG:", name)
sys.exit(any(faults.values()))
