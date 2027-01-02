"""Compares what the program says with the packages that are really installed on the computers of the lab.

  python3 tests/truth.py PATCHES LEVEL WORK...

LEVEL is the folder below each WORK with the results. There are two: with the usual ports, and with all ports of the lab.
Each of them counts for itself. Ends with 1 if an update counts as certainly or likely missing that is not missing, if more
than one of a hundred that are inferred or called probably fixed is wrong, if too little of what is missing is found (see
is_little() and count_gaps()), if a computer was not built, or if one is silent, not finished or called mixed. If the packages
or open ports of a computer could not be read, or a port is open that is not in its list, nothing counts.
"""

import base64
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
import score  # noqa: E402
import see  # noqa: E402

FOUND = ("certain", "likely", "inferred")
MANY = 50  # so many missing repairs in one place say something: one computer alone can have 25 at a port that nobody can know
# What runs there does not say enough to know its package, some only in one release. Nothing has to be found there.
SILENT = {23, 1812, 3050, 3260, 5901, 64738, ("d13", 3389), ("u22", 2222)}
ASKED_LATER = {161}  # SNMP says enough only with the questions of --level 2
NOT_USUAL = {5070, 5301, 5302, 9092, 9095}  # nobody looks there without -p
RESULTS = {"usual ports": "", "all ports of the lab": "-lab"}  # what stands behind "result" in the name of the file
# The news server turns strangers away, and everybody while the computer has too much to do. The program has to say so.
BUSY = "port 119 turns us away"


def read(*path):
    with open(os.path.join(*path)) as file:
        return json.load(file) if path[-1].endswith(".json") else file.read()


def is_busy(raw, ip):
    return any(
        a["ip"] == ip
        and a["port"] == 119
        and a.get("answers")
        and base64.b64decode(a["answers"][0]).startswith((b"400 load at ", b"502 You have no permission"))
        for a in raw
    )


def is_missing(patches, host, source, version, cve):
    about = patches.get(score.CODENAMES.get(host[:3]), {}).get(source)
    return bool(about and version and see.misses(about, cve, version))


def silent_ports(level, label):
    """Where nothing has to be found: ports, or (release, port)"""
    return SILENT | (ASKED_LATER if level == "level1" else set()) | (NOT_USUAL if label == "usual ports" else set())


def count_findings(patches, work, label, findings, truth, silent):
    """How many repairs are missing, how many of them have each word, and how often each word is said and is wrong"""
    count, said = collections.Counter(), collections.defaultdict(dict)
    packages = {host: score.installed(work, host) for host in {one["host"] for one in findings}}
    for one in findings:
        host, port, source, cve = one["host"], one["port"], one["source_package"], one["cve"]
        word = "fixed" if one["probably_fixed"] else one["certainty"]
        said[host, port, source][cve] = word
        count["said " + word] += 1
        version = packages[host].get(source)
        missing = is_missing(patches, host, source, version, cve)
        if word in FOUND and not missing or word == "fixed" and missing:
            count["wrong " + word] += 1
            if count["wrong " + word] < 15:
                print("WRONG", label, host, port, source, version, cve, word)
    for (host, port), sources in truth.items():
        for source, (_, missing, _, _) in sources.items():
            count["missing"] += len(missing)
            count.update(said[host, port, source].get(cve, "not named") for cve in missing)
    return count + count_gaps(label, said, truth, silent)


def count_gaps(label, said, truth, silent):
    """Single computers, ports, and ports of one release where less than a quarter is found. In the sum of all nobody would see
    them. Also the sum itself, without the ports that are silent."""
    missing, found = collections.Counter(), collections.Counter()
    for (host, port), sources in truth.items():
        release = host[:3]
        if port in silent or (release, port) in silent:
            continue
        for source, (_, cves, _, _) in sources.items():
            mine = said.get((host, port, source), {})
            number = sum(mine.get(cve) in FOUND for cve in cves)
            for place in ("all", host, "port %d" % port, "port %d of %s" % (port, release)):
                missing[place] += len(cves)
                found[place] += number
    count = collections.Counter({"visible": missing.pop("all", 0), "visible found": found["all"]})
    for place, number in missing.items():
        if number >= MANY and found[place] * 4 < number:
            print("WRONG", label, place, "misses %d repairs, and %d are found" % (number, found[place]))
            count["gaps"] += 1
    return count


def count_computers(work, label, result, raw, end, names):
    """What is wrong with the computers themselves. "end": what the program ended with"""
    hosts, count = result["hosts"], collections.Counter(computers=len(names))
    unfinished = [
        names[h["host"]] + ": " + h["not_finished_because"]
        for h in hosts
        if not h["finished"] and not (h["not_finished_because"] == BUSY and is_busy(raw, h["host"]))
    ]
    silent = [names[h["host"]] for h in hosts if not h["answered"]] + sorted(names.keys() - {h["host"] for h in hosts})
    count["silent or not finished"] = len(unfinished) + len(silent) + (not result["complete"])
    mixed = [names[h["host"]] for h in hosts if h["mixed"]]  # each of them has one release only
    if mixed:
        print("WRONG", label, "called mixed:", mixed)
        count["called mixed"] = len(mixed)
    if end != ("0" if all(h["finished"] for h in hosts) else "3"):
        print("WRONG", label, "ends with", end)
        count["wrong end"] = 1
    print(os.path.basename(work), label, "unfinished:", unfinished, "no answer:", silent)
    return count


def seen_open(work, level):
    """{computer: its ports with TCP that the program found open}"""
    names, out = score.read_names(work), collections.defaultdict(set)
    for which in RESULTS.values():
        path = os.path.join(work, level, "result%s.json" % which)
        for one in read(path)["hosts"] if os.path.exists(path) else ():
            out[names[one["host"]]].update(one["open_ports"])
    return out


def compare(patches, work, level, label, truth):
    """All that is counted for one result"""
    here, which = os.path.join(work, level), RESULTS[label]
    path = os.path.join(here, "result%s.json" % which)
    if not os.path.exists(path):
        print("MISSING", path)
        return collections.Counter({"no file": 1})
    names = score.read_names(work)
    result, raw = read(path), read(here, "raw%s.json" % which)
    end = read(here, "code" + which).strip()
    findings = [{**one, "host": names[one["host"]]} for one in result["findings"]]
    count = count_findings(patches, work, label, findings, truth, silent_ports(level, label))
    print(os.path.basename(work), label, dict(count))
    return count + count_computers(work, label, result, raw, end, names)


def is_little(count):
    """Less than three quarters of what can be seen. In January 2027 the lowest group had 86 percent."""
    return count["visible found"] * 4 < count["visible"] * 3


def faults(count):
    """What must not be so, in words"""
    checks = {
        "a wrong certain or likely one": count["wrong certain"] + count["wrong likely"],
        "too many wrong inferred ones": count["wrong inferred"] * 100 > count["said inferred"],
        "too many wrong fixed ones": count["wrong fixed"] * 100 > count["said fixed"],
        "no result": count["no file"],
        "nothing to compare": not count["missing"],
        "finds too little": is_little(count),
        "finds too little on one computer or at one port": count["gaps"],
        "silent or not finished": count["silent or not finished"],
        "the number at the end does not fit": count["wrong end"],
        "called mixed": count["called mixed"],
    }
    return [name for name, there in checks.items() if there]


def summary(count):
    if not count["missing"]:
        return "nothing is missing"
    sure, all_of_them = count["certain"] + count["likely"], count["missing"]
    return "%d computers miss %d repairs. " % (count["computers"], all_of_them) + (
        "sure %.1f %%, with inferred %.1f %%, and %.1f %% are only maybe missing. "
        "Wrong: %d of %d certain or likely ones, %d of %d inferred ones"
    ) % (
        100 * sure / all_of_them,
        100 * (sure + count["inferred"]) / all_of_them,
        100 * count["maybe"] / all_of_them,
        count["wrong certain"] + count["wrong likely"],
        count["said certain"] + count["said likely"],
        count["wrong inferred"],
        count["said inferred"],
    )


def main():
    patches, level, works = read(sys.argv[1]), sys.argv[2], sys.argv[3:]
    wrong = ["%s: not built: %s" % (work, read(work, "not-built").split()) for work in works if is_short(work)]
    truths = {work: score.truths(work, patches, seen_open(work, level)) for work in works}
    for label in RESULTS:
        count = sum((compare(patches, work, level, label, truths[work]) for work in works), collections.Counter())
        print("%s %s: %s" % (level, label, summary(count)))
        wrong += ["%s: %s" % (label, fault) for fault in faults(count)]
    for fault in wrong:
        print("WRONG:", fault)
    sys.exit(bool(wrong))


def is_short(work):
    """Whether lab/hosts.sh could not build all computers"""
    return os.path.exists(os.path.join(work, "not-built"))


if __name__ == "__main__":
    main()
