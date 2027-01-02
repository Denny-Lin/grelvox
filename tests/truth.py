"""Compares what the program says with the packages that are really installed on the computers of the lab.

  python3 tests/truth.py PATCHES LEVEL [--all] WORK...

LEVEL is the folder below each WORK with the results. There are two: with the usual ports, and with all ports of the lab.
Each of them counts for itself. Ends with 1 if an update counts as certainly or likely missing that is not missing, if more
than one of a hundred that are inferred or called probably fixed is wrong, if too little of what is missing is found (see
gaps()), if a version is told that is not installed, if a computer was not built, or if one is silent, not finished or called
mixed. Also if a package could not be installed there, or a server of lab/servers does not listen. If the packages or open ports
of a computer could not be read, or a port is open that is not in its list, nothing counts.

With several WORK more is wanted. One of them alone has few computers, so a service that is not recognised any more, or a few
new CVEs that nobody can tell, look the same there. All together know the difference. No computer may be there two times, and
with --all each one of lab/hosts.sh must be there.
"""

import base64
import collections
import json
import os
import re
import sys

LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab")
sys.path.insert(0, LAB)
import lab_run  # noqa: E402
import score  # noqa: E402
import see  # noqa: E402

FOUND, SURE = ("certain", "likely", "inferred"), ("certain", "likely")
MANY = 50  # so many missing repairs in one place say something
# What share of them must be found. In January 2027 the lowest ones were 86, 59, 94 and 58 percent.
OF_ONE_GROUP, OF_ONE_COMPUTER = 3 / 4, 1 / 4
OF_ALL, OF_ONE_PORT = 9 / 10, 1 / 3
# The same for "certain" and "likely" alone: 67 percent of all, and 54 in the lowest group
SURE_OF_ALL, SURE_OF_ONE_GROUP = 3 / 5, 2 / 5
# What runs there does not say enough to know its package. Nothing has to be found there.
SILENT = {23, 1812, 3050, 3260, 5901, 64738}
NOT_BEFORE_2 = {161}  # SNMP wants the word that the questions of level 2 know
NOT_USUAL = {5070, 5301, 5302, 5303, 5304, 9092, 9095}  # nobody looks there without -p
NOT_VALID = "NOT VALID, see below: "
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
    """Where nothing has to be found"""
    return SILENT | (NOT_BEFORE_2 if level == "level1" else set()) | (NOT_USUAL if label == "usual ports" else set())


def count_findings(patches, work, label, findings, truth):
    """(how many repairs are missing, how many of them have each word, and how often each word is said and is wrong;
    the words: {(host, port, source): {CVE: word}})"""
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
    return count, said


def is_version_of(told, package):
    """Whether a server can have said this: 9.2p1 and 9.2p1-2+deb12u3 fit to 1:9.2p1-2+deb12u3, but 9.2p1-2 does not"""
    told, package = score.see.plain(told), score.see.plain(package)
    number, _, update = told.rpartition("-") if "-" in told else (told, "", "")
    # some packages have their own sign behind the number: 11.8.10+ds-0+deb13u1
    return bool(re.match(re.escape(number) + r"(?!\d)", package)) and package.endswith("-" + update if update else "")


def wrong_versions(work, services):
    """Each version that is told and not installed, in words. "services": [(host, service)]"""
    packages = {host: score.installed(work, host) for host in {host for host, _ in services}}
    for host, one in services:
        source, version = one["source_package"], one["version"]
        package = packages[host].get(source)
        if version and (not package or not is_version_of(version, package)):
            yield "%s %s %s: told %s, installed %s" % (host, one["port"], source, version, package)


def count_places(said, truth, silent):
    """How many repairs are missing, found, and sure in all, at each computer, at each port, and at each port of each release,
    without the ports that are silent: {("missing", "found" or "sure", place): number}"""
    count = collections.Counter()
    for (host, port), sources in truth.items():
        release = host[:3]
        if port in silent:
            continue
        for source, (_, cves, _, _) in sources.items():
            mine = said.get((host, port, source), {})
            found = sum(mine.get(cve) in FOUND for cve in cves)
            sure = sum(mine.get(cve) in SURE for cve in cves)
            for place in ("all", host, (port,), (port, release)):
                count["missing", place] += len(cves)
                count["found", place] += found
                count["sure", place] += sure
    return count


def gaps(count, together):
    """Where too little is found, in words"""
    for (_, place), number in [one for one in count.items() if one[0][0] == "missing"]:
        found, sure = count["found", place], count["sure", place]
        if place == "all":
            if found < number * (OF_ALL if together else OF_ONE_GROUP):
                yield "finds too little: %d of %d" % (found, number)
            elif sure < number * (SURE_OF_ALL if together else SURE_OF_ONE_GROUP):
                yield "too little is certain or likely: %d of %d" % (sure, number)
        elif isinstance(place, str):
            if number >= MANY and found < number * OF_ONE_COMPUTER:
                yield "finds too little on %s: %d of %d" % (place, found, number)
        elif together and number >= MANY and found < number * OF_ONE_PORT:
            yield "finds too little at port %s: %d of %d" % (" of ".join(map(str, place)), found, number)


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
    """{computer: its ports where the program found something}"""
    names, out = score.read_names(work), collections.defaultdict(set)
    for which in RESULTS.values():
        path = os.path.join(work, level, "result%s.json" % which)
        for one in read(path)["hosts"] if os.path.exists(path) else ():
            out[names[one["host"]]].update(one["open_ports"])
            out[names[one["host"]]].update(service["port"] for service in one["services"] if service["port"])
    return out


def compare(patches, work, level, label, truth):
    """(all that is counted for one result, the same for each place)"""
    here, which = os.path.join(work, level), RESULTS[label]
    path = os.path.join(here, "result%s.json" % which)
    if not os.path.exists(path):
        print("MISSING", path)
        return collections.Counter({"no file": 1}), collections.Counter()
    names = score.read_names(work)
    result, raw = read(path), read(here, "raw%s.json" % which)
    end = read(here, "code" + which).strip()
    findings = [{**one, "host": names[one["host"]]} for one in result["findings"]]
    count, said = count_findings(patches, work, label, findings, truth)
    # a system that we do not know has other names for its packages
    told = [(names[h["host"]], one) for h in result["hosts"] if h["system"] for one in h["services"]]
    for fault in wrong_versions(work, told):
        print("WRONG", label, fault)
        count["wrong version"] += 1
    print(os.path.basename(work), label, dict(count))
    return (
        count + count_computers(work, label, result, raw, end, names),
        count_places(said, truth, silent_ports(level, label)),
    )


def faults(count):
    """What must not be so, in words"""
    checks = {
        "a wrong certain or likely one": count["wrong certain"] + count["wrong likely"],
        "too many wrong inferred ones": count["wrong inferred"] * 100 > count["said inferred"],
        "too many wrong fixed ones": count["wrong fixed"] * 100 > count["said fixed"],
        "no result": count["no file"],
        "nothing to compare": not count["missing"],
        "silent or not finished": count["silent or not finished"],
        "the number at the end does not fit": count["wrong end"],
        "called mixed": count["called mixed"],
        "a version that is not installed": count["wrong version"],
    }
    return [name for name, there in checks.items() if there]


def summary(count):
    if not count["missing"]:
        return "nothing is missing"
    parts = {
        "certain or likely": count["certain"] + count["likely"],
        "inferred": count["inferred"],
        "maybe": count["maybe"],
        "called probably fixed": count["fixed"],
        "not named": count["not named"],
    }
    return "%d computers miss %d repairs: %s. Wrong: %d of %d certain or likely ones, %d of %d inferred ones" % (
        count["computers"],
        count["missing"],
        ", ".join("%d (%.1f %%) %s" % (one, 100 * one / count["missing"], name) for name, one in parts.items()),
        count["wrong certain"] + count["wrong likely"],
        count["said certain"] + count["said likely"],
        count["wrong inferred"],
        count["said inferred"],
    )


def other_computers(works, all_of_them):
    """What is not right with the list of computers, in words. The sums cannot show it: they are as good without a computer, and
    one more can make them better."""
    there = collections.Counter(name for work in works for name in score.read_names(work).values())
    for name, number in sorted(there.items()):
        if number > 1:
            yield "%s is there %d times" % (name, number)
    wanted = lab_run.wanted() if all_of_them else {}
    for name in sorted(there.keys() - set().union(*wanted.values())) if all_of_them else ():
        yield "%s is not one of the computers in lab/hosts.sh" % name
    for group, names in sorted(wanted.items()):
        absent = sorted(name for name in names if name not in there and name[:3] in score.CODENAMES)
        if absent:
            yield "%s: not there: %s" % (group, ", ".join(absent))


def read_servers(text):
    """[(pattern of a package, port like "53/udp", the letter of the computers or "" for all)]"""
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    for line in lines:
        if not re.fullmatch(r"\S+ \d+/(tcp|udp)( [mr])?", line):
            print("WRONG: lab/servers has a line that nobody understands:", line)
            sys.exit(1)
    return [(package, port, "".join(role)) for package, port, *role in map(str.split, lines)]


def asked_ports():
    """All ports that the lab asks: {"22/tcp", "53/udp", ...}"""
    lists = {"tcp": read(LAB, "ports"), "udp": read(LAB, "ports-udp")}
    return {port.strip() + "/" + protocol for protocol, ports in lists.items() for port in ports.split(",")}


def listens(listening, port):
    number, protocol = port.split("/")
    return any(line.startswith(protocol) and score.is_open(line, int(number)) for line in listening.splitlines())


def quiet_servers(works, all_of_them):
    """Which servers of the lab do not run, in words. The sums cannot show it: nothing is missing at a closed port."""
    servers, asked, seen = read_servers(read(LAB, "servers")), asked_ports(), set()
    for work, name in [(work, name) for work in works for name in score.read_names(work).values()]:
        if name[:3] not in score.CODENAMES:
            continue
        packages = [line.split()[0] for line in read(work, "truth", name).splitlines() if line.strip()]
        listening, known = score.read_listening(work, name), set()
        for package, port, role in servers:
            there = [one for one in packages if re.fullmatch(package, one)]
            if not there or role not in name[3]:
                continue
            seen.add((package, port, role))
            known.add(port)
            if not listens(listening, port):
                yield "%s: %s does not listen at port %s" % (name, there[0], port)
        for port in sorted(asked - known):
            if listens(listening, port):
                yield "%s: lab/servers does not say whose port %s is" % (name, port)
        path = os.path.join(work, "skipped-" + name)
        for line in read(path).splitlines() if os.path.exists(path) else ():
            if " not installed: " in line and "has no installation candidate" not in line:
                yield "%s: %s" % (name, line)
    for package, port, _ in sorted(set(servers) - seen) if all_of_them else ():
        yield "no computer has %s for port %s" % (package, port)


def main():
    all_of_them = sys.argv[3] == "--all"
    patches, level, works = read(sys.argv[1]), sys.argv[2], sys.argv[4 if all_of_them else 3 :]
    wrong = ["%s: not built: %s" % (work, read(work, "not-built").split()) for work in works if is_short(work)]
    wrong += other_computers(works, all_of_them)
    truths = {work: score.truths(work, patches, seen_open(work, level)) for work in works}
    wrong += quiet_servers(works, all_of_them)
    sums = []
    for label in RESULTS:
        compared = [compare(patches, work, level, label, truths[work]) for work in works]
        count, places = (sum(some, collections.Counter()) for some in zip(*compared))
        sums.append("%s %s: %s" % (level, label, summary(count)))
        wrong += ["%s: %s" % (label, fault) for fault in [*faults(count), *gaps(places, len(works) > 1)]]
    for line in sums:
        print(NOT_VALID + line if wrong else line)  # nobody shall copy them if something is wrong
    for fault in wrong:
        print("WRONG:", fault)
    sys.exit(bool(wrong))


def is_short(work):
    """Whether lab/hosts.sh could not build all computers"""
    return os.path.exists(os.path.join(work, "not-built"))


if __name__ == "__main__":
    main()
