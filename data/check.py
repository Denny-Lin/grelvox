"""Looks at new patch data before everybody gets it. Ends with 1 if something is wrong with it.

  python3 -I data/check.py NEW.json.gz [OLD.json.gz]

It has to be of today and to hold all releases. Compared with the file before, neither a package nor a whole release
may lose or change much, because a server that gives half an answer must not make holes look closed. A usual day takes
away up to three repairs in all releases together, and changes none. If the file before is older, more is allowed,
up to seven times as much for most things, so that most of what a distribution really did is taken after some days. A server that stands
still must not bring back an older state either: then the newest versions of the packages go back, and after three days
only one package for each release may do that together with its repairs. What is still refused needs "accept" by hand.
"""
import datetime
import functools
import gzip
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
import systems  # noqa: E402
from order import older  # noqa: E402

SYSTEMS = systems.load()
RATED = {"Ubuntu": (0.5, 0.5), "Debian": (0, 0.5)}  # how many of the repairs have at least a word of Ubuntu, and a score
NEEDED = ("fixed", "versions", "past", "made", "times", "secure")
PARTS = (*NEEDED, "pro", "dates", "built")  # the program does not read the others
BACK = 5  # so many repairs of a package may name an older version, and twice as many in a release: the sites of Debian differ so much


def entries(about, part):
    """{name: value}, with no values for a plain list"""
    found = about.get(part) or {}
    return found if isinstance(found, dict) else dict.fromkeys(found)


def compare(name, now, before, real, days):
    """What is wrong with one list, seen from the one of so many days before: (fault or None, how many it lost, are different, went back).
    A repair that now has another version is fine for a package if that version is a real one, and not an older one."""
    lost = len(before.keys() - now.keys())
    other = [k for k in before if k in now and now[k] != before[k]]
    odd = sum(now[k] not in real for k in other)
    back = sum(bool(real) and older(now[k], before[k]) for k in other)
    fault = None
    if lost > max(2, len(before) // 20) * days or (len(before) > 1 and not now):
        fault = "%s: %d of %d are gone" % (name, lost, len(before))
    elif odd > max(5, len(before) // 10) * days:
        fault = "%s: %d of %d are different" % (name, odd, len(before))
    elif " linux " not in name and len(now) - len(before) > max(100, len(before) // 2) * days:  # one version of it repairs hundreds
        fault = "%s: %d, and only %d before" % (name, len(now), len(before))
    elif back > max(BACK, 2 * days):
        fault = "%s: %d of %d went back to an older version" % (name, back, len(before))
    elif real and " linux " not in name and len(other) > max(20, len(before) // 2) * days:
        fault = "%s: %d of %d have another version" % (name, len(other), len(before))
    return fault, lost, len(other), back


def newest(versions):
    return max(versions, key=functools.cmp_to_key(lambda a, b: older(b, a) - older(a, b)), default="")


def faults(new, old, today):
    for system, its in SYSTEMS.items():
        for (source, cve), version in its.repaired.items():
            if new.get(system, {}).get(source, {}).get("fixed", {}).get(cve) != version:
                yield "%s is not repaired by %s %s in %s" % (cve, source, version, system)
    date = new.get("about", {}).get("date", "")
    if not (today - datetime.timedelta(days=1)).isoformat() <= date <= today.isoformat():
        yield "it is of %r, not of today" % date
    days = 1  # between the two files
    if old.get("about", {}).get("date", "") < date <= today.isoformat() and old.get("about"):
        days = min((datetime.date.fromisoformat(date) - datetime.date.fromisoformat(old["about"]["date"])).days, 7)
    soon = datetime.datetime.combine(today + datetime.timedelta(days=2), datetime.time(), datetime.timezone.utc).timestamp()
    earlier = {}
    for name, key in (("Ubuntu", "newest"), ("Debian", "debian")):
        last, before = new.get("about", {}).get(key, ""), old.get("about", {}).get(key, "")
        before = before if before <= today.isoformat() else ""  # a wrong day must not stop all files that come later
        if last > (today + datetime.timedelta(days=1)).isoformat():
            yield "the last entry from %s is of %r, which is still to come" % (name, last)
        if last < (today - datetime.timedelta(days=30)).isoformat():  # around New Year up to 20 days without news are usual
            yield "the last entry from %s is of %r" % (name, last)
        elif before and last < (datetime.date.fromisoformat(before) - datetime.timedelta(days=3)).isoformat():  # sites can differ by some days
            yield "the last entry from %s is of %r, and was of %r before" % (name, last, before)
        earlier[name] = last < before
    for system, its in SYSTEMS.items():
        now, before = new.get(system, {}), old.get(system, {})
        behind = [source for source in before.keys() & now.keys() if older(newest(now[source].get("past") or ()), newest(before[source].get("past") or ()))]
        if len(behind) > (0 if earlier[its.family] else 2 if days <= 3 else 3):
            yield "%s: the newest version of %s is gone" % (system, ", ".join(sorted(behind)[:5]))
        zero = [cve for about in now.values() for cve, version in about["fixed"].items() if version.split(":", 1)[-1] in ("", "0")]
        if zero:
            yield "%s: %s is repaired by nothing" % (system, zero[0])
        was = [(source, cve) for source, about in before.items() for cve in about.get("open") or ()]
        known = {source: {*(about.get("open") or ()), *about["fixed"], *(about.get("pro") or ())} for source, about in now.items()}
        lost = sum(cve not in known.get(source, ()) for source, cve in was)
        if lost > len(was) / 2:
            yield "%s: %d of %d holes that had no repair are not named any more" % (system, lost, len(was))
        for source, about in sorted(now.items()):
            late = [version for part in ("made", "times", "secure") for version, when in entries(about, part).items() if when and when > soon]
            if late:
                yield "%s %s: the day of version %s is still to come" % (system, source, late[0])
        withdrawn = []
        for source in sorted(before.keys() & now.keys()):
            gone = set(before[source].get("past", ())) - set(now[source].get("past", ()))
            lost = sorted(cve for cve, version in before[source]["fixed"].items() if cve not in now[source]["fixed"] and version in gone)
            withdrawn += [(system, source, lost[0], before[source]["fixed"][lost[0]])] if lost else []
        if len(withdrawn) > (0 if days <= 3 else 1):
            yield "%s %s: the repair of %s is gone, and its version %s as well" % withdrawn[0]
        repairs = sum(len(about["fixed"]) for about in now.values())
        if repairs < its.repairs:
            yield "%s: only %d repairs" % (system, repairs)
        for part in NEEDED:
            if not any(about.get(part) for about in now.values()):
                yield "%s: no %s at all" % (system, part)
        gone = sorted((len(before[source]["fixed"]), source) for source in before if source not in now and (before[source]["fixed"] or before[source].get("past")))
        if days > 3 and gone and gone[0][0] <= 1:  # its only CVE can have been taken back
            del gone[0]
        yield from ("%s %s: is gone" % (system, source) for _, source in gone)
        for part in PARTS:
            all_lost = few_lost = all_other = all_back = 0
            for source in before.keys() & now.keys():
                real = {*now[source].get("versions", ()), *now[source].get("past", ())} if part == "fixed" else ()
                fault, lost, other, back = compare("%s %s %s" % (system, source, part), entries(now[source], part), entries(before[source], part), real, days)
                if fault:
                    yield fault
                elif source in behind and back > 2 * days:
                    yield "%s %s: its newest version is gone, and %d repairs went back to an older one" % (system, source, back)
                all_lost += lost
                few_lost += lost if part == "fixed" and source != "linux" else 0
                all_other += other if source != "linux" else 0  # one version of it repairs hundreds
                all_back += back
            if all_lost > 30 * days or few_lost > 4 * days:
                yield "%s %s: %d are gone in all packages together" % (system, part, all_lost)
            if all_back > max(2 * BACK, 5 * days):
                yield "%s %s: %d went back to an older version in all packages together" % (system, part, all_back)
            if all_other > 100 * days:
                yield "%s %s: %d are different in all packages together" % (system, part, all_other)
    severity, attacks = new.get("severity", {}), set(new.get("exploited", []))
    word, score = severity.get("CVE-2024-6387", (None, None))
    if word not in ("critical", "high") or not 7 <= (score or 0) <= 10 or "CVE-2023-44487" not in attacks:
        yield "the severity of CVE-2024-6387 is %r, and CVE-2023-44487 is %sin the list of attacks" % ([word, score], "" if "CVE-2023-44487" in attacks else "not ")
    for system, its in SYSTEMS.items():
        cves = {cve for about in new.get(system, {}).values() for cve in about["fixed"]}
        for i, name in enumerate(("word", "score")):
            if sum(severity.get(cve, (None, None))[i] is not None for cve in cves) < RATED[its.family][i] * len(cves):
                yield "%s: too few CVEs have a %s for their severity" % (system, name)
    before = old.get("severity", {})
    gone = sum(any(was is not None and now is None for was, now in zip(before[cve], severity.get(cve, (None, None)))) for cve in before)
    if gone > 50 + len(before) // 50:
        yield "%d of %d severities are gone" % (gone, len(before))
    other = sum(any(None not in pair and pair[0] != pair[1] for pair in zip(before[cve], severity.get(cve, (None, None)))) for cve in before)
    if other > (50 + len(before) // 20) * days:
        yield "%d of %d severities are different" % (other, len(before))
    if old.get("exploited") and len(attacks - set(old["exploited"])) > 20 * days:
        yield "%d are new in the list of attacks" % len(attacks - set(old["exploited"]))
    if len(set(old.get("exploited", [])) - attacks) > 3:
        yield "%d are gone from the list of attacks" % len(set(old["exploited"]) - attacks)
    lines, before = new.get("postgres lines", {}), old.get("postgres lines", {})
    if not lines:
        yield "no lines of PostgreSQL"
    for system in SYSTEMS:  # without the line of a new version the program takes it for an older one
        for source, about in new.get(system, {}).items():
            major = source[11:] if source.startswith("postgresql-") else ""
            named = {str(version) for versions in lines.get(major, {}).values() for version in versions}
            lacks = sorted({found[0] for found in (re.match(r"\d+\.\d+", version) for version in about.get("past") or ()) if found and major.isdigit()} - named)
            if lacks:
                yield "PostgreSQL %s: no line for version %s, which %s has" % (major, lacks[-1], system)
    for major, was in before.items():
        if any(version not in lines.get(major, {}).get(line, ()) for line, versions in was.items() for version in versions):
            yield "PostgreSQL %s: a version is gone from its line" % major


def changes(new, old):
    """Each repair that is gone or went back, so that the log tells also what is no fault"""
    for system in SYSTEMS:
        for source, about in sorted(old.get(system, {}).items()):
            now = new.get(system, {}).get(source, {}).get("fixed", {})
            for cve, version in sorted(about["fixed"].items()):
                if cve not in now:
                    yield "gone: %s %s %s %s" % (system, source, cve, version)
                elif older(now[cve], version):
                    yield "back: %s %s %s %s, before %s" % (system, source, cve, now[cve], version)


def main():
    new, old = (json.load(gzip.open(path)) if path else {} for path in (sys.argv[1:] + [""])[:2])
    found = list(faults(new, old, datetime.datetime.now(datetime.timezone.utc).date()))
    for change in list(changes(new, old))[:40]:
        print(change)
    for fault in found[:40]:
        print("WRONG:", fault)
    print(len(found), "faults.", {system: "%d packages, %d repairs" % (len(new.get(system, {})), sum(len(a["fixed"]) for a in new.get(system, {}).values())) for system in SYSTEMS})
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
