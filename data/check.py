"""Looks at new patch data before everybody gets it. Ends with 1 if something is wrong with it.

  python3 -I data/check.py NEW.json.gz [OLD.json.gz]

It has to be of today and to hold all four releases. Compared with the file before, neither a package nor a whole release
may lose or change much, because a server that gives half an answer must not make holes look closed. A usual day takes
away up to three repairs in all four releases together, and changes none. A server that stands still must not bring back
an older state either: then the newest versions of the packages go back.
"""
import datetime
import functools
import gzip
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
from order import older  # noqa: E402

RATED = {"jammy": (0.5, 0.5), "noble": (0.5, 0.5), "bookworm": (0, 0.5), "trixie": (0, 0.5)}  # how many of the repairs have at least a word of Ubuntu, and a score
LEAST = {"jammy": 11500, "noble": 12200, "bookworm": 21900, "trixie": 26300}  # repairs: nine of ten that there were in January 2027
NEEDED = ("fixed", "versions", "past", "made", "times", "secure")
PARTS = (*NEEDED, "pro", "dates", "built")  # the program does not read the others
KNOWN = {("jammy", "openssh", "CVE-2024-6387"): "1:8.9p1-3ubuntu0.10", ("noble", "openssh", "CVE-2024-6387"): "1:9.6p1-3ubuntu13.3",
         ("bookworm", "openssh", "CVE-2024-6387"): "1:9.2p1-2+deb12u3"}  # repairs that will never change


def entries(about, part):
    """{name: value}, with no values for a plain list"""
    found = about.get(part) or {}
    return found if isinstance(found, dict) else dict.fromkeys(found)


def compare(name, now, before, real=()):
    """What is wrong with one list, seen from the one before: (fault or None, how many it lost, are different, went back).
    A repair that now has another version is fine for a package if that version is a real one, and not an older one."""
    lost = len(before.keys() - now.keys())
    other = [k for k in before if k in now and now[k] != before[k]]
    odd = sum(now[k] not in real for k in other)
    back = sum(bool(real) and older(now[k], before[k]) for k in other)
    fault = None
    if lost > max(2, len(before) // 20) or (len(before) > 1 and not now):
        fault = "%s: %d of %d are gone" % (name, lost, len(before))
    elif odd > max(5, len(before) // 10):
        fault = "%s: %d of %d are different" % (name, odd, len(before))
    elif len(now) - len(before) > max(100, len(before) // 2):
        fault = "%s: %d, and only %d before" % (name, len(now), len(before))
    elif back > 5:
        fault = "%s: %d of %d went back to an older version" % (name, back, len(before))
    return fault, lost, len(other), back


def newest(versions):
    return max(versions, key=functools.cmp_to_key(lambda a, b: older(b, a) - older(a, b)), default="")


def faults(new, old, today):
    for (system, source, cve), version in KNOWN.items():
        if new.get(system, {}).get(source, {}).get("fixed", {}).get(cve) != version:
            yield "%s is not repaired by %s %s in %s" % (cve, source, version, system)
    date = new.get("about", {}).get("date", "")
    if not (today - datetime.timedelta(days=1)).isoformat() <= date <= today.isoformat():
        yield "it is of %r, not of today" % date
    earlier = {}
    for name, key in (("Ubuntu", "newest"), ("Debian", "debian")):
        last, before = new.get("about", {}).get(key, ""), old.get("about", {}).get(key, "")
        if last < (today - datetime.timedelta(days=30)).isoformat():  # around New Year up to 20 days without news are usual
            yield "the last entry from %s is of %r" % (name, last)
        elif before and last < (datetime.date.fromisoformat(before) - datetime.timedelta(days=3)).isoformat():  # sites can differ by some days
            yield "the last entry from %s is of %r, and was of %r before" % (name, last, before)
        earlier[name] = last < before
    for system, least in LEAST.items():
        now, before = new.get(system, {}), old.get(system, {})
        behind = [source for source in before.keys() & now.keys() if older(newest(now[source].get("past") or ()), newest(before[source].get("past") or ()))]
        if len(behind) > (0 if earlier["Ubuntu" if system in ("jammy", "noble") else "Debian"] else 2):
            yield "%s: the newest version of %s is gone" % (system, ", ".join(sorted(behind)[:5]))
        zero = [cve for about in now.values() for cve, version in about["fixed"].items() if version.split(":", 1)[-1] in ("", "0")]
        if zero:
            yield "%s: %s is repaired by nothing" % (system, zero[0])
        unfixed, was = (sum(len(about.get("open") or ()) for about in sources.values()) for sources in (now, before))
        if unfixed < was / 2:
            yield "%s: only %d holes without a repair, and %d before" % (system, unfixed, was)
        repairs = sum(len(about["fixed"]) for about in now.values())
        if repairs < least:
            yield "%s: only %d repairs" % (system, repairs)
        for part in NEEDED:
            if not any(about.get(part) for about in now.values()):
                yield "%s: no %s at all" % (system, part)
        yield from ("%s %s: is gone" % (system, source) for source in before if source not in now and (before[source]["fixed"] or before[source].get("past")))
        for part in PARTS:
            all_lost = few_lost = all_other = all_back = 0
            for source in before.keys() & now.keys():
                real = {*now[source].get("versions", ()), *now[source].get("past", ())} if part == "fixed" else ()
                fault, lost, other, back = compare("%s %s %s" % (system, source, part), entries(now[source], part), entries(before[source], part), real)
                if fault:
                    yield fault
                all_lost += lost
                few_lost += lost if part == "fixed" and source != "linux" else 0
                all_other += other
                all_back += back
            if all_lost > 30 or few_lost > 10:
                yield "%s %s: %d are gone in all packages together" % (system, part, all_lost)
            if all_back > 10:
                yield "%s %s: %d went back to an older version in all packages together" % (system, part, all_back)
            if all_other > 100:
                yield "%s %s: %d are different in all packages together" % (system, part, all_other)
    severity, attacks = new.get("severity", {}), set(new.get("exploited", []))
    if severity.get("CVE-2024-6387") != ["high", 8.1] or "CVE-2023-44487" not in attacks:
        yield "the severity of CVE-2024-6387 is %r, and CVE-2023-44487 is %sin the list of attacks" % (severity.get("CVE-2024-6387"), "" if "CVE-2023-44487" in attacks else "not ")
    for system, least in RATED.items():
        cves = {cve for about in new.get(system, {}).values() for cve in about["fixed"]}
        for i, name in enumerate(("word", "score")):
            if sum(severity.get(cve, (None, None))[i] is not None for cve in cves) < least[i] * len(cves):
                yield "%s: too few CVEs have a %s for their severity" % (system, name)
    before = old.get("severity", {})
    gone = sum(any(was is not None and now is None for was, now in zip(before[cve], severity.get(cve, (None, None)))) for cve in before)
    if gone > 50 + len(before) // 50:
        yield "%d of %d severities are gone" % (gone, len(before))
    if len(set(old.get("exploited", [])) - attacks) > 3:
        yield "%d are gone from the list of attacks" % len(set(old["exploited"]) - attacks)
    lines, before = new.get("postgres lines", {}), old.get("postgres lines", {})
    if not lines:
        yield "no lines of PostgreSQL"
    for major, was in before.items():
        if any(version not in lines.get(major, {}).get(line, ()) for line, versions in was.items() for version in versions):
            yield "PostgreSQL %s: a version is gone from its line" % major


def main():
    new, old = (json.load(gzip.open(path)) if path else {} for path in (sys.argv[1:] + [""])[:2])
    found = list(faults(new, old, datetime.datetime.now(datetime.timezone.utc).date()))
    for fault in found[:40]:
        print("WRONG:", fault)
    print(len(found), "faults.", {system: "%d packages, %d repairs" % (len(new.get(system, {})), sum(len(a["fixed"]) for a in new.get(system, {}).values())) for system in LEAST})
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
