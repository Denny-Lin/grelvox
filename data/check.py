"""Looks at new patch data before everybody gets it. Ends with 1 if something is wrong with it.

  python3 -I data/check.py NEW.json.gz [OLD.json.gz] [accept]

It has to be of today and to hold all releases. Compared with the file before, neither a package nor a whole release
may lose or change much, because a server that gives half an answer must not make holes look closed. A usual day takes
away up to three repairs in all releases together, and changes none. If the file before is older, more is allowed,
up to seven times as much for most things, so that most of what a distribution really did is taken after some days. A server that stands
still must not bring back an older state either: then the newest versions of the packages go back, and after three days
only one package for each release may do that together with its repairs. What is still refused needs "accept" by hand:
then the faults that come from the comparison, and too few words or scores, are only shown. All others always stop it, and
also a main server that had more than two repairs and lost all of them.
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
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "released.json")) as released_json:
    RELEASED = json.load(released_json)  # {system: {source: version at the release, or None}}
if SYSTEMS.keys() - RELEASED.keys():
    sys.exit("WRONG: data/released.json lacks " + ", ".join(sorted(SYSTEMS.keys() - RELEASED.keys())))
# servers that had repairs in each release so far
SERVERS = ("apache2", "bind9", "dovecot", "exim4", "nginx", "openssh", "openssl", "samba", "squid")
YOUNG = 2 * 365  # days. Until then a package can have had no repair, and many holes have no score yet
# how many of the repairs have at least a word of Ubuntu, and a score
RATED = {"Ubuntu": (0.5, 0.5), "Debian": (0, 0.5)}
NEEDED = ("fixed", "versions", "past", "made", "times", "secure")
PARTS = (*NEEDED, "pro", "dates", "built")  # the program does not read the others
# so many repairs of a package may name an older version, and twice as many in a release: the sites of Debian differ so much
BACK = 5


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
    elif (
        " linux " not in name and len(now) - len(before) > max(100, len(before) // 2) * days
    ):  # one version of it repairs hundreds
        fault = "%s: %d, and only %d before" % (name, len(now), len(before))
    elif back > max(BACK, 2 * days):
        fault = "%s: %d of %d went back to an older version" % (name, back, len(before))
    elif real and " linux " not in name and len(other) > max(20, len(before) // 2) * days:
        fault = "%s: %d of %d have another version" % (name, len(other), len(before))
    return fault, lost, len(other), back


def newest(versions):
    return max(versions, key=functools.cmp_to_key(lambda a, b: older(b, a) - older(a, b)), default="")


def known_repairs(new):
    """Each release names some repairs that never change"""
    for system, its in SYSTEMS.items():
        for (source, cve), version in its.repaired.items():
            if new.get(system, {}).get(source, {}).get("fixed", {}).get(cve) != version:
                yield "%s is not repaired by %s %s in %s" % (cve, source, version, system)


def days_between(new, old, today):
    """How much time the distributions had for what is different, at most a week"""
    date, before = new.get("about", {}).get("date", ""), old.get("about", {}).get("date", "")
    if not old.get("about") or not before < date <= today.isoformat():
        return 1
    return min((datetime.date.fromisoformat(date) - datetime.date.fromisoformat(before)).days, 7)


def last_entry(data, family):
    return data.get("about", {}).get({"Ubuntu": "newest", "Debian": "debian"}[family], "")


def day_of_file(new, today):
    date = new.get("about", {}).get("date", "")
    if not (today - datetime.timedelta(days=1)).isoformat() <= date <= today.isoformat():
        yield "it is of %r, not of today" % date


def days_of_entries(new, old, today):
    """Whether the data of a family stands still. It may when all its releases have ended."""
    for name in sorted({its.family for its in SYSTEMS.values() if its.until >= today.isoformat()}):
        last, before = last_entry(new, name), last_entry(old, name)
        if last > (today + datetime.timedelta(days=1)).isoformat():
            yield "the last entry from %s is of %r, which is still to come" % (name, last)
        # around New Year up to 20 days without news are usual
        if last < (today - datetime.timedelta(days=30)).isoformat():
            yield "the last entry from %s is of %r" % (name, last)
        elif (
            before
            and before <= today.isoformat()
            and last < (datetime.date.fromisoformat(before) - datetime.timedelta(days=3)).isoformat()
        ):  # sites can differ by some days
            yield "the last entry from %s is of %r, and was of %r before" % (name, last, before)


def went_back(now, before):
    """The packages whose newest version is older than it was"""
    return [
        source
        for source in before.keys() & now.keys()
        if older(newest(now[source].get("past") or ()), newest(before[source].get("past") or ()))
    ]


def open_holes(system, now, before):
    """Half of the holes without a repair do not vanish at once"""
    was = [(source, cve) for source, about in before.items() for cve in about.get("open") or ()]
    known = {
        source: {*(about.get("open") or ()), *about["fixed"], *(about.get("pro") or ())}
        for source, about in now.items()
    }
    lost = sum(cve not in known.get(source, ()) for source, cve in was)
    if lost > len(was) / 2:
        yield "%s: %d of %d holes that had no repair are not named any more" % (system, lost, len(was))


def days_to_come(system, now, today):
    soon = datetime.datetime.combine(
        today + datetime.timedelta(days=2), datetime.time(), datetime.timezone.utc
    ).timestamp()
    for source, about in sorted(now.items()):
        late = [
            version
            for part in ("made", "times", "secure")
            for version, when in entries(about, part).items()
            if when and when > soon
        ]
        if late:
            yield "%s %s: the day of version %s is still to come" % (system, source, late[0])


def withdrawn(system, now, before, days):
    """A repair that is gone, or names an older version than before, together with the version that brought it. Then computers
    without it would look repaired."""
    found = []
    for source in sorted(before.keys() & now.keys()):
        gone, fixed = set(before[source].get("past", ())) - set(now[source].get("past", ())), now[source]["fixed"]
        was = {cve: version for cve, version in before[source]["fixed"].items() if version in gone}
        lost = sorted(cve for cve, version in was.items() if cve not in fixed or older(fixed[cve], version))
        found += [(system, source, lost[0], was[lost[0]])] if lost else []
    if len(found) > (0 if days <= 3 else 1):
        yield "%s %s: the repair of %s is gone or went back, and its version %s is gone" % found[0]


def is_young(system, today):
    """Whether a release can still lack much. Debian also names the holes that were closed before the release, so its data is
    whole from the first day."""
    its = SYSTEMS[system]
    return its.family == "Ubuntu" and (today - datetime.date.fromisoformat(its.released)).days < YOUNG


def size(system, now, today):
    """What can be told without a file before"""
    repairs = sum(len(about["fixed"]) for about in now.values())
    if repairs < SYSTEMS[system].repairs:
        yield "%s: only %d repairs" % (system, repairs)
    for part in NEEDED:
        if not any(about.get(part) for about in now.values()):
            yield "%s: no %s at all" % (system, part)
    if is_young(system, today):
        return
    released = {source for source, version in RELEASED[system].items() if version}
    if len(released & now.keys()) < len(released) / 2:  # the others have no known hole
        yield "%s: only %d of %d packages" % (system, len(released & now.keys()), len(released))


def unrepaired(new, old, today):
    """Packages that are still there and lost all their repairs, and main servers also if they are gone. One that had only one
    or two does not count: they can have been taken back. In the first file with a release, all main servers must have some,
    unless it is young: Ubuntu repaired some of them only a year after the release."""
    for system in SYSTEMS:
        before, now = old.get(system), new.get(system, {})
        had = [source for source, about in (before or {}).items() if len(about.get("fixed", ())) > 2]
        wanted = sorted(source for source in had if source in now or source in SERVERS)
        if not before and not is_young(system, today):
            wanted = SERVERS
        empty = [source for source in wanted if not now.get(source, {}).get("fixed")]
        if empty:
            yield "%s: no repairs of %s" % (system, ", ".join(empty))


def packages_gone(system, now, before, days):
    gone = sorted(
        (len(before[source]["fixed"]), source)
        for source in before
        if source not in now and (before[source]["fixed"] or before[source].get("past"))
    )
    if days > 3 and gone and gone[0][0] <= 1:  # its only CVE can have been taken back
        del gone[0]
    yield from ("%s %s: is gone" % (system, source) for _, source in gone)


def one_part(system, part, now, before, behind, days):
    """The same list of all packages, each alone and then all together"""
    all_lost = few_lost = all_other = all_back = 0
    for source in before.keys() & now.keys():
        real = {*now[source].get("versions", ()), *now[source].get("past", ())} if part == "fixed" else ()
        fault, lost, other, back = compare(
            "%s %s %s" % (system, source, part), entries(now[source], part), entries(before[source], part), real, days
        )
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


def one_release(system, new, old, today):
    now, before, family = new.get(system, {}), old.get(system, {}), SYSTEMS[system].family
    days, behind = days_between(new, old, today), went_back(now, before)
    was = last_entry(old, family)
    # a wrong day must not stop all files that come later
    is_earlier = was <= today.isoformat() and last_entry(new, family) < was
    if len(behind) > (0 if is_earlier else 2 if days <= 3 else 3):
        yield "%s: the newest version of %s is gone" % (system, ", ".join(sorted(behind)[:5]))
    zero = [
        cve
        for about in now.values()
        for cve, version in about["fixed"].items()
        if version.split(":", 1)[-1] in ("", "0")
    ]
    if zero:
        yield "%s: %s is repaired by nothing" % (system, zero[0])
    yield from open_holes(system, now, before)
    yield from days_to_come(system, now, today)
    yield from withdrawn(system, now, before, days)
    yield from size(system, now, today)
    yield from packages_gone(system, now, before, days)
    for part in PARTS:
        yield from one_part(system, part, now, before, behind, days)


def is_rated(data, system, i):
    """Whether enough holes of a release have a word (0) or a score (1). Those of the kernel get their score only after months,
    and they are most of all, so they do not count."""
    cves = {cve for source, about in data.get(system, {}).items() if source != "linux" for cve in about["fixed"]}
    known = sum(data.get("severity", {}).get(cve, (None, None))[i] is not None for cve in cves)
    return known >= RATED[SYSTEMS[system].family][i] * len(cves)


def unrated(new, old, today):
    """What was accepted once is not refused again the next day"""
    for system in SYSTEMS:
        for i, name in enumerate(("word", "score")):
            if not is_young(system, today) and not is_rated(new, system, i) and (not old or is_rated(old, system, i)):
                yield "%s: too few CVEs have a %s for their severity" % (system, name)


def severities(new, old, days):
    severity, before = new.get("severity", {}), old.get("severity", {})
    # (before, now) of the word and of the score
    pairs = [list(zip(before[cve], severity.get(cve, (None, None)))) for cve in before]
    gone = sum(any(was is not None and now is None for was, now in both) for both in pairs)
    if gone > 50 + len(before) // 50:
        yield "%d of %d severities are gone" % (gone, len(before))
    other = sum(any(None not in pair and pair[0] != pair[1] for pair in both) for both in pairs)
    if other > (50 + len(before) // 20) * days:
        yield "%d of %d severities are different" % (other, len(before))


def famous_holes(new):
    """Two that everybody knows: regreSSHion is bad, and the one of HTTP/2 is used in attacks"""
    word, score = new.get("severity", {}).get("CVE-2024-6387", (None, None))
    is_used = "CVE-2023-44487" in new.get("exploited", [])
    if word not in ("critical", "high") or not 7 <= (score or 0) <= 10 or not is_used:
        yield "the severity of CVE-2024-6387 is %r, and CVE-2023-44487 is %sin the list of attacks" % (
            [word, score],
            "" if is_used else "not ",
        )


def attacks(new, old, days):
    now, before = set(new.get("exploited", [])), set(old.get("exploited", []))
    if before and len(now - before) > 20 * days:
        yield "%d are new in the list of attacks" % len(now - before)
    if len(before - now) > 3:
        yield "%d are gone from the list of attacks" % len(before - now)


def postgres_versions(new):
    """{main version: {version: a system that has or had it}}"""
    out = {}
    for system in SYSTEMS:
        for source, about in new.get(system, {}).items():
            if re.fullmatch(r"postgresql-\d+", source):
                found = (re.match(r"\d+\.\d+", version) for version in about.get("past") or ())
                out.setdefault(source[11:], {}).update({one[0]: system for one in found if one})
    return out


def postgres_lines(new, old):
    """Without the line of a new version the program takes it for an older one. Until lab/patches.py finds that line, the main
    version has no lines at all, and the program only says less about it."""
    lines, before = new.get("postgres lines", {}), old.get("postgres lines", {})
    if not any(lines.values()):
        yield "no lines of PostgreSQL"
    for major, versions in postgres_versions(new).items():
        named = {str(version) for some in lines.get(major, {}).values() for version in some}
        known = {str(version) for some in before.get(major, {}).values() for version in some}
        lacks = sorted(versions.keys() - named)
        if major not in lines:
            yield "PostgreSQL %s: nothing about its lines" % major
        elif lacks and named:
            yield "PostgreSQL %s: no line for version %s, which %s has" % (major, lacks[-1], versions[lacks[-1]])
        elif lacks and known and versions.keys() <= known:
            yield "PostgreSQL %s: its lines are gone, and no version is new" % major
    for major, was in before.items():
        now = lines.get(major)
        if now != {} and any(
            version not in (now or {}).get(line, ()) for line, versions in was.items() for version in versions
        ):
            yield "PostgreSQL %s: a version is gone from its line" % major


def faults(new, old, today):
    days = days_between(new, old, today)
    yield from known_repairs(new)
    yield from day_of_file(new, today)
    yield from days_of_entries(new, old, today)
    for system in SYSTEMS:
        yield from one_release(system, new, old, today)
    yield from famous_holes(new)
    yield from unrated(new, old, today)
    yield from unrepaired(new, old, today)
    yield from severities(new, old, days)
    yield from attacks(new, old, days)
    yield from postgres_lines(new, old)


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
    paths = [path for path in sys.argv[1:] if path != "accept"]
    new, old = (json.load(gzip.open(path)) if path else {} for path in (paths + [""])[:2])
    today = datetime.datetime.now(datetime.timezone.utc).date()
    found, accepted = list(faults(new, old, today)), []
    if sys.argv[-1] == "accept":
        other = [*unrated(new, {}, today), *unrepaired(new, {}, today)]
        alone = [fault for fault in faults(new, {}, today) if fault not in other] + list(unrepaired(new, old, today))
        found, accepted = alone, [fault for fault in found if fault not in alone]
    for change in list(changes(new, old))[:40]:
        print(change)
    for fault in accepted[:40]:
        print("ACCEPTED:", fault)
    for fault in found[:40]:
        print("WRONG:", fault)
    print(
        len(found),
        "faults, %d accepted." % len(accepted),
        {
            system: "%d packages, %d repairs"
            % (len(new.get(system, {})), sum(len(a["fixed"]) for a in new.get(system, {}).values()))
            for system in SYSTEMS
        },
    )
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
