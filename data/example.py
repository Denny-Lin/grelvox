"""Patch data that is made up, for data/test_check.py. It has all that data/check.py looks at, in numbers like those of a real file.
It is the same each time, so a test that fails tells of a mistake in a script, and never of what a distribution did."""

import datetime
import os
import re
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check  # noqa: E402

DAY = datetime.date(2027, 1, 2)  # the file is of this day
# so many repairs the packages have, one after the other
REPAIRS = (0, 1, 2, 3, 5, 9, 14, 30)
SERVERS = (*check.SERVERS, "haproxy", "tomcat10")
MANY = 64  # of a server
WORDS = ("negligible", "low", "medium", "medium", "medium", "high", "critical")
LINE = 2000  # of the source code of PostgreSQL, where its first versions stand


def at(date, days=0):
    """Noon of a day, or of so many days later, in seconds"""
    noon = datetime.datetime.combine(date, datetime.time(12), datetime.timezone.utc)
    return int((noon + datetime.timedelta(days=days)).timestamp())


def updated(source, version, known, number):
    """The version at the release and those of so many updates, among them the one with the repair that is known"""
    postgres = re.fullmatch(r"postgresql-(\d+)", source)
    if postgres:
        minor = int(re.match(r"\d+\.(\d+)", version)[1])
        return [version, *("%s.%d-1" % (postgres[1], minor + i) for i in range(1, number + 1))]
    return [version, *known, *("%s.%d" % ((known or [version])[-1], i) for i in range(1, number + 1))]


def hole(i, n, family):
    """The CVE of one repair. Debian also names many holes that Ubuntu closed before the release."""
    return "CVE-%d-%d" % (2016 + n % 11, 10000 * (i + 1) + n + (5000 if family == "Debian" and n % 3 else 0))


def has_no_hole(source):
    """Ubuntu does not name about a quarter of the packages at all. Which ones must not change with the list of packages."""
    return zlib.crc32(source.encode()) % 4 == 0 and source not in SERVERS and source != "linux"


def package(i, source, version, its):
    """What the file says about one package. "i": its number in the list"""
    known = {cve: fix for (name, cve), fix in its.repaired.items() if name == source}
    is_big = source in SERVERS or source == "linux"
    versions = updated(source, version, sorted(set(known.values())), 12 if is_big else 1 + i % 7)
    number = its.repairs if source == "linux" else MANY if is_big else REPAIRS[i % len(REPAIRS)]
    last = len(versions) - 1
    fixed = {hole(i, n, its.family): versions[last - n * last // number] for n in range(number)}
    # a release that came later is taken for one of the year before
    released = min(datetime.date.fromisoformat(its.released), DAY - datetime.timedelta(days=365))
    step = (DAY - released).days // len(versions)
    times = {version: at(released, n * step) for n, version in enumerate(versions)}
    about = {
        "fixed": {**fixed, **known},
        "versions": versions,
        "open": ["CVE-2026-%d" % (900000 + 1000 * i + n) for n in range(900 if source == "linux" else i % 4)],
        "pro": {"CVE-2025-%d" % (900000 + 10 * i + n): versions[-1] + "+esm1" for n in range(i % 4)},
    }
    if is_big or i % 2 or source.startswith("postgresql-"):  # only programs that can be judged have days
        about["past"] = list(versions)
        about["made"] = {version: when - 3 * 86400 for version, when in times.items()}
        about["times"] = times
        about["secure"] = {} if source == "linux" else {**times, versions[0]: None}
    if source in SERVERS:
        about["dates"] = {str(when): version for version, when in about["made"].items()}
    if source in ("nginx", "apache2"):
        about["built"] = {about["dates"][when][:30]: about["dates"][when] for when in about["dates"]}
    return about


def postgres_lines(data):
    """Two versions of PostgreSQL stand on each line"""
    found = {}
    for source, version in (
        (source, version)
        for system in data.values()
        for source in system
        for version in system[source].get("past", ())
        if re.fullmatch(r"postgresql-\d+", source)
    ):
        major, minor = re.match(r"(\d+)\.(\d+)", version).groups()
        found.setdefault(major, set()).update(range(int(minor) + 1))
    return {
        major: {
            str(LINE + line): ["%s.%d" % (major, minor) for minor in sorted(minors) if minor // 2 == line]
            for line in range(max(minors) // 2 + 1)
        }
        for major, minors in sorted(found.items())
    }


def severities(cves):
    """A fifth has no score yet"""
    return {cve: [WORDS[i % len(WORDS)], None if i % 5 == 0 else 1 + i % 90 / 10] for i, cve in enumerate(sorted(cves))}


def make():
    """The whole file"""
    sources = sorted({source for released in check.RELEASED.values() for source in released})
    data = {
        system: {
            source: package(i, source, check.RELEASED[system][source], its)
            for i, source in enumerate(sources)
            if check.RELEASED[system].get(source) and not (its.family == "Ubuntu" and has_no_hole(source))
        }
        for system, its in check.SYSTEMS.items()
    }
    data["postgres lines"] = postgres_lines(data)
    cves = {
        cve
        for system in check.SYSTEMS
        for about in data[system].values()
        for part in ("fixed", "pro")
        for cve in about[part]
    }
    data["severity"] = {**severities(cves), "CVE-2024-6387": ["high", 8.1]}
    data["exploited"] = sorted(["CVE-2023-44487", *sorted(cves)[::400]])
    data["about"] = {"date": DAY.isoformat(), "newest": DAY.isoformat(), "debian": DAY.isoformat()}
    return data
