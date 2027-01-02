"""Makes patch data from made-up sites, leaves sites out, and looks whether the others give the same. Needs no network.
Ends with 1 if something is wrong.

  python3 -I lab/test_patches.py
"""

import bz2
import collections
import contextlib
import datetime
import io
import json
import lzma
import os
import re
import sys
import tarfile
import tempfile
import time
import types
import urllib.error
import urllib.parse
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import patches  # noqa: E402

TODAY = datetime.datetime.now(datetime.timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)
LONG_AGO = datetime.datetime(2018, 7, 1, tzinfo=datetime.timezone.utc)  # before all releases
POINT = TODAY.replace(hour=0) - datetime.timedelta(days=50)  # the day of a point release of Debian
SOURCES = ["app", "apache2", "openssh", "redis", "squid", "linux"]
POSTGRES = (14, 15, 16, 17)  # wanted too, and no site has them
NAMES = {code: about.number for code, about in patches.see.SYSTEMS.items()}
UBUNTU, DEBIAN = patches.CODES["Ubuntu"], patches.CODES["Debian"]
ROWS = re.findall(
    r"^ {10}- ([a-z].*\.[a-z]+)$",
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".github", "workflows", "data.yml")).read(),
    re.M,
)


def version(system, number):
    """The release has number 0; 1 and 2 are its updates. 3 repairs nothing: it came to
    Debian with a point release, and only the archive of Ubuntu names it."""
    return "1.0-1" + (
        ""
        if not number
        else "ubuntu0.%s.%d" % (NAMES[system], number) if system in UBUNTU else "+deb%su%d" % (NAMES[system], number)
    )


class World:
    """What all sites have on a day. "back": how many days ago that was. Then the second update is not out yet."""

    def __init__(self, back=0):
        self.now = TODAY - datetime.timedelta(days=back)
        self.numbers = (0, 1) if back else (0, 1, 2)
        self.days = {1: TODAY - datetime.timedelta(days=100), 2: TODAY - datetime.timedelta(days=5)}
        # CVE 3 is open, 4 is only repaired by Ubuntu Pro, 5 does not affect Debian, 6 is open and only named for Ubuntu Pro. 2 was repaired twice.
        self.repairs = {"CVE-2024-1": 1, "CVE-2024-2": 2 if 2 in self.numbers else None, "CVE-2024-3": None}

    cvss = {
        score: {"type": "CVSS_V3", "score": "CVSS:3.1/" + vector}
        for score, vector in (
            (8.1, "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            (6.1, "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
        )
    }
    severity = {
        "CVE-2024-1": [
            {**cvss[6.1], "source": "CNA"},
            {**cvss[8.1], "source": "NVD"},
            {"type": "Ubuntu", "score": "high", "source": "SELF"},
        ],
        "CVE-2024-2": [
            {"source": "NVD"},
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L", "source": "NVD"},
            {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"},
            cvss[6.1],
        ],
        "CVE-2024-3": [
            {"score": "CVSS:3.1/AV:N"},
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"},
            {"type": "CVSS_V3"},
            {"type": "Ubuntu", "score": "low"},
        ],
        "CVE-2024-4": [
            {"type": "Ubuntu", "score": "untriaged"},
            {"type": "CVSS_V2", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
            {"type": "Ubuntu", "score": "medium"},
        ],
        "CVE-2024-6": [],
    }

    # What one entry among thousands can have, for a package that nobody asks for
    odd = [
        None,
        5,
        "high",
        [None],
        [{"type": "CVSS_V3"}],
        [{"type": "CVSS_V3", "score": 9.8}],
        [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X "}],
        [{"type": "Ubuntu", "score": ["high"]}],
    ]

    def iso(self, number=None, shift=0):
        return ((self.days[number] if number else self.now) + datetime.timedelta(days=shift)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    def archive(self, kind, folder, entries):
        """The same entries as they are packed on this site"""
        out = io.BytesIO()
        if kind == "zip":
            with zipfile.ZipFile(out, "w") as archive:
                for entry in entries:
                    archive.writestr(entry["id"] + ".json", json.dumps(entry))
            return out.getvalue()
        with tarfile.open(fileobj=out, mode="w:" + kind) as archive:
            files = [
                (folder + "osv/%s/%s.json" % ("usn" if e["id"].startswith("USN") else "cve", e["id"]), e)
                for e in entries
            ]
            for name, entry in files + (
                [(folder + "vex/usn/USN-1-1.json", {"@context": "x", "statements": []})] if kind == "gz" else []
            ):
                data = json.dumps(entry).encode()
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return out.getvalue()

    def ubuntu(self, late=0):
        """With "late", Google writes a newer day into old entries."""

        def affected(system, source, fixed, pro=False):
            return {
                "package": {"ecosystem": "Ubuntu:%s%s:LTS" % ("Pro:" if pro else "", NAMES[system]), "name": source},
                "versions": [version(system, n) for n in self.numbers] + ["0.9-1"],
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}] + ([{"fixed": one}] if one else [])}
                    for one in fixed
                ],
            }

        places = [(system, source) for system in UBUNTU for source in SOURCES + ["other"]]
        for cve, number in {**self.repairs, "CVE-2024-4": None, "CVE-2024-6": None}.items():
            rows = [
                affected(
                    system,
                    source,
                    (
                        [version(system, 1), version(system, 2)]
                        if number == 2
                        else [version(system, number)] if number else [None]
                    ),
                )
                for system, source in places
            ]
            if cve == "CVE-2024-4":
                rows += [affected(system, source, [version(system, 1) + "+esm1"], True) for system, source in places]
            if cve in ("CVE-2024-1", "CVE-2024-6"):
                rows = (rows if number else []) + [affected(system, source, [None], True) for system, source in places]
            yield {
                "id": "UBUNTU-" + cve,
                "published": self.iso(1),
                "modified": self.iso(shift=late),
                "affected": rows,
                "severity": self.severity[cve],
            }
        for i, severity in enumerate(self.odd):
            yield {
                "id": "UBUNTU-CVE-2024-9%d" % i,
                "published": self.iso(1),
                "modified": "2072-01-01T00:00:00Z",
                "affected": [],
                "severity": severity,
            }
        yield {"id": "UBUNTU-CVE-2024-99", "published": None, "modified": None, "affected": []}
        yield from (
            {"id": "USN-9-%d" % i, "affected": [], **more}
            for i, more in enumerate(
                ({"published": "2072-01-01T00:00:00Z"}, {"published": None}, {"published": "soon"}, {})
            )
        )
        for name, number, cves in self.notices():
            rows = [affected(system, source, [version(system, number)]) for system, source in places]
            if name == "1-1":  # also in the archive of Ubuntu Pro, with another version
                rows = (
                    [affected(*place, ["9+esm"], True) for place in places[:3]]
                    + rows
                    + [affected(*place, ["9+esm"], True) for place in places[3:]]
                )
            if name == "4-1":
                rows = [affected(system, source, [version(system, 1) + "+esm1"], True) for system, source in places]
            yield {
                "id": "USN-" + name,
                "published": self.iso(number),
                "modified": self.iso(shift=late),
                "affected": [
                    {**row, "database_specific": {"cves_map": {"cves": [{"id": cve} for cve in cves]}}} for row in rows
                ],
            }

    def notices(self):
        return [("1-1", 1, ["CVE-2024-1"]), ("4-1", 1, ["CVE-2024-4"])] + (
            [("2-1", 2, ["CVE-2024-2"])] if 2 in self.numbers else []
        )

    def usn(self):
        return bz2.compress(
            json.dumps(
                {"9-9": {"timestamp": 3218832000, "cves": [], "releases": {}}}
                | {
                    name: {
                        "timestamp": self.days[number].timestamp(),
                        "cves": cves,
                        "releases": {
                            system: {
                                "sources": {
                                    source: {"version": version(system, number) + ("+esm1" if name == "4-1" else "")}
                                    for source in SOURCES + ["other"]
                                }
                            }
                            for system in UBUNTU
                        },
                    }
                    for name, number, cves in self.notices()
                }
            ).encode()
        )

    def debian(self):
        """{CVE: number of the update, None if it is open, 0 if it affects nobody}"""
        return {**self.repairs, "CVE-2024-5": 0}

    def tracker(self):
        def one(system, number):
            now = {system: version(system, 3), system + "-security": version(system, self.numbers[-1])}
            return {
                "repositories": now,
                **(
                    {"status": "undetermined"}
                    if number is None and system == "trixie"
                    else (
                        {"status": "open"}
                        if number is None
                        else {"status": "resolved", "fixed_version": version(system, number) if number else "0"}
                    )
                ),
            }

        out = patches.Page(
            json.dumps(
                {
                    source: {
                        **{
                            cve: {"releases": {system: one(system, number) for system in DEBIAN}}
                            for cve, number in self.debian().items()
                        },
                        "TEMP-1": {"releases": {"bookworm": one("bookworm", None)}},
                    }
                    for source in SOURCES + ["other"]
                }
            ).encode()
        )
        out.made = self.iso()
        return out

    def oval(self, system):
        blocks = "".join(
            '<definition id="%d"><reference source="CVE" ref_id="%s"/>\n<criterion comment="all architecture"/>%s</definition>\n'
            % (
                n,
                cve,
                "".join(
                    '<criterion comment="%s DPKG is earlier than %s"/>'
                    % (source, version(system, number) if number else 0)
                    for source in SOURCES + ["other"]
                ),
            )
            for n, (cve, number) in enumerate(self.repairs.items())
        )
        return bz2.compress(
            ("<oval:timestamp>%s</oval:timestamp>%s</oval_definitions>" % (self.now.isoformat(), blocks)).encode()
        )

    def google(self, late=0):
        def affected(number, advisory=False):
            return [
                {
                    "package": {"ecosystem": "Debian:" + NAMES[system], "name": source},
                    "ranges": [
                        {"events": [{"introduced": "0"}] + ([{"fixed": version(system, number)}] if number else [])}
                    ],
                }
                for system in DEBIAN
                for source in SOURCES + ["other"]
                if advisory is False or source != "redis"
            ]

        out = [
            {
                "id": "DEBIAN-" + cve,
                "published": self.iso(shift=-3),
                "modified": self.iso(shift=late),
                "affected": affected(number),
            }
            for cve, number in self.repairs.items()
        ]
        out += [
            {"id": "DEBIAN-CVE-2024-9%d" % i, "affected": [], "published": one}
            for i, one in enumerate(("2072-01-01T00:00:00Z", None))
        ] + [{"id": "DSA-9-8", "affected": [], "published": None}]
        return out + [
            {
                "id": name,
                "published": self.iso(number),
                "modified": self.iso(shift=late),
                "affected": affected(number, True),
            }
            for name, number in self.advisories("DSA") + self.advisories("DLA")
        ]

    def advisories(self, kind):
        return [(kind + "-1-1", 1)] + ([(kind + "-2-1", 2)] if 2 in self.numbers else [])

    def salsa(self, kind):
        rows = ["[01 Jan 2072] %s-9-9 wrong\n" % kind] + [
            "[%s] %s app and others\n%s"
            % (
                self.days[number].strftime("%d %b %Y"),
                name,
                "".join(
                    "\t[%s] - %s %s\n" % (system, source, version(system, number))
                    for system in DEBIAN
                    for source in SOURCES
                    if source != "redis"
                ),
            )
            for name, number in reversed(self.advisories(kind))
        ]
        return "".join(rows + ["[%s] %s-0 old\n" % ("02 Jul 2002" if kind == "DSA" else "02 Jun 2014", kind)]).encode()

    def in_log(self, system, source):
        """The versions that the changelog of a package names"""
        return (*self.numbers, 3) if system in UBUNTU and source == "redis" and 2 in self.numbers else self.numbers

    def log(self, system, source):
        """A changelog, the newest entry first"""
        days = {
            0: datetime.datetime(2022, 1, 1, tzinfo=datetime.timezone.utc),
            **{n: day - datetime.timedelta(days=1) for n, day in self.days.items()},
            3: self.days[2],
        }
        return "\n".join(
            "%s (%s) x; urgency=medium\n\n  * Change.\n\n -- A <a@b>  %s\n"
            % (
                source,
                version(system, n),
                (days[n] + datetime.timedelta(seconds=len(source))).strftime("%a, %d %b %Y %H:%M:%S +0000"),
            )
            for n in reversed(self.in_log(system, source))
        ).encode()

    def packed(self, system, source):
        return self.tar(self.log(system, source))

    def tar(self, data):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:xz") as archive:
            member = tarfile.TarInfo("debian/changelog")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        return out.getvalue()

    def page(self, url):
        """What a site has at this address, or None"""
        host, path, query = urllib.parse.urlsplit(url)[1:4]
        system = next((s for s in NAMES if s in path or s in urllib.parse.unquote(query)), None)
        if host == "security-metadata.canonical.com":
            return self.archive("xz", "./", self.ubuntu())
        if host == "codeload.github.com":
            return self.archive("gz", "ubuntu-security-notices-main/", self.ubuntu())
        if host == "osv-vulnerabilities.storage.googleapis.com":
            late = (TODAY - self.now).days
            return self.archive("zip", "", self.ubuntu(late) if "Ubuntu" in path else self.google(late))
        if host == "usn.ubuntu.com":
            return self.usn()
        if host == "security-tracker.debian.org":
            return self.tracker()
        if host == "www.debian.org":
            return self.oval(system)
        if host == "salsa.debian.org":
            return self.salsa("DSA" if "DSA" in path else "DLA")
        if "known_exploited" in path:
            return json.dumps(
                {
                    "dateReleased": self.iso(shift=-10),
                    "vulnerabilities": [
                        {"cveID": cve}
                        for cve in (["CVE-2024-2", "CVE-2024-3"] if 2 in self.numbers else []) + ["CVE-2000-1"]
                    ],
                }
            ).encode()
        if path.endswith("/ChangeLog"):
            return (
                "%s - Debian %s.9 released\n======\n\n%s (%s) %s; urgency=medium\n\nSat, 10 Jun 2023 - %s\n"
                % (
                    POINT.strftime("%a, %d %b %Y"),
                    NAMES[system],
                    "redis",
                    version(system, 1),
                    system,
                    patches.OLDEST[system],
                )
            ).encode()
        if path.endswith("/Sources.xz"):
            first = host == "snapshot.debian.org" or system in UBUNTU
            return lzma.compress(
                "".join(
                    "Package: %s\nBinary: x\nVersion: %s\n\n"
                    % (source, version(system, 0 if first else self.numbers[-1] if "security" in path else 3))
                    for source in SOURCES
                    if system in DEBIAN or ("main" in path) == (source != "squid")
                ).encode()
            )
        if host in ("changelogs.ubuntu.com", "launchpad.net"):
            source, name = re.search(r"/([^/]+)_([^/]+?)(?:/changelog|\.debian\.tar\.xz)$", path).groups()
            system = next((s for s in UBUNTU for n in self.in_log(s, source)[1:] if name == version(s, n)), None)
            if not system or host == "changelogs.ubuntu.com" and ("/main/" in path) != (source != "squid"):
                return None
            return self.log(system, source) if host == "changelogs.ubuntu.com" else self.packed(system, source)
        if "/pool/" in path:
            source, name = re.search(r"/([^/]+)_([^/]+)\.debian\.tar\.xz$", path).groups()
            # redis came with a point release
            system = next(
                (
                    s
                    for s in DEBIAN
                    for n in self.numbers
                    if name == version(s, n) and (n > 0 and source != "redis") == ("/updates/" in path)
                ),
                None,
            )
            return self.packed(system, source) if system else None
        if host == "api.launchpad.net":
            entries = [
                {
                    "pocket": pocket,
                    "source_package_version": version(system, n),
                    "date_published": self.iso(n or 1, shift),
                }
                for n in self.numbers
                for pocket, shift in (
                    (("Release", (LONG_AGO - self.days[1]).days),)
                    if not n
                    else (
                        (("Updates", 1),)
                        if "source_name=squid" in query
                        else (("Security", 0), ("Security", 2), ("Updates", 1), ("Proposed", -9))
                    )
                )
            ]
            if re.search("source_name=(redis|linux)&", query) and 2 in self.numbers:
                entries.append(
                    {
                        "pocket": "Updates",
                        "source_package_version": version(system, 3),
                        "date_published": self.iso(2, 1),
                    }
                )
            first = "ws.start" not in query
            return json.dumps(
                {
                    "entries": entries[:2] if first else entries[2:],
                    "total_size": len(entries),
                    **({"next_collection_link": url + "&ws.start=2"} if first else {}),
                }
            ).encode()
        if "REL_" in path:
            major, minor = map(int, re.search(r"REL_(\d+)_(\d+)", path).groups())
            if (
                minor > 2
                or (major >= 17) != ("backend_startup" in path)
                or (major, minor, host) == (14, 2, "cdn.jsdelivr.net")
            ):
                return None
            return (
                "\n" * (minor // 2) + 'a;\n  ereport(FATAL,\n    (errmsg("unsupported frontend protocol")));\n'
            ).encode()
        raise AssertionError("nobody asks there: " + url)


SAID = io.StringIO()  # what the last run printed


def make(earlier=None, out=(), broken=None, least=None, taken_back=0):
    """(patch data, or Down if it ends without, how often each site was asked, the seconds that it took). "out": sites that do not answer.
    "broken": {site: what it does to the good page}"""
    asked, clock = collections.Counter(), [0]

    def fetch(url, seconds):
        host = urllib.parse.urlsplit(url).hostname
        asked[host] += 1
        if host in out:
            clock[0] += 45
            raise OSError("no answer")
        page = WORLD.page(url)
        page = broken[host](url, page) if host in (broken or {}) else page
        if page is None:
            raise urllib.error.HTTPError(url, 404, "x", {}, None)
        return page

    def sleep(seconds):
        clock[0] += seconds

    given = {name: getattr(patches, name) for name in ("fetch", "time", "ENOUGH", "TAKEN_BACK")}
    patches.fetch, patches.time = fetch, types.SimpleNamespace(sleep=sleep, monotonic=lambda: clock[0])
    patches.ENOUGH = least or {"entries": 5, "definitions": 3, "advisories": 1, "list": 2}
    patches.TAKEN_BACK = taken_back
    SAID.seek(0)
    SAID.truncate()
    patches.bad.clear()
    patches.told.clear()
    with tempfile.TemporaryDirectory() as folder:
        paths = [os.path.join(folder, name) for name in ("new.json", "old.json")[: 2 if earlier else 1]]
        if earlier:
            with open(paths[1], "w") as file:
                json.dump(earlier, file)
        before = sys.argv, sys.stdin
        sys.argv, sys.stdin = ["patches.py", *paths], io.StringIO(
            "".join("- %s -\n" % source for source in SOURCES + ["postgresql-%d" % major for major in POSTGRES])
        )
        try:
            with contextlib.redirect_stdout(SAID):
                patches.main()
            with open(paths[0]) as file:
                return json.load(file), asked, clock[0]
        except (patches.Down, ValueError):
            return patches.Down, asked, clock[0]
        finally:
            sys.argv, sys.stdin = before
            for name, value in given.items():
                setattr(patches, name, value)


def lines_of(*past, wanted=(14, 16), earlier=None):
    """The lines of PostgreSQL if Ubuntu 22.04 had these packages, and the sites only know 14.0 and 16.0"""
    names, given = {"postgresql-%d" % major for major in wanted}, patches.postgres_lines
    data = patches.PatchData(names, {"postgres lines": earlier} if earlier else {})
    data.out["jammy"]["postgresql-14"]["past"] = list(past)
    patches.postgres_lines = lambda majors: {14: {2: ["14.0"]}, 16: {3: ["16.0"]}}
    try:
        with contextlib.redirect_stdout(SAID):
            data.add_postgres_lines()
    finally:
        patches.postgres_lines = given
    return data.out["postgres lines"]


SCORES = {
    "1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4,
    "1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N": 4.8,
    "1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
    "1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 6.7,
    "1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 6.8,
    "1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 7.5,
    "1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
    "1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H": 9.1,
    "1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
    "1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N": 0,
    "1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
    "1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.8,
}


def sorted_(data):
    """Without the order of lists, which means nothing"""
    return (
        {k: sorted_(v) for k, v in data.items()}
        if isinstance(data, dict)
        else sorted(data, key=str) if isinstance(data, list) else data
    )


WORLD, PAST = World(), World(60)
CANONICAL = [
    "security-metadata.canonical.com",
    "usn.ubuntu.com",
    "changelogs.ubuntu.com",
    "launchpad.net",
    "api.launchpad.net",
]
GOOGLE = "osv-vulnerabilities.storage.googleapis.com"


def main():
    for system in patches.see.SYSTEMS.values():
        system.until = "9999-12-31"  # so that the day of the test does not matter
    good = make()[0]
    if good is patches.Down:
        print("WRONG: no data at all")
        sys.exit(1)

    def same(**how):
        found = make(good, **how)[0]
        return found is not patches.Down and sorted_(found) == sorted_(good)

    def old(*sites, **more):
        return same(broken=dict.fromkeys(sites, lambda url, page: PAST.page(url)), **more)

    seconds = {n: int(day.timestamp()) for n, day in WORLD.days.items()}
    app, day = good["jammy"]["app"], 86400
    u = [version("jammy", n) for n in range(3)]
    d = [version("bookworm", n) for n in range(3)]
    squid, shop, rebuilt = good["bookworm"]["squid"], good["jammy"]["openssh"], good["jammy"]["redis"]
    redis, point = good["bookworm"]["redis"]["made"], int(POINT.timestamp())
    made = [
        int(datetime.datetime(2022, 1, 1, tzinfo=datetime.timezone.utc).timestamp()) + 5,
        *(seconds[n] - day + 5 for n in (1, 2)),
    ]
    week, later = World(10), World(-20)
    sites = {
        name: ("://" in site and urllib.parse.urlsplit(site).hostname)
        for name, site in (("usn", patches.USN), ("oval", patches.OVAL), ("tracker", patches.DEBIAN))
    }

    def behind(url, page):
        """An archive without the last notice and what came with it"""
        entries = [
            {
                **entry,
                "modified": WORLD.iso(),
                **({"published": WORLD.iso(shift=-20)} if entry["id"] == "USN-1-1" else {}),
            }
            for entry in PAST.ubuntu()
        ]
        return WORLD.archive(
            {CANONICAL[0]: "xz", "codeload.github.com": "gz"}.get(urllib.parse.urlsplit(url).hostname, "zip"),
            "x/",
            entries,
        )

    def late_notices(url, page):
        """The list of notices, as if the last one came twenty days earlier"""
        found = {name: one for name, one in json.loads(bz2.decompress(page)).items() if name != "9-9"}
        late = (
            max(one["timestamp"] for one in found.values())
            - datetime.datetime.fromisoformat(WORLD.iso(shift=-20)).timestamp()
        )
        return bz2.compress(
            json.dumps({name: {**one, "timestamp": one["timestamp"] - late} for name, one in found.items()}).encode()
        )

    def two_days_late(url, page):
        """An archive that gets each notice two days later than the list of notices"""
        return WORLD.archive(
            "xz",
            "./",
            [
                {**entry, "published": WORLD.iso(2, shift=-2)} if entry["id"] == "USN-2-1" else entry
                for entry in WORLD.ubuntu()
            ],
        )

    def wrong_year(url, page):
        """The last update of Debian with a typing error in its year"""
        return TODAY.strftime("[%d %b %Y] D-7-7 another\n").encode() + re.sub(
            rb"\[(\d\d \w{3}) \d{4}\] (D[SL]A-2-1)", rb"[\1 2072] \2", page
        )

    def year_before(url, page):
        """The same update a year too early"""
        return TODAY.strftime("[%d %b %Y] D-7-7 another\n").encode() + re.sub(
            rb"(\d{4})(\] D[SL]A-2-1)", lambda found: b"%d%s" % (int(found[1]) - 1, found[2]), page
        )

    def old_google(url, page):
        """A collection of Debian that got nothing new for two weeks"""
        return (
            page
            if "Debian" not in url
            else WORLD.archive(
                "zip",
                "",
                [
                    {**entry, "published": WORLD.iso(shift=-14)} if entry["id"].startswith("DEBIAN-CVE-") else entry
                    for entry in WORLD.google()
                ],
            )
        )

    def wrong_log(url, page):
        """The same in the changelogs"""
        return page and re.sub(rb"(  \w{3}, \d\d \w{3}) \d{4} ", rb"\1 2072 ", page, count=1)

    def without_hole(url, page):
        """An update that repairs no hole stands only in the changelog, here with a typing error in its year"""
        if not page or not url.endswith(".tar.xz"):
            return page
        with tarfile.open(fileobj=io.BytesIO(page)) as archive:
            log = archive.extractfile("debian/changelog").read()
        first = re.match(rb"\S+ \(.*?\n -- [^\n]*\n", log, re.S)[0]
        return WORLD.tar(
            re.sub(rb"\(.*?\)", b"(1.0-1+deb12u1.1)", re.sub(rb" \d{4} ", b" 2072 ", first), count=1) + b"\n" + log
        )

    def came_late(system):
        """What counts if the changelog has another year than the archive: the machine of Ubuntu is right, and for Debian nobody knows"""
        return patches.came(system, "app", {"1-1": seconds[1] + 300 * day}, {"app": {"1-1": {"Security": seconds[1]}}})

    def still_to_come(data):
        days = [
            when
            for system in NAMES
            for about in data[system].values()
            for part in ("made", "times", "secure")
            for when in about.get(part, {}).values()
        ]
        days += [int(when) for system in NAMES for about in data[system].values() for when in about.get("dates", {})]
        return max(filter(None, days)) > TODAY.timestamp()

    def said(words, **how):
        make(good, **how)
        return ("INSTEAD " + words) in SAID.getvalue()

    def unrated(url, page):
        """Another name for the kinds of severity"""
        return WORLD.archive(
            "xz", "./", [{**entry, "severity": [{"type": "X", "score": "high"}]} for entry in WORLD.ubuntu()]
        )

    def refused(check_, page):
        try:
            check_(json.dumps(page).encode())
        except ValueError:
            return True

    now_and_then = []

    def moody(url, page):
        now_and_then.append(url)
        return b"{}" if re.search("source_name=(openssh|squid)&", url) else page

    make(good, broken={"api.launchpad.net": moody})

    def without_bookworm(url, page):
        """Debian's list when the updates of bookworm have ended"""
        found = {
            source: {
                cve: {
                    **one,
                    "releases": {system: about for system, about in one["releases"].items() if system != "bookworm"},
                }
                for cve, one in cves.items()
            }
            for source, cves in json.loads(page).items()
        }
        left = patches.Page(json.dumps(found).encode())
        left.made = page.made
        return left

    def ended(day, earlier=good, **how):
        """The patch data if the updates of bookworm ended on this day"""
        bookworm = patches.see.SYSTEMS["bookworm"]
        before, bookworm.until = bookworm.until, day
        try:
            return make(earlier, **how)[0]
        finally:
            bookworm.until = before

    asked_for = []

    def note(url, page):
        asked_for.append(url)
        return page

    over, yesterday = patches.ago(2), patches.ago(1)
    hosts = {
        urllib.parse.urlsplit(site).hostname for site in (*patches.DEBIAN_SITES, *patches.SECURITY_SITES, patches.OVAL)
    }
    gone = [
        ended(over, broken={sites["tracker"]: without_bookworm}),
        ended(
            over,
            out=[sites["tracker"]],
            broken=dict.fromkeys(hosts, lambda url, page: None if "bookworm" in url else page),
        ),
    ]
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "sources.txt")) as file:
        sources = set(file.read().split())
    lists = patches.DATED + patches.SHOWN + patches.BUILT + patches.TIMED
    followed = {source for source in sources for name in lists if re.fullmatch(name, source)}
    see = patches.see
    judged = {rule[2] for rule in see.RULES + see.HINTS} | {mark[1] for mark in see.MARKS} | see.PAGES.keys()
    checks = {
        "a release of Debian whose updates ended stays as it was": all(
            one is not patches.Down and sorted_(one) == sorted_(good) for one in gone
        ),
        "on the day after the last one it is still asked for": ended(
            yesterday, broken={sites["tracker"]: without_bookworm}
        )["bookworm"]
        != good["bookworm"],
        "nothing about it is asked for any more": ended(over, out=[sites["tracker"]], broken=dict.fromkeys(hosts, note))
        and asked_for
        and not [url for url in asked_for if "bookworm" in url],
        "without an earlier file with it there is no new one": [
            ended(over, earlier)
            for earlier in (None, {part: about for part, about in good.items() if part != "bookworm"})
        ]
        == [patches.Down] * 2,
        # no hole of mpd has a repair in any release
        "each program that is judged is in the lists": {s for s in sources if judged & {s, see.family(s)}} - followed
        == {"mpd"},
        "every name in the lists is a package": all(
            any(re.fullmatch(name, source) for source in sources) for name in lists
        ),
        "programs with a new package for each version": {
            source for source in sources if re.match(r"(firebird|mariadb|mysql|php|tomcat|postgresql-\d)", source)
        }
        <= followed,
        "what Ubuntu repaired": app["fixed"] == {"CVE-2024-1": u[1], "CVE-2024-2": u[2]}
        and app["open"] == ["CVE-2024-3", "CVE-2024-4", "CVE-2024-6"],
        "what only Ubuntu Pro has": app["pro"] == {"CVE-2024-4": u[1] + "+esm1"},
        "the notices": app["notices"] == {"CVE-2024-1": u[1], "CVE-2024-2": u[2], "CVE-2024-4": u[1] + "+esm1"},
        "no version from before the release": sorted(app["versions"]) == sorted([*u, u[1] + "+esm1"]),
        "what Debian repaired": good["bookworm"]["app"]["fixed"] == {"CVE-2024-1": d[1], "CVE-2024-2": d[2]}
        and good["bookworm"]["app"]["open"] == ["CVE-2024-3"]
        and sorted(good["bookworm"]["app"]["versions"]) == [*d, version("bookworm", 3)],
        "only the packages that are wanted": all(sorted(good[system]) == sorted(SOURCES) for system in NAMES),
        "the days of Debian": squid["times"]
        == {d[0]: patches.OUT["bookworm"], d[1]: seconds[1] - seconds[1] % day, d[2]: seconds[2] - seconds[2] % day}
        and squid["secure"] == {d[0]: None, **{d[n]: squid["times"][d[n]] for n in (1, 2)}},
        "the days of a point release": good["bookworm"]["redis"]["secure"] == {d[0]: None, d[1]: point, d[2]: None}
        and good["bookworm"]["redis"]["times"] == {d[0]: patches.OUT["bookworm"], d[1]: redis[d[1]], d[2]: redis[d[2]]},
        "an ordinary update of Ubuntu": good["jammy"]["squid"]["secure"] == dict.fromkeys(u)
        and good["jammy"]["squid"]["times"]
        == {u[0]: patches.OUT["jammy"], u[1]: seconds[1] + day, u[2]: seconds[2] + day},
        "what the changelog says": redis == {d[0]: made[0], d[1]: made[1], d[2]: made[2]}
        and sorted(good["bookworm"]["redis"]["past"]) == [*d, version("bookworm", 3)]
        and sorted(good["bookworm"]["redis"]["built"].values()) == d
        and good["jammy"]["apache2"]["dates"]
        == {str(seconds[n] - day + 7): u[n] for n in (1, 2)} | {str(made[0] + 2): u[0]},
        "an update of Ubuntu that repairs nothing": version("jammy", 3) in rebuilt["past"]
        and rebuilt["times"][version("jammy", 3)] > rebuilt["times"][u[2]]
        and rebuilt["secure"][version("jammy", 3)] is None
        and make(good, broken={"api.launchpad.net": lambda url, page: b"{}"})[0]["jammy"]["redis"] == rebuilt
        and version("jammy", 3) not in good["jammy"]["linux"]["past"],
        "the days of Ubuntu": shop["times"] == {u[0]: patches.OUT["jammy"], u[1]: seconds[1], u[2]: seconds[2]}
        and shop["secure"] == {u[0]: None, u[1]: seconds[1], u[2]: seconds[2]},
        "a PostgreSQL whose line no site has yet": lines_of("14.0-1", wanted=(14, 16, 19))
        == {14: {2: ["14.0"]}, 16: {3: ["16.0"]}, 19: {}},
        "a PostgreSQL that only the earlier file knows": lines_of("14.0-1", earlier={"13": {"1": ["13.0"]}})[13]
        == {1: ["13.0"]},
        "a PostgreSQL that no site knows": lines_of("14.0-1", "14~beta1-1") == {14: {2: ["14.0"]}, 16: {3: ["16.0"]}}
        and lines_of("14.0-1", "14.1-0ubuntu0.22.04.1") == {14: {}, 16: {3: ["16.0"]}},
        "the lines of PostgreSQL": good["postgres lines"]
        == {str(major): {"2": ["%d.0" % major, "%d.1" % major], "3": ["%d.2" % major]} for major in POSTGRES},
        "how bad the holes are": good["severity"]
        == {"CVE-2024-1": ["high", 8.1], "CVE-2024-2": [None, 6.1], "CVE-2024-4": ["medium", None]}
        and good["exploited"] == ["CVE-2024-2"]
        and good["about"]["attacks"] == WORLD.iso(shift=-10)[:10],
        "published scores": {vector: patches.score("CVSS:3.%s" % vector) for vector in SCORES} == SCORES
        and patches.score("CVSS:4.0/AV:N/AC:L") is None
        and patches.score("AV:N/AC:L/Au:N/C:P/I:P/A:P") is None,
        "other names for the kinds of severity": same(broken={CANONICAL[0]: unrated}),
        "only Google has the advisories": make(out=["salsa.debian.org"])[0]["bookworm"]["openssh"]
        == good["bookworm"]["openssh"],
        "Google's collection of Debian stands still": make(
            good, out=[sites["tracker"], sites["oval"]], broken={GOOGLE: old_google}
        )[0]
        is patches.Down
        and make(good, out=[sites["tracker"], sites["oval"]])[0] is not patches.Down,
        "one severity that was taken back": make(
            {**good, "severity": {"CVE-2024-1": ["high", 9.9], "CVE-2024-2": ["low", 1.0], "CVE-2000-7": ["low", 1.0]}},
            taken_back=1,
        )[0]["severity"]
        == good["severity"],
        "a typing error in the year of an update": not still_to_come(
            make(good, broken={"salsa.debian.org": wrong_year})[0]
        )
        and not still_to_come(make(good, broken={"changelogs.ubuntu.com": wrong_log})[0])
        and not still_to_come(good),
        "no version is lost with a wrong day": [
            "1.0-1+deb12u1.1" in about.get(part, ())
            for about in [
                make(broken=dict.fromkeys(["deb.debian.org", "security.debian.org"], without_hole))[0]["bookworm"][
                    "redis"
                ]
            ]
            for part in ("past", "versions", "made", "times")
        ]
        == [True, False, False, False],
        "an update that is older than its changelog": make(broken={"salsa.debian.org": year_before})[0]["bookworm"][
            "squid"
        ]["times"][d[2]]
        == seconds[2] - day + len("squid")
        and good["bookworm"]["squid"]["times"][d[2]] == seconds[2] - seconds[2] % day,
        "a changelog of Ubuntu with a day that is a year too late": came_late("jammy")
        == ({"1-1": seconds[1]}, {"1-1": seconds[1]})
        and came_late("bookworm") == ({"1-1": seconds[1] + 300 * day}, {"1-1": None}),
        "how many severities may be taken back": patches.TAKEN_BACK == 50,
        "without that error": same(broken={"salsa.debian.org": lambda url, page: page}),
        "an archive that is two days late": make(good, broken={CANONICAL[0]: two_days_late})[0]["about"]["newest"]
        == WORLD.iso(2, shift=-2)[:10]
        and not said("an archive", broken={CANONICAL[0]: two_days_late}),
        "the log tells what was used instead": said(
            "an archive of Ubuntu without the last notices because",
            broken=dict.fromkeys([CANONICAL[0], "codeload.github.com", GOOGLE], behind),
        )
        and said(
            "the earlier file for 3 severities because",
            broken=dict.fromkeys([CANONICAL[0], "codeload.github.com", GOOGLE], unrated),
        )
        and not said(""),
        "a score that changed while the word is gone": make(
            {**good, "severity": {"CVE-2024-1": ["high", 9.9], "CVE-2024-2": ["low", 1.0]}}
        )[0]["severity"]
        == {**good["severity"], "CVE-2024-2": ["low", 6.1]},
        "a list of attacks that is old or short": not refused(
            patches.attacks, {"dateReleased": WORLD.iso(), "vulnerabilities": [{"cveID": "CVE-1"}] * 1000}
        )
        and refused(patches.attacks, {"dateReleased": PAST.iso(), "vulnerabilities": [{"cveID": "CVE-1"}] * 1000})
        and refused(patches.attacks, {"dateReleased": WORLD.iso(), "vulnerabilities": [{"cveID": "CVE-1"}] * 999}),
        "an archive without the last notices": same(broken={CANONICAL[0]: behind}),
        "no archive with the last notices": make(
            good, broken=dict.fromkeys([CANONICAL[0], "codeload.github.com", GOOGLE], behind)
        )[0]["about"]["newest"]
        == WORLD.iso(shift=-20)[:10],
        "without the list of attacks": same(out=["www.cisa.gov", "raw.githubusercontent.com"])
        and same(out=["www.cisa.gov"]),
        "the list of attacks stands still": old("www.cisa.gov"),
        "the days of the news": good["about"]["newest"] == WORLD.iso(2)[:10]
        and good["about"]["debian"] == WORLD.iso(2)[:10]
        and good["about"]["date"]
        in (TODAY.isoformat()[:10], datetime.datetime.now(datetime.timezone.utc).isoformat()[:10]),
        "the same on the next day": same(),
        "five rows in the workflow": len(ROWS) == 5,
        **{"without " + row: same(out=row.split()) for row in ROWS},
        "without two sites of Debian's archive and no earlier file": sorted_(
            make(out=["deb.debian.org", "security.debian.org"])[0]
        )
        == sorted_(good),
        "without all of Canonical": same(out=CANONICAL),
        "without all of Canonical and no earlier file": make(out=CANONICAL)[0] is patches.Down,
        "without the tracker": same(out=[sites["tracker"]]),
        "without the tracker and Debian's OVAL": same(out=[sites["tracker"], sites["oval"]]),
        "without all lists of Debian": make(good, out=[sites["tracker"], sites["oval"], GOOGLE])[0] is patches.Down,
        "without the advisories": same(out=["salsa.debian.org", GOOGLE]),
        "without the advisories and no earlier file": make(out=["salsa.debian.org", GOOGLE])[0] is patches.Down,
        "only the notices of Canonical are new": same(
            broken={
                CANONICAL[0]: lambda url, page: WORLD.archive(
                    "xz", "./", [{**entry, "modified": PAST.iso()} for entry in WORLD.ubuntu()]
                )
            }
        ),
        "an archive of Ubuntu that is some days behind": make(
            good,
            broken={
                CANONICAL[0]: lambda url, page: WORLD.archive(
                    "xz", "./", [{**entry, "modified": WORLD.iso(shift=-20)} for entry in WORLD.ubuntu()]
                )
            },
        )[0]["about"]["newest"]
        == WORLD.iso(shift=-20)[:10],
        "a list of notices that is some days behind": make(good, broken={sites["usn"]: late_notices})[0]["about"][
            "newest"
        ]
        == WORLD.iso(shift=-20)[:10],
        "Launchpad gives less than it says": same(
            broken={
                "api.launchpad.net": lambda url, page: (
                    page if "ws.start" not in url else json.dumps({**json.loads(page), "entries": []}).encode()
                )
            }
        ),
        "a site that fails now and then is still asked": any(
            "noble" in url and "=squid" in url for url in now_and_then
        ),
        "GitHub comes before Google": make(good, out=[CANONICAL[0]])[1][GOOGLE] == 0,
        "Debian's OVAL comes before Google": make(good, out=[sites["tracker"]])[1][GOOGLE] == 0,
        "nobody asks a second site without need": set(make()[1])
        == {
            *CANONICAL,
            sites["tracker"],
            "salsa.debian.org",
            "deb.debian.org",
            "security.debian.org",
            "raw.githubusercontent.com",
            "archive.ubuntu.com",
            "snapshot.debian.org",
            "www.cisa.gov",
        }
        - {"launchpad.net"},
        "Canonical stands still": old(CANONICAL[0]),
        "Canonical and GitHub stand still": old(CANONICAL[0], "codeload.github.com"),
        "all of Ubuntu's sites stand still": make(
            good, broken=dict.fromkeys([CANONICAL[0], "codeload.github.com", GOOGLE], lambda url, page: PAST.page(url))
        )[0]
        is patches.Down,
        "the notices stand still": old(sites["usn"]),
        "Debian's OVAL stands still": old(sites["oval"], out=[sites["tracker"]]),
        "the advisories stand still": old("salsa.debian.org"),
        "the tracker stands still": old(sites["tracker"])
        and same(broken={sites["tracker"]: lambda url, page: week.page(url)})
        and same(broken={sites["tracker"]: lambda url, page: bytes(page)}),
        "Debian's OVAL is ten days old": same(
            out=[sites["tracker"]], broken={sites["oval"]: lambda url, page: week.page(url)}
        ),
        "a day that will come in the advisories": same(
            broken={
                "salsa.debian.org": lambda url, page: page.replace(
                    b"[" + WORLD.days[2].strftime("%d %b %Y").encode(),
                    b"[" + (TODAY + datetime.timedelta(days=300)).strftime("%d %b %Y").encode(),
                )
            }
        ),
        "a tracker of a day that will come": same(broken={sites["tracker"]: lambda url, page: later.page(url)}),
        "without PostgreSQL": same(out=["raw.githubusercontent.com", "cdn.jsdelivr.net"]),
        "without PostgreSQL and no earlier file": make(out=["raw.githubusercontent.com", "cdn.jsdelivr.net"])[0]
        is patches.Down,
        "all lists of Debian stand still": make(
            good,
            out=[sites["tracker"]],
            broken=dict.fromkeys([sites["oval"], GOOGLE], lambda url, page: PAST.page(url)),
        )[0]
        is patches.Down,
        "all advisories stand still": make(
            broken=dict.fromkeys(["salsa.debian.org", GOOGLE], lambda url, page: PAST.page(url))
        )[0]
        is patches.Down,
        "pages with an excuse": all(
            same(broken={site: lambda url, page: b"<html>Sorry</html>"})
            for site in (
                *CANONICAL,
                sites["tracker"],
                "salsa.debian.org",
                "deb.debian.org",
                "security.debian.org",
                "raw.githubusercontent.com",
            )
        ),
        "empty objects": all(
            same(broken={site: lambda url, page: b"{}"}) for site in (*CANONICAL, sites["tracker"], "salsa.debian.org")
        ),
        "files that broke off": all(
            same(broken={site: lambda url, page: page and page[:-20]})
            for site in (CANONICAL[0], sites["usn"], sites["tracker"], "salsa.debian.org", "deb.debian.org")
        ),
        "short lists": all(
            make(good, least={"entries": 5, "definitions": 3, "advisories": 1, "list": 2, kind: 1000}, out=out)[0]
            is patches.Down
            for kind, out in (("entries", []), ("definitions", [sites["tracker"], GOOGLE]), ("list", []))
        )
        and make(least={"entries": 5, "definitions": 3, "advisories": 50, "list": 2}, out=["salsa.debian.org"])[0]
        is patches.Down,
        "the limits": patches.ENOUGH == {"entries": 30000, "definitions": 10000, "advisories": 500, "list": 1000}
        and patches.STALE == 30,
    }
    for site in (
        "api.launchpad.net",
        "changelogs.ubuntu.com",
        "security.debian.org",
        "deb.debian.org",
        "raw.githubusercontent.com",
    ):
        _, asked, took = make(good, out=[site])
        checks["%s is silent: asked %d times, %d seconds" % (site, asked[site], took)] = (
            asked[site] <= (1 if site == "changelogs.ubuntu.com" else 3) and took < 300
        )
    os.environ["WITHOUT"] = "a.example b.example"
    for url, wanted in (("https://a.example/x", OSError), ("https://b.example", OSError)):
        try:
            patches.fetch(url, 1)
            checks["left out: " + url] = False
        except OSError as error:
            checks["left out: " + url] = "left out" in str(error)
    del os.environ["WITHOUT"]
    checks.update(served())
    for name, fine in checks.items():
        print("ok   " if fine else "WRONG", name)
    sys.exit(not all(checks.values()))


def served():
    """The real fetch() against a server of our own: a good file, one that breaks off, and one that drips"""
    import http.server
    import threading

    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "400000")
            self.send_header("Last-Modified", "Fri, 01 Jan 2027 03:29:00 GMT")
            self.end_headers()
            with contextlib.suppress(OSError):
                if self.path == "/drip":
                    for _ in range(400):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.05)
                else:
                    self.wfile.write(b"x" * (400000 if self.path == "/good" else 300000))

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out = {}
    for path, wanted in (("good", 400000), ("half", "broken off"), ("drip", "too slow")):
        start = time.monotonic()
        try:
            page = patches.fetch("http://127.0.0.1:%d/%s" % (server.server_port, path), 1)
            found = len(page) if page.made[:10] == "2027-01-01" else page.made
        except OSError as error:
            found = str(error)
        out["a real site: " + path] = found == wanted and time.monotonic() - start < 10
    server.shutdown()
    return out


if __name__ == "__main__":
    main()
