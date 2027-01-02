"""Downloads the patch data of Ubuntu and Debian and keeps what the lab needs in one small file.

  python3 -I lab/patches.py patches.json [earlier file] < package lists

Standard input has the package lists of the lab (folder truth); only their sources are kept. Each thing comes from the
site of Ubuntu or Debian that has it. If that site fails, others follow: first other ones of theirs, then big mirrors. The
days on which a package came can also be taken from the earlier file. WITHOUT="host host" leaves sites out, for a test.
Output:
{codename: {source: {"fixed": {CVE: version}, "notices": {CVE: version}, "open": [CVE without a fix],
                     "versions": [versions that the data names],
                     "past": [versions that this release had], "dates": {date: version}, "built": {build id: version},
                     "made": {version: when it was made}, "times": {version: when people could get it},
                     "secure": {version: when it came as a security update, None if never; others count from "times"},
                     "pro": {CVE: version that only Ubuntu Pro gets}}},
 "severity": {CVE: [what Ubuntu thinks of it or None, base score of CVSS 3 or None]}, "exploited": [CVE that is used in attacks],
 "about": {"date": the day of the download, "newest" and "debian": the days of the last news from Ubuntu and from Debian,
           "attacks": the day of the list of attacks, "from": whose data it is}}
"notices" is the second opinion for Ubuntu (USN).
"""

import bz2
import collections
import concurrent.futures
import contextlib
import datetime
import email.utils
import functools
import gzip
import http.client
import io
import json
import lzma
import os
import re
import sys
import tarfile
import time
import types
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import see  # noqa: E402
from order import older  # noqa: E402

CODES = {family: [code for code, about in see.SYSTEMS.items() if about.family == family] for family in see.FAMILIES}
# The names in the format OSV
UBUNTU, PRO = (
    {name % see.SYSTEMS[code].number: code for code in CODES["Ubuntu"]}
    for name in ("Ubuntu:%s:LTS", "Ubuntu:Pro:%s:LTS")
)
DEBIAN_OSV = {"Debian:" + see.SYSTEMS[code].number: code for code in CODES["Debian"]}
# the day of the release
OUT = {
    code: int(datetime.datetime.strptime(about.released + " +0000", "%Y-%m-%d %z").timestamp())
    for code, about in see.SYSTEMS.items()
}
OLDEST = {code: "Debian %s.0 released" % see.SYSTEMS[code].number for code in CODES["Debian"]}
UBUNTU_SITES = [
    "https://archive.ubuntu.com/ubuntu",
    "https://azure.archive.ubuntu.com/ubuntu",
    "https://mirrors.kernel.org/ubuntu",
]
DEBIAN_SITES = [
    "https://deb.debian.org/debian",
    "https://ftp.debian.org/debian",
    "https://cdn-aws.deb.debian.org/debian",
    "https://mirrors.kernel.org/debian",
]
SECURITY_SITES = [
    "https://security.debian.org/debian-security",
    "https://deb.debian.org/debian-security",
    "https://cdn-aws.deb.debian.org/debian-security",
]
OSV = [
    "https://security-metadata.canonical.com/osv/osv-all.tar.xz",
    "https://codeload.github.com/canonical/ubuntu-security-notices/tar.gz/refs/heads/main",
    "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip",
]
USN = "https://usn.ubuntu.com/usn-db/database.json.bz2"
DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
OVAL = "https://www.debian.org/security/oval/oval-definitions-%s.xml.bz2"
GOOGLE = "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip"
ADVISORIES = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/%s/list"
ATTACKS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
LAUNCHPAD = "https://api.launchpad.net/1.0/ubuntu"
POSTGRES = [
    "https://raw.githubusercontent.com/postgres/postgres/%s",
    "https://cdn.jsdelivr.net/gh/postgres/postgres@%s",
]
STALE = 30  # days. A list without news for longer stands still. Around New Year up to 20 are usual
ENOUGH = {"entries": 30000, "definitions": 10000, "advisories": 500, "list": 1000}  # shorter ones are broken off
TAKEN_BACK = 50  # so many severities can go away on a usual day
WORDS = ("critical", "high", "medium", "low", "negligible")
bad, told = collections.Counter(), set()  # for how many files in a row a site gave nothing, and lines that were printed


class Down(SystemExit):
    """No site gave the file."""


class Page(bytes):
    """What a site gave. "made": the day on which it was made, if the site says so"""

    made = ""


def fetch(url, seconds):
    """What is at this address, if all of it comes in this time"""
    if urllib.parse.urlsplit(url).hostname in os.environ.get("WITHOUT", "").split():
        raise OSError("left out for a test")
    parts, end = [], time.monotonic() + seconds
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "lab"}), timeout=45) as page:
        while part := page.read1(1 << 20):
            parts.append(part)
            if time.monotonic() > end:
                raise OSError("too slow")
        if page.length:
            raise OSError("broken off")
        out = Page(b"".join(parts))
        with contextlib.suppress(TypeError, ValueError):
            out.made = email.utils.parsedate_to_datetime(page.headers["Last-Modified"]).isoformat()
    return out


def instead(what, problem):
    """Says once in the log that something else had to do."""
    line = "INSTEAD %s because %s" % (what, re.sub(r"(https?://[^/]+)[^ ;]*", r"\1", str(problem)))
    if line not in told:
        told.add(line)
        print(line)


def empty():
    return {"fixed": {}, "notices": {}, "pro": {}, "open": [], "versions": set()}


# The names in these lists are patterns, for some packages have another name in each release.
# Sources whose files a web server shows by default. Files that the build made carry the date of the
# newest entry in the changelog, so that date names the package.
DATED = ["apache2", "cups", r"tomcat\d+", "icecast2", "transmission", "cockpit", "lighttpd", "nginx", "rabbitmq-server"]


BUILT = ["redis", "valkey"]  # their build id comes from the date of the package
# Sources whose servers show the whole version of the package. The data of Debian does not name all of them.
SHOWN = [
    "openssh",
    "bind9",
    r"mariadb(?:-[\d.]+)?",
    r"mysql-[\d.]+",
    "haproxy",
    "asterisk",
    "zookeeper",
    r"php[\d.]+",
    "cyrus-imapd",
]

# Other services that hide their version, or show only the one of the project: the date of each package tells
# which ones a computer can have that was last updated at a known time.
TIMED = [
    "squid",
    "exim4",
    "memcached",
    "dnsmasq",
    "samba",
    "dovecot",
    "postfix",
    "rsync",
    "xrdp",
    "krb5",
    "proftpd-dfsg",
    "git",
    "pgbouncer",
    "mosquitto",
    r"postgresql-\d+",
    "dropbear",
    "rabbitmq-server",
    "openldap",
    "subversion",
    "varnish",
    "unbound",
    "pdns",
    "pdns-recursor",
    "nsd",
    "openjdk-lts",
    "prosody",
    "zabbix",
    "linux",
    "openssl",
    "apcupsd",
    "bacula",
    "beanstalkd",
    "clamav",
    "coturn",
    "etcd",
    r"firebird[\d.]+",
    "inetutils",
    "influxdb",
    "inn2",
    "kamailio",
    "minidlna",
    "mumble",
    "munin",
    "nagios-nrpe",
    "nats-server",
    "net-snmp",
    "ngircd",
    "ntpsec",
    "nut",
    "privoxy",
    "prometheus",
    "pure-ftpd",
    "spamassassin",
    "tinyproxy",
    "vsftpd",
]


def load(places, check=bytes, needed=False, seconds=60):
    """What "check" makes of the file from the first place that has a good one, or None if there is none. A place is an
    address, or (address, its own check). Anything that fails must not look like missing data, nor half a file or a page
    with an excuse: there "check" gives a ValueError. If the first place says that there is no such file, there is none.
    If another one says so, the rest are asked as well, because it can just lack it. "needed": each place must have the file. "seconds": how long one may take.
    """
    places = [
        place if isinstance(place, tuple) else (place, check)
        for place in ([places] if isinstance(places, str) else places)
    ]
    problems, lacking = [], 0
    for url, its in sorted(places, key=lambda place: bad[urllib.parse.urlsplit(place[0]).hostname] > 0):
        host = urllib.parse.urlsplit(url).hostname
        if bad[host] >= 3:  # or a day would not be enough for all the files
            problems.append("%s: gave nothing for three files" % url)
            continue
        for wait in (None,) if bad[host] else (5, 20, None) if len(places) > 1 else (5, 20, 60, None):
            start = time.monotonic()
            try:
                found = its(fetch(url, seconds))
                bad[host] = 0
                if problems:
                    instead(host, problems[0])
                return found
            except urllib.error.HTTPError as error:
                problem = error
                if error.code == 404 and not needed:
                    if url == places[0][0]:
                        return None
                    lacking += 1
                    break
            except (OSError, ValueError, http.client.HTTPException) as error:
                problem = error
            except (KeyError, TypeError, IndexError, AttributeError) as error:
                problem = ValueError("another form than usual: %r" % error)
            if wait is None or time.monotonic() - start > 30:
                break
            time.sleep(wait)
        problems.append("%s: %s" % (url, problem))
        if getattr(problem, "code", 0) != 404:
            bad[host] += 1  # asked last and only once from now on
    if lacking:
        return None
    raise Down("; ".join(problems))


def whole(words, sign):
    """The newest stands first in the lists of days, so one that broke off lacks the oldest line."""
    if sign not in words:
        raise ValueError("broken off, or another page")
    return words


def packed(data):
    """The same file, if all of it can be unpacked"""
    try:
        with lzma.open(io.BytesIO(data)) as file:
            while file.read(1 << 24):
                pass
    except (lzma.LZMAError, EOFError) as error:
        raise ValueError("broken off, or another page: %s" % error)
    return data


def many(found, kind="list"):
    """The data of a whole distribution names thousands, so a short list is an excuse."""
    if len(found) < ENOUGH[kind]:
        raise ValueError("only %d entries" % len(found))
    return found


def ago(days):
    """The day that was so many days ago, as 2027-01-02"""
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()[:10]


def newest(days):
    """The last of these days (numbers, or "2027-01-02...") without the ones that are still to come. One wrong day among
    thousands must neither hide that a list stands still nor stop it."""
    days = (
        day_ if isinstance(day_, str) else datetime.datetime.fromtimestamp(day_, datetime.timezone.utc).isoformat()
        for day_ in days
    )
    return max((day_[:10] for day_ in days if day_[:10] <= ago(-1)), default="")


def is_past(when):
    """A typing error in a year must not make an old version look like a new one."""
    return when <= (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).timestamp()


def fresh(*days, limit=None):
    """The last of these days. A list that stands still is as bad as none."""
    last = newest(days)
    if last < ago(limit or STALE):
        raise ValueError("nothing new since %s" % (last or "a day that will come"))
    return last


def entries(data, *names):
    """All entries in the format OSV from an archive, whose names begin like this"""

    def wanted(path):
        *folders, name = path.split("/")
        return name.startswith(names) and name.endswith(".json") and "vex" not in folders  # those are in another format

    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for path in filter(wanted, archive.namelist()):
                    yield json.loads(archive.read(path))
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|*") as archive:
                for member in archive:
                    if member.isfile() and wanted(member.name):
                        yield json.load(archive.extractfile(member))
    except (tarfile.TarError, zipfile.BadZipFile, lzma.LZMAError, zlib.error, EOFError) as error:
        raise ValueError("broken off, or another page: %s" % error)


def fixes(affected):
    return [e["fixed"] for r in affected.get("ranges", []) for e in r["events"] if "fixed" in e]


def score(vector):
    """The base score of CVSS 3.0 and 3.1, or None for anything else"""
    has = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)
    if has.get("CVSS") not in ("3.0", "3.1"):
        return None
    wide, harm = has["S"] == "C", {"H": 0.56, "L": 0.22, "N": 0}
    lost = 1 - (1 - harm[has["C"]]) * (1 - harm[has["I"]]) * (1 - harm[has["A"]])
    impact = 7.52 * (lost - 0.029) - 3.25 * (lost - 0.02) ** 15 if wide else 6.42 * lost
    ease = (
        8.22
        * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[has["AV"]]
        * {"L": 0.77, "H": 0.44}[has["AC"]]
        * {"N": 0.85, "R": 0.62}[has["UI"]]
    )
    ease *= {"N": 0.85, "L": 0.68 if wide else 0.62, "H": 0.5 if wide else 0.27}[has["PR"]]
    whole_ = round(min((1.08 if wide else 1) * (impact + ease), 10) * 100000) if impact > 0 else 0
    return -(-whole_ // 10000) / 10  # always up to the next tenth


def severity(entry):
    """[the word of Ubuntu or None, the score of CVSS 3 or None]. That of NVD comes first, as everybody knows it. Google's
    collection has some without a type. One that is odd counts as none: for that no repair may be missing."""
    word = number = None
    given = entry.get("severity")
    for one in sorted(
        (one for one in given if isinstance(one, dict)) if isinstance(given, list) else [],
        key=lambda one: one.get("source") != "NVD",
    ):
        with contextlib.suppress(KeyError, ValueError, AttributeError, TypeError):
            if one["type"] == "Ubuntu" and one["score"] in WORDS:
                word = word or one["score"]
            elif one["type"] == "CVSS_V3" and number is None:
                number = score(one["score"])
    return [word, number]


def ubuntu(data, wanted, until=""):
    """What Ubuntu says about these packages: cves [(CVE, system, source, its versions, the repair or None, whether only Ubuntu
    Pro has it)], notices like in the list of notices, the day of the newest entry, and how bad each CVE is. "until": the
    last day in the list of notices. If the last notice here is much older, the archive stands still."""
    out, changed, noticed, seen = types.SimpleNamespace(cves=[], notices={}, severity={}), set(), set(), 0
    for entry in entries(data, "UBUNTU-CVE-", "USN-"):
        seen += 1
        notice = {"timestamp": 0, "cves": set(), "releases": {}}
        for one in entry.get("affected", []):
            system, source, fixed = one["package"]["ecosystem"], one["package"]["name"], fixes(one)
            if source not in wanted or system not in UBUNTU and system not in PRO:
                continue
            if entry["id"].startswith("UBUNTU-CVE-"):
                out.cves.append(
                    (
                        entry["id"][7:],
                        UBUNTU.get(system) or PRO[system],
                        source,
                        one.get("versions", []),
                        fixed[-1] if fixed else None,
                        system in PRO,
                    )
                )
            elif fixed:  # the list of notices also names the versions of Ubuntu Pro
                mine = notice["releases"].setdefault(UBUNTU.get(system) or PRO[system], {"sources": {}})["sources"]
                if system in UBUNTU or source not in mine:
                    mine[source] = {"version": fixed[-1]}
                notice["cves"].update(
                    c["id"] for c in one.get("database_specific", {}).get("cves_map", {}).get("cves", [])
                )
        if entry["id"].startswith("UBUNTU-CVE-"):
            changed.add(str(entry.get("modified") or "")[:10])
            out.severity[entry["id"][7:]] = severity(entry)
            continue
        with contextlib.suppress(KeyError, ValueError, AttributeError):  # one without a day
            notice["timestamp"] = datetime.datetime.fromisoformat(entry["published"].replace("Z", "+00:00")).timestamp()
            noticed.add(entry["published"][:10])
            if notice["releases"]:
                out.notices[entry["id"][4:]] = notice
    many(range(seen), "entries")
    # Google changes "modified" also when it only reads the same entry again.
    out.newest = min(fresh(*changed), fresh(*noticed))
    if until and newest(noticed) < (datetime.date.fromisoformat(until) - datetime.timedelta(days=3)).isoformat():
        raise ValueError("it has no notice since %s, and there is one of %s" % (newest(noticed), until))
    return out


def attacks(data):
    """The day of the list of the American agency CISA, and which CVEs somebody uses in attacks"""
    found = json.loads(data)
    return fresh(found["dateReleased"]), {one["cveID"] for one in many(found["vulnerabilities"])}


def usn(data):
    """The list of notices, if it is not an old one"""
    found = many(json.loads(bz2.decompress(data)))
    fresh(*(notice["timestamp"] for notice in found.values()))
    return found


def tracker(system, version):
    """One entry as Debian's tracker writes it"""
    return {"releases": {system: {"status": "resolved", "fixed_version": version} if version else {"status": "open"}}}


def oval(data, system, out):
    """Adds what Debian's OVAL file says: {source: {CVE: entry like in the tracker}}. An open CVE has the version 0."""
    try:
        words = bz2.decompress(data).decode("utf-8", "replace")
    except (OSError, EOFError, ValueError) as error:
        raise ValueError("broken off, or another page: %s" % error)
    # when the file was made
    fresh(re.search(r"<oval:timestamp>([^<]+)", whole(words, "</oval_definitions>"))[1], limit=3)
    for block in many(words.split("<definition ")[1:], "definitions"):
        cve = re.search(r'ref_id="(CVE-[\d-]+)"', block)
        for source, version in re.findall(r'comment="(\S+) DPKG is earlier than ([^"]+)"', block) if cve else ():
            out[source].setdefault(cve[1], {"releases": {}})["releases"].update(
                tracker(system, None if version == "0" else version)["releases"]
            )
    return out


def google(data):
    """The same from Google's collection"""
    out, days = collections.defaultdict(dict), set()
    for entry in entries(data, "DEBIAN-CVE-"):
        days.add(str(entry.get("published") or "")[:10])
        for one in entry.get("affected", []):
            system = DEBIAN_OSV.get(one["package"]["ecosystem"])
            if system:
                found = tracker(system, (fixes(one) or [None])[-1])
                out[one["package"]["name"]].setdefault(entry["id"][7:], {"releases": {}})["releases"].update(
                    found["releases"]
                )
    fresh(*days, limit=7)  # there are new CVEs every day
    return many(out)


def google_advisories(data, kind):
    """Debian's list of security updates, made from Google's collection"""
    return "\n".join(
        "[%s] %s\n%s"
        % (
            datetime.datetime.fromisoformat(entry["published"][:10]).strftime("%d %b %Y"),
            entry["id"],
            "".join(
                "\t[%s] - %s %s\n" % (DEBIAN_OSV[one["package"]["ecosystem"]], one["package"]["name"], version)
                for one in entry.get("affected", [])
                if one["package"]["ecosystem"] in DEBIAN_OSV
                for version in fixes(one)[-1:]
            ),
        )
        for entry in many(list(entries(data, kind + "-")), "advisories")
        if re.match(r"\d{4}-\d\d-\d\d", str(entry.get("published")))
    )


def tracked(data):
    """The list of the tracker, if it was made in these days. Nothing in it says how old it is, only the site does."""
    fresh(data.made, limit=3)
    return many(json.loads(data))


def debian(systems):
    """{source: {CVE: entry of the tracker}}"""
    try:
        return load(DEBIAN, tracked, needed=True, seconds=600)
    except Down as problem:
        instead("www.debian.org", problem)
    try:
        out = collections.defaultdict(dict)
        for system in systems:
            load(OVAL % system, lambda data, system=system: oval(data, system, out), needed=True, seconds=600)
    except Down as problem:
        instead("Google's collection", problem)
        out = load(GOOGLE, google, needed=True, seconds=600)
    # The tracker also says which versions the archive has now.
    for system in systems:
        for sites, where in ((DEBIAN_SITES, system), (SECURITY_SITES, system + "-security")):
            for source, version in packages(
                load(
                    ["%s/dists/%s/main/source/Sources.xz" % (site, where) for site in sites],
                    packed,
                    needed=True,
                    seconds=600,
                )
            ):
                for entry in out.get(source, {}).values():
                    if system in entry["releases"]:
                        entry["releases"][system].setdefault("repositories", {})[where] = version
    return out


def text(places, sign):
    """The text, in which "sign" must stand, or nothing if there is none"""
    return load(places, lambda data: whole(data.decode("utf-8", "replace"), sign)) or ""


def packages(data):
    """(source, version) of each package in a list of the archive"""
    for block in lzma.decompress(data).decode("utf-8", "replace").split("\n\n"):
        name, version = (re.search(r"^%s: (.*)$" % key, block, re.M) for key in ("Package", "Version"))
        if name and version:
            yield name.group(1), version.group(1)


def changelog(data):
    """The text of a changelog, which can be in an archive"""
    if data[:6] != b"\xfd7zXZ\0":
        return whole(data.decode("utf-8", "replace"), "\n -- ")
    with tarfile.open(fileobj=io.BytesIO(packed(data)), mode="r:xz") as archive:
        return archive.extractfile("debian/changelog").read().decode("utf-8", "replace")


def dates(system, source, versions):
    """{date as a number: version} from the public changelog, and all versions that it names, also those with a wrong date"""
    newest = sorted(versions, key=functools.cmp_to_key(lambda a, b: -1 if older(a, b) else 1), reverse=True)
    for version in newest[:6]:
        bare, where = version.split(":", 1)[-1], "%s/%s/%s_%s" % (source[0], source, source, version.split(":", 1)[-1])
        if system in CODES["Ubuntu"]:
            file = "https://launchpad.net/ubuntu/+archive/primary/+files/%s_%s.debian.tar.xz" % (source, bare)
            places = [
                ["https://changelogs.ubuntu.com/changelogs/pool/%s/%s/changelog" % (area, where), file]
                for area in ("main", "universe")
            ]
        else:
            places = [
                ["%s/pool/updates/main/%s.debian.tar.xz" % (site, where) for site in SECURITY_SITES],
                ["%s/pool/main/%s.debian.tar.xz" % (site, where) for site in DEBIAN_SITES],
            ]
        for log in (load(place, changelog) or "" for place in places):
            found = re.findall(r"^\S+ \(([^)]+)\)[^\n]*\n(?:(?!^ -- ).*\n)*? -- .*>  (.*)$", log, re.M)
            if found:
                out = {}
                for name, date in found:
                    with contextlib.suppress(ValueError):  # old entries have dates that cannot be read
                        when = int(email.utils.parsedate_to_datetime(date).timestamp())
                        if is_past(when):
                            out.setdefault(when, name)
                return out, {name for name, _ in found}
    return {}, set()


def day(words):
    return int(datetime.datetime.strptime(words, "%d %b %Y").replace(tzinfo=datetime.timezone.utc).timestamp())


def advisories(words, oldest=""):
    """The same list of security updates, if it has the oldest one and a new one"""
    fresh(*map(day, re.findall(r"^\[(\d\d \w{3} \d{4})\]", whole(words, oldest), re.M)))
    return words


def debian_days(system):
    """{source: {version: {"Security" or "Point": when it came}}}, and the day of the last security update of Debian. A
    package can be made months before a point release."""
    out, now, days = collections.defaultdict(dict), None, set()
    lists = [
        ("Point", ["%s/dists/%s/ChangeLog" % (site, system) for site in DEBIAN_SITES], OLDEST[system]),
        *(
            (
                "Security",
                [
                    (
                        ADVISORIES % kind,
                        lambda data, oldest=oldest: advisories(data.decode("utf-8", "replace"), oldest),
                    ),
                    (GOOGLE, lambda data, kind=kind: advisories(google_advisories(data, kind))),
                ],
                oldest,
            )
            for kind, oldest in (("DSA", "[02 Jul 2002]"), ("DLA", "[02 Jun 2014]"))
        ),
    ]
    for part, places, oldest in lists:
        for line in load(
            places, lambda data, oldest=oldest: whole(data.decode("utf-8", "replace"), oldest), needed=True, seconds=600
        ).split("\n"):
            date = re.match(r"\w{3}, (\d\d \w{3} \d{4}) - Debian [\d.]+ released|\[(\d\d \w{3} \d{4})\]", line)
            found = re.match(r"(\S+) \((\S+)\) \S[^;]*; urgency|\s+\[%s\] - (\S+) (\d\S*)" % system, line)
            if date:
                now = day(date.group(1) or date.group(2))
                days.add(now)
            elif found and now:
                source, version = found.group(1) or found.group(3), found.group(2) or found.group(4)
                parts = out[source].setdefault(version, {})
                parts[part] = min(now, parts.get(part, now))
    return out, fresh(*days)


def launchpad(data):
    """A page of Launchpad, if it is one"""
    page = json.loads(data)
    if not isinstance(page["entries"], list) or not isinstance(page["total_size"], int):
        raise ValueError("another page")
    return page


def ubuntu_days(system, source):
    """{version: {part of the archive: when it came}}"""
    out, seen = {}, 0
    url = (
        LAUNCHPAD
        + "/+archive/primary?"
        + urllib.parse.urlencode(
            {
                "ws.op": "getPublishedSources",
                "source_name": source,
                "exact_match": "true",
                "distro_series": LAUNCHPAD + "/" + system,
                "ws.size": 200,
            }
        )
    )
    while url:
        page = load(url, launchpad, needed=True)
        for one in page["entries"]:
            if one["pocket"] in ("Release", "Security", "Updates") and one["date_published"]:
                came = int(datetime.datetime.fromisoformat(one["date_published"]).timestamp())
                parts = out.setdefault(one["source_package_version"], {})
                parts[one["pocket"]] = min(came, parts.get(one["pocket"], came))
        seen, url = seen + len(page["entries"]), page.get("next_collection_link")
        if url is None and seen < page["total_size"] or not out:
            raise Down("%s %s: Launchpad did not give all packages" % (system, source))
    return out


def ubuntu_updates(system, source, named, before):
    """({source: the days of its versions} or why there are none, all versions that this release had). "named": those that the
    data of the CVEs names. It lacks updates that repair none, and the program would take those for another release."""
    try:
        days = ubuntu_days(system, source)
    except Down as problem:
        return problem, named | {*before.get("past", ())}
    updates = {version for version, parts in days.items() if parts.keys() & {"Security", "Updates"}}
    return {source: days}, named | {v for v in updates if not all(older(v, other) for other in named)}


def came(system, source, made, days, before=None):
    """(times, secure) of the versions in "made" {version: date in the changelog, or None if it does not stand there}.
    "days": {source: {version: {part of the archive: when it came}}}, or why there are none. "before": what the earlier file
    said about this package. That is enough for a day on which no site tells it."""
    if isinstance(days, Down):
        if not before:
            raise days
        instead("the days of the earlier file", days)
        found = None
    else:
        found = days.get(source, {})
    times, secure = {}, {}
    for version, date in made.items():
        if found is None and version in before.get("times", {}) and version in before.get("secure", {}):
            times[version], secure[version] = before["times"][version], before["secure"][version]
            continue
        parts = {part: when for part, when in (found or {}).get(version, {}).items() if is_past(when)}
        if system in CODES["Debian"]:  # People write these days. Nobody can get a version some days before it was made.
            parts = {part: when for part, when in parts.items() if when >= (date or 0) - 3 * see.DAY}
        if not parts and date is None:
            continue
        # Some take a package of Debian before its point release, from the part with proposed updates.
        early = [date] if set(parts) == {"Point"} and date else []
        times[version] = max(OUT[system], min([*parts.values(), *early], default=date))
        given = [when for part, when in parts.items() if part in ("Security", "Point")]
        secure[version] = max(OUT[system], min(given)) if given else None  # None: nobody got it by itself
    return times, secure


def crc64(data):
    """The checksum that Redis uses"""
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = value >> 1 ^ (0x95AC9329AC4BC9B5 if value & 1 else 0)
    return value


def built(source, found):
    """{build id: version}. Redis and Valkey show a checksum of their version and of the date of the package."""
    return {
        "%x" % crc64(b"%s%s%d000000000" % (b"valkey" if source == "valkey" else b"", see.upstream(v).encode(), date)): v
        for date, v in found.items()
    }


def at_release(system):
    """{source: version} of all packages at the release. These lists never change."""
    if system in CODES["Debian"]:
        next_day = datetime.datetime.fromtimestamp(OUT[system] + see.DAY, datetime.timezone.utc).strftime("%Y%m%d")
        lists = [
            [
                "https://snapshot.debian.org/archive/debian/%sT000000Z/dists/%s/main/source/Sources.xz"
                % (next_day, system)
            ]
        ]
    else:
        lists = [
            ["%s/dists/%s/%s/source/Sources.xz" % (site, system, area) for site in UBUNTU_SITES]
            for area in ("main", "universe")
        ]
    return {
        source: version
        for places in lists
        for source, version in packages(load(places, packed, needed=True, seconds=600))
    }


def released(system, wanted):
    """{source: version} at the release, of the packages in the list"""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "released.json")) as file:
        known = json.load(file).get(system, {})  # null: the release did not have it
    lacks = sorted(wanted - known.keys())
    if lacks:
        print("data/released.json lacks", system, *lacks[:5], "- make it new with data/released.py")
        known = at_release(system)
    out = {source: known[source] for source in wanted if known.get(source)}
    print(system, "had", len(out), "of the wanted packages at its release")
    return out


def postgres_lines(mains):
    """{main version: {line of the refusal in the source code: [versions]}}"""

    def one(tag):
        main_, minor = tag
        file = "tcop/backend_startup.c" if main_ >= 17 else "postmaster/postmaster.c"
        code = text(
            [site % ("REL_%d_%d/src/backend/%s" % (main_, minor, file)) for site in POSTGRES],
            "unsupported frontend protocol",
        ).split("\n")
        at = next((i for i, line in enumerate(code) if "unsupported frontend protocol" in line), None)
        if at is None:
            return None
        start = next(i for i in range(at, 0, -1) if "ereport(" in code[i])
        return main_, minor, start + 1

    out = collections.defaultdict(lambda: collections.defaultdict(list))
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for found in pool.map(one, [(m, n) for m in mains for n in range(35)]):
            if found:
                out[found[0]][found[2]].append("%d.%d" % found[:2])
    return out


class PatchData:
    """The file that comes out, and the one before, which stands in for a site that gives nothing today"""

    def __init__(self, wanted, earlier):
        self.wanted, self.earlier = wanted, earlier
        self.out = {system: collections.defaultdict(empty) for system in see.SYSTEMS}
        # Debian takes a release off its lists and sites some time after its updates end. So it is asked once more on the day
        # after, for the repairs of the last day, and then it stays as it was.
        self.ended = {system for system in CODES["Debian"] if see.SYSTEMS[system].until < ago(1)}
        lacks = sorted(self.ended - earlier.keys())
        if lacks:
            raise Down("the updates of %s have ended, so an earlier file with it is needed" % ", ".join(lacks))
        self.out.update({system: earlier[system] for system in self.ended})
        self.about = {}

    def make(self):
        severities = self.add_ubuntu()
        self.add_debian()
        for about in (about for system in see.SYSTEMS for about in self.out[system].values()):
            about["open"] = set(about["open"]) - about["fixed"].keys()
        alive = [system for system in see.SYSTEMS if system not in self.ended]
        # before the days: what is missing there ends the work
        first = {system: released(system, self.wanted) for system in alive}
        for system in alive:
            self.add_days(system, first[system])
        self.add_postgres_lines()
        repaired = {
            cve
            for system in see.SYSTEMS
            for about in self.out[system].values()
            for cve in (*about["fixed"], *about["pro"])
        }
        self.add_severities(severities, repaired)
        self.add_attacks(repaired)

    def add_ubuntu(self):
        """Adds the repairs and the notices, and gives how bad each CVE is"""
        notices, last, silent = None, "", None
        try:
            notices = load(USN, usn, needed=True, seconds=600)
            last = newest(one["timestamp"] for one in notices.values())
        except Down as problem:
            silent = problem
        try:
            found = load(OSV, lambda data: ubuntu(data, self.wanted, last), needed=True, seconds=600)
        except Down as problem:
            if not last:
                raise
            found = load(OSV, lambda data: ubuntu(data, self.wanted), needed=True, seconds=600)
            instead("an archive of Ubuntu without the last notices", problem)
        print("Ubuntu CVE data, newest entry", found.newest)
        if not last:
            instead("the notices in the CVE data", silent)
            notices = many(found.notices)
            last = fresh(*(one["timestamp"] for one in notices.values()))
        print("Ubuntu notices", len(notices), "newest", last)
        self.about["newest"] = min(found.newest, last)
        self.add_cves(found.cves)
        self.add_notices(notices)
        return found.severity

    def add_cves(self, cves):
        for cve, system, source, versions, fix, pro in cves:
            about = self.out[system][source]
            if not pro:
                about["versions"].update(versions)
            if fix:
                about["pro" if pro else "fixed"][cve] = fix
            else:  # when the free updates of a release end, its open holes are only named for Ubuntu Pro
                about["open"].append(cve)

    def add_notices(self, notices):
        for notice in sorted(notices.values(), key=lambda n: n["timestamp"], reverse=True):  # the oldest fix wins
            for system in CODES["Ubuntu"]:
                for source, about in notice["releases"].get(system, {}).get("sources", {}).items():
                    if source in self.wanted:
                        mine = self.out[system][source]
                        mine["versions"].add(about["version"])
                        mine["notices"].update(
                            {cve: about["version"] for cve in notice["cves"] if cve.startswith("CVE-")}
                        )

    def add_debian(self):
        alive = [system for system in CODES["Debian"] if system not in self.ended]
        for source, cves in debian(alive).items():
            for cve, about in cves.items() if source in self.wanted else ():
                for system in alive:
                    if system in about["releases"] and cve.startswith("CVE-"):
                        self.add_entry(self.out[system][source], cve, about["releases"][system])

    @staticmethod
    def add_entry(mine, cve, entry):
        """One entry of Debian's tracker"""
        mine["versions"].update(entry.get("repositories", {}).values())
        fix = entry.get("fixed_version")
        if entry["status"] == "resolved" and fix == "0":
            return  # it does not affect this release
        if entry["status"] == "resolved" and fix:
            mine["fixed"][cve] = fix
            mine["versions"].add(fix)
        else:
            mine["open"].append(cve)

    def add_days(self, system, first):
        """Adds when the packages were made and when people could get them. "first": {source: version at the release}"""
        days, sources = None, self.out[system]
        if system in CODES["Debian"]:
            try:
                days, self.about["debian"] = debian_days(system)
            except Down as problem:
                if system not in self.earlier:
                    raise
                days, self.about["debian"] = problem, self.earlier["about"].get("debian", "")
        for source, version in first.items():  # the data of Ubuntu also names versions from before the release
            if source in sources:
                sources[source]["versions"] = {v for v in sources[source]["versions"] if not older(v, version)} | {
                    version
                }
        for source in [
            source for name in DATED + SHOWN + BUILT + TIMED for source in sorted(sources) if re.fullmatch(name, source)
        ]:
            if sources[source]["versions"]:
                self.add_changelog(system, source, days)

    def add_changelog(self, system, source, days):
        about, before = self.out[system][source], self.earlier.get(system, {}).get(source, {})
        mine = about["versions"]
        if system in CODES["Ubuntu"] and source != "linux":
            days, mine = ubuntu_updates(system, source, mine, before)
        problem = "no site has the one of %s %s" % (system, source)
        try:
            found, names = dates(system, source, mine)
        except Down as down:
            if not before.get("made"):
                raise
            found, names, problem = {}, set(), down
        if not found and before.get("made"):
            instead("the earlier file for changelogs", problem)
            found, names = {date: version for version, date in before["made"].items()}, set(before["past"])
        # A changelog also names versions of older and of test releases. Those were never in this one.
        own = "deb" + see.SYSTEMS[system].number
        mine = mine | {v for v in names | set(found.values()) if system in CODES["Debian"] and own in v}
        found = {date: version for date, version in found.items() if version in mine}
        made = {version: date for date, version in found.items()}
        about["past"], about["made"] = sorted(mine), made
        about["times"], about["secure"] = (
            came(system, source, dict.fromkeys(mine) | made, days, before) if source != "linux" else (made, {})
        )
        if source in BUILT:
            about["built"] = built(source, found)
        if any(re.fullmatch(name, source) for name in DATED):
            about["dates"] = found
        print(system, source, len(found), "versions in the changelog")

    def add_postgres_lines(self):
        before = self.earlier.get("postgres lines", {})
        mains = sorted(int(source[11:]) for source in self.wanted if re.fullmatch(r"postgresql-\d+", source))
        try:
            lines = postgres_lines(mains)
        except Down as problem:
            if not before:
                raise
            instead("the earlier file for PostgreSQL", problem)
            lines = {}
        # also those whose lines no site has yet: then the program says less about them
        lines = {major: lines.get(major, {}) for major in sorted({*mains, *lines, *map(int, before)})}
        for major, known in before.items():  # a version never changes, but a site can lack it
            for line, versions in known.items():
                mine = lines[int(major)]
                lost = [v for v in versions if not any(v in other for other in mine.values())]
                if lost:
                    instead("the earlier file for PostgreSQL", "no site has " + " ".join(lost))
                    mine[int(line)] = sorted({*mine.get(int(line), []), *lost}, key=lambda v: int(v.split(".")[1]))
        for major in lines:
            lacks = self.without_line(major, lines[major])
            if lacks:  # the program would take it for an older version
                instead("no lines for PostgreSQL %s" % major, "no site has " + " ".join(lacks))
                lines[major] = {}
        self.out["postgres lines"] = lines

    def without_line(self, major, lines):
        """The versions of it that a release had and that stand on no line"""
        past = [
            version
            for system in see.SYSTEMS
            for version in self.out[system].get("postgresql-%s" % major, {}).get("past", ())
        ]
        had = {found[0] for found in (re.match(r"\d+\.\d+", version) for version in past) if found}
        return sorted(had - {version for versions in lines.values() for version in versions})

    def add_severities(self, severities, repaired):
        severities = {cve: about for cve, about in severities.items() if cve in repaired}
        known = {cve: about for cve, about in self.earlier.get("severity", {}).items() if cve in repaired}
        both = lambda cve: zip(known[cve], severities.get(cve, (None, None)))  # noqa: E731
        gone = [cve for cve in known if any(was is not None and now is None for was, now in both(cve))]
        if len(gone) > TAKEN_BACK:  # without this, another form of them would stop the repairs too
            severities.update({cve: [was if now is None else now for was, now in both(cve)] for cve in gone})
            instead("the earlier file for %d severities" % len(gone), "they are gone")
        self.out["severity"] = {
            cve: about for cve, about in severities.items() if any(one is not None for one in about)
        }

    def add_attacks(self, repaired):
        try:
            self.about["attacks"], used = load(ATTACKS, attacks, needed=True, seconds=600)
        except Down as problem:
            instead("the earlier list of attacks", problem)
            self.about["attacks"], used = self.earlier.get("about", {}).get("attacks", ""), set(
                self.earlier.get("exploited", [])
            )
        self.out["exploited"] = sorted(repaired & used)

    def describe(self):
        for system in see.SYSTEMS:
            cves = {cve for about in self.out[system].values() for cve in about["fixed"]}
            words, scores = (
                sum(self.out["severity"].get(cve, (None, None))[i] is not None for cve in cves) for i in (0, 1)
            )
            print(
                "%s: of %d CVEs %d have a word of Ubuntu, %d a score, %d are used in attacks"
                % (system, len(cves), words, scores, len(cves & set(self.out["exploited"])))
            )
        print("PostgreSQL lines", {major: len(lines) for major, lines in self.out["postgres lines"].items()})
        print(
            {
                system: (len(self.out[system]), sum(len(about["fixed"]) for about in self.out[system].values()))
                for system in see.SYSTEMS
            }
        )

    def write(self, path):
        self.out["about"] = {
            "date": ago(0),
            "newest": self.about["newest"],
            "debian": self.about.get("debian", ""),
            "attacks": self.about["attacks"],
            "from": "data of Canonical Ltd. (Ubuntu, CC BY-SA 4.0) and of the Debian security team, see data/NOTES.md in github.com/Denny-Lin/grelvox",
        }
        with open(path, "w") as file:
            json.dump(self.out, file, default=sorted)


def read_earlier(path):
    with (gzip.open if path.endswith(".gz") else open)(path) as file:
        return json.load(file)


def main():
    wanted = {line.split()[-2] for line in sys.stdin if len(line.split()) == 3}
    data = PatchData(wanted, read_earlier(sys.argv[2]) if sys.argv[2:] else {})
    data.make()
    data.describe()
    data.write(sys.argv[1])


if __name__ == "__main__":
    main()
