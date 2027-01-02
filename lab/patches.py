"""Downloads the patch data of Ubuntu and Debian and keeps what the lab needs in one small file.

  python3 -I lab/patches.py patches.json < package lists

Standard input has the package lists of the lab (folder truth); only their sources are kept. Output:
{codename: {source: {"fixed": {CVE: version}, "notices": {CVE: version}, "open": [CVE without a fix],
                     "none": [CVE that does not affect it], "versions": [versions that the data names],
                     "past": [versions that this release had], "dates": {date: version}, "built": {build id: version},
                     "made": {version: when it was made}, "times": {version: when people could get it},
                     "secure": {version: when it came as a security update, None if never; others count from "times"},
                     "pro": {CVE: version that only Ubuntu Pro gets}}},
 "about": {"date": the day of the download, "newest": the day of the last entry from Ubuntu, "from": whose data it is}}
"notices" is the second opinion for Ubuntu (USN).
"""
import bz2
import collections
import concurrent.futures
import contextlib
import datetime
import email.utils
import functools
import http.client
import io
import json
import lzma
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import see  # noqa: E402
from order import older  # noqa: E402

UBUNTU = {"Ubuntu:22.04:LTS": "jammy", "Ubuntu:24.04:LTS": "noble"}
PRO = {"Ubuntu:Pro:22.04:LTS": "jammy", "Ubuntu:Pro:24.04:LTS": "noble"}
# The lists of all packages at the release. That part of Ubuntu's archive never changes later.
RELEASED = {"bookworm": ["https://snapshot.debian.org/archive/debian/20230611T000000Z/dists/bookworm/main/source/Sources.xz"],
            "trixie": ["https://snapshot.debian.org/archive/debian/20250810T000000Z/dists/trixie/main/source/Sources.xz"],
            "jammy": ["https://archive.ubuntu.com/ubuntu/dists/jammy/%s/source/Sources.xz" % area for area in ("main", "universe")],
            "noble": ["https://archive.ubuntu.com/ubuntu/dists/noble/%s/source/Sources.xz" % area for area in ("main", "universe")]}
OUT = {"jammy": 1650499200, "noble": 1714003200, "bookworm": 1686355200, "trixie": 1754697600}  # the day of the release
OSV = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
USN = "https://usn.ubuntu.com/usn-db/database.json.bz2"
DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
ADVISORIES = ["https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/%s/list" % kind for kind in ("DSA", "DLA")]
POINTS = "https://deb.debian.org/debian/dists/%s/ChangeLog"  # what each point release brought
LAUNCHPAD = "https://api.launchpad.net/1.0/ubuntu"


def fetch(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "lab"}), timeout=600)


def empty():
    return {"fixed": {}, "notices": {}, "pro": {}, "open": [], "none": [], "versions": set()}


# Sources whose files a web server shows by default. Files that the build made carry the date of the
# newest entry in the changelog, so that date names the package.
DATED = ["apache2", "cups", "tomcat9", "tomcat10", "icecast2", "transmission", "cockpit", "lighttpd", "nginx"]


BUILT = ["redis", "valkey"]  # their build id comes from the date of the package
# Sources whose servers show the whole version of the package. The data of Debian does not name all of them.
SHOWN = ["openssh", "bind9", "mariadb", "mariadb-10.6", "mysql-8.0", "haproxy", "asterisk", "zookeeper", "php8.1", "php8.2", "php8.3", "php8.4"]

# Other services that hide their version, or show only the one of the project: the date of each package tells
# which ones a computer can have that was last updated at a known time.
TIMED = ["squid", "exim4", "memcached", "dnsmasq", "samba", "dovecot", "postfix", "rsync", "xrdp", "krb5", "proftpd-dfsg", "git", "pgbouncer", "mosquitto", "postgresql-14",
         "postgresql-15", "postgresql-16", "postgresql-17", "dropbear", "rabbitmq-server", "openldap", "subversion", "varnish", "unbound", "pdns", "prosody", "zabbix", "linux", "openssl",
         "apcupsd", "bacula", "beanstalkd", "clamav", "coturn", "etcd", "firebird3.0", "influxdb", "inn2", "kamailio", "minidlna", "mumble", "munin", "nagios-nrpe", "nats-server",
         "net-snmp", "ngircd", "ntpsec", "nut", "privoxy", "prometheus", "pure-ftpd", "spamassassin", "tinyproxy", "vsftpd"]


def load(url, check=bytes):
    """What "check" makes of the file, or None if there is none. Anything else that fails must not look like missing data,
    nor half a file or a page with an excuse: there "check" gives a ValueError."""
    for wait in (5, 20, 60, None):
        try:
            return check(fetch(url).read())
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            problem = error
        except (OSError, ValueError, http.client.HTTPException) as error:
            problem = error
        if wait:
            time.sleep(wait)
    raise SystemExit("%s: %s" % (url, problem))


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


def many(found):
    """The data of a whole distribution names thousands, so a short list is an excuse."""
    if len(found) < 1000:
        raise ValueError("only %d entries" % len(found))
    return found


def text(url, sign):
    """The text, in which "sign" must stand, or nothing if there is none"""
    return load(url, lambda data: whole(data.decode("utf-8", "replace"), sign)) or ""


def changelog(url):
    if not url.endswith(".tar.xz"):
        return text(url, "\n -- ")
    data = load(url, packed)
    if data is None:
        return ""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as archive:
        return archive.extractfile("debian/changelog").read().decode("utf-8", "replace")


def dates(system, source, versions):
    """{date as a number: version} from the public changelog"""
    newest = sorted(versions, key=functools.cmp_to_key(lambda a, b: -1 if older(a, b) else 1), reverse=True)
    for version in newest[:6]:
        bare, where = version.split(":", 1)[-1], "%s/%s/%s_%s" % (source[0], source, source, version.split(":", 1)[-1])
        if system in ("jammy", "noble"):
            urls = ["https://changelogs.ubuntu.com/changelogs/pool/%s/%s/changelog" % (area, where) for area in ("main", "universe")]
        else:
            urls = ["https://security.debian.org/debian-security/pool/updates/main/%s.debian.tar.xz" % where,
                    "https://deb.debian.org/debian/pool/main/%s.debian.tar.xz" % where]
        for log in map(changelog, urls):
            found = re.findall(r"^\S+ \(([^)]+)\)[^\n]*\n(?:(?!^ -- ).*\n)*? -- .*>  (.*)$", log, re.M)
            if found:
                out = {}
                for name, date in found:
                    with contextlib.suppress(ValueError):  # old entries have dates that cannot be read
                        out.setdefault(int(email.utils.parsedate_to_datetime(date).timestamp()), name)
                return out
    return {}


def day(words):
    return int(datetime.datetime.strptime(words, "%d %b %Y").replace(tzinfo=datetime.timezone.utc).timestamp())


def debian_days(system):
    """{source: {version: {"Security" or "Point": when it came}}}. A package can be made months before a point release."""
    out, now = collections.defaultdict(dict), None
    for url, oldest in [(POINTS % system, "Debian %d.0 released" % {"bookworm": 12, "trixie": 13}[system]), *zip(ADVISORIES, ("[02 Jul 2002]", "[02 Jun 2014]"))]:
        for line in load(url, lambda data: whole(data.decode("utf-8", "replace"), oldest)).split("\n"):
            date = re.match(r"\w{3}, (\d\d \w{3} \d{4}) - Debian [\d.]+ released|\[(\d\d \w{3} \d{4})\]", line)
            found = re.match(r"(\S+) \((\S+)\) \S[^;]*; urgency|\s+\[%s\] - (\S+) (\d\S*)" % system, line)
            if date:
                now = day(date.group(1) or date.group(2))
            elif found and now:
                source, version = found.group(1) or found.group(3), found.group(2) or found.group(4)
                parts = out[source].setdefault(version, {})
                part = "Point" if url.endswith("ChangeLog") else "Security"
                parts[part] = min(now, parts.get(part, now))
    return out


def ubuntu_days(system, source):
    """{version: {part of the archive: when it came}}"""
    out, seen = {}, 0
    url = LAUNCHPAD + "/+archive/primary?" + urllib.parse.urlencode({"ws.op": "getPublishedSources", "source_name": source, "exact_match": "true", "distro_series": LAUNCHPAD + "/" + system, "ws.size": 200})
    while url:
        page = load(url, json.loads)
        for one in page["entries"]:
            if one["pocket"] in ("Release", "Security", "Updates") and one["date_published"]:
                came = int(datetime.datetime.fromisoformat(one["date_published"]).timestamp())
                parts = out.setdefault(one["source_package_version"], {})
                parts[one["pocket"]] = min(came, parts.get(one["pocket"], came))
        seen, url = seen + len(page["entries"]), page.get("next_collection_link")
        if url is None and seen < page["total_size"] or not out:
            raise SystemExit("%s %s: Launchpad did not give all packages" % (system, source))
    return out


def came(system, source, made, debian):
    """(times, secure) of the versions in "made" {version: date in the changelog, or None if it does not stand there}"""
    ubuntu = {} if debian else ubuntu_days(system, source)
    times, secure = {}, {}
    for version, date in made.items():
        parts = (debian.get(source, {}) if debian else ubuntu).get(version, {})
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
            value = value >> 1 ^ (0x95ac9329ac4bc9b5 if value & 1 else 0)
    return value


def built(source, found):
    """{build id: version}. Redis and Valkey show a checksum of their version and of the date of the package."""
    return {"%x" % crc64(b"%s%s%d000000000" % (b"valkey" if source == "valkey" else b"", see.upstream(v).encode(), date)): v for date, v in found.items()}


def released(system, wanted):
    """{source: version} at the release"""
    out = {}
    for url in RELEASED[system]:
        for block in lzma.decompress(load(url, packed)).decode("utf-8", "replace").split("\n\n"):
            name, version = (re.search(r"^%s: (.*)$" % key, block, re.M) for key in ("Package", "Version"))
            if name and version and name.group(1) in wanted:
                out[name.group(1)] = version.group(1)
    print(system, "had", len(out), "of the wanted packages at its release")
    return out


def postgres_lines():
    """{main version: {line of the refusal in the source code: [versions]}}"""
    def one(tag):
        main_, minor = tag
        file = "tcop/backend_startup.c" if main_ >= 17 else "postmaster/postmaster.c"
        code = text("https://raw.githubusercontent.com/postgres/postgres/REL_%d_%d/src/backend/%s" % (main_, minor, file), "unsupported frontend protocol").split("\n")
        at = next((i for i, line in enumerate(code) if "unsupported frontend protocol" in line), None)
        if at is None:
            return None
        start = next(i for i in range(at, 0, -1) if "ereport(" in code[i])
        return main_, minor, start + 1
    out = collections.defaultdict(lambda: collections.defaultdict(list))
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for found in pool.map(one, [(m, n) for m in (14, 15, 16, 17) for n in range(35)]):
            if found:
                out[found[0]][found[2]].append("%d.%d" % found[:2])
    return out


def main():
    wanted = {line.split()[-2] for line in sys.stdin if len(line.split()) == 3}
    out = {c: collections.defaultdict(empty) for c in ("jammy", "noble", "bookworm", "trixie")}
    newest = ""
    with tarfile.open(fileobj=io.BytesIO(load(OSV, packed)), mode="r|xz") as archive:
        for member in archive:
            name = member.name.rsplit("/", 1)[-1]
            if not (member.isfile() and name.startswith("UBUNTU-CVE-") and name.endswith(".json")):
                continue
            entry = json.load(archive.extractfile(member))
            newest = max(newest, entry.get("modified", ""))
            for one in entry.get("affected", []):
                system, source = UBUNTU.get(one["package"]["ecosystem"]), one["package"]["name"]
                if one["package"]["ecosystem"] in PRO and source in wanted:
                    for fix in [e["fixed"] for r in one.get("ranges", []) for e in r["events"] if "fixed" in e]:
                        out[PRO[one["package"]["ecosystem"]]][source]["pro"][entry["id"][7:]] = fix
                if system is None or source not in wanted:
                    continue
                about, cve = out[system][source], entry["id"][7:]
                about["versions"].update(one.get("versions", []))
                fixes = [e["fixed"] for r in one.get("ranges", []) for e in r["events"] if "fixed" in e]
                if fixes:
                    about["fixed"][cve] = fixes[-1]
                else:
                    about["open"].append(cve)
    print("Ubuntu CVE data, newest entry", newest)
    notices = load(USN, lambda data: many(json.loads(bz2.decompress(data))))
    last = datetime.datetime.fromtimestamp(max(n["timestamp"] for n in notices.values()), datetime.timezone.utc).strftime("%Y-%m-%d")
    print("Ubuntu notices", len(notices), "newest", last)
    for notice in sorted(notices.values(), key=lambda n: n["timestamp"], reverse=True):  # the oldest fix wins
        for system in ("jammy", "noble"):
            for source, about in notice["releases"].get(system, {}).get("sources", {}).items():
                if source in wanted:
                    out[system][source]["versions"].add(about["version"])
                    for cve in notice["cves"]:
                        if cve.startswith("CVE-"):
                            out[system][source]["notices"][cve] = about["version"]
    for source, cves in load(DEBIAN, lambda data: many(json.loads(data))).items():
        if source not in wanted:
            continue
        for cve, about in cves.items():
            for system in ("bookworm", "trixie"):
                at = about["releases"].get(system)
                if at is None or not cve.startswith("CVE-"):
                    continue
                mine = out[system][source]
                mine["versions"].update(at.get("repositories", {}).values())
                fix = at.get("fixed_version")
                if at["status"] == "resolved" and fix == "0":
                    mine["none"].append(cve)
                elif at["status"] == "resolved" and fix:
                    mine["fixed"][cve] = fix
                    mine["versions"].add(fix)
                else:
                    mine["open"].append(cve)
    first = {system: released(system, wanted) for system in RELEASED}
    for system, sources in out.items():
        debian = debian_days(system) if system in ("bookworm", "trixie") else {}
        for source, version in first[system].items():  # the data of Ubuntu also names versions from before the release
            if source in sources:
                sources[source]["versions"] = {v for v in sources[source]["versions"] if not older(v, version)} | {version}
        for source in DATED + SHOWN + BUILT + TIMED:
            if source in sources and sources[source]["versions"]:
                found = dates(system, source, sources[source]["versions"])
                # A changelog also names versions of older and of test releases. Those were never in this one.
                mine = sources[source]["versions"]
                number = {"bookworm": "deb12", "trixie": "deb13"}.get(system)
                mine = mine | {v for v in found.values() if number and number in v}
                found = {date: v for date, v in found.items() if v in mine}
                sources[source]["past"] = sorted(mine)
                made = {v: date for date, v in found.items()}
                sources[source]["made"] = made
                sources[source]["times"], sources[source]["secure"] = came(system, source, dict.fromkeys(mine) | made, debian) if source != "linux" else (made, {})
                if source in BUILT:
                    sources[source]["built"] = built(source, found)
                if source in DATED:
                    sources[source]["dates"] = found
                print(system, source, len(found), "versions in the changelog")
    out["postgres lines"] = postgres_lines()
    print("PostgreSQL lines", {m: len(x) for m, x in out["postgres lines"].items()})
    out["about"] = {"date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"), "newest": min(newest[:10], last),
                    "from": "data of Canonical Ltd. (Ubuntu, CC BY-SA 4.0) and of the Debian security team, see data/NOTES.md in github.com/Denny-Lin/grelvox"}
    with open(sys.argv[1], "w") as file:
        json.dump(out, file, default=sorted)
    print({c: (len(s), sum(len(a["fixed"]) for a in s.values())) for c, s in out.items() if c in ("jammy", "noble", "bookworm", "trixie")})


if __name__ == "__main__":
    main()
