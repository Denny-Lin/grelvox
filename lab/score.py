"""Compares the answers of the scanners with the packages that are really installed.

  python3 lab/score.py WORK DATA

WORK is the folder "work" of a run. DATA holds the patch data of the distributions: deb.json (Debian
security tracker), usn.bz2 (Ubuntu security notices) and osv22.zip, osv24.zip (Ubuntu CVE data as OSV).
A CVE counts as open when an update that fixes it exists and is not installed.
"""
import bz2
import collections
import functools
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

# Source packages by port. A name that ends in "-" stands for a version, such as postgresql-14.
PORTS = {22: "openssh", 25: "postfix", 53: "bind9", 110: "dovecot", 143: "dovecot", 389: "openldap", 445: "samba",
         631: "cups", 873: "rsync", 1883: "mosquitto", 3128: "squid", 3306: "mysql- mariadb mariadb-", 3389: "xrdp",
         5432: "postgresql-", 6379: "redis", 8404: "haproxy", 11211: "memcached"}
WEB = {21: "vsftpd", 80: "apache2 php", 8080: "nginx"}
MORE = {21: "proftpd-dfsg"}
CODENAMES = {"u22": "jammy", "u24": "noble", "d12": "bookworm", "d13": "trixie"}


def parts(text):
    """Splits a version the way dpkg does: texts and numbers in turn."""
    return [(a, int(n or 0)) for a, n in re.findall(r"([^0-9]*)([0-9]*)", text)]


def order(char):
    return -1 if char == "~" else ord(char) if char.isalpha() else ord(char) + 256


def compare_part(a, b):
    a, b = parts(a), parts(b)
    for i in range(max(len(a), len(b))):
        (ta, na), (tb, nb) = (a[i] if i < len(a) else ("", 0)), (b[i] if i < len(b) else ("", 0))
        for j in range(max(len(ta), len(tb))):
            x, y = (order(ta[j]) if j < len(ta) else 0), (order(tb[j]) if j < len(tb) else 0)
            if x != y:
                return -1 if x < y else 1
        if na != nb:
            return -1 if na < nb else 1
    return 0


@functools.lru_cache(None)
def older(a, b):
    def split(v):
        epoch, _, rest = v.partition(":") if ":" in v else ("0", "", v)
        upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(epoch), upstream, revision
    a, b = split(a), split(b)
    if a[0] != b[0]:
        return a[0] < b[0]
    return (compare_part(a[1], b[1]) or compare_part(a[2], b[2])) < 0


def ubuntu_fixes(data, number, codename):
    """{source: {CVE: version that fixes it}}, once from the CVE data and once from the notices."""
    osv, usn = collections.defaultdict(dict), collections.defaultdict(dict)
    with zipfile.ZipFile(os.path.join(data, "osv%s.zip" % number)) as archive:
        for name in archive.namelist():
            if not name.startswith("UBUNTU-CVE"):
                continue
            entry = json.loads(archive.read(name))
            for one in entry.get("affected", []):
                if one["package"]["ecosystem"] != "Ubuntu:%s.04:LTS" % number:
                    continue
                for span in one.get("ranges", []):
                    for event in span["events"]:
                        if "fixed" in event:
                            osv[one["package"]["name"]][entry["id"][7:]] = event["fixed"]
    for notice in json.loads(bz2.open(os.path.join(data, "usn.bz2")).read()).values():
        for source, about in notice["releases"].get(codename, {}).get("sources", {}).items():
            for cve in notice["cves"]:
                old = usn[source].get(cve)
                if cve.startswith("CVE-") and (old is None or older(about["version"], old)):
                    usn[source][cve] = about["version"]
    return osv, usn


def truths(work, data):
    """{(host, port): (open CVEs, CVEs that the sources disagree on, installed versions)}"""
    debian = json.load(open(os.path.join(data, "deb.json")))
    ubuntu = {c: ubuntu_fixes(data, c[1:], CODENAMES[c]) for c in ("u22", "u24")}
    out = {}
    for name in sorted(os.listdir(os.path.join(work, "truth"))):
        system = name[:3]
        if system not in CODENAMES:
            continue
        installed = {}
        for line in open(os.path.join(work, "truth", name)):
            _, source, version = line.split()
            installed[source] = version
        ports = dict(PORTS, **(MORE if name[3] == "m" else WEB))
        for port, wanted in ports.items():
            sure, unclear, versions = set(), set(), []
            for source, version in installed.items():
                stem = re.sub(r"\d[\d.]*$", "", source)
                if source not in wanted.split() and not (stem != source and (stem in wanted.split() or (stem == "php" and "php" in wanted))):
                    continue
                versions.append("%s %s" % (source, version))
                if system[0] == "d":
                    for cve, about in debian.get(source, {}).items():
                        at = about["releases"].get(CODENAMES[system], {})
                        if at.get("status") == "resolved" and at.get("fixed_version", "0") != "0" and older(version, at["fixed_version"]):
                            sure.add(cve)
                else:
                    a, b = ({c for c, v in fixes[source].items() if "esm" not in v and older(version, v)} for fixes in ubuntu[system])
                    sure |= a & b
                    unclear |= a ^ b
            if versions:
                out[name, port] = (sure, unclear - sure, versions)
    return out


def answers(work):
    """{scanner: {(host, port): {CVE: "open", "maybe" or "fixed"}}}"""
    names = dict(line.split() for line in open(os.path.join(work, "hosts")))
    out = {"vulners": {}, "ragnar": {}, "babylon": {}}
    path = os.path.join(work, "nmap.xml")
    if os.path.exists(path):
        for host in ET.parse(path).getroot().iter("host"):
            ip = host.find("address").get("addr")
            for port in host.iter("port"):
                text = "".join(s.get("output") for s in port.iter("script") if s.get("id") == "vulners")
                out["vulners"][names[ip], int(port.get("portid"))] = {c: "open" for c in re.findall(r"CVE-\d+-\d+", text)}
    path = os.path.join(work, "ragnar.json")
    if os.path.exists(path):
        kinds = {"distro-open": "open", "distro-deferred": "nofix", "distro-fixed": "fixed", "distro-not-affected": "fixed"}
        for one in json.load(open(path)):
            out["ragnar"][names[one["ip"]], one["port"]] = {
                t["cve"]: kinds.get(t["status"], "maybe") for t in one["tags"].values() if t.get("cve")}
    return out


if __name__ == "__main__":
    truth = truths(*sys.argv[1:3])
    found = answers(sys.argv[1])
    for (host, port), (sure, unclear, versions) in truth.items():
        print("%-13s %5d  open %3d (sources disagree on %d)  %s" % (host, port, len(sure), len(unclear), ", ".join(versions)))
        for scanner, about in found.items():
            if (host, port) not in about:
                continue
            said = about[host, port]
            for kind in ("open", "maybe"):
                cves = {c for c, k in said.items() if k == kind}
                if cves:
                    print("      %-8s %-5s %3d right, %3d wrong, %3d unclear" % (
                        scanner, kind, len(cves & sure), len(cves - sure - unclear), len(cves & unclear)))
            print("      %-8s missed %d" % (scanner, len(sure - {c for c, k in said.items() if k != "fixed"})))
