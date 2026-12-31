"""Downloads the patch data of Ubuntu and Debian and keeps what the lab needs in one small file.

  python3 -I lab/patches.py patches.json < package lists

Standard input has the package lists of the lab (folder truth); only their sources are kept. Output:
{codename: {source: {"fixed": {CVE: version}, "notices": {CVE: version}, "open": [CVE without a fix],
                     "none": [CVE that does not affect it], "versions": [all versions there ever were]}}}
"notices" is the second opinion for Ubuntu (USN).
"""
import bz2
import collections
import json
import sys
import tarfile
import urllib.request

UBUNTU = {"Ubuntu:22.04:LTS": "jammy", "Ubuntu:24.04:LTS": "noble"}
OSV = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
USN = "https://usn.ubuntu.com/usn-db/database.json.bz2"
DEBIAN = "https://security-tracker.debian.org/tracker/data/json"


def fetch(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "lab"}), timeout=600)


def empty():
    return {"fixed": {}, "notices": {}, "open": [], "none": [], "versions": set()}


def main():
    wanted = {line.split()[-2] for line in sys.stdin if len(line.split()) == 3}
    out = {c: collections.defaultdict(empty) for c in ("jammy", "noble", "bookworm", "trixie")}
    newest = ""
    with tarfile.open(fileobj=fetch(OSV), mode="r|xz") as archive:
        for member in archive:
            name = member.name.rsplit("/", 1)[-1]
            if not (member.isfile() and name.startswith("UBUNTU-CVE-") and name.endswith(".json")):
                continue
            entry = json.load(archive.extractfile(member))
            newest = max(newest, entry.get("modified", ""))
            for one in entry.get("affected", []):
                system, source = UBUNTU.get(one["package"]["ecosystem"]), one["package"]["name"]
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
    notices = json.loads(bz2.decompress(fetch(USN).read()))
    print("Ubuntu notices", len(notices), "newest", max(n["timestamp"] for n in notices.values()))
    for notice in sorted(notices.values(), key=lambda n: n["timestamp"], reverse=True):  # the oldest fix wins
        for system in ("jammy", "noble"):
            for source, about in notice["releases"].get(system, {}).get("sources", {}).items():
                if source in wanted:
                    out[system][source]["versions"].add(about["version"])
                    for cve in notice["cves"]:
                        if cve.startswith("CVE-"):
                            out[system][source]["notices"][cve] = about["version"]
    for source, cves in json.load(fetch(DEBIAN)).items():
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
    with open(sys.argv[1], "w") as file:
        json.dump(out, file, default=sorted)
    print({c: (len(s), sum(len(a["fixed"]) for a in s.values())) for c, s in out.items()})


if __name__ == "__main__":
    main()
