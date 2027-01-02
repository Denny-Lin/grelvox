"""Lets cvENGINE judge the packages that Nmap saw, without its scanner: nothing is sent to any computer.

  python3 -I lab/cvengine.py CVENGINE PATCHES WORK > cvengine.json

CVENGINE is the folder "web" of its source. Only its reading of packages (cveFeed/distro.py) runs here, with the
answers of Nmap in WORK/nmap.xml and the patch data of this lab. In the product, a list of affected upstream versions
chooses the CVEs; here it gets every CVE that vulners names for the port and every CVE in the patch data for the package
that it reads. So no CVE is lost for lack of a list. Its own web checks, templates and login checks are not measured.
"""

import json
import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import systems  # noqa: E402


def main():
    sys.path.insert(0, sys.argv[1])
    from cveFeed import distro

    patches, out, releases = json.load(open(sys.argv[2])), [], systems.load()
    for host in ET.parse(os.path.join(sys.argv[3], "nmap.xml")).getroot().iter("host"):
        for port in host.iter("port"):
            service = port.find("service")
            if service is None:
                continue
            scripts = {s.get("id"): s.get("output") for s in port.iter("script")}
            named = set(re.findall(r"CVE-\d+-\d+", scripts.get("vulners", "")))
            cpes = [c.text for c in service.iter("cpe")]
            info = distro.parse_distro(
                service.get("product", ""),
                service.get("version", ""),
                service.get("extrainfo", ""),
                cpes,
                scripts.get("banner", ""),
            )
            rows = {}
            for system, its in releases.items():
                about = patches[system].get(info["package"], {}) if its.family.lower() == info["distro"] else {}
                for cve, fix in about.get("fixed", {}).items():
                    rows.setdefault(cve, []).append({"release": its.number, "fixed_version": fix, "status": "fixed"})
                for cve in about.get("open", []):
                    rows.setdefault(cve, []).append(
                        {"release": its.number, "fixed_version": "", "status": "vulnerable"}
                    )
            said = {}
            for cve in named | set(rows):
                status = distro.judge(info, rows.get(cve, []))[0]
                said[cve] = {distro.VULNERABLE: "open", distro.PATCHED: "fixed"}.get(status, "maybe")
            out.append(
                {"ip": host.find("address").get("addr"), "port": int(port.get("portid")), "read": info, "cves": said}
            )
    json.dump(out, sys.stdout, indent=0)


if __name__ == "__main__":
    main()
