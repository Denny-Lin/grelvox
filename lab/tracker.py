"""Asks the tracker check of Ragnar about the services in an Nmap report (XML) and prints JSON.

  python3 lab/tracker.py FOLDER-OF-RAGNAR NMAP.XML [PATCHES]

With PATCHES (from patches.py) it gets the data of Ubuntu from there and does not ask ubuntu.com. A CVE
that Ubuntu does not list for a package counts as "not affected", which is the best case for Ragnar.
"""

import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET

import systems

sys.path.insert(0, sys.argv[1])
import distro_cve  # noqa: E402

enricher = distro_cve.DistroCveEnricher(os.path.abspath("work/ragnar-cache"))
if len(sys.argv) > 3:
    ubuntu = [code for code, about in systems.load().items() if about.family == "Ubuntu"]
    patches = {s: p for s, p in json.load(open(sys.argv[3])).items() if s in ubuntu}
    for cve in set(re.findall(r"CVE-\d+-\d+", open(sys.argv[2]).read())):
        packages = {}
        for system, sources in patches.items():
            for source, about in sources.items():
                fix = about["fixed"].get(cve)
                packages.setdefault(source, {})[system] = (
                    ["released", fix] if fix else ["needed" if cve in about["open"] else "not-affected", ""]
                )
        enricher.ubuntu._load()[cve] = {"t": time.time() + 86400, "p": packages}
out = []
for host in ET.parse(sys.argv[2]).getroot().iter("host"):
    ip = host.find("address").get("addr")
    for port in host.iter("port"):
        service = port.find("service")
        if service is None:
            continue
        info = service.get("extrainfo")
        text = " ".join(filter(None, [service.get("product"), service.get("version"), info and "(%s)" % info]))
        scripts = {s.get("id"): s.get("output") for s in port.iter("script")}
        lines = [x.strip() for x in scripts.get("vulners", "").splitlines() if "http" in x]
        tags = enricher.enrich_service(text, scripts.get("banner", ""), lines)
        out.append({"ip": ip, "port": int(port.get("portid")), "version": text, "tags": tags})
json.dump(out, sys.stdout, indent=1)
