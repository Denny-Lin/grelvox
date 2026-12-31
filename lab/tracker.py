"""Asks the tracker check of Ragnar about the services in an Nmap report (XML) and prints JSON."""
import json
import os
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, sys.argv[1])
import distro_cve  # noqa: E402

enricher = distro_cve.DistroCveEnricher(os.path.abspath("work/ragnar-cache"))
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
