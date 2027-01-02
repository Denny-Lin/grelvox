"""Compares what the scanners say with the packages that are really installed.

  python3 lab/score.py PATCHES WORK...

PATCHES comes from patches.py, each WORK is the folder "work" of a scan. A CVE counts as missing when an
update of the distribution fixes it and the installed package is older. "Unclear" are CVEs where the two
sources of Ubuntu disagree. CVEs that a scanner names and that no update fixes yet, or only Ubuntu Pro, are
counted apart ("no fix").
"raw" (see.py) uses the same patch data as this check. So its numbers show how well it recognises packages,
and they cannot show mistakes in the data of the distributions. Only TCP services are in the table, because
the other scanners got no UDP ports. vulners does not say how sure it is; all that it names is "maybe".
"""
import collections
import glob
import json
import os
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET

import ask
import see
from order import older

CODENAMES = {about.family[0].lower() + about.number[:2]: code for code, about in see.SYSTEMS.items()}  # {"u22": "jammy"}: how the computers of the lab are called
# Port: name of the protocol and the source packages behind it, by role of the computer ("" is all).
TOMCATS = ["tomcat9", "tomcat10", "tomcat11"]
PORTS = {
    21: ("FTP", {"": "vsftpd", "m": "proftpd-dfsg"}), 2121: ("FTP", {"": "pure-ftpd"}), 22: ("SSH", {"": "openssh"}), 2222: ("SSH", {"": "dropbear"}),
    23: ("Telnet", {"": "inetutils"}), 25: ("SMTP", {"m": "postfix", "r": "exim4"}), 53: ("DNS", {"": "bind9", "r": "dnsmasq"}),
    5301: ("DNS", {"": "unbound"}), 853: ("DNS", {"": "unbound"}), 5302: ("DNS", {"": "pdns"}), 80: ("HTTP", {"": "apache2 php*", "r": "lighttpd"}), 8080: ("HTTP", {"": "nginx", "r": "tomcat*"}),
    88: ("Kerberos", {"": "krb5"}), 143: ("IMAP and POP3", {"": "dovecot"}), 111: ("RPC", {"": "rpcbind"}), 119: ("NNTP", {"": "inn2"}),
    389: ("LDAP", {"": "openldap"}), 445: ("SMB", {"": "samba"}), 631: ("IPP", {"": "cups"}), 783: ("spamd", {"": "spamassassin"}), 873: ("rsync", {"": "rsync"}),
    1883: ("MQTT", {"": "mosquitto"}), 2181: ("ZooKeeper", {"": "zookeeper"}), 2379: ("etcd", {"": "etcd"}), 3050: ("Firebird", {"": "firebird3.0"}),
    3128: ("Proxy", {"": "squid"}), 3260: ("iSCSI", {"": "tgt"}), 3306: ("MySQL", {"": "mysql-* mariadb mariadb-*"}), 3389: ("RDP", {"": "xrdp"}),
    3493: ("NUT", {"": "nut"}), 3551: ("apcupsd", {"": "apcupsd"}), 3632: ("distcc", {"": "distcc"}), 3690: ("SVN", {"": "subversion"}), 4222: ("NATS", {"": "nats-server"}),
    4730: ("Gearman", {"": "gearmand"}), 4949: ("Munin", {"": "munin"}), 5000: ("Registry", {"": "docker-registry"}), 5070: ("SIP", {"": "kamailio"}), 5060: ("SIP", {"": "asterisk"}),
    5222: ("XMPP", {"": "prosody"}), 5432: ("PostgreSQL", {"": "postgresql-*"}), 5666: ("NRPE", {"": "nagios-nrpe"}), 5672: ("AMQP", {"": "rabbitmq-server"}),
    5901: ("VNC", {"": "tigervnc"}), 6081: ("HTTP", {"": "varnish"}), 6379: ("Redis", {"": "redis valkey"}), 6432: ("PgBouncer", {"": "pgbouncer"}), 6600: ("MPD", {"": "mpd"}),
    6667: ("IRC", {"": "ngircd"}), 8000: ("Icecast", {"": "icecast2"}), 8086: ("InfluxDB", {"": "influxdb"}), 8118: ("Proxy", {"": "privoxy"}), 8200: ("DLNA", {"": "minidlna"}),
    8404: ("HTTP", {"": "haproxy"}), 8888: ("Proxy", {"": "tinyproxy"}), 9090: ("Prometheus", {"": "prometheus"}), 9092: ("Transmission", {"": "transmission"}),
    9095: ("Cockpit", {"": "cockpit"}), 9100: ("node_exporter", {"": "prometheus-node-exporter"}), 9102: ("Bacula", {"": "bacula"}), 9418: ("Git", {"": "git"}),
    10050: ("Zabbix", {"": "zabbix"}), 11211: ("Memcached", {"": "memcached"}), 11300: ("Beanstalk", {"": "beanstalkd"}), 64738: ("Mumble", {"": "mumble"}),
    161: ("SNMP", {"": "net-snmp"}), 123: ("NTP", {"": "ntpsec"}), 69: ("TFTP", {"": "tftp-hpa"}), 1812: ("RADIUS", {"": "freeradius"}), 3478: ("STUN", {"": "coturn"}), 3310: ("ClamAV", {"": "clamav"}),
}

UDP = {161, 123, 69, 1812, 3478, 5060}

# Our rows: with the questions that are only for users who ask for them, and with programs that hide their version
ROWS = [("raw", False, False), ("raw+release", False, True), ("raw+guess", False, True), ("raw+slow", True, True)]


def fits(source, wanted):
    return any(re.fullmatch(re.escape(w).replace(r"\*", r"[\d.]+"), source) for w in wanted.split())


def within(version, least, below):
    return (least is None or not older(see.upstream(version), least)) and (below is None or older(see.upstream(version), below))


def truths(work, patches):
    """{(host, port): {source: (version, missing, unclear, all CVEs with a fix or without)}} for each open port"""
    out = {}
    for line in open(os.path.join(work, "hosts")):
        name = line.split()[1]
        system = CODENAMES.get(name[:3])
        if system is None:
            continue
        rows = [x.split() for x in open(os.path.join(work, "truth", name)) if len(x.split()) == 3]
        installed = {source: version for _, source, version in rows}
        listening = open(os.path.join(work, "listening-" + name)).read() if os.path.exists(os.path.join(work, "listening-" + name)) else ""
        role = name[3] if name[3] != "-" else ""
        for port, (_, wanted) in PORTS.items():
            if not re.search(r"^(tcp +LISTEN|udp +UNCONN)\s+\d+\s+\d+\s+(?!127\.|\[::1\])\S*:%d\s" % port, listening, re.M):
                continue
            for source, version in installed.items():
                if not fits(source, wanted.get(role, wanted.get("", ""))):
                    continue
                if source in TOMCATS and any(newer in installed for newer in TOMCATS[TOMCATS.index(source) + 1:]):  # the newest one has the port
                    continue
                about = patches[system].get(source, {"fixed": {}, "notices": {}, "open": []})
                first = {c for c in about["fixed"] if see.misses(about, c, version)}
                second = {c for c, v in about["notices"].items() if "esm" not in v and older(version, v)} if see.SYSTEMS[system].family == "Ubuntu" else first
                # A notice is only a second opinion where it speaks about the CVE at all.
                unclear = {c for c in first ^ second if c in about["notices"] and c in about["fixed"]} | (second - set(about["fixed"]))
                out.setdefault((name, port), {})[source] = (version, first - unclear, unclear, set(about["open"]) | {c for c, v in about.get("pro", {}).items() if c not in about["fixed"] and older(version, v)})
    return out


def answers(work, patches):
    """{scanner: {(host, port): {CVE: "open", "likely", "maybe" or "fixed"}}}"""
    names = dict(line.split() for line in open(os.path.join(work, "hosts")))
    out = collections.defaultdict(lambda: collections.defaultdict(dict))
    path = os.path.join(work, "nmap.xml")
    if os.path.exists(path):
        for host in ET.parse(path).getroot().iter("host"):
            ip = host.find("address").get("addr")
            for port in host.iter("port"):
                text = "".join(s.get("output") for s in port.iter("script") if s.get("id") == "vulners")
                out["vulners"][names[ip], int(port.get("portid"))] = {c: "maybe" for c in re.findall(r"CVE-\d+-\d+", text)}
    for scanner in ("ragnar", "ragnar-full"):  # "full" has the data of Ubuntu from patches.py
        path = os.path.join(work, scanner + ".json")
        if not os.path.exists(path) or not os.path.getsize(path):
            continue
        kinds = {"distro-open": "open", "distro-deferred": "open", "distro-fixed": "fixed", "distro-not-affected": "fixed"}
        for one in json.load(open(path)):
            out[scanner][names[one["ip"]], one["port"]] = {t["cve"]: kinds.get(t["status"], "maybe") for t in one["tags"].values() if t.get("cve")}
    path = os.path.join(work, "cvengine.json")  # only its reading of packages, see cvengine.py
    if os.path.exists(path):
        for one in json.load(open(path)):
            out["cvengine"][names[one["ip"]], one["port"]] = one["cves"]
    path = os.path.join(work, "zond.json")  # "probable" is the highest level that it gives to a version
    if os.path.exists(path):
        for host in json.load(open(path))["hosts"]:
            for port in host.get("ports", []):
                said = out["zond"][names.get(host["primary_ip"]), port["port"]] if port["protocol"] == "tcp" else {}
                for one in port.get("findings", []):
                    kind = "maybe" if one["confidence"] in ("heuristic", "weak") else "open"
                    for cve in (r["value"] for r in one.get("references", []) if r["kind"] == "cve"):
                        said[cve] = "open" if "open" in (kind, said.get(cve)) else "maybe"
    # Findjector: "unpatched" is its highest level. What the distribution does not list comes last there, so it does not count.
    kinds = {"unpatched": "open", "not_listed": None}
    for path in glob.glob(os.path.join(work, "findjector", "*", "*.json")):
        report = json.load(open(path))
        found = [(s["port"], t) for a in report["ports"] for s in a.get("services", []) for t in s.get("technologies", [])]
        found += [(urllib.parse.urlsplit(h["origin"]).port or 80, t) for h in report["hosts"] for t in h["technologies"]]
        for port, one in found:
            said = out["findjector"][names.get(os.path.basename(os.path.dirname(path))), port]
            for finding in one.get("findings", []):
                kind = kinds.get((finding.get("package_fix") or {}).get("status"), "maybe")
                if kind and str(finding.get("cve")).startswith("CVE-"):
                    said[finding["cve"]] = "open" if "open" in (kind, said.get(finding["cve"])) else "maybe"
    path = os.path.join(work, "babylon.json")
    if os.path.exists(path):
        report = json.load(open(path))
        for host in report.get("hosts") or []:
            for service in host.get("services") or []:
                out["babylon"][names[host["address"]], service["port"]] = {}
        for one in report.get("findings") or []:
            if one["host"] in names and one["detection"] != "config":  # a weak setting is not a missing update
                said = out["babylon"][names[one["host"]], one.get("port", 0)]
                for cve in one.get("cve_ids") or []:
                    kind = "maybe" if one["confidence"] == "tentative" else "open"
                    said[cve] = "open" if "open" in (kind, said.get(cve)) else "maybe"
    path = os.path.join(work, "raw.json")
    if os.path.exists(path):
        for row, slow, hints in ROWS:
            for (ip, port, _), said in see.read([a for a in json.load(open(path)) if slow or (a["port"], a["question"]) not in ask.SLOW], patches).items():
                for kind in ("maybe", "likely", "open") if hints or said["kind"] != "release" else ():
                    out[row][names[ip], port].update({c: kind for c in said[kind]})
                if row == "raw+guess":  # the guess stands in the column "likely"
                    for cve in said.get("guess fixed", ()):
                        out[row][names[ip], port].pop(cve, None)
                    out[row][names[ip], port].update({c: "likely" for c in said.get("guess", ())})
    return out


def main():
    patches = json.load(open(sys.argv[1]))
    table, kinds = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    for work in sys.argv[2:]:
        truth, found = truths(work, patches), answers(work, patches)
        names = dict(line.split() for line in open(os.path.join(work, "hosts")))
        told = collections.defaultdict(dict)
        if os.path.exists(os.path.join(work, "raw.json")):
            for (ip, port, source), said in see.read(json.load(open(os.path.join(work, "raw.json"))), patches).items():
                told[names[ip], port][source] = said
        for (host, port), sources in sorted(truth.items()):
            protocol = PORTS[port][0]
            sure, unclear, nofix = (set().union(*(v[i] for v in sources.values())) for i in (1, 2, 3))
            for source, (version, missing, _, _) in sources.items():
                said = told[host, port].get(source) or told[host, port].get(re.sub(r"-[\d.]+$", "", source))
                kind = said["kind"] if said else "none"
                if said:
                    real = see.plain(version)
                    right = see.plain(said["version"]) == real if kind in ("exact", "unlisted") else within(version, *said["limits"]) if kind == "release" else see.upstream(version) in map(see.upstream, said["group"]) if said.get("how") == "line" else see.starts(see.upstream(version), see.upstream(said["version"] + "-0"))
                    right = right and said["system"] in (CODENAMES[host[:3]], None)
                    if said.get("how") == "mark":
                        right = real in {see.plain(v) for v in said["group"]} and said["system"] == CODENAMES[host[:3]]
                    if said.get("how") == "key exchange":
                        right = right and any(not older(version, v) for v in said["group"]) and any(not older(v, version) for v in said["group"] if "-" in v)
                    kind += " (%s)" % said["how"] if "how" in said else ""
                    kind += "" if right else " WRONG"
                kinds[protocol, re.sub(r"[\d.]+$", "N", source) if source not in ("bind9", "exim4", "icecast2", "inn2", "krb5", "firebird3.0") else source][kind] += 1
                print("%-12s %5d %-12s %-26s %-42s missing %3d  seen: %s %s" % (host, port, protocol, source, version, len(missing), kind, said["version"] if said else ""))
            for scanner, about in found.items() if port not in UDP else []:
                said = about.get((host, port), {})
                row = table[scanner, protocol]
                row["services"] += 1
                row["missing"] += len(sure)
                for kind in ("open", "likely", "maybe"):
                    cves = {c for c, k in said.items() if k == kind}
                    row[kind + " right"] += len(cves & sure)
                    row[kind + " no fix"] += len((cves & nofix) - sure - unclear)
                    row[kind + " unclear"] += len(cves & unclear)
                    row[kind + " wrong"] += len(cves - sure - unclear - nofix)
                row["not named"] += len(sure - {c for c, k in said.items() if k in ("open", "likely", "maybe")})
        sums = collections.Counter()
        if os.path.exists(os.path.join(work, "not-built")):
            print("NOT BUILT: " + " ".join(open(os.path.join(work, "not-built")).read().split()))
        for name in names.values():  # libraries have no port, so they stand in no row of the table
            for source, said in told[name, 0].items():
                version = {x.split()[1]: x.split()[2] for x in open(os.path.join(work, "truth", name)) if len(x.split()) == 3}.get(source)
                if not version:
                    print("%-12s library %s is not installed, but %d are likely" % (name, source, len(said["likely"])))
                if version and not source.startswith("linux"):  # the kernel belongs to the computer below
                    sure = {c for c in patches[CODENAMES[name[:3]]][source]["fixed"] if see.misses(patches[CODENAMES[name[:3]]][source], c, version)}
                    for kind in ("likely", "maybe"):
                        sums.update({kind + " right": len(said[kind] & sure), kind + " wrong": len(said[kind] - sure)})
                    print("%-12s library %-10s %-28s missing %3d  likely %d right %d wrong, maybe %d right %d wrong, %s" % (name, source, version, len(sure), len(said["likely"] & sure), len(said["likely"] - sure), len(said["maybe"] & sure), len(said["maybe"] - sure), "group right" if see.plain(version) in map(see.plain, said["group"]) else "group WRONG"))
        print("libraries of all computers: " + ", ".join("%s %d" % x for x in sorted(sums.items())))
        for name in names.values():  # Rocky Linux: no data here, but its packages name the CVEs that they fix
            if name[:3] not in CODENAMES:
                path = os.path.join(work, "fixed-" + name)
                fixed = set(open(path).read().split()) if os.path.exists(path) else set()
                for scanner, about in found.items():
                    said = {k: set().union(*({c for c, x in v.items() if x == k} for (h, _), v in about.items() if h == name)) for k in ("open", "likely", "maybe")}
                    print("%s (other system) %-12s %s" % (name, scanner, ", ".join("%s %d, %d of them fixed in its packages" % (k, len(v), len(v & fixed)) for k, v in said.items())))
    print("\nWhat a service shows without a login (number of computers)")
    for (protocol, source), count in sorted(kinds.items()):
        print("  %-14s %-26s %s" % (protocol, source, ", ".join("%s %d" % x for x in count.items())))
    columns = ["services", "missing", "open right", "open wrong", "open no fix", "open unclear", "likely right", "likely wrong", "likely no fix", "likely unclear", "maybe right", "maybe wrong", "maybe no fix", "maybe unclear", "not named"]
    print("\n%-11s %-13s " % ("", "") + " ".join("%13s" % c for c in columns))
    total = collections.defaultdict(collections.Counter)
    for (scanner, protocol), row in sorted(table.items()):
        total[scanner].update(row)
        print("%-11s %-13s " % (scanner, protocol) + " ".join("%13d" % row[c] for c in columns))
    for scanner, row in total.items():
        print("%-11s %-13s " % (scanner, "ALL") + " ".join("%13d" % row[c] for c in columns))


if __name__ == "__main__":
    main()
