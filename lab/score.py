"""Compares what the scanners say with the packages that are really installed.

  python3 lab/score.py PATCHES WORK...

PATCHES comes from patches.py, each WORK is the folder "work" of a scan. A CVE counts as missing when an
update of the distribution fixes it and the installed package is older. "Unclear" are CVEs where the two
sources of Ubuntu disagree. CVEs that a scanner names and that no update fixes yet are counted apart ("no fix").
"""
import collections
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

import see
from order import older

CODENAMES = {"u22": "jammy", "u24": "noble", "d12": "bookworm", "d13": "trixie"}
# Port: name of the protocol and the source packages behind it, by role of the computer ("" is all).
PORTS = {
    21: ("FTP", {"": "vsftpd", "m": "proftpd-dfsg"}), 2121: ("FTP", {"": "pure-ftpd"}), 22: ("SSH", {"": "openssh"}), 2222: ("SSH", {"": "dropbear"}),
    23: ("Telnet", {"": "inetutils"}), 25: ("SMTP", {"m": "postfix", "r": "exim4"}), 53: ("DNS", {"": "bind9", "r": "dnsmasq"}),
    5301: ("DNS", {"": "unbound"}), 5302: ("DNS", {"": "pdns"}), 80: ("HTTP", {"": "apache2 php*", "r": "lighttpd"}), 8080: ("HTTP", {"": "nginx", "r": "tomcat*"}),
    88: ("Kerberos", {"": "krb5"}), 110: ("POP3", {"": "dovecot"}), 143: ("IMAP", {"": "dovecot"}), 111: ("RPC", {"": "rpcbind"}), 119: ("NNTP", {"": "inn2"}),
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


def fits(source, wanted):
    return any(re.fullmatch(re.escape(w).replace(r"\*", r"[\d.]+"), source) for w in wanted.split())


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
                about = patches[system].get(source, {"fixed": {}, "notices": {}, "open": []})
                first = {c for c, v in about["fixed"].items() if older(version, v)}
                second = {c for c, v in about["notices"].items() if "esm" not in v and older(version, v)} if system in ("jammy", "noble") else first
                # A notice is only a second opinion where it speaks about the CVE at all.
                unclear = {c for c in first ^ second if c in about["notices"] and c in about["fixed"]} | (second - set(about["fixed"]))
                out.setdefault((name, port), {})[source] = (version, first - unclear, unclear, set(about["open"]))
    return out


def answers(work, patches):
    """{scanner: {(host, port): {CVE: "open", "maybe" or "fixed"}}}"""
    names = dict(line.split() for line in open(os.path.join(work, "hosts")))
    out = collections.defaultdict(lambda: collections.defaultdict(dict))
    path = os.path.join(work, "nmap.xml")
    if os.path.exists(path):
        for host in ET.parse(path).getroot().iter("host"):
            ip = host.find("address").get("addr")
            for port in host.iter("port"):
                text = "".join(s.get("output") for s in port.iter("script") if s.get("id") == "vulners")
                out["vulners"][names[ip], int(port.get("portid"))] = {c: "open" for c in re.findall(r"CVE-\d+-\d+", text)}
    path = os.path.join(work, "ragnar.json")
    if os.path.exists(path) and os.path.getsize(path):
        kinds = {"distro-open": "open", "distro-deferred": "nofix", "distro-fixed": "fixed", "distro-not-affected": "fixed"}
        for one in json.load(open(path)):
            out["ragnar"][names[one["ip"]], one["port"]] = {t["cve"]: kinds.get(t["status"], "maybe") for t in one["tags"].values() if t.get("cve")}
    path = os.path.join(work, "babylon.json")
    if os.path.exists(path):
        report = json.load(open(path))
        for host in report.get("hosts") or []:
            for service in host.get("services") or []:
                out["babylon"][names[host["address"]], service["port"]] = {}
        for one in report.get("findings") or []:
            if one["host"] in names:
                said = out["babylon"][names[one["host"]], one.get("port", 0)]
                for cve in one.get("cve_ids") or []:
                    kind = "maybe" if one["confidence"] == "tentative" else "open"
                    said[cve] = "open" if "open" in (kind, said.get(cve)) else "maybe"
    path = os.path.join(work, "raw.json")
    if os.path.exists(path):
        for (ip, port, _), said in see.read(json.load(open(path)), patches).items():
            out["raw"][names[ip], port].update({c: "maybe" for c in said["maybe"]})
            out["raw"][names[ip], port].update({c: "open" for c in said["open"]})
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
                    right = see.plain(said["version"]) == real or (source == "openssh" and said["version"].rpartition("-")[2] == real.rpartition("-")[2]) if kind == "exact" else see.upstream(version).startswith(see.upstream(said["version"] + "-0"))
                    kind += " (%s)" % said["how"] if "how" in said else ""
                    kind += "" if right else " WRONG"
                kinds[protocol, re.sub(r"[\d.]+$", "N", source) if source not in ("bind9", "exim4", "icecast2", "inn2", "krb5", "firebird3.0") else source][kind] += 1
                print("%-12s %5d %-12s %-26s %-42s missing %3d  seen: %s %s" % (host, port, protocol, source, version, len(missing), kind, said["version"] if said else ""))
            for scanner, about in found.items():
                said = about.get((host, port), {})
                row = table[scanner, protocol]
                row["services"] += 1
                row["missing"] += len(sure)
                for kind in ("open", "maybe"):
                    cves = {c for c, k in said.items() if k == kind}
                    row[kind + " right"] += len(cves & sure)
                    row[kind + " no fix"] += len((cves & nofix) - sure - unclear)
                    row[kind + " unclear"] += len(cves & unclear)
                    row[kind + " wrong"] += len(cves - sure - unclear - nofix)
                row["not named"] += len(sure - {c for c, k in said.items() if k in ("open", "maybe")})
    print("\nWhat a service shows without a login (number of computers)")
    for (protocol, source), count in sorted(kinds.items()):
        print("  %-14s %-26s %s" % (protocol, source, ", ".join("%s %d" % x for x in count.items())))
    columns = ["services", "missing", "open right", "open wrong", "open no fix", "maybe right", "maybe wrong", "maybe no fix", "not named"]
    print("\n%-9s %-13s " % ("", "") + " ".join("%12s" % c for c in columns))
    total = collections.defaultdict(collections.Counter)
    for (scanner, protocol), row in sorted(table.items()):
        total[scanner].update(row)
        print("%-9s %-13s " % (scanner, protocol) + " ".join("%12d" % row[c] for c in columns))
    for scanner, row in total.items():
        print("%-9s %-13s " % (scanner, "ALL") + " ".join("%12d" % row[c] for c in columns))


if __name__ == "__main__":
    main()
