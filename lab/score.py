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

# {"u22": "jammy"}: how the computers of the lab are called
CODENAMES = {about.family[0].lower() + about.number[:2]: code for code, about in see.SYSTEMS.items()}
# Port: name of the protocol and the source packages behind it, by role of the computer ("" is all).
TOMCATS = ["tomcat9", "tomcat10", "tomcat11"]
PORTS = {
    21: ("FTP", {"": "vsftpd", "m": "proftpd-dfsg"}),
    2121: ("FTP", {"": "pure-ftpd"}),
    22: ("SSH", {"": "openssh"}),
    2222: ("SSH", {"": "dropbear"}),
    23: ("Telnet", {"": "inetutils"}),
    25: ("SMTP", {"m": "postfix", "r": "exim4"}),
    53: ("DNS", {"": "bind9", "r": "dnsmasq"}),
    5301: ("DNS", {"": "unbound"}),
    853: ("DNS", {"": "unbound"}),
    5302: ("DNS", {"": "pdns"}),
    5303: ("DNS", {"": "pdns-recursor"}),
    5304: ("DNS", {"": "nsd"}),
    80: ("HTTP", {"": "apache2 php*", "r": "lighttpd"}),
    8080: ("HTTP", {"": "nginx", "r": "tomcat*"}),
    88: ("Kerberos", {"": "krb5"}),
    143: ("IMAP and POP3", {"": "dovecot", "r": "cyrus-imapd"}),
    111: ("RPC", {"": "rpcbind"}),
    119: ("NNTP", {"": "inn2"}),
    389: ("LDAP", {"": "openldap"}),
    445: ("SMB", {"": "samba"}),
    631: ("IPP", {"": "cups"}),
    783: ("spamd", {"": "spamassassin"}),
    873: ("rsync", {"": "rsync"}),
    1883: ("MQTT", {"": "mosquitto"}),
    2181: ("ZooKeeper", {"": "zookeeper openjdk-lts"}),
    2379: ("etcd", {"": "etcd"}),
    3050: ("Firebird", {"": "firebird*"}),
    3128: ("Proxy", {"": "squid"}),
    3260: ("iSCSI", {"": "tgt"}),
    3306: ("MySQL", {"": "mysql-* mariadb mariadb-*"}),
    3389: ("RDP", {"": "xrdp"}),
    3493: ("NUT", {"": "nut"}),
    3551: ("apcupsd", {"": "apcupsd"}),
    3632: ("distcc", {"": "distcc"}),
    3690: ("SVN", {"": "subversion"}),
    4222: ("NATS", {"": "nats-server"}),
    4730: ("Gearman", {"": "gearmand"}),
    4949: ("Munin", {"": "munin"}),
    5000: ("Registry", {"": "docker-registry"}),
    5070: ("SIP", {"": "kamailio"}),
    5060: ("SIP", {"": "asterisk"}),
    5222: ("XMPP", {"": "prosody"}),
    5432: ("PostgreSQL", {"": "postgresql-*"}),
    5666: ("NRPE", {"": "nagios-nrpe"}),
    5672: ("AMQP", {"": "rabbitmq-server"}),
    5901: ("VNC", {"": "tigervnc"}),
    6081: ("HTTP", {"": "varnish"}),
    6379: ("Redis", {"": "redis valkey"}),
    6432: ("PgBouncer", {"": "pgbouncer"}),
    6600: ("MPD", {"": "mpd"}),
    6667: ("IRC", {"": "ngircd"}),
    8000: ("Icecast", {"": "icecast2"}),
    8086: ("InfluxDB", {"": "influxdb"}),
    8118: ("Proxy", {"": "privoxy"}),
    8200: ("DLNA", {"": "minidlna"}),
    8404: ("HTTP", {"": "haproxy"}),
    8888: ("Proxy", {"": "tinyproxy"}),
    9090: ("Prometheus", {"": "prometheus"}),
    9092: ("Transmission", {"": "transmission"}),
    9095: ("Cockpit", {"": "cockpit"}),
    9100: ("node_exporter", {"": "prometheus-node-exporter"}),
    9102: ("Bacula", {"": "bacula"}),
    9418: ("Git", {"": "git"}),
    10050: ("Zabbix", {"": "zabbix"}),
    11211: ("Memcached", {"": "memcached"}),
    11300: ("Beanstalk", {"": "beanstalkd"}),
    64738: ("Mumble", {"": "mumble"}),
    161: ("SNMP", {"": "net-snmp"}),
    123: ("NTP", {"": "ntpsec"}),
    69: ("TFTP", {"": "tftp-hpa"}),
    1812: ("RADIUS", {"": "freeradius"}),
    3478: ("STUN", {"": "coturn"}),
    3310: ("ClamAV", {"": "clamav"}),
}

UDP = {161, 123, 69, 1812, 3478, 5060}

# Our rows: with the questions that are only for users who ask for them, and with programs that hide their version
ROWS = [("raw", False, False), ("raw+release", False, True), ("raw+guess", False, True), ("raw+slow", True, True)]


def fits(source, wanted):
    return any(re.fullmatch(re.escape(w).replace(r"\*", r"[\d.]+"), source) for w in wanted.split())


def within(version, least, below):
    return (least is None or not older(see.upstream(version), least)) and (
        below is None or older(see.upstream(version), below)
    )


def read_json(path):
    with open(path) as file:
        return json.load(file)


def read_names(work):
    """{address: name} of the computers"""
    with open(os.path.join(work, "hosts")) as file:
        lines = [line.split() for line in file]
    # one of two with the same would be lost, and nobody would hear of it
    for what, names in zip(("an address", "a name"), zip(*lines)):
        if len(set(names)) < len(names):
            sys.exit("WRONG: %s stands two times in %s/hosts" % (what, work))
    return dict(lines)


def installed(work, name):
    """{source: version} of the packages on a computer"""
    with open(os.path.join(work, "truth", name)) as file:
        return {row[1]: row[2] for row in map(str.split, file) if len(row) == 3}


def read_listening(work, name):
    with open(os.path.join(work, "listening-" + name)) as file:
        return file.read()


def is_open(listening, port):
    return re.search(r"^(tcp +LISTEN|udp +UNCONN)\s+\d+\s+\d+\s+(?!127\.|\[::1\])\S*:%d\s" % port, listening, re.M)


def behind_port(port, role, packages):
    """The source packages that answer at this port"""
    _, wanted = PORTS[port]
    for source in packages:
        newer = TOMCATS[TOMCATS.index(source) + 1 :] if source in TOMCATS else ()
        # the newest one has the port
        if fits(source, wanted.get(role, wanted.get("", ""))) and not any(one in packages for one in newer):
            yield source


def truth_of(about, version, family):
    """(version, missing, unclear, all CVEs with a fix or without) of one package"""
    first = {c for c in about["fixed"] if see.misses(about, c, version)}
    second = (
        {c for c, v in about["notices"].items() if "esm" not in v and older(version, v)}
        if family == "Ubuntu"
        else first
    )
    # A notice is only a second opinion where it speaks about the CVE at all.
    unclear = {c for c in first ^ second if c in about["notices"] and c in about["fixed"]} | (
        second - set(about["fixed"])
    )
    only_pro = {c for c, v in about.get("pro", {}).items() if c not in about["fixed"] and older(version, v)}
    return version, first - unclear, unclear, set(about["open"]) | only_pro


def unread(work, seen):
    """The computers of which the packages or the open ports could not be read, or not all of them. What is missing there would
    not count, and the share that was found would look better than it is. "seen": {computer: its ports that were seen from
    outside}"""
    for name in read_names(work).values():
        if name[:3] not in CODENAMES:
            continue
        try:
            packages, listening = installed(work, name), read_listening(work, name)
        except OSError as error:
            yield "%s: %s" % (name, error.strerror)
            continue
        if not packages:
            yield name + ": no packages"
        unlisted = sorted(port for port in seen.get(name, ()) if not is_open(listening, port))
        if not any(is_open(listening, port) for port in PORTS):
            yield name + ": no open ports"
        elif unlisted:
            yield "%s: its list of open ports lacks %s" % (name, ", ".join(map(str, unlisted)))


def answered(work):
    """{computer: its ports that answered the lab}"""
    path, names, out = os.path.join(work, "raw.json"), read_names(work), collections.defaultdict(set)
    for one in read_json(path) if os.path.exists(path) else ():
        if any(one.get("answers", [])):
            out[names[one["ip"]]].add(one["port"])
    return out


def truths(work, patches, seen):
    """{(host, port): {source: what truth_of() gives}} for each open port. "seen" is the one of unread()"""
    lacks = list(unread(work, seen))
    if lacks:
        sys.exit("WRONG: nothing to compare with in %s: %s" % (work, "; ".join(lacks)))
    out = collections.defaultdict(dict)
    for name in read_names(work).values():
        system = CODENAMES.get(name[:3])
        if system is None:
            continue
        packages, listening = installed(work, name), read_listening(work, name)
        for port in PORTS:
            for source in behind_port(port, name[3].strip("-"), packages) if is_open(listening, port) else ():
                about = patches[system].get(source, {"fixed": {}, "notices": {}, "open": []})
                out[name, port][source] = truth_of(about, packages[source], see.SYSTEMS[system].family)
    return dict(out)


def add(said, cve, kind):
    """A CVE can be named several times. The surest one counts."""
    said[cve] = "open" if "open" in (kind, said.get(cve)) else "maybe"


# Each of these reads the answers of one scanner into out[(host, port)]: {CVE: "open", "likely", "maybe" or "fixed"}.
# "path" is its file, "names" has the name of each address.


def read_vulners(path, names, out):
    for host in ET.parse(path).getroot().iter("host"):
        ip = host.find("address").get("addr")
        for port in host.iter("port"):
            text = "".join(s.get("output") for s in port.iter("script") if s.get("id") == "vulners")
            out[names[ip], int(port.get("portid"))] = {c: "maybe" for c in re.findall(r"CVE-\d+-\d+", text)}


def read_ragnar(path, names, out):
    if not os.path.getsize(path):
        return
    kinds = {"distro-open": "open", "distro-deferred": "open", "distro-fixed": "fixed", "distro-not-affected": "fixed"}
    for one in read_json(path):
        out[names[one["ip"]], one["port"]] = {
            t["cve"]: kinds.get(t["status"], "maybe") for t in one["tags"].values() if t.get("cve")
        }


def read_cvengine(path, names, out):
    """Only its reading of packages, see cvengine.py"""
    for one in read_json(path):
        out[names[one["ip"]], one["port"]] = one["cves"]


def read_zond(path, names, out):
    """The highest level that it gives to a version is "probable"."""
    for host in read_json(path)["hosts"]:
        for port in host.get("ports", []):
            said = out[names.get(host["primary_ip"]), port["port"]] if port["protocol"] == "tcp" else {}
            for one in port.get("findings", []):
                kind = "maybe" if one["confidence"] in ("heuristic", "weak") else "open"
                for cve in (r["value"] for r in one.get("references", []) if r["kind"] == "cve"):
                    add(said, cve, kind)


def read_findjector(folder, names, out):
    """Its highest level is "unpatched". What the distribution does not list comes last there, so it does not count."""
    kinds = {"unpatched": "open", "not_listed": None}
    for path in glob.glob(os.path.join(folder, "*", "*.json")):
        report = read_json(path)
        found = [
            (s["port"], t) for a in report["ports"] for s in a.get("services", []) for t in s.get("technologies", [])
        ]
        found += [
            (urllib.parse.urlsplit(h["origin"]).port or 80, t) for h in report["hosts"] for t in h["technologies"]
        ]
        for port, one in found:
            said = out[names.get(os.path.basename(os.path.dirname(path))), port]
            for finding in one.get("findings", []):
                kind = kinds.get((finding.get("package_fix") or {}).get("status"), "maybe")
                if kind and str(finding.get("cve")).startswith("CVE-"):
                    add(said, finding["cve"], kind)


def read_babylon(path, names, out):
    report = read_json(path)
    for host in report.get("hosts") or []:
        for service in host.get("services") or []:
            out[names[host["address"]], service["port"]] = {}
    for one in report.get("findings") or []:
        if one["host"] in names and one["detection"] != "config":  # a weak setting is not a missing update
            said = out[names[one["host"]], one.get("port", 0)]
            for cve in one.get("cve_ids") or []:
                add(said, cve, "maybe" if one["confidence"] == "tentative" else "open")


def read_ours(verdicts, names, hints, guesses, out):
    """What see.py says. "hints": also of programs that hide their version. "guesses": put what it infers into the column "likely"."""
    for (ip, port, _), said in verdicts.items():
        mine = out[names[ip], port]
        for kind in ("maybe", "likely", "open") if hints or said["kind"] != "release" else ():
            mine.update({c: kind for c in said[kind]})
        if guesses:
            for cve in said.get("guess fixed", ()):
                mine.pop(cve, None)
            mine.update({c: "likely" for c in said.get("guess", ())})


# {scanner: (its file, what reads it)}. ragnar-full has the data of Ubuntu from patches.py.
READERS = {
    "vulners": ("nmap.xml", read_vulners),
    "ragnar": ("ragnar.json", read_ragnar),
    "ragnar-full": ("ragnar-full.json", read_ragnar),
    "cvengine": ("cvengine.json", read_cvengine),
    "zond": ("zond.json", read_zond),
    "findjector": ("findjector", read_findjector),
    "babylon": ("babylon.json", read_babylon),
}


def answers(work, patches):
    """{scanner: {(host, port): {CVE: "open", "likely", "maybe" or "fixed"}}}"""
    names, out = read_names(work), collections.defaultdict(lambda: collections.defaultdict(dict))
    for scanner, (file, read) in READERS.items():
        path = os.path.join(work, file)
        found = collections.defaultdict(dict)
        if os.path.exists(path):
            read(path, names, found)
        if found:  # one that gave nothing did not run
            out[scanner] = found
    path = os.path.join(work, "raw.json")
    if os.path.exists(path):
        raw = read_json(path)
        for row, slow, hints in ROWS:
            verdicts = see.read([a for a in raw if slow or (a["port"], a["question"]) not in ask.SLOW], patches)
            read_ours(verdicts, names, hints, row == "raw+guess", out[row])
    return out


def is_right(said, version, system):
    """Whether the package that is really installed fits what see.py says about it"""
    real, kind, how = see.plain(version), said["kind"], said.get("how")
    group = said.get("group", ())
    if how == "mark":
        return real in {see.plain(v) for v in group} and said["system"] == system
    if said["system"] not in (system, None):
        return False
    if how == "key exchange" and not (
        any(not older(version, v) for v in group) and any(not older(v, version) for v in group if "-" in v)
    ):
        return False
    if kind in ("exact", "unlisted"):
        return see.plain(said["version"]) == real
    if kind == "release":
        return within(version, *said["limits"])
    if how == "line":
        return see.upstream(version) in map(see.upstream, group)
    return see.starts(see.upstream(version), see.upstream(said["version"] + "-0"))


def named(said, version, system):
    """How a service was recognised, in words"""
    if not said:
        return "none"
    return (
        said["kind"]
        + (" (%s)" % said["how"] if "how" in said else "")
        + ("" if is_right(said, version, system) else " WRONG")
    )


WITH_NUMBER = ("bind9", "exim4", "icecast2", "inn2", "krb5")  # here the number belongs to the name


class Score:
    """The sums over all computers"""

    def __init__(self, patches):
        self.patches = patches
        self.table = collections.defaultdict(collections.Counter)  # {(scanner, protocol): {column: number}}
        # {(protocol, source): {how it was recognised: number}}
        self.kinds = collections.defaultdict(collections.Counter)

    def add(self, work):
        truth, found, names, told = (
            truths(work, self.patches, answered(work)),
            answers(work, self.patches),
            read_names(work),
            collections.defaultdict(dict),
        )
        path = os.path.join(work, "raw.json")
        if os.path.exists(path):
            for (ip, port, source), said in see.read(read_json(path), self.patches).items():
                told[names[ip], port][source] = said
        for (host, port), sources in sorted(truth.items()):
            self.add_service(host, port, sources, told[host, port])
            for scanner, about in found.items() if port not in UDP else ():
                self.add_row(self.table[scanner, PORTS[port][0]], about.get((host, port), {}), sources)
        path = os.path.join(work, "not-built")
        if os.path.exists(path):
            with open(path) as file:
                print("NOT BUILT: " + " ".join(file.read().split()))
        self.print_libraries(work, names, told)
        for name in names.values():
            if name[:3] not in CODENAMES:
                self.print_other_system(work, name, found)

    def add_service(self, host, port, sources, told):
        protocol = PORTS[port][0]
        for source, (version, missing, _, _) in sources.items():
            said = told.get(source) or told.get(re.sub(r"-[\d.]+$", "", source))
            kind = named(said, version, CODENAMES[host[:3]])
            self.kinds[protocol, source if source in WITH_NUMBER else re.sub(r"[\d.]+$", "N", source)][kind] += 1
            print(
                "%-12s %5d %-12s %-26s %-42s missing %3d  seen: %s %s"
                % (host, port, protocol, source, version, len(missing), kind, said["version"] if said else "")
            )

    @staticmethod
    def add_row(row, said, sources):
        sure, unclear, nofix = (set().union(*(about[i] for about in sources.values())) for i in (1, 2, 3))
        row["services"] += 1
        row["missing"] += len(sure)
        for kind in ("open", "likely", "maybe"):
            cves = {c for c, k in said.items() if k == kind}
            row[kind + " right"] += len(cves & sure)
            row[kind + " no fix"] += len((cves & nofix) - sure - unclear)
            row[kind + " unclear"] += len(cves & unclear)
            row[kind + " wrong"] += len(cves - sure - unclear - nofix)
        row["not named"] += len(sure - {c for c, k in said.items() if k in ("open", "likely", "maybe")})

    def print_libraries(self, work, names, told):
        """Libraries have no port, so they stand in no row of the table."""
        sums = collections.Counter()
        for name in names.values():
            for source, said in told[name, 0].items():
                version = installed(work, name).get(source)
                if not version:
                    print("%-12s library %s is not installed, but %d are likely" % (name, source, len(said["likely"])))
                elif not source.startswith("linux"):  # the kernel belongs to the computer below
                    about = self.patches[CODENAMES[name[:3]]][source]
                    sure = {c for c in about["fixed"] if see.misses(about, c, version)}
                    counts = {
                        kind + word: len(cves)
                        for kind in ("likely", "maybe")
                        for word, cves in ((" right", said[kind] & sure), (" wrong", said[kind] - sure))
                    }
                    sums.update(counts)
                    print(
                        "%-12s library %-10s %-28s missing %3d  likely %d right %d wrong, maybe %d right %d wrong, %s"
                        % (
                            name,
                            source,
                            version,
                            len(sure),
                            *counts.values(),
                            "group right" if see.plain(version) in map(see.plain, said["group"]) else "group WRONG",
                        )
                    )
        print("libraries of all computers: " + ", ".join("%s %d" % x for x in sorted(sums.items())))

    @staticmethod
    def print_other_system(work, name, found):
        """Rocky Linux: no data here, but its packages name the CVEs that they fix"""
        path, fixed = os.path.join(work, "fixed-" + name), set()
        if os.path.exists(path):
            with open(path) as file:
                fixed = set(file.read().split())
        for scanner, about in found.items():
            counts = []
            for kind in ("open", "likely", "maybe"):
                cves = {c for (host, _), said in about.items() if host == name for c, k in said.items() if k == kind}
                counts.append("%s %d, %d of them fixed in its packages" % (kind, len(cves), len(cves & fixed)))
            print("%s (other system) %-12s %s" % (name, scanner, ", ".join(counts)))

    def print_sums(self):
        print("\nWhat a service shows without a login (number of computers)")
        for (protocol, source), count in sorted(self.kinds.items()):
            print("  %-14s %-26s %s" % (protocol, source, ", ".join("%s %d" % x for x in count.items())))
        columns = [
            "services",
            "missing",
            *(
                kind + word
                for kind in ("open", "likely", "maybe")
                for word in (" right", " wrong", " no fix", " unclear")
            ),
            "not named",
        ]
        print("\n%-11s %-13s " % ("", "") + " ".join("%13s" % c for c in columns))
        total = collections.defaultdict(collections.Counter)
        for (scanner, protocol), row in sorted(self.table.items()):
            total[scanner].update(row)
            print("%-11s %-13s " % (scanner, protocol) + " ".join("%13d" % row[c] for c in columns))
        for scanner, row in total.items():
            print("%-11s %-13s " % (scanner, "ALL") + " ".join("%13d" % row[c] for c in columns))


def main():
    score = Score(read_json(sys.argv[1]))
    for work in sys.argv[2:]:
        score.add(work)
    score.print_sums()


if __name__ == "__main__":
    main()
