"""What can be told about the installed packages from the raw answers alone (ask.py), without a login?

For each service: the source package, the version that it shows, and whether that is the exact package
("exact"), only the version of the upstream project ("upstream"), a package that the distribution never had
("foreign", such as one of the project's own repository; no CVE is claimed for it), or nothing ("none").
Every open CVE is then "open" (each package with the shown version misses the fix) or "maybe" (some do).
"""
import base64
import collections
import contextlib
import email.utils
import json
import re

from order import older

SYSTEMS = {"jammy": "ubuntu", "noble": "ubuntu", "bookworm": "debian", "trixie": "debian"}
V = r"(\d[\w.+~:-]*)"
# (ports or None for all, pattern, source package; {0}, {1}: numbers of the version)
RULES = [
    ({22, 2222}, rb"SSH-2.0-OpenSSH_([\w.]+ (?:Ubuntu|Debian)-[\w.+~]+)", "openssh"), ({22, 2222}, rb"SSH-2.0-OpenSSH_([\w.]+)", "openssh"),
    ({22, 2222}, rb"SSH-2.0-dropbear_([\w.]+)", "dropbear"),
    ({3306}, rb"5\.5\.5-([\d.]+-MariaDB-[\w.+~:]+)", "mariadb"), ({3306}, rb"\n([\d.]+-MariaDB-[\w.+~:]+)", "mariadb"),
    ({3306}, rb"\n(\d+\.\d+\.\d+(?:-[\w.+~]+)?)\0", "mysql-{0}.{1}"),
    ({53, 5301, 5302}, rb"unbound ([\d.]+)", "unbound"), ({53, 5301, 5302}, rb"PowerDNS Authoritative Server ([\d.]+)", "pdns"),
    ({53, 5301, 5302}, rb"dnsmasq-([\d.]+)", "dnsmasq"), ({53, 5301, 5302}, rb"[\x04-\x60](9\.\d+\.\d+[\w.+~-]*)", "bind9"),
    (None, rb"(?i)X-Powered-By: PHP/([\w.+~-]+)", "php{0}.{1}"), (None, rb"Server: Apache/([\d.]+)", "apache2"), (None, rb"Server: nginx/([\d.]+)", "nginx"),
    (None, rb"Server: lighttpd/([\d.]+)", "lighttpd"), (None, rb"Apache Tomcat/([\d.]+)", "tomcat{0}"), (None, rb"Server: CUPS/([\d.]+)", "cups"),
    (None, rb"Server: Icecast ([\d.]+)", "icecast2"), (None, rb"(?i)(?:Server: |Via: [\d.]+ \S+ \()squid/([\d.]+)", "squid"), (None, rb"\(Varnish/([\d.]+)\)", "varnish"),
    (None, rb"HAProxy version ([\w.+~-]+)", "haproxy"), (None, rb"tinyproxy/([\d.]+)", "tinyproxy"), (None, rb"Privoxy[ /]([\d.]+)", "privoxy"),
    (None, rb"MiniDLNA/([\d.]+)", "minidlna"), (None, rb"X-Influxdb-Version: ([\d.]+)", "influxdb"), (None, rb'"etcdserver":"([\d.]+)"', "etcd"),
    (None, rb'node_exporter_build_info\{[^}]*version="([\w.+~-]+)"', "prometheus-node-exporter"), (None, rb"Transmission ([\d.]+)", "transmission"),
    ({21, 2121}, rb"\(vsFTPd ([\d.]+)\)", "vsftpd"), ({21, 2121}, rb"ProFTPD ([\d.]+\w*)", "proftpd-dfsg"),
    ({25}, rb"ESMTP Exim ([\d.]+)", "exim4"), ({25}, rb"Postfix ([\d.]+)", "postfix"), ({119}, rb"INN ([\d.]+)", "inn2"),
    ({389}, rb"OpenLDAP ([\d.]+)", "openldap"), ({873}, rb"@RSYNCD: ([\d.]+)", "?rsync protocol"),
    ({1883}, rb"mosquitto version ([\d.]+)", "mosquitto"), ({2181}, rb"[Zz]ookeeper.version[:=] ?([\w.+~-]*?\w)-(?:-1|\$\{|[0-9a-f]{20})", "zookeeper"),
    ({3493}, rb"upsd ([\d.]+)", "nut"), ({3310}, rb"ClamAV ([\d.]+)", "clamav"), ({4222}, rb'"version":"([\d.]+)"', "nats-server"),
    ({4730}, rb"OK ([\d.]+)", "gearmand"), ({4949}, rb"version: ([\d.]+)", "munin"), ({5672}, rb"RabbitMQ.{0,60}?version\w?[^\d]{1,8}([\d.]+)", "rabbitmq-server"),
    ({5672}, rb"version[^\d]{1,8}([\d.]+)", "rabbitmq-server"),
    ({5060, 5070}, rb"Asterisk PBX ([\w.+~-]+)", "asterisk"), ({5060, 5070}, rb"kamailio \(([\d.]+)", "kamailio"),
    ({6379}, rb"redis_version:([\d.]+)", "redis"), ({6379}, rb"valkey_version:([\d.]+)", "valkey"), ({6600}, rb"OK MPD ([\d.]+)", "?mpd protocol"),
    ({6667}, rb"ngircd-([\d.]+)", "ngircd"), ({10050}, rb"\0(\d+\.\d+\.\d+)$", "zabbix"), ({11211}, rb"VERSION ([\d.]+)", "memcached"),
    ({11300}, rb"version: \"?([\d.]+)", "beanstalkd"), ({123}, rb'version="ntpd ntpsec-([\d.]+)', "ntpsec"), ({3478}, rb"Coturn-([\d.]+)", "coturn"),
    ({3050}, rb"Firebird ([\d.]+)", "firebird3.0"), ({9102}, rb"Bacula ([\d.]+)", "bacula"),
]


# Names of systems that this data does not cover. A version alone never tells the system.
OTHERS = rb"Rocky|Red ?Hat|AlmaLinux|CentOS|Fedora|S[uU]SE|Alpine|-RH\b|\.el\d"


def bare(version):
    """The version without its epoch."""
    return version.split(":", 1)[-1]


def upstream(version):
    """1:2.3.16+dfsg1-3ubuntu2 -> 2.3.16"""
    return re.split(r"[+~]|-\d*really", bare(version).rpartition("-")[0] or bare(version))[0]


def family(source):
    """tomcat9 -> tomcat"""
    return re.sub(r"[-\d.]+$", "", source)


def starts(version, short):
    """2.4.1op1 starts with 2.4, and 2.41 does not"""
    return re.match(re.escape(short) + r"(?!\d)", version) is not None


def plain(version):
    """Without the epoch and without "+ds", "+dfsg1": servers show the version of the project, not that mark."""
    return re.sub(r"[+~.](ds|dfsg)[\d.]*(?=-|$)", "", bare(version))


def shown(answer):
    """[(source, version as shown)] in one answer"""
    out, text = {}, b"\n" + b"\n".join(base64.b64decode(a) for a in answer.get("answers", []))
    for ports, pattern, source in RULES:
        if ports is None and answer["kind"] != "tcp" or ports is not None and answer["port"] not in ports:
            continue
        found = re.search(pattern, text, re.S)
        if found:
            version = found.group(1).decode("latin1")
            out.setdefault(source.format(*re.findall(r"\d+", version) + ["", ""]), version)
    if "mariadb" in out:
        out = {"mariadb": out["mariadb"]}
    return list(out.items()), text


def package(version):
    """Turns the shown text into the way packages are named: "8.9p1 Ubuntu-3ubuntu0.1" -> 8.9p1-3ubuntu0.1"""
    version = re.sub(r"-(Ubuntu|Debian)$", "", re.sub(r" (Ubuntu|Debian)-|-MariaDB-", "-", version))
    return re.sub(r"^10\.0p2(?=-|$)", "10.0p1", version)  # Debian names the package of OpenSSH 10.0p2 10.0p1


def read(raw, patches):
    """{(address, port, kind): {"system", "source", "version", "kind", "open", "maybe", "newest"}}"""
    hosts = collections.defaultdict(list)
    for answer in raw:
        if any(answer.get("answers", [])):
            hosts[answer["ip"]].append((answer, *shown(answer)))
    out = {}
    for ip, answers in hosts.items():
        votes, proof = collections.Counter(), set()  # proof: more than a version of the upstream project
        foreign = any(re.search(OTHERS, text) for _, _, text in answers)
        for answer, _, text in answers:
            for system, source, version in dated(patches, text):
                votes[system] += 50
                proof.add(system)
        for answer, versions, text in answers:
            for source, version in versions:
                version = package(version)
                for system in SYSTEMS:
                    sources = patches.get(system, {})
                    for name in (source, source + "-" + ".".join(version.split(".")[:2])):
                        known = {plain(v) for v in sources.get(name, {}).get("versions", [])}
                        if "-" in version and plain(version) in known | {plain(v) for v in sources.get(name, {}).get("past", [])}:
                            votes[system] += 100 if plain(version) in known else 50
                            proof.add(system)
                            if plain(version) not in known and upstream(version) in {upstream(v) for v in known}:
                                votes[system] += 3
                        elif upstream(version) in {upstream(v) for v in known}:
                            votes[system] += 3
            for word, kin in ((rb"\(?Ubuntu", "ubuntu"), (rb"\(?Debian", "debian")):
                if re.search(word, text):
                    votes.update({s: 5 for s, f in SYSTEMS.items() if f == kin})
                    if not foreign:
                        proof.update(s for s, f in SYSTEMS.items() if f == kin)
        best = votes.most_common(2)
        system = best[0][0] if best and (len(best) == 1 or best[0][1] > best[1][1]) else None
        system = system if system in proof else None
        for answer, versions, text in answers:
            for source, version in versions:
                said = judge(patches, system, source, package(version))
                if said["kind"] == "upstream" and not (system and re.search(SYSTEMS[system].encode(), text, re.I)):
                    cautious(said)
                out[ip, answer["port"], source] = said
        for answer, versions, text in answers:
            # The date of a file names the package exactly; where the server also shows a version, both must agree.
            for home, source, version in dated(patches, text):
                if home == system and all(s == source and starts(upstream(version), upstream(package(v) + "-0")) for s, v in versions if family(s) == family(source)):
                    out[ip, answer["port"], source] = dict(judge(patches, system, source, version), how="date")
            line = re.search(rb"F(?:postmaster|backend_startup)\.c\0L(\d+)", text)
            if line and system:
                for source in patches[system]:
                    if source.startswith("postgresql-"):
                        same = patches.get("postgres lines", {}).get(source[11:], {}).get(line.group(1).decode())
                        if same:
                            out[ip, answer["port"], source] = dict(cautious(judge(patches, system, source, *same)), how="line")
    return out


def cautious(said):
    """Without the name of the system in the same answer, the program may come from elsewhere (a container)."""
    said["maybe"] |= said["open"]
    said["open"] = set()
    return said


def dated(patches, text):
    """[(system, source, version)] for the dates of files (Last-Modified) that are the date of a package, newest last"""
    out, stamps = [], set()
    server = re.search(rb"\nServer: ([A-Za-z]+)", text)
    if re.search(rb"\n(Age|Via|X-Cache|X-Varnish): ", text):
        return out  # the file may come from another computer
    for date in set(re.findall(rb"Last-Modified: ([^\r\n]+)", text)):
        with contextlib.suppress(ValueError, TypeError):
            stamps.add(int(email.utils.parsedate_to_datetime(date.decode()).timestamp()))
    for stamp in map(str, sorted(stamps)):
        for system in SYSTEMS:
            for source, about in patches.get(system, {}).items():
                if stamp in about.get("dates", {}) and (not server or server.group(1).decode().lower() in source):
                    out.append((system, source, about["dates"][stamp]))
    return out


def judge(patches, system, source, version, *others):
    result = {"system": system, "source": source, "version": version, "kind": "upstream", "open": set(), "maybe": set()}
    sources = patches.get(system, {})
    about = sources.get(source) or sources.get(source + "-" + ".".join(version.split(".")[:2]))
    if about is None:
        return dict(result, kind="foreign" if "-" in version else "upstream", unknown=True)
    same = [v for v in about["versions"] if plain(v) == plain(version)]
    same = same or [v for v in about.get("past", []) if plain(v) == plain(version)]
    if same:
        result["kind"] = "exact"
    elif "-" in version:
        result["kind"] = "foreign"
    else:
        same = [v for v in about["versions"] if upstream(v) in others or starts(upstream(v), version)]
    if not same:
        return dict(result, unknown=True)
    result["group"] = sorted({version, *others, *same})  # only to check the answer later
    for cve, fix in about["fixed"].items():
        missing = [older(v, fix) for v in same]
        if all(missing):
            result["open"].add(cve)
        elif any(missing):
            result["maybe"].add(cve)
    return result
