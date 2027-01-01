"""What can be told about the installed packages from the raw answers alone (ask.py), without a login?

For each service: the source package, the version that it shows, and whether that is the exact package
("exact"), only the version of the upstream project ("upstream"), a package for which
no fix is known here, or whose system is not known ("unlisted"), a package that the distribution never had ("foreign", such as one of the project's own repository; no CVE is claimed for it), or nothing ("none").
"unsure" is a package that only the date of a file names, where no other service confirms the release.
"release" is a program that shows no version: then every package of the release that the other services of the
computer name is possible, less those that answer in another way (HINTS).
Every open CVE is then "open" (the exact package is known and misses the fix), "likely" (each package of the
release that is possible misses it, but the program may come from elsewhere, such as a container) or "maybe"
(some of them miss it, or only a word and a version of the upstream project name the release).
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
    (None, rb'node_exporter_build_info\{[^}]*revision="([\w.+~-]+)"', "prometheus-node-exporter"), ({9090}, rb'\r\n\r\n\{"version":"[^"]*","revision":"([\w.+~]+-[\w.+~-]+)"', "prometheus"),
    ({9090}, rb'\r\n\r\n\{"version":"([\d.]+)', "prometheus"), ({161}, rb"\x8fed\x02\0\x04.(\d+\.\d+(?:\.\d+?)*?)(?:\.pre\d)?0.\x06", "net-snmp"), ({5666}, rb"NRPE v([\d.]+)", "nagios-nrpe"),
    ({783}, rb"SpamAssassin ([\d.]+)", "spamassassin"), ({3551}, rb"VERSION  : ([\d.]+)", "apcupsd"),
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

MUMBLE = rb"\0([\x01-\x09])([\0-\x63])(.)lab12345"  # 1.5.517 does not fit into one byte: it says 1.5.255
# Programs that show what they are and not their version: (ports or None, pattern, source, at least, below).
# The limits are upstream versions, seen in the answers of the known computers; None is no limit.
NTLM = rb"NTLMSSP\0\x02.{39}\x06\x01\0{5}\x0f"
HINTS = [
    ({445}, NTLM + rb".*\x04\0\x02\0\0\0\x03\0", "samba", None, "4.15.13"), ({445}, NTLM + rb".*\x04\0\0\0\x03\0", "samba", "4.15.6", None), ({445}, NTLM, "samba", None, None), ({143, 110}, rb"Dovecot", "dovecot", None, None),
    ({25}, rb"ESMTP Postfix.*\n502 5\.5\.2", "postfix", None, "3.7"), ({25}, rb"ESMTP Postfix.*\n500 5\.5\.2", "postfix", "3.7", "3.9"), ({25}, rb"ESMTP Postfix", "postfix", None, None),
    ({21, 2121}, rb"ProFTPD.* CSID\r", "proftpd-dfsg", "1.3.8", None), ({21, 2121}, rb"ProFTPD.*211 End", "proftpd-dfsg", None, "1.3.8"), ({21, 2121}, rb"ProFTPD", "proftpd-dfsg", None, None),
    ({21, 2121}, rb"Pure-FTPd", "pure-ftpd", None, None), ({873}, rb"@RSYNCD: 32", "rsync", "3.2.7", None), ({873}, rb"@RSYNCD: 31\.0 \w", "rsync", "3.2.7", "3.4"), ({873}, rb"@RSYNCD: 31\.0\s", "rsync", None, "3.2.7"),
    ({3389}, rb"\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x01\x08\0\0\0\0\0", "xrdp", None, "0.10"), ({389}, rb"OpenLDAProotDSE", "openldap", None, None),
    ({53, 5301, 5302}, rb"authors\x04bind.*(?:Evan Hunt|\nhostmaster\xc0)", "bind9", None, None),
    (None, rb"Server: nginx\r", "nginx", None, None), (None, rb"Server: Apache\r", "apache2", None, None), (None, rb"Server: Transmission\r", "transmission", None, None),
    (None, rb"(?i)<title>[^<]*Privoxy|Privoxy@", "privoxy", None, None), ({88}, rb"CLIENT_NOT_FOUND", "krb5", None, None), ({3690}, rb"\( success \( 2 2 ", "subversion", None, None),
    ({9418}, rb"ERR access denied or repository not exported", "git", None, None), ({5432}, rb"Fpostmaster\.c|Fbackend_startup\.c", "postgresql", None, None),
    (None, rb"(?i)<title>Cockpit</title>|[\"'/]cockpit/static/", "cockpit", None, None), ({6600}, rb"OK MPD", "mpd", None, None), ({6432}, rb"Mbad packet header", "pgbouncer", None, None),
]

# A page can quote anything, so only the head of a web answer counts, except in these pages that the programs make themselves.
PAGES = {
    "haproxy": rb"\r\n\r\n(?:[0-9a-fA-F]+\r\n)?<!DOCTYPE[^>]*>\s*<html><head><title>Statistics Report for HAProxy(?: on [^<]{1,80})?</title>", "tomcat{0}": rb"<h3>Apache Tomcat/[\d.]+[^<]*</h3></body></html>\s*$",
    "etcd": rb'\r\n\r\n\{"etcdserver":', "prometheus-node-exporter": rb"Content-Type: text/plain.*\r\n\r\n(?:[0-9a-fA-F]+\r\n)?# HELP ",
}


# Names of systems that this data does not cover. A version alone never tells the system.
OTHERS = rb"Rocky|Red ?Hat|AlmaLinux|CentOS|Fedora|S[uU]SE|Alpine|-RH\b|\.el\d|Amazon|Oracle Linux|Gentoo|Raspbian|Arch Linux|(?:Free|Open|Net)BSD|\((?:Unix|Win\d\d|Darwin)\)"
NAMES = ((rb"Ubuntu", "ubuntu"), (rb"Debian", "debian"))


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
    head = b"\n" + spoken(answer)
    for ports, pattern, source in RULES:
        if ports is None and answer["kind"] != "tcp" or ports is not None and answer["port"] not in ports:
            continue
        found = re.search(pattern, text if ports or source in PAGES and re.search(PAGES[source], text, re.S) else head, re.S)
        if found:
            version = found.group(1).decode("latin1")
            out.setdefault(source.format(*re.findall(r"\d+", version) + ["", ""]), version)
    found = re.search(MUMBLE, text, re.S) if answer["port"] == 64738 else None
    if found:
        out["mumble"] = ".".join(str(ord(x)) for x in found.groups() if x != b"\xff")
    if "mariadb" in out:
        out = {"mariadb": out["mariadb"]}
    return list(out.items()), text


def package(version):
    """Turns the shown text into the way packages are named: "8.9p1 Ubuntu-3ubuntu0.1" -> 8.9p1-3ubuntu0.1"""
    version = re.sub(r"(-[^-]+)\+b\d+$", r"\1", version)  # built again from the same source
    version = re.sub(r"-(Ubuntu|Debian)$", "", re.sub(r" (Ubuntu|Debian)-|-MariaDB-", "-", version))
    return re.sub(r"^10\.0p2(?=-|$)", "10.0p1", version)  # Debian names the package of OpenSSH 10.0p2 10.0p1


def spoken(answer):
    """What the server itself says: of a web page only the head, for a page can be about anything."""
    parts = [base64.b64decode(a) for a in answer.get("answers", [])]
    web = answer.get("question", "").startswith("http") or any(re.match(rb"\s*(?:HTTP/|<)", p) for p in parts) and not any(p.startswith(b"<?xml") for p in parts)
    if web:  # without a status line there is no head
        parts = [re.split(rb"\r?\n\r?\n", p)[0] if p.startswith(b"HTTP/") else b"" for p in parts]
    return b"\n".join(parts)


def read(raw, patches):
    """{(address, port, kind): {"system", "source", "version", "kind", "open", "maybe", "newest"}}"""
    hosts = collections.defaultdict(list)
    for answer in raw:
        if any(answer.get("answers", [])):
            hosts[answer["ip"]].append((answer, *shown(answer)))
    out = {}
    for ip, answers in hosts.items():
        votes, proof, words, dates = collections.Counter(), set(), set(), set()  # proof: an exact package. dates: the date of one. words: only the name of the system
        foreign = any(re.search(OTHERS, text) for _, _, text in answers)
        for answer, _, text in answers:
            for system, source, version in dated(patches, spoken(answer)):
                votes[system] += 50
                dates.add(system)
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
            for word, kin in NAMES:
                if re.search(word, spoken(answer)):
                    votes.update({s: 5 for s, f in SYSTEMS.items() if f == kin})
                    if not foreign:
                        words.update(s for s, f in SYSTEMS.items() if f == kin)
        best = votes.most_common(2)
        system = best[0][0] if best and (len(best) == 1 or best[0][1] > best[1][1]) else None
        system = system if system in proof | dates | words else None
        # Each release has its own version of OpenSSH. Another one means another release, whatever a date or a word says:
        # Debian gives updates for two releases the same date.
        confirmed = False
        for _, versions, text in answers:
            for source, version in versions:
                if source == "openssh" and system and not re.search(OTHERS, text):
                    mine, form = package(version), stem if "-" in package(version) else upstream
                    if form(mine) in {form(v) for v in patches[system].get("openssh", {}).get("versions", [])}:
                        confirmed = True
                    else:
                        system = None
        if confirmed:
            proof.update({system} & dates)
        for answer, versions, text in answers:
            for source, version in versions:
                said = judge(patches, None if re.search(OTHERS, text) and "-" not in version else system, source, package(version))
                if said["kind"] == "upstream":
                    cautious(said)
                out[ip, answer["port"], source] = said
        for answer, versions, text in answers:
            # The date of a file names the package exactly; where the server also shows a version, both must agree.
            same = collections.Counter(s for s, _ in {(s, h) for h, s, _ in dated(patches, spoken(answer))})
            for home, source, version in dated(patches, spoken(answer)):
                if home == system and all(s == source and starts(upstream(version), upstream(package(v) + "-0")) for s, v in versions if family(s) == family(source)):
                    said = dict(judge(patches, system, source, version), how="date")
                    out[ip, answer["port"], source] = said if confirmed and same[source] == 1 else dict(cautious(said), kind=said["kind"] if confirmed else "unsure")  # other releases can have this date
            number = re.search(rb"\nredis_build_id:([0-9a-f]{8,16})\r", text)
            for source in ("redis", "valkey") if number and system else ():
                version = patches[system].get(source, {}).get("built", {}).get(number.group(1).decode())
                if version and (source, upstream(version)) in versions:
                    said = dict(judge(patches, system, source, version), how="build")
                    out[ip, answer["port"], source] = said if confirmed else dict(cautious(said), kind="unsure")  # another release can have the same package
            line = re.search(rb"F(?:postmaster|backend_startup)\.c\0L(\d+)", text)
            if line and system:
                for source in patches[system]:
                    if source.startswith("postgresql-"):
                        same = patches.get("postgres lines", {}).get(source[11:], {}).get(line.group(1).decode())
                        if same:
                            out[ip, answer["port"], source] = dict(cautious(judge(patches, system, source, *same)), how="line")
        if system:
            for answer, _, text in answers:
                for source in hinted(answer, text, patches[system]):
                    name, least, below = source
                    if not any(i == ip and port == answer["port"] and family(s) == family(name) for i, port, s in out):
                        said = release(patches, system, name, least, below)
                        if said:
                            out[ip, answer["port"], name] = said
            terrapin(patches, system, ip, answers, out)
        if not confirmed:  # an exact package may be in a container: it says nothing about the other services
            for (i, _, _), said in out.items():
                if i == ip:
                    said["maybe"] |= said["likely"]
                    said["likely"] = set()
        if system not in proof:
            for (i, _, _), said in out.items():
                if i == ip:
                    said["maybe"] |= said["likely"] | said["open"]
                    said["likely"], said["open"] = set(), set()
                    said["kind"] = "unsure" if said["kind"] == "exact" else said["kind"]
    return out


def hinted(answer, text, sources):
    """[(source, at least, below)] of a program that shows only what it is"""
    done = set()
    for ports, pattern, source, least, below in HINTS:
        if source not in done and (answer["kind"] == "tcp" if ports is None else answer["port"] in ports) and re.search(pattern, text if ports or b"Server" not in pattern else spoken(answer) + b"\r", re.S):
            done.add(source)
            yield from ((name, least, below) for name in sources if name == source or source == "postgresql" and family(name) == source)


def release(patches, system, source, least, below):
    """The known packages of the release within the limits are possible. Lists of security updates do not name all others."""
    about = patches[system][source]
    # Ordinary updates are not in the lists of security updates, so each version that brings a fix counts too, unless it is older than the release.
    same = [v for v in {*about["versions"], *(f for f in about["fixed"].values() if any(older(v, f) for v in about["versions"]))} if (least is None or not older(upstream(v), least)) and (below is None or older(upstream(v), below))]
    if not same:
        return None
    missing = {cve: [misses(about, cve, v) for v in same] for cve in about["fixed"]}
    return {"system": system, "source": source, "version": "", "kind": "release", "group": sorted(same), "limits": (least, below), "open": set(),
            "likely": {c for c, m in missing.items() if all(m)}, "maybe": {c for c, m in missing.items() if any(m) and not all(m)}}


def terrapin(patches, system, ip, answers, out):
    """A server without the fix of CVE-2023-48795 does not offer "kex-strict": this parts the packages of one version of OpenSSH."""
    fix = patches[system].get("openssh", {}).get("fixed", {}).get("CVE-2023-48795")
    for answer, _, text in answers:
        said = out.get((ip, answer["port"], "openssh"))
        if fix and said and said["kind"] == "upstream" and "group" in said and b"diffie-hellman" in text + b"diffie-hellman" * (b"mlkem" in text) and answer["question"] == "key exchange":
            about, strict = patches[system]["openssh"], b"kex-strict-s" in text
            same = [v for v in about["versions"] if v in said["group"] and older(v, fix) != strict]
            if same:
                missing = {cve: [misses(about, cve, v) for v in same] for cve in about["fixed"]}
                said.update(how="key exchange", group=sorted({said["version"], *same}), open=set(), likely={c for c, m in missing.items() if all(m)},
                            maybe={c for c, m in missing.items() if any(m) and not all(m)})


def misses(about, cve, version):
    """Ubuntu Pro has some fixes earlier, in packages with ~esm in their version."""
    pro = about.get("pro", {}).get(cve)
    return older(version, about["fixed"][cve]) and not ("~esm" in version and pro and not older(version, pro))


def cautious(said):
    """The program may come from elsewhere (a container, another repository), also where it names the system."""
    said["likely"] = said["likely"] | said["open"]
    said["open"] = set()
    return said


def stem(version):
    """The package without the number of its update: 9.2p1-2+deb12u3 -> 9.2p1-2, 8.9p1-3ubuntu0.6 -> 8.9p1-3ubuntu0"""
    return re.sub(r"\+deb\d+u\d+$|(?<=ubuntu\d)\.\d+$|(?<=ubuntu\d\d)\.\d+$", "", plain(version))


def dated(patches, text):
    """[(system, source, version)] for the dates of files (Last-Modified) that are the date of a package, newest last"""
    out, stamps = [], set()
    server = re.search(rb"\nServer: ([A-Za-z]+)", text)
    if re.search(rb"(?i)\n(Age|Via|X-Cache|X-Varnish): ", text):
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
    result = {"system": system, "source": source, "version": version, "kind": "upstream", "open": set(), "likely": set(), "maybe": set()}
    sources = patches.get(system, {})
    about = sources.get(source) or sources.get(source + "-" + ".".join(version.split(".")[:2]))
    if about is None:
        # No fix is known for any version of it, so nothing tells whether the package is of the distribution.
        return dict(result, kind="unlisted" if "-" in version else "upstream", unknown=True)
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
    for cve in about["fixed"]:
        missing = [misses(about, cve, v) for v in same]
        if all(missing):
            result["open"].add(cve)
        elif any(missing):
            result["maybe"].add(cve)
    return result
