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
"guess" and "guess fixed" are parts of "maybe": what holds if the whole computer was last updated at one time,
which the exact packages of its other services tell. People can hold back single packages, so it stays a guess.
"""

import base64
import collections
import contextlib
import email.utils
import functools
import json
import re

import systems
from order import older

SYSTEMS = systems.load()  # {code name: what belongs to this release alone}
V = r"(\d[\w.+~:-]*)"
# (ports or None for all, pattern, source package; {0}, {1}: numbers of the version)
RULES = [
    ({22, 2222}, rb"SSH-2.0-OpenSSH_([\w.]+ (?:Ubuntu|Debian)-[\w.+~]+)", "openssh"),
    ({22, 2222}, rb"SSH-2.0-OpenSSH_([\w.]+)", "openssh"),
    ({22, 2222}, rb"SSH-2.0-dropbear_([\w.]+)", "dropbear"),
    # at any other port it speaks first
    (None, rb"^\nSSH-2.0-OpenSSH_([\w.]+ (?:Ubuntu|Debian)-[\w.+~]+)", "openssh"),
    (None, rb"^\nSSH-2.0-OpenSSH_([\w.]+)", "openssh"),
    ({3306}, rb"5\.5\.5-([\d.]+-MariaDB-[\w.+~:]+)", "mariadb"),
    ({3306}, rb"\n([\d.]+-MariaDB-[\w.+~:]+)", "mariadb"),
    ({3306}, rb"\n(\d+\.\d+\.\d+(?:-[\w.+~]+)?)\0", "mysql-{0}.{1}"),
    ({53, 853, 5301, 5302}, rb"unbound ([\d.]+)", "unbound"),
    ({53, 5301, 5302}, rb"PowerDNS Authoritative Server ([\d.]+)", "pdns"),
    ({53, 5301, 5302}, rb"dnsmasq-([\d.]+)", "dnsmasq"),
    ({53, 5303}, rb"PowerDNS Recursor ([\d.]+)", "pdns-recursor"),
    ({53, 5304}, rb"NSD ([\d.]+)", "nsd"),
    ({53, 5301, 5302}, rb"[\x04-\x60](9\.\d+\.\d+[\w.+~-]*)", "bind9"),
    (None, rb"(?i)X-Powered-By: PHP/([\w.+~-]+)", "php{0}.{1}"),
    (None, rb"Server: Apache/([\d.]+)", "apache2"),
    (None, rb"Server: nginx/([\d.]+)", "nginx"),
    (None, rb"Server: lighttpd/([\d.]+)", "lighttpd"),
    (None, rb"Apache Tomcat/([\d.]+)", "tomcat{0}"),
    (None, rb"Server: CUPS/([\d.]+)", "cups"),
    (None, rb"Server: Icecast ([\d.]+)", "icecast2"),
    (None, rb"(?i)(?:Server: |Via: [\d.]+ \S+ \()squid/([\d.]+)", "squid"),
    (None, rb"\(Varnish/([\d.]+)\)", "varnish"),
    (None, rb"HAProxy version ([\w.+~-]+)", "haproxy"),
    (None, rb"tinyproxy/([\d.]+)", "tinyproxy"),
    (None, rb"Privoxy[ /]([\d.]+)", "privoxy"),
    (None, rb"MiniDLNA/([\d.]+)", "minidlna"),
    (None, rb"X-Influxdb-Version: ([\d.]+)", "influxdb"),
    (None, rb'"etcdserver":"([\d.]+)"', "etcd"),
    (None, rb'node_exporter_build_info\{(?:[^}]{0,300}?,)?revision="([\w.+~-]+)"', "prometheus-node-exporter"),
    ({9090}, rb'\r\n\r\n\{"version":"[^"]*","revision":"([\w.+~]+-[\w.+~-]+)"', "prometheus"),
    ({9090}, rb'\r\n\r\n\{"version":"([\d.]+)', "prometheus"),
    ({161}, rb"\x8fed\x02\0\x04.(\d+\.\d+(?:\.\d+?)*?)(?:\.pre\d)?0.\x06", "net-snmp"),
    ({5666}, rb"NRPE v([\d.]+)", "nagios-nrpe"),
    ({783}, rb"SpamAssassin ([\d.]+)", "spamassassin"),
    ({3551}, rb"VERSION  : ([\d.]+)", "apcupsd"),
    (None, rb'node_exporter_build_info\{(?:[^}]{0,300}?,)?version="([\w.+~-]+)"', "prometheus-node-exporter"),
    (None, rb"Transmission ([\d.]+)", "transmission"),
    ({21, 2121}, rb"\(vsFTPd ([\d.]+)\)", "vsftpd"),
    ({21, 2121}, rb"ProFTPD ([\d.]+\w*)", "proftpd-dfsg"),
    ({25}, rb"ESMTP Exim ([\d.]+)", "exim4"),
    ({25}, rb"Postfix ([\d.]+)", "postfix"),
    (
        {143, 110},
        rb"Cyrus (?:IMAP|POP3)[^\r\n]{1,60}-(?:Debian|Ubuntu)-(\d[\w.+~-]*) server ready",
        "cyrus-imapd",
    ),
    ({119}, rb"INN ([\d.]+)", "inn2"),
    ({389}, rb"OpenLDAP ([\d.]+)", "openldap"),
    ({873}, rb"@RSYNCD: ([\d.]+)", "?rsync protocol"),
    ({1883}, rb"mosquitto version ([\d.]+)", "mosquitto"),
    ({2181}, rb"[Zz]ookeeper.version[:=] ?([\w.+~-]*?\w)-(?:-1|\$\{|[0-9a-f]{20})", "zookeeper"),
    # only the old ZooKeeper of Ubuntu 22.04 tells everybody which Java it has
    ({2181}, rb"\njava\.version=(11\.[\d.]+)\njava\.vendor=Ubuntu\n", "openjdk-lts"),
    ({3493}, rb"upsd ([\d.]+)", "nut"),
    ({3310}, rb"ClamAV ([\d.]+)", "clamav"),
    ({4222}, rb'"version":"([\d.]+)"', "nats-server"),
    ({4730}, rb"OK ([\d.]+)", "gearmand"),
    ({4949}, rb"version: ([\d.]+)", "munin"),
    ({5672}, rb"RabbitMQ.{0,60}?version\w?[^\d]{1,8}([\d.]+)", "rabbitmq-server"),
    ({5672}, rb"version[^\d]{1,8}([\d.]+)", "rabbitmq-server"),
    ({5060, 5070}, rb"Asterisk PBX ([\w.+~-]+)", "asterisk"),
    ({5060, 5070}, rb"kamailio \(([\d.]+)", "kamailio"),
    # Valkey first names the version of Redis that it replaces
    ({6379}, rb"redis_version:([\d.]+)(?![\d.]|\r\nserver_name:valkey)", "redis"),
    ({6379}, rb"valkey_version:([\d.]+)", "valkey"),
    ({6600}, rb"OK MPD ([\d.]+)", "?mpd protocol"),
    ({6667}, rb"ngircd-([\d.]+)", "ngircd"),
    ({10050}, rb"\0(\d+\.\d+\.\d+)$", "zabbix"),
    ({11211}, rb"VERSION ([\d.]+)", "memcached"),
    ({11300}, rb"version: \"?([\d.]+)", "beanstalkd"),
    ({123}, rb'version="ntpd ntpsec-([\d.]+)', "ntpsec"),
    ({3478}, rb"Coturn-([\d.]+)", "coturn"),
    ({3050}, rb"Firebird ([\d.]+)", "firebird{0}.{1}"),
    ({9102}, rb"Bacula ([\d.]+)", "bacula"),
]

MUMBLE = rb"\0([\x01-\x09])([\0-\x63])(.)lab12345"  # 1.5.517 does not fit into one byte: it says 1.5.255
# Programs that show what they are and not their version: (ports or None, pattern, source, at least, below).
# The limits are upstream versions, seen in the answers of the known computers; None is no limit.
NTLM = rb"NTLMSSP\0\x02.{39}\x06\x01\0{5}\x0f"
# what a server in front adds
FRONT = rb"Via|Age|X-Varnish|X-Cache(?:-[\w-]+)?|X-Proxy-Cache|CF-Cache-Status|X-Served-By"
CACHE = rb"(?i)\n(?:" + FRONT + rb"):"
# Tomcat sends none of these, so another server stands before it. Some send nothing either: see direct()
PASSED = rb"(?i)\n(?:Server|" + FRONT + rb"):"
# a page that no other server brought; "Server" as one word would look at the head only
OWN = rb"(?i)\A\nHTTP/1\.[01] 200 (?=\r)(?:(?!\n(?:[S]erver|" + FRONT + rb"):|\r\n\r\n).)*\r\n\r\n"
HINTS = [
    ({445}, NTLM + rb".*\x04\0\x02\0\0\0\x03\0", "samba", None, "4.15.13"),
    ({445}, NTLM + rb".*\x04\0\0\0\x03\0", "samba", "4.15.6", None),
    ({445}, NTLM, "samba", None, None),
    ({143, 110}, rb"Dovecot", "dovecot", None, None),
    ({25}, rb"ESMTP Postfix.{0,2000}\n502 5\.5\.2", "postfix", None, "3.7"),
    ({25}, rb"ESMTP Postfix.{0,2000}\n500 5\.5\.2", "postfix", "3.7", "3.9"),
    ({25}, rb"ESMTP Postfix", "postfix", None, None),
    ({21, 2121}, rb"ProFTPD.{0,2000} CSID\r", "proftpd-dfsg", "1.3.8", None),
    ({21, 2121}, rb"ProFTPD.{0,2000}211 End", "proftpd-dfsg", None, "1.3.8"),
    ({21, 2121}, rb"ProFTPD", "proftpd-dfsg", None, None),
    ({21, 2121}, rb"Pure-FTPd", "pure-ftpd", None, None),
    ({873}, rb"@RSYNCD: 33", "rsync", "3.5", None),
    ({873}, rb"@RSYNCD: 32", "rsync", "3.2.7", None),
    ({873}, rb"@RSYNCD: 31\.0 \w", "rsync", "3.2.7", "3.4"),
    ({873}, rb"@RSYNCD: 31\.0\s", "rsync", None, "3.2.7"),
    # the owner can switch the question off since 1.5, and the packages of Ubuntu do
    ({3310}, rb"^\nCOMMAND UNAVAILABLE\0", "clamav", "1.5", None),
    ({3389}, rb"\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x01\x08\0\0\0\0\0", "xrdp", None, "0.10"),
    # this one takes TLS and then ends the conversation in the way of 0.10
    (
        {3389},
        rb"\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x01\x08\0\x01\0\0\0.*\x03\0\0\x09\x02\xf0\x80\x21\x80",
        "xrdp",
        "0.10",
        None,
    ),
    # only this telnetd begins with the two offers to log in and to encrypt
    (
        {23},
        rb"\xff\xfb%\xff\xfb&\xff\xfd\x18\xff\xfd \xff\xfd#\xff\xfd'\xff\xfd\$",
        "inetutils",
        None,
        None,
    ),
    # the number of the server begins with the one of the project: 8072
    ({161}, rb"\x02\x01\x03.{0,40}\x04[\x09-\x20]\x80\0\x1f\x88", "net-snmp", None, None),
    ({389}, rb"OpenLDAProotDSE", "openldap", None, None),
    ({53, 5301, 5302}, rb"authors\x04bind.{0,4000}(?:Evan Hunt|\nhostmaster\xc0)", "bind9", None, None),
    (None, rb"Server: nginx\r", "nginx", None, None),
    (None, rb"Server: Apache\r", "apache2", None, None),
    (None, rb"Server: Transmission\r", "transmission", None, None),
    (
        None,
        OWN + rb".*<title>Apache Tomcat</title>.*<code>/etc/tomcat11/tomcat-users\.xml</code>",
        "tomcat11",
        None,
        None,
    ),
    (
        None,
        OWN + rb".*<title>Apache Tomcat</title>.*<code>/etc/tomcat10/tomcat-users\.xml</code>",
        "tomcat10",
        None,
        None,
    ),
    (
        None,
        OWN + rb".*<title>Apache Tomcat</title>.*<code>/etc/tomcat9/tomcat-users\.xml</code>",
        "tomcat9",
        None,
        None,
    ),
    ({5222}, rb"This server does not serve ", "prosody", None, None),
    (None, rb"(?i)<title>[^<]*Privoxy|Privoxy@", "privoxy", None, None),
    ({88}, rb"CLIENT_NOT_FOUND|PROCESS_TGS", "krb5", None, None),
    ({3690}, rb"\( success \( 2 2 ", "subversion", None, None),
    ({9418}, rb"ERR access denied or repository not exported", "git", None, None),
    ({5432}, rb"Fpostmaster\.c|Fbackend_startup\.c", "postgresql", None, None),
    (None, rb"(?i)<title>Cockpit</title>|[\"'/]cockpit/static/", "cockpit", None, None),
    ({6600}, rb"OK MPD", "mpd", None, None),
    ({6432}, rb"Mbad packet header", "pgbouncer", None, None),
]

# A page can quote anything, so only the head of a web answer counts, except in these pages that the programs make themselves.
PAGES = {
    "haproxy": rb"\r\n\r\n(?:[0-9a-fA-F]+\r\n)?<!DOCTYPE[^>]{0,200}>\s*<html[^>]{0,40}><head><title>Statistics Report for HAProxy(?: on [^<]{1,80})?</title>",
    "tomcat{0}": rb"<h3>Apache Tomcat/[\d.]{1,40}(?![\d.])[^<]{0,200}</h3></body></html>\s*$",
    "etcd": rb'\r\n\r\n\{"etcdserver":',
    "prometheus-node-exporter": rb"\A\nHTTP/(?=(?:(?!\r\n\r\n).)*\n(?i:Content-Type): text/plain)(?:(?!\r\n\r\n).)*\r\n\r\n(?:[0-9a-fA-F]+\r\n)?# HELP ",
}


# Names of systems that this data does not cover. A version alone never tells the system.
OTHERS = rb"Rocky|Red ?Hat|AlmaLinux|CentOS|Fedora|S[uU]SE|Alpine|-RH\b|\.el\d|Amazon|Oracle Linux|Gentoo|Raspbian|Arch Linux|(?:Free|Open|Net)BSD|\((?:Unix|Win\d\d|Darwin)\)"
FAMILIES = ("Ubuntu", "Debian")
NAMED = rb"(?:\n(?i:Server):[^\r\n]*|Dovecot |Postfix )\(%b(?:/GNU)?\)|Exim [\d.]+ %b|\nServer: %b DLNADOC"
TOMCAT = rb"<h3>Apache Tomcat/[\d.]+ \(%b\)</h3></body>"
SAMBA = rb"S\0a\0m\0b\0a\0(?: \0(?:[\d.]\0){1,20}-|,\0 )%b\0"


# Only programs that count with a clock that nobody can set. Redis and beanstalkd subtract two times of the day.
UPTIMES = {
    "mosquitto": rb"\0\x12\$SYS/broker/uptime(\d{1,12}) seconds",
    "haproxy": rb"<b>uptime = </b> (\d{1,9})d (\d{1,9})h(\d{1,9})m(\d{1,9})s",
}
# (question, where the kernel stands in the answer): a page can quote the kernel of any computer.
UNAMES = {
    "sysdescr": rb"Linux \S+ (\d[^\n]*)",
    "http /metrics": rb'\nnode_uname_info\{[^\n]*?release="([^"\n]*)",sysname="Linux",version="([^"\n]*)"',
}
DEBIAN_KERNEL = rb"Debian (\d[\w.+~]*-[\w.+~]+) \(\d{4}-"
UBUNTU_KERNEL = rb"^(\d+\.\d+\.\d+-\d+)-([a-z][\w-]*)\W.{0,40}?#(\d[\d.]*(?:~[\d.]+)?)-Ubuntu"
DAY = 86400
BUILT = ("redis", "valkey")  # they show a number that only one build has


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


SAFE = {993: 143, 995: 110, 465: 25, 636: 389}  # the same service behind TLS
# the web pages of RabbitMQ and the administration of Kerberos: another task of the same program
MAIN = {15672: 5672, 749: 88}


def shown(answer):
    """[(source, version as shown)] in one answer"""
    out, text = {}, b"\n" + b"\n".join(base64.b64decode(a) for a in answer.get("answers", []))
    if re.search(rb"(?i)\nTransfer-Encoding: *chunked", text):  # a version can stand on both sides of a size
        text = re.sub(rb"(?<=[\w.+~-])\r\n[0-9a-fA-F]{1,8}\r\n(?=[\w.+~-])", b"", text)
    head = b"\n" + spoken(answer)
    for ports, pattern, source in RULES:
        if (
            ports is None
            and answer["kind"] != "tcp"
            or ports is not None
            and SAFE.get(answer["port"], answer["port"]) not in ports
        ):
            continue
        found = re.search(
            pattern, text if ports or source in PAGES and re.search(PAGES[source], text, re.S) else head, re.S
        )
        if found:
            version = found.group(1).decode("latin1")
            out.setdefault(source.format(*re.findall(r"\d+", version) + ["", ""]), version)
    found = re.search(MUMBLE, text, re.S) if answer["port"] == 64738 else None
    if found:
        out["mumble"] = ".".join(str(ord(x)) for x in found.groups() if x != b"\xff")
    found = re.search(rb"S\0a\0m\0b\0a\0 \0((?:[\w.+~:-]\0)+)", text) if answer["port"] == 445 else None
    if found:  # "4.22.8-Debian-4.22.8+dfsg-0+deb13u1": Debian 13 puts its package behind the version
        out["samba"] = re.sub(
            r"^[\d.]+-(?:Debian|Ubuntu)-(?=\d)|-(?:Debian|Ubuntu)$", "", found.group(1).replace(b"\0", b"").decode()
        )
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
    web = (
        answer.get("question", "").startswith("http")
        or any(re.match(rb"\s*(?:HTTP/|<)", p) for p in parts)
        and not any(p.startswith(b"<?xml") for p in parts)
    )
    if web:  # without a status line there is no head
        parts = [re.split(rb"\r?\n\r?\n", p)[0] if p.startswith(b"HTTP/") else b"" for p in parts]
    return b"\n".join(parts)


def started(answer, text, source, about):
    """When the program started, if it tells how long it runs. What came out later cannot be in it."""
    found = (
        re.search(UPTIMES[source], text, re.S)
        if source in UPTIMES and (source not in PAGES or re.search(PAGES[source], text, re.S))
        else None
    )
    if not found or "time" not in answer or source not in PAGES and text.startswith(b"\nHTTP/"):
        return None
    parts = [int(x) for x in found.groups()]
    begun = answer["time"] - (
        parts[0] if len(parts) == 1 else parts[0] * DAY + parts[1] * 3600 + parts[2] * 60 + parts[3]
    )
    # older than the release: a wrong clock
    return begun if begun >= min(about.get("made", {}).values(), default=begun + 1) else None


def kernels(answer, text):
    """{(package, flavour)} of the kernel that runs, with no package for one that is not read here. In a container it is the one of the computer below."""
    place, out = UNAMES.get(answer["question"]), set()
    if place and (answer["question"] != "http /metrics" or re.search(PAGES["prometheus-node-exporter"], text, re.S)):
        for found in re.finditer(place, text):
            said = b" ".join(found.groups())
            debian, ubuntu = (re.search(pattern, said) for pattern in (DEBIAN_KERNEL, UBUNTU_KERNEL))
            out.add(
                (debian.group(1).decode(), "generic")
                if debian
                else (
                    ((b"%s.%s" % ubuntu.group(1, 3)).decode(), ubuntu.group(2).decode())
                    if ubuntu
                    else ("", said.decode("latin1"))
                )
            )
    return out


def line_up(about):
    """[(version, when people could get it, when the next one came that is installed by itself)], oldest first"""
    times, secure = about.get("times", {}), about.get("secure", {})  # Ubuntu installs only security updates by itself
    names = (
        [v for v in {*times, *about.get("versions", ())} if v in times or "~esm" not in v and "+esm" not in v]
        if times
        else []
    )
    versions = sorted(names, key=functools.cmp_to_key(lambda a, b: -1 if older(a, b) else 1))
    out, following, came = [], float("inf"), 0
    soon = float("inf")
    for v in reversed(versions):  # the lists can name one later than the next one, which took its place before it came
        soon = min(soon, times.get(v, soon))
        out.append([v, soon if v in times else None, following])
        following = min(following, secure.get(v, times.get(v)) or following)
    for line in out[::-1]:  # one without a day came at the earliest with the one before it
        came = line[1] = line[1] if line[1] is not None else came
    return [tuple(line) for line in out[::-1]]


# between two packages, half of it for each. Updates come in parts to some computers, and not every computer asks each day
SLACK = 7 * DAY


def runs_on(port, source):
    """A kernel, a library (no port) or a Java that still runs says nothing about what was installed after it: an update does not
    start them again."""
    return not port or source == "openjdk-lts"


def guess(patches, system, about_host):
    """Parts the "maybe" of a computer by the time of its last update, which its exact packages tell. In public error reports
    of Ubuntu, 860 such words on a missing fix for 26 computers that were behind: 98 of 100 were true, and one computer had wrong
    ones. Only two of the 26 were servers, so for servers nothing is proven. None had Debian.
    It is wrong for a program that was installed or updated alone or held back, and for one in a container or on a computer
    behind this one: often nothing seen from outside shows that."""
    spans, plans = {(float("-inf"), float("inf"))}, []  # when the last update can have been
    for port, source, said in about_host:
        # Only an exact package tells the time: a program that shows the version of its project can come from a container.
        exact = said["kind"] == "exact" or "how" in said and said["how"] in ("date", "build")
        mine = {plain(said["version"])} if exact else {plain(v) for v in said.get("group", ())}
        line = [
            (v, made - SLACK / 2, float("inf") if runs_on(port, source) else following + SLACK / 2)
            for v, made, following in line_up(patches[system].get(source, {}))
            if plain(v) in mine
        ]
        if exact and line and "through" not in said:
            spans = {
                (max(a, made), min(b, following))
                for a, b in spans
                for _, made, following in line
                if max(a, made) <= min(b, following)
            }
        plans.append((patches[system].get(source, {}), said, line))
    plans = [
        (about, said, line, [v for v, made, following in line if any(made <= b and a <= following for a, b in spans)])
        for about, said, line in plans
    ]
    if not spans or any(line and not fits and "through" not in said for _, said, line, fits in plans):
        return  # its packages are from different times
    for about, said, line, fits in plans:
        known = said.get("weak", fits)  # an answer that a setting can change too
        same = [v for v in fits if v in known]
        if said["kind"] != "exact" and same:  # without one the program is from another time, or the owner set something
            # those for subscribers of Ubuntu have no day
            same = {*same, *(v for v in said.get("group", ()) if "esm" in v)}
            missing = {cve: [misses(about, cve, v) for v in same] for cve in said["maybe"] if cve in about["fixed"]}
            said["guess"] = {c for c, m in missing.items() if all(m)}
            said["guess fixed"] = {c for c, m in missing.items() if not any(m)}


def built(about, text):
    """The package of Redis or Valkey that was built with the number in the answer"""
    number = re.search(rb"\nredis_build_id:([0-9a-f]{8,16})\r", text)
    return about.get("built", {}).get(number.group(1).decode()) if number else None


def through(answer, source):
    """Whether the answer shows that it can be passed on from another computer"""
    head = b"\n" + spoken(answer)
    if head.startswith(b"\nSIP/"):
        return False  # an answer about telephony repeats the "Via" of the question
    return bool(re.search(CACHE, head) or family(source) == "php" and re.search(rb"(?i)\nServer: (?!Apache)", head))


def shorter(answer):
    """The answer without what no rule reads. A server can send anything, and a long answer costs time."""
    parts, limit = answer["answers"], 2**16 // len(answer["answers"])
    # of a long list only the lines about the system and the program
    if answer["question"] == "http /metrics" and len(parts[0]) > 4000:
        data = base64.b64decode(parts[0])
        # A border between two parts can stand in a line.
        lines = re.findall(rb"\n(?:node_uname_info|node_exporter_build_info)\{[^}]{1,2000}\}[^\n]{0,99}", data)[:4]
        return dict(
            answer,
            answers=[
                base64.b64encode(
                    data[: max(2000, data.find(b"\r\n\r\n") + 40)][: 3 * (limit // 4)]
                    + re.sub(rb"\r\n[0-9a-fA-F]{1,8}\r\n", b"", b"".join(lines))
                    + b"\n"
                ).decode()
            ],
        )
    return dict(answer, answers=[part[: 4 * (limit // 3)] for part in parts])


class Computer:
    """What the answers of one computer tell. Each step below uses what the steps before it found."""

    def __init__(self, patches, ip, answers):
        self.patches, self.ip, self.answers = patches, ip, answers  # answers: [(answer, [(source, version)], text)]
        self.out = {}  # {(address, port, source): verdict}
        self.own = direct(answers)  # the ports where Tomcat itself answers
        self.system, self.confirmed, self.apart = None, False, False
        self.votes = collections.Counter()
        # releases with an exact package, with the date of one, with only the name of the system
        self.proof, self.dates, self.words = set(), set(), set()
        # {release: {(port, program)}}: who names a package of it, or the date of one
        self.speak = collections.defaultdict(set)

    def read(self):
        self.vote_by_dates()
        self.vote_by_versions()
        self.choose_system()
        self.confirm_by_ssh()
        self.find_strangers()
        if self.confirmed:
            self.proof.update({self.system} & self.dates)
        self.judge_versions()
        for answer, versions, text in self.answers:
            self.judge_dates(answer, versions)
            if self.system:
                self.judge_builds(answer, versions, text)
                self.judge_postgres(answer, text)
        if self.system:
            self.judge_hints()
            self.judge_php()
            for step in (terrapin, marked, libraries):
                step(self.patches, self.system, self.ip, self.answers, self.out)
            self.judge_started()
            self.judge_kernel()
        self.lower_certainty()
        self.judge_by_update()
        return self.out

    # ---- which release it is ----

    def vote_by_dates(self):
        for answer, versions, text in self.answers:
            program = lambda source: (answer["port"], family(source))  # noqa: E731
            for system, source, _ in dated(self.patches, spoken(answer)):
                self.votes[system] += 50
                self.dates.add(system)
                self.speak[system].add(program(source))
            for system in SYSTEMS:
                for source in BUILT:
                    version = built(self.patches.get(system, {}).get(source, {}), text)
                    if (source, upstream(version or "")) in versions:
                        self.speak[system].add(program(source))

    def vote_by_versions(self):
        foreign = any(re.search(OTHERS, text) for _, _, text in self.answers)
        for answer, versions, text in self.answers:
            for source, version in versions:
                for system in SYSTEMS:
                    # What stands at other ports can run in a container.
                    is_itself = source == "openssh" and answer["port"] == 22 and not re.search(OTHERS, text)
                    self.vote_by_version(system, answer, source, package(version), is_itself)
            for system, about in SYSTEMS.items():
                if about.family.encode() in spoken(answer):
                    self.votes[system] += 5
                    if not foreign:
                        self.words.add(system)

    def vote_by_version(self, system, answer, source, version, is_itself):
        if is_itself and SYSTEMS[system].backport in version:
            self.votes[system] += 10000  # only the computer itself: a single program can be left from before an upgrade
            self.proof.add(system)
        for name in (source, source + "-" + ".".join(version.split(".")[:2])):
            about = self.patches.get(system, {}).get(name, {})
            known, past = ({plain(v) for v in about.get(word, [])} for word in ("versions", "past"))
            same_upstream = upstream(version) in {upstream(v) for v in known}
            if "-" not in version or plain(version) not in known | past:
                self.votes[system] += 3 * same_upstream
                continue
            self.votes[system] += 100 if plain(version) in known else 50 + 3 * same_upstream
            self.votes[system] += 10000 * is_itself
            self.proof.add(system)
            if not through(answer, source):
                self.speak[system].add((answer["port"], family(source)))

    def choose_system(self):
        best = self.votes.most_common(2)
        if best and (len(best) == 1 or best[0][1] > best[1][1]) and best[0][0] in self.proof | self.dates | self.words:
            self.system = best[0][0]

    def confirm_by_ssh(self):
        """Each release has its own version of OpenSSH. Another one means another release, whatever a date or a word says:
        Debian gives updates for two releases the same date. The server at port 22 decides, or else one that names its
        whole package: another one can run in a container."""
        # {how much it counts: {whether it fits, or None for a package that somebody changed}}
        fitting = collections.defaultdict(set)
        for answer, versions, text in self.answers:
            for source, version in versions:
                if source == "openssh" and self.system and not re.search(OTHERS, text):
                    version = package(version)
                    weight = 2 if answer["port"] == 22 else 1 if "-" in version else 0
                    fitting[weight].add(
                        self.fits_release(version)
                        or (None if "-" in version and is_own_ssh(self.patches, self.system, version) else False)
                    )
        if fitting:
            best = fitting[max(fitting)]
            self.confirmed = best == {True}
            # Changed by Ubuntu Pro or by hand: the release is known, but not what else was changed.
            self.system = None if False in best else self.system

    def fits_release(self, version):
        form = stem if "-" in version else upstream
        known = self.patches[self.system].get("openssh", {}).get("versions", [])
        return SYSTEMS[self.system].backport in version or form(version) in {form(v) for v in known}

    def find_strangers(self):
        """Something here comes from another release: an exact package that only that one has, or an SSH server with a package
        that the chosen one never had. Then a part of it is a container or another computer, and nobody knows which."""
        if not self.system:
            return
        self.apart = any(
            self.is_strange(source, package(version), text)
            for _, versions, text in self.answers
            for source, version in versions
        )
        others = [family.encode() for family in FAMILIES if family != SYSTEMS[self.system].family]
        for answer, _, text in self.answers:
            self.apart = self.apart or any(self.names_family(answer, text, word) for word in others)

    def is_strange(self, source, version, text):
        if "-" not in version or SYSTEMS[self.system].backport in version:
            return False
        if re.search(r"~bpo\d", version):
            return True
        abouts = {system: self.patches.get(system, {}).get(source, {}) for system in SYSTEMS}
        homes = {
            system
            for system, about in abouts.items()
            if plain(version) in {plain(v) for v in [*about.get("versions", []), *about.get("past", [])]}
        }
        if self.system in homes or source == "openssh" and is_own_ssh(self.patches, self.system, version):
            return False
        if source == "openssh":
            return bool(homes) or not re.search(OTHERS, text)
        return bool(homes) or is_foreign(self.patches, self.system, source, version)

    @staticmethod
    def names_family(answer, text, word):
        """Only where the package writes the name itself: ProFTPD on Ubuntu says "(Debian)\" """
        wide = b"".join(b"\0%c" % letter for letter in word)
        return (
            re.search(NAMED % (word, word, word), b"\n" + spoken(answer))
            or re.search(TOMCAT % word, text)
            or answer["port"] == 445
            and re.search(SAMBA % wide, text)
        )

    # ---- what each program lacks ----

    def judge(self, source, version, *others):
        return judge(self.patches, self.system, source, version, *others)

    def judge_versions(self):
        for answer, versions, text in self.answers:
            port = answer["port"]
            for source, version in versions:
                is_others = re.search(OTHERS, text) and "-" not in version
                said = judge(self.patches, None if is_others else self.system, source, package(version))
                if said["kind"] == "upstream":
                    cautious(said)
                if through(answer, source):
                    said["through"] = True
                if source.startswith("tomcat") and port not in self.own:
                    if any(
                        (source, version) in more and other["port"] in self.own
                        for other, more, _ in self.answers
                        if other["port"] != port
                    ):
                        continue  # the same one stands at its own port
                    # its computer can be another one
                    said.update(open=set(), likely=set(), maybe=said["open"] | said["likely"] | said["maybe"], group=[])
                self.out[self.ip, port, source] = said

    def judge_dates(self, answer, versions):
        """The date of a file names the package exactly. Where the server also shows a version, both must agree."""
        named = dated(self.patches, spoken(answer))
        releases = collections.Counter(source for _, source in {(system, source) for system, source, _ in named})
        for home, source, version in named:
            fits = all(
                s == source and starts(upstream(version), upstream(package(v) + "-0"))
                for s, v in versions
                if family(s) == family(source)
            )
            if home != self.system or not fits:
                continue
            said = dict(self.judge(source, version), how="date")
            if not self.confirmed or releases[source] > 1:  # other releases can have this date
                said = dict(
                    cautious(said), kind=said["kind"] if self.confirmed else "unsure", shared=releases[source] > 1
                )
            port = answer["port"]
            # The web pages of RabbitMQ say what runs at its main port, if the version there is the same. Something in front
            # of them does not show.
            if port in MAIN:
                cautious(said)
                main = self.out.get((self.ip, MAIN[port], source))
                port = MAIN[port] if main and starts(upstream(version), main["version"]) else port
            self.out[self.ip, port, source] = said

    def judge_builds(self, answer, versions, text):
        for source in BUILT:
            version = built(self.patches[self.system].get(source, {}), text)
            if version and (source, upstream(version)) in versions:
                said = dict(self.judge(source, version), how="build")
                if not self.confirmed:  # another release can have the same package
                    said = dict(cautious(said), kind="unsure")
                self.out[self.ip, answer["port"], source] = said

    def judge_postgres(self, answer, text):
        """An error names the line of the source code."""
        line = re.search(rb"F(?:postmaster|backend_startup)\.c\0L(\d+)", text)
        for source in self.patches[self.system] if line else ():
            if source.startswith("postgresql-"):
                same = self.patches.get("postgres lines", {}).get(source[11:], {}).get(line.group(1).decode())
                if same:
                    said = dict(cautious(self.judge(source, *same)), how="line")
                    if len(same) > 1:
                        said["version"] = ""  # nobody knows which of them it is
                    self.out[self.ip, answer["port"], source] = said

    def has_family(self, port, source):
        return any(p == port and family(s) == family(source) for _, p, s in self.out)

    def judge_release(self, port, source, least, below):
        """The program shows only what it is: then it can be each package of the release."""
        if not self.has_family(port, source):
            said = release(self.patches, self.system, source, least, below)
            if said:
                self.out[self.ip, port, source] = said

    def judge_hints(self):
        for answer, _, text in self.answers:
            for source, least, below in hinted(answer, text, self.patches[self.system]):
                if not source.startswith("tomcat") or answer["port"] in self.own:
                    self.judge_release(answer["port"], source, least, below)

    def judge_php(self):
        for port in behind(self.answers):
            for source in self.patches[self.system]:
                if re.fullmatch(r"php\d\.\d", source):
                    self.judge_release(port, source, None, None)

    def judge_started(self):
        """What came out after the program started cannot be in it."""
        for answer, _, text in self.answers:
            for (_, port, source), said in self.out.items():
                if port != answer["port"] or said["kind"] != "upstream" or "group" not in said:
                    continue
                about = self.patches[self.system].get(source, {})
                begun = started(answer, text, source, about)
                # some get it before its day
                late = {c for c in said["maybe"] if begun and about["made"].get(about["fixed"].get(c), 0) > begun}
                said.update(likely=said["likely"] | late, maybe=said["maybe"] - late)

    def judge_kernel(self):
        running = {True: set(), False: set()}  # {whether another server brought it: kernels}
        for answer, _, text in self.answers:
            # Some servers in front only write the names in the head in small letters.
            passed = answer["question"] == "http /metrics" and (
                re.search(PASSED, b"\n" + spoken(answer)) or b"\nContent-Type:" not in spoken(answer)
            )
            running[bool(passed)] |= kernels(answer, text)
        own = running[False]
        for version, flavour in sorted(own or running[True]):
            for source, about in self.patches[self.system].items():
                fits = (
                    source == "linux" or source.startswith("linux-hwe")
                    if flavour == "generic"
                    else re.sub(r"-[\d.]+$", "", source) == "linux-" + flavour
                )
                if fits and version in {*about["versions"], *about.get("past", [])}:
                    self.add_kernel(source, version, is_own=len(own) == 1)

    def add_kernel(self, source, version, is_own):
        said = self.judge(source, version)
        said.update(open=set(), likely=said["open"] | said["likely"])  # a kernel can be patched while it runs
        if not is_own:  # of a computer behind this one, or one of several
            said.update(likely=set(), maybe=said["likely"] | said["maybe"], through=True)
            said["maybe"] |= self.out.get((self.ip, 0, source), said)["maybe"]
        self.out[self.ip, 0, source] = said

    # ---- how certain it is ----

    def lower_certainty(self):
        for said in self.out.values():
            # an exact package may be in a container: it says nothing about the other services
            if not self.confirmed or self.apart:
                said.update(likely=set(), maybe=said["maybe"] | said["likely"])
            if self.system not in self.proof:
                said.update(likely=set(), open=set(), maybe=said["maybe"] | said["likely"] | said["open"])
                said["kind"] = "unsure" if said["kind"] == "exact" else said["kind"]

    def judge_by_update(self):
        """Without SSH everything can be in containers. Two programs that name this release speak for the computer, one only
        for its own port."""
        speak = self.speak[self.system]
        ports = {port for port, _ in speak}
        programs = [{port for port, program in speak if program == name} for name in {name for _, name in speak}]
        several = any(not a & b for a in programs for b in programs)
        whole = not self.apart and (self.system in self.proof and self.confirmed or several)
        # Debian often makes an update for two releases in the same second. If another release shows itself, a date can be of that one.
        if ports and not (self.apart and self.system not in self.proof):
            guess(
                self.patches,
                self.system,
                [(port, source, said) for (_, port, source), said in self.out.items() if whole or port in ports],
            )


def read(raw, patches):
    """{(address, port, kind): {"system", "source", "version", "kind", "open", "maybe", "newest"}}"""
    patches = {**{system: {} for system in SYSTEMS}, **patches}  # a file can lack a release
    hosts = collections.defaultdict(list)
    for answer in raw:
        if answer.get("answers"):
            answer = shorter(answer)
        # a closed port is an answer too
        if any(answer.get("answers", [])) or answer.get("answers") and "closed" in answer:
            hosts[answer["ip"]].append((answer, *shown(answer)))
    out = {}
    for ip, answers in hosts.items():
        out.update(Computer(patches, ip, answers).read())
    return out


def hinted(answer, text, sources):
    """[(source, at least, below)] of a program that shows only what it is"""
    done = set()
    for ports, pattern, source, least, below in HINTS:
        if (
            source not in done
            and (answer["kind"] == "tcp" if ports is None else SAFE.get(answer["port"], answer["port"]) in ports)
            and re.search(pattern, text if ports or b"Server" not in pattern else spoken(answer) + b"\r", re.S)
        ):
            done.add(source)
            yield from (
                (name, least, below)
                for name in sources
                if name == source or source == "postgresql" and family(name) == source
            )


# A fix can change an answer. Found by reading the fixes and by asking each package of a release, month by month, the same questions.
# (name of the BORDER in the files of the systems, source, name of the question, number of the answer (None: all together), what
#  the whole must show, answer before, answer after, whether nothing else can change the answer: no setting, and no program
#  between that swallows something; else it only helps the guess)
DNS_FINE = rb"^..\x124.[\x00\x05\x10\x15\x20\x25\x80\x85\x90\x95\xa0\xa5]"
WITHIN = rb"(?:(?!\nHTTP/1\.|(?<!\r)\n<!doctype).)*?"  # not beyond the first answer, which is the control
# The second part is there where the owner set a time limit.
RULED = (
    rb"\A(?:.{4})?(?:\x04\0\0\(.{4})?[\x1e\x20]\0\0\nUnknown filter rule: `?lab rule'?\n.\0\0\nrsync error: syntax or usage error \(code 1\) at exclude\.c\(%s\) "
    rb"\[sender=%s\]\n(?:\x04\0\0\]\x01\0\0\0)?\Z"
)
REFUSED = rb"\A(?:.{4})?\x1b\0\0\x08ERROR: module is read only\n.\0\0\x08rsync error: syntax or usage error \(code 1\) at main\.c\(%s\) \[Receiver=%s\]\n\Z"
# The whole answer of Unbound about localhost, for other programs make theirs even too: 54 bytes without any option, or 468 with zeros
LOCAL = rb"\x12%s\x85\x80\x00\x01\x00\x01\x00\x00\x00\x01\x09localhost\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x2a\x30\x00\x04\x7f\x00\x00\x01\x00\x00\x29\x04\xd0\x00\x00\x00\x00"
SHORT, LONG = rb"\x00\x36" + LOCAL + rb"\x00\x00", rb"\x01\xd4" + LOCAL + rb"\x01\x9e\x00\x0c\x01\x9a\x00{410}"
EVEN = rb"^\x00.\x124.{0,60}unbound %s" + SHORT % rb"5" + LONG % rb"6"
# a call refused for the way to sign in, and why
DENIED = rb"^\x80\x00\x00\x14\x11{4}\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01"
# The whole answers of Unbound about localhost, and the whole refusal of a wrong question.
CROWD_FINE = SHORT
CROWD_BAD = rb"\x00\x26\x12%s\x81\x81\x00\x01\x00\x00\x00\x00\x00\x01\x09localhost\x00\x00\x01\x00\x01\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
# Dovecot from elsewhere greets in another way. The package of Debian 13 does not name the family, so there the rule is never
# sure. A container of another release of the same family looks the same.
DOVECOT_GREETING = {"family": rb"Dovecot \(%s\)"}
CACHED = {"cached": CACHE}  # an answer out of the memory of a program in front can be an old one, and tells nothing
UNFRAMED = rb"(?:(?!\r\n\r\n|X-Frame-Options|Content-Security-Policy).)*"
VARNISH_PORT = {"port": 6081}  # only sure there: at other ports a program in front can repair the broken question
MARKS = [
    ("DOVECOT_NOOP", "dovecot", "capability", None, rb"", rb"\nd OK", rb"\nd BAD", True, DOVECOT_GREETING),
    (
        "DOVECOT_DEEP",
        "dovecot",
        "capability",
        None,
        rb"",
        rb"\ne BAD Missing",
        rb"\ne BAD Too many",
        True,
        DOVECOT_GREETING,
    ),
    ("BIND_CLASS", "bind9", "class", 0, rb"", rb"^..\x124.[\x05\x15\x85\x95]", rb"^..\x124.[\x01\x11\x81\x91]", True),
    # Only the fixed one leaves the addresses of the name servers out. A setting can do that too, so that tells nothing.
    (
        "BIND_ANY",
        "bind9",
        "any",
        0,
        rb"",
        rb"^..\x124[\x84-\x87][\x00\x10\x20\x80\x90\xa0]\x00\x01\x00[\x01-\x09]\x00.\x00[\x01-\x09]\x09localhost\x00\x00\xff",
        rb"(?!)",
        True,
    ),
    ("BIND_LABELS", "bind9", "labels", 1, rb"^\n" + DNS_FINE[1:], DNS_FINE, rb"^..\x124.[\x01\x11\x81\x91]", True),
    ("BIND_CHAIN", "bind9", "chain", 1, rb"^\n" + DNS_FINE[1:], DNS_FINE, rb"^..\x124.[\x01\x11\x81\x91]", True),
    # All answers come together: the version, one without the wish, and two with it.
    (
        "UNBOUND_PADDING_1_19",
        "unbound",
        "padding",
        1,
        rb"",
        EVEN % rb"1\.19\.2" + LONG % rb"7" + rb"$",
        EVEN % rb"1\.19\.2" + SHORT % rb"7" + rb"$",
        True,
    ),
    (
        "UNBOUND_PADDING_1_22",
        "unbound",
        "padding",
        1,
        rb"",
        EVEN % rb"1\.22\.0" + LONG % rb"7" + rb"$",
        EVEN % rb"1\.2[26]\.\d" + SHORT % rb"7" + rb"$",
        True,
    ),
    # A wrong option behind a hundred others: the fix no longer reads that far. One behind 99 others is refused by both.
    (
        "UNBOUND_CROWD",
        "unbound",
        "crowd",
        2,
        rb"^\n" + CROWD_FINE % rb"\x35" + rb"\n+" + CROWD_BAD % rb"\x36" + rb"\n",
        rb"^" + CROWD_BAD % rb"\x37" + rb"$",
        rb"^" + CROWD_FINE % rb"\x37" + rb"$",
        True,
    ),
    # The fix turns the old way to sign in off, whatever is in it. That part is another program of the same package.
    ("KRB5_FLAVOUR", "krb5", "flavour", 0, rb"", DENIED + rb"\x00\x00\x00\x01$", DENIED + rb"\x00\x00\x00\x02$", True),
    ("EXIM_LITERAL", "exim4", "literal", 2, rb"^\n220[^\n]*\n+501", rb"^250", rb"^501", True),
    ("PROFTPD_QUOTED", "proftpd-dfsg", "quoted", 2, rb"\n200 NOOP", rb"^200 NOOP", rb"^500", True),
    (
        "POSTFIX_CHUNK",
        "postfix",
        "chunk",
        3,
        rb"SIZE 10240000\r.{0,2000}\n503 5\.5\.1",
        rb"^$",
        rb"^503 5\.5\.1",
        False,
    ),
    # Without the fix there is no limit to the number of lines. With it the limit is 1000, and an owner who sets a higher one looks like one without it.
    # A program behind it can refuse too, but not with the page of nginx. Another nginx behind it could.
    (
        "NGINX_HEADS",
        "nginx",
        "heads",
        1,
        rb"^\nHTTP/1\.1 (?:[23]\d\d|40[1-9]) " + WITHIN + rb"\nServer: nginx",
        rb"^HTTP/1\.1 (?:[23]\d\d|40[1-9]) .*?\nServer: nginx",
        rb"^HTTP/1\.1 400 [^\r\n]{0,80}\r\nServer: nginx[^\r\n]{0,80}\r\n(?:[^\r\n]{1,200}\r\n){0,12}\r\n<html>.{0,600}<center>nginx",
        False,
        CACHED,
    ),
    (
        "SQUID_MAIL",
        "squid",
        "http /",
        0,
        rb"",
        rb"mailto:[^\"]{0,300}CacheErrorInfo",
        rb"mailto:[^\"?]{0,300}\"",
        False,
    ),
    (
        "SQUID_LINE_ENDS",
        "squid",
        "transfer",
        0,
        rb"^\nHTTP/1\.1 501 " + WITHIN + rb"\nX-Squid-Error:",
        rb"<pre>GET / HTTP/1\.1\n",
        rb"<pre>GET / HTTP/1\.1\r\n",
        True,
    ),
    (
        "SQUID_TRANSFER",
        "squid",
        "transfer",
        1,
        rb"^\nHTTP/1\.1 501 " + WITHIN + rb"\nX-Squid-Error:",
        rb"^HTTP/1\.1 (?:403|503) .*?\nX-Squid-Error:",
        rb"^HTTP/1\.1 501 .*?\nX-Squid-Error:",
        True,
    ),
    (
        "SQUID_GOPHER",
        "squid",
        "gopher",
        1,
        rb"^\nHTTP/1\.1 400 " + WITHIN + rb"\nX-Squid-Error: ERR_INVALID_URL",
        rb"^HTTP/1\.1 403 .*?\nX-Squid-Error: ERR_ACCESS_DENIED",
        rb"^HTTP/1\.1 400 .*?\nX-Squid-Error: ERR_INVALID_URL",
        True,
    ),
    # the fix forbids other pages to show this one in a frame
    (
        "TRANSMISSION_FRAME",
        "transmission",
        "http /transmission/rpc",
        0,
        rb"",
        rb"^HTTP/1\.1 " + UNFRAMED + rb"\nServer: Transmission\r\n" + UNFRAMED + rb"\r\n\r\n",
        rb"^HTTP/1\.1 (?:(?!\r\n\r\n).)*\nServer: Transmission\r\nX-Frame-Options: SAMEORIGIN\r\n"
        rb"Content-Security-Policy: frame-ancestors 'self'\r\n",
        True,
        CACHED,
    ),
    ("MOSQUITTO_FIRST", "mosquitto", "first", "closed", rb"", rb"open", rb"closed", False),
    # Only a server from before the fix signs with GMAC. One that does not can have a setting against it, so that tells nothing.
    (
        "SAMBA_SIGNING",
        "samba",
        "signing",
        0,
        rb"",
        rb"\x08\x00\x04\x00\x00\x00\x00\x00\x01\x00\x02\x00",
        rb"(?!)",
        True,
    ),
    (
        "TOMCAT_CHUNKED",
        "tomcat10",
        "chunked",
        1,
        rb"^\nHTTP/1\.1 404 \r" + WITHIN + rb"HTTP Status 404",
        rb"^HTTP/1\.1 404 \r.*?HTTP Status 404",
        rb"^HTTP/1\.1 400 \r.*?HTTP Status 400",
        True,
    ),
    (
        "TOMCAT_SHORT",
        "tomcat10",
        "short",
        1,
        rb"^\n<!doctype html" + WITHIN + rb"HTTP Status 404",
        rb"^<!doctype html.*?HTTP Status 404",
        rb"^<!doctype html.*?HTTP Status 400",
        True,
    ),
    (
        "TOMCAT_RANGE",
        "tomcat10",
        "range",
        1,
        rb"^\nHTTP/1\.1 200 \r" + WITHIN + rb"\nAccept-Ranges: bytes",
        rb"^HTTP/1\.1 206 \r",
        rb"^HTTP/1\.1 200 \r",
        True,
    ),
    (
        "RABBITMQ_OVERVIEW",
        "rabbitmq-server",
        "http /js/tmpl/overview.ejs",
        None,
        rb"",
        rb"<%= vhosts\[i\]\.name %>",
        rb"\A(?!.*<%= vhosts\[i\]\.name %>).*<%= fmt_string\(vhosts\[i\]\.name\) %>",
        True,
    ),
    (
        "RABBITMQ_CONNECTION",
        "rabbitmq-server",
        "http /js/tmpl/connection.ejs",
        None,
        rb"",
        rb"<%= connection\.peer_cert_issuer %>",
        rb"<%= fmt_string\(connection\.peer_cert_issuer\) %>",
        True,
    ),
    # The fixed one hangs up here, and silence tells nothing.
    (
        "VARNISH_TWO_HOSTS",
        "varnish",
        "two hosts",
        1,
        rb"^\nHTTP/1\.1 400 Bad Request",
        rb"^HTTP/1\.1 \d.*?\nX-Varnish:",
        rb"(?!)",
        True,
        VARNISH_PORT,
    ),
    (
        "VARNISH_NO_HOST",
        "varnish",
        "no host",
        1,
        rb"^\nHTTP/1\.1 \d" + WITHIN + rb"\nX-Varnish:",
        rb"^HTTP/1\.1 \d.*?\nX-Varnish:",
        rb"^HTTP/1\.1 400 Bad Request\r\n\r\n$",
        True,
        VARNISH_PORT,
    ),
    # Ubuntu 22.04 and 24.04 greet with 31.0 and Debian with 32.0, so there a copy from the other one does not count.
    # The last answer exists only behind the real OK, and must be nothing but the words of rsync: a program of the
    # owner that runs before the transfer can add its own text.
    (
        "RSYNC_3_2_8",
        "rsync",
        "rule",
        5,
        rb"^\n@RSYNCD: 31\.0 sha512",
        RULED % (rb"\d+", rb"3\.2\.7"),
        RULED % (rb"\d+", rb"3\.2\.8"),
        True,
    ),
    (
        "RSYNC_3_5_AFTER_3_2",
        "rsync",
        "rule",
        5,
        rb"^\n@RSYNCD: 32\.0",
        RULED % (rb"\d+", rb"3\.2\.7"),
        RULED % (rb"\d+", rb"3\.5\.0"),
        True,
    ),
    (
        "RSYNC_3_5_AFTER_3_4",
        "rsync",
        "rule",
        5,
        rb"^\n@RSYNCD: 32\.0",
        RULED % (rb"\d+", rb"3\.4\.1"),
        RULED % (rb"\d+", rb"3\.5\.0"),
        True,
    ),
    (
        "RSYNC_LINE_1213_UBUNTU",
        "rsync",
        "rule",
        5,
        rb"^\n@RSYNCD: 31\.0 sha512",
        RULED % (rb"1212", rb"3\.2\.7"),
        RULED % (rb"1213", rb"3\.2\.7"),
        True,
    ),
    (
        "RSYNC_LINE_1213_DEBIAN",
        "rsync",
        "rule",
        5,
        rb"^\n@RSYNCD: 32\.0",
        RULED % (rb"1212", rb"3\.2\.7"),
        RULED % (rb"1213", rb"3\.2\.7"),
        True,
    ),
    (
        "RSYNC_LINE_1159",
        "rsync",
        "refusal",
        4,
        rb"",
        REFUSED % (rb"1150", rb"3\.2\.7"),
        REFUSED % (rb"11(?:59|68)", rb"3\.2\.7"),
        True,
    ),
    (
        "RSYNC_LINE_1168",
        "rsync",
        "refusal",
        4,
        rb"",
        REFUSED % (rb"11(?:50|59)", rb"3\.2\.7"),
        REFUSED % (rb"1168", rb"3\.2\.7"),
        True,
    ),
    (
        "RSYNC_LINE_3_4_1",
        "rsync",
        "refusal",
        4,
        rb"",
        REFUSED % (rb"1150", rb"3\.4\.1"),
        REFUSED % (rb"11(?:59|68)", rb"3\.4\.1"),
        True,
    ),
]


def part_of(answer, text, number):
    """The part of an answer that a mark looks at, or None if there is none"""
    if number is None:
        part = text
    elif number == "closed":
        part = {True: b"closed", False: b"open"}.get(answer.get("closed"), b"")
    else:
        part = base64.b64decode(answer["answers"][number]) if number < len(answer["answers"]) else None
    return None if part == b"" and answer.get("closed") is not False else part


def sign(mark, answer, text):
    """Whether a server answers like the packages "before" a repair or "after" it, or None if this tells nothing"""
    _, _, question, number, whole, old, new, _, *special = mark
    part = part_of(answer, text, number) if answer["question"] == question else None
    if (
        part is None
        or not re.search(whole, text, re.S)
        or special
        and "cached" in special[0]
        and re.search(special[0]["cached"], text)
    ):
        return None
    before, after = (bool(re.search(pattern, part, re.S)) for pattern in (old, new))
    return None if before == after else "before" if before else "after"


def fitting(patches, system, mark, which, versions):
    """Those of the versions that answer like this"""
    last, first = SYSTEMS[system].borders[mark[0]]
    about = patches[system][mark[1]]
    real = {*about["versions"], *about.get("past", []), *about["fixed"].values()}
    return [v for v in versions if v in real and (older(v, first) if which == "before" else older(last, v))]


def is_sure(mark, system, answer, answers):
    """Whether nothing else than the package itself can answer like this"""
    special = mark[8] if len(mark) > 8 else {}
    if not mark[7] or special.get("port", answer["port"]) != answer["port"]:
        return False
    names = special.get("family")
    return not names or any(
        a["port"] == answer["port"] and re.search(names % SYSTEMS[system].family.encode(), text)
        for a, _, text in answers
    )


def marked(patches, system, ip, answers, out):
    """Takes away the packages that answer in another way than this server did."""
    for mark in (mark for mark in MARKS if mark[0] in SYSTEMS[system].borders):
        for answer, _, text in answers:
            said = out.get((ip, MAIN.get(answer["port"], answer["port"]), mark[1]))
            which = (
                sign(mark, answer, text)
                if said and said["kind"] in ("release", "upstream") and said.get("group")
                else None
            )
            if not which:
                continue
            sure = is_sure(mark, system, answer, answers)
            same = fitting(patches, system, mark, which, said.get("group" if sure else "weak", said["group"]))
            if same and not sure:
                said["weak"] = same
            elif same:
                about = patches[system][mark[1]]
                missing = {cve: [misses(about, cve, v) for v in same] for cve in about["fixed"]}
                said.update(
                    how="mark",
                    group=sorted(same),
                    open=set(),
                    likely={c for c, m in missing.items() if all(m)},
                    maybe={c for c, m in missing.items() if any(m) and not all(m)},
                )


# (name of the BORDER, package, question, services that use it, what comes before the last answer, answer before, answer after)
LIBRARIES = [
    (
        "OPENSSL_LIBRARY",
        "openssl",
        "library",
        r"postfix|apache2|nginx",
        rb"(?s)^\x16\x03\x03.*\x0e\x00\x00\x00$",
        rb"^\x15\x03\x03\x00\x02\x02\x50",
        rb"^\x15\x03\x03\x00\x02\x02\x14",
    ),
    (
        "OPENSSL_ZERO",
        "openssl",
        "library zero",
        r"postfix|apache2|nginx",
        rb"^(?:220 |$)",
        rb"^\x15\x03\x03\x00\x02\x02\x50",
        rb"^\x15\x03\x03\x00\x02\x02\x2f",
    ),
    # nginx takes this for HTTP. The new answer is silence, which tells nothing.
    (
        "OPENSSL_PLAIN",
        "openssl",
        "library plain",
        r"postfix|apache2",
        rb"^(?:220 |$)",
        rb"^\x15\x03\x03\x00\x02\x02\x16",
        rb"(?!)",
    ),
]


UNKNOWN = {rule for about in SYSTEMS.values() for rule in about.borders} - {rule[0] for rule in MARKS + LIBRARIES}
if UNKNOWN:  # a wrong name must not look like a release without this rule
    raise ValueError("src/systems: there is no rule %s" % ", ".join(sorted(UNKNOWN)))


def library_sign(rule, answer):
    """The same for the last answer to a question that the library answers"""
    _, _, question, _, ready, old, new = rule
    parts = [b""] + [base64.b64decode(a) for a in answer.get("answers") or ()]
    if answer["question"] != question or len(parts) < 2 or not re.search(ready, parts[-2]):
        return None
    return "before" if re.search(old, parts[-1]) else "after" if re.search(new, parts[-1]) else None


def libraries(patches, system, ip, answers, out):
    """The library that a service uses for TLS, at port 0. Only services that name this release, or whose exact
    package is known, count, for a container has its own library; one of the same release looks the same. A service that
    was not started again still has the old one, so the newest answer counts: this is what runs, not what is installed.
    """
    home, groups = SYSTEMS[system], {}
    for rule in LIBRARIES:
        border, source, _, users, *_ = rule
        seen = set()
        for answer in (a for a, _, _ in answers if border in home.borders and library_sign(rule, a)):
            mine = [
                said for (i, p, s), said in out.items() if i == ip and p == answer["port"] and re.fullmatch(users, s)
            ]
            named = (
                any(said["kind"] == "exact" and not said.get("shared") for said in mine)
                or any(
                    a["port"] == answer["port"] and re.search(home.greeting.encode(), spoken(a)) for a, _, _ in answers
                )
                and not any(
                    said.get("unknown")
                    # older releases show Postfix in the same way
                    or said["source"] == "postfix" and not home.own_postfix and said.get("limits") == (None, None)
                    for said in mine
                )
            )
            # the library is that of the program in front
            named = named and not any(
                a["port"] == answer["port"] and re.search(CACHE, b"\n" + spoken(a)) for a, _, _ in answers
            )
            if mine and named:
                seen.add(library_sign(rule, answer))
        said = release(patches, system, source, None, None) if seen and source in patches[system] else None
        if said:
            (last, first), known = home.borders[border], groups.get(source, said["group"])
            same = [v for v in known if (older(last, v) if "after" in seen else older(v, first))]
            # services with two libraries: the newer one
            groups[source] = same or [v for v in said["group"] if older(last, v)] or known
    for source, same in groups.items():
        about, said = patches[system][source], release(patches, system, source, None, None)
        missing = {cve: [misses(about, cve, v) for v in same] for cve in about["fixed"]}
        out[ip, 0, source] = dict(
            said,
            how="mark",
            group=sorted(same),
            likely={c for c, m in missing.items() if all(m)},
            maybe={c for c, m in missing.items() if any(m) and not all(m)},
        )


def release(patches, system, source, least, below):
    """The known packages of the release within the limits are possible. Lists of security updates do not name all others."""
    about = patches[system][source]
    # Ordinary updates are not in the lists of security updates, so each version that brings a fix counts too, unless it is older than the release.
    same = [
        v
        for v in {
            *about["versions"],
            *about.get("past", []),
            *(f for f in about["fixed"].values() if any(older(v, f) for v in about["versions"])),
        }
        if (least is None or not older(upstream(v), least)) and (below is None or older(upstream(v), below))
    ]
    if not same:
        return None
    missing = {cve: [misses(about, cve, v) for v in same] for cve in about["fixed"]}
    return {
        "system": system,
        "source": source,
        "version": "",
        "kind": "release",
        "group": sorted(same),
        "limits": (least, below),
        "open": set(),
        "likely": {c for c, m in missing.items() if all(m)},
        "maybe": {c for c, m in missing.items() if any(m) and not all(m)},
    }


def direct(answers):
    """The ports where Tomcat itself answers. It takes the oldest form of a question, without a version, and most servers that could stand before it do not.
    An nginx that was told to hide its name does, and nothing shows that."""
    own = {
        a["port"]
        for a, _, _ in answers
        if a["question"] == "short"
        and a["answers"]
        and re.match(rb"(?i)<!doctype html.*?HTTP Status 4", base64.b64decode(a["answers"][0]), re.S)
    }
    return own - {a["port"] for a, _, _ in answers if a["port"] in own and re.search(PASSED, b"\n" + spoken(a))}


def behind(answers):
    """Ports of an Apache with PHP that no page shows. The packages of PHP forbid names that end in .phps, whether the file is there or not.
    They also give it the names that end in .phar: inside Apache it says that such a file is not there, where Apache itself
    answers OPTIONS for any name, and for PHP-FPM the list of what is allowed is empty."""
    state = {
        (a["port"], a["question"]): re.match(rb"\nHTTP/1\.\d (\d+)", text)
        for a, _, text in answers
        if re.search(rb"\nServer: Apache", spoken(a))
    }
    ports = {
        port
        for (port, question), found in state.items()
        if question == "http /lab.phps"
        and found
        and found.group(1) == b"403"
        and state.get((port, "http /lab-not-there"))
        and state[port, "http /lab-not-there"].group(1) == b"404"
    }
    for answer, _, _ in answers:
        parts = [re.split(rb"\r?\n\r?\n", base64.b64decode(a))[0] + b"\r" for a in answer.get("answers", [])]
        if (
            answer["question"] == "allowed"
            and len(parts) == 2
            and all(re.search(rb"\nServer: Apache", p) for p in parts)
            and re.match(rb"HTTP/1\.1 200 .*?\nAllow: [A-Z]", parts[0], re.S)
        ):
            if re.match(rb"HTTP/1\.1 (?:404 |200 .*?\nAllow: *\r)", parts[1], re.S):
                ports.add(answer["port"])
    return sorted(ports)


def offered(text):
    """Whether the list for the key exchange is whole: the one of the host keys follows it."""
    begin = re.search(rb"diffie-hellman|mlkem", text)
    return bool(begin and re.search(rb"rsa-sha2|ssh-ed25519|ecdsa-sha2", text[begin.end() :]))


def terrapin(patches, system, ip, answers, out):
    """A server without the fix of CVE-2023-48795 does not offer "kex-strict": this parts the packages of one version of OpenSSH
    and of Dropbear, which sends its list without a question."""
    for source, (answer, _, text) in ((source, one) for source in ("openssh", "dropbear") for one in answers):
        about, said = patches[system].get(source, {}), out.get((ip, answer["port"], source))
        fix = about.get("fixed", {}).get("CVE-2023-48795")
        if fix and said and said["kind"] == "upstream" and "group" in said and offered(text):
            strict = b"kex-strict-s" in text
            same = [
                v
                for v in {*about["versions"], *about.get("past", [])}
                if v in said["group"] and older(v, fix) != strict
            ]
            if same:
                missing = {cve: [misses(about, cve, v) for v in same] for cve in about["fixed"]}
                said.update(
                    how="key exchange",
                    group=sorted({said["version"], *same}),
                    open=set(),
                    likely={c for c, m in missing.items() if all(m)},
                    maybe={c for c, m in missing.items() if any(m) and not all(m)},
                )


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


# How a package of SSH can end that somebody changed. Everything else counts as made for another release: there is no end of
# ways to write that down.
CHANGED = r"(?:\+b\d+)?(?:[.+~](?i:(?:fips|esm)\d*|(?:local|ppa)\d?)(?:\.\d+)*)*\Z"


def is_own_ssh(patches, system, version):
    """Whether an SSH package belongs to this release, also when somebody changed it: 3ubuntu0.10+Fips1"""
    begins = {stem(v) for v in patches.get(system, {}).get("openssh", {}).get("versions", [])}
    return bool(re.search(SYSTEMS[system].ssh + CHANGED, version)) or any(
        version.startswith(b) and re.search(SYSTEMS[system].ssh_end + CHANGED, version[len(b) :]) for b in begins
    )


# What in a version names a release. Who builds a package again for another release adds its name at the end, so the last one counts.
MARK = r"(?i:(?<![a-z0-9])(?:deb(?:ian)?|bpo)\d+|(?:[.~+_]|[-~+](?:ubuntu|ubu|u)|bpo|ppa|local)(?:1[4-9]|2\d)\.?(?:04|10)(?!\d)|(?<![a-z])(?:trusty|xenial|bionic|focal|groovy|hirsute|impish|jammy|kinetic|lunar|mantic|noble|oracular|plucky|questing|resolute|stretch|buster|bullseye|bookworm|trixie|forky|sid|kali)(?![a-z])|[._~](?:el|fc)\d+(?![a-z]))"


def followers(system, version):
    """How the updates of a package begin. Ubuntu leaves out what it added to build a package again, and one that it had not
    changed gets "ubuntu0": -2build1 -> -2ubuntu0.1"""
    base = re.sub(r"build[\d.]+$", "", plain(version))
    return {stem(base), base + "ubuntu0"} if SYSTEMS[system].family == "Ubuntu" else {stem(base)}


def is_foreign(patches, system, source, version):
    """Whether a package other than OpenSSH was made for another release. One that is not known can also come from the
    project itself: only a name tells, or "ubuntu" in a version that this release never had."""
    end = version[version.index("-") :]
    if re.search(MARK, end):
        return not re.search("(?i:" + SYSTEMS[system].mark + ")(?!.*" + MARK + ")", end)
    about = patches.get(system, {}).get(source, {})  # a package that never had a repair is not in the data
    return (
        bool(re.search(r"ubuntu\d", end))
        and stem(re.sub(r"(?i)(?:[.+~](?:fips|esm|local|ppa)\d*(?:\.\d+)*)+$", "", version))
        not in {begin for v in about.get("versions", []) for begin in followers(system, v)}
        and bool(about or source.startswith("php"))
    )


# The server of RabbitMQ writes the names in the head in small letters. HAProxy does that too, with those of any server behind
# it, so in other answers they do not count.
RABBITMQ_DATE = rb"\nlast-modified: ([^\r\n]{1,99})\r\nserver: Cowboy\b"


def dated(patches, text):
    """[(system, source, version)] for the dates of files (Last-Modified) that are the date of a package, newest last"""
    out, stamps, rabbit = [], set(), re.findall(RABBITMQ_DATE, text)
    server = re.search(rb"\nServer: ([A-Za-z]+)", text)
    server = "rabbitmq" if rabbit else server and server.group(1).decode().lower()
    if re.search(CACHE, text):
        return out  # the file may come from another computer
    dates = set(rabbit or re.findall(rb"Last-Modified: ([^\r\n]{1,99})", text))
    for date in dates if len(dates) < 10 else ():
        with contextlib.suppress(ValueError, TypeError):
            stamps.add(int(email.utils.parsedate_to_datetime(date.decode()).timestamp()))
    for stamp in map(str, sorted(stamps)):
        for system in SYSTEMS:
            for source, about in patches.get(system, {}).items():
                if stamp in about.get("dates", {}) and (not server or server in source):
                    out.append((system, source, about["dates"][stamp]))
    return out


def judge(patches, system, source, version, *others):
    result = {
        "system": system,
        "source": source,
        "version": version,
        "kind": "upstream",
        "open": set(),
        "likely": set(),
        "maybe": set(),
    }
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
        same = [
            v
            for v in {*about["versions"], *about.get("past", [])}
            if upstream(v) in others or starts(upstream(v), version)
        ]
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
