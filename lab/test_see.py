"""Programs that do not come from the distribution must never count as its packages.

  python3 lab/test_see.py PATCHES [CASES.json]

It writes all the answers to CASES.json, so that tests/same.py can look whether the program judges them like lab/see.py.
"""

import base64
import bz2
import collections
import datetime
import email.utils
import io
import json
import lzma
import re
import socket
import struct
import sys
import threading
import time
import types
import urllib.error
import zipfile
from email.utils import formatdate

import examples
import patches as data
import see
from ask import (
    CROWD,
    FLAVOUR,
    HEADS,
    PADDING,
    PICTURE,
    RULE,
    SHARES,
    SLOW,
    TCP,
    needed,
    open_new,
    read_here,
    tcp,
    write_here,
)

HTTP = b"HTTP/1.1 200 OK\r\n"
UBUNTU, DEBIAN12, DEBIAN13 = (
    b"SSH-2.0-OpenSSH_%s\r\n" % v for v in (b"8.9p1 Ubuntu-3ubuntu0.1", b"9.2p1 Debian-2+deb12u3", b"10.0p2 Debian-7")
)
# The start of the answer of Samba 4.15.5: the version 6.1 (build 0, revision 15) and then the names
PACKED = lzma.compress(bytes(range(256)) * 400)
SAMBA = b"NTLMSSP\0\2\0\0\0" + bytes(36) + b"\6\1\0\0\0\0\0\x0f" + b"\2\0\2\0A\0\4\0\2\0\0\0\3\0\2\0a\0"


CASES = []  # the answers of each call


def judge(raw, patches):
    CASES.append(raw)
    return see.read(raw, patches)


def http(server, more=b""):
    return HTTP + b"Server: " + server + b"\r\n" + more


def ask(patches, *answers, time=0):
    """Answers as (port, question, text)"""
    return judge(
        [
            {
                "ip": "a",
                "port": p,
                "kind": "tcp",
                "question": q,
                "time": time,
                "answers": [base64.b64encode(t).decode() for t in ts],
            }
            for p, q, *ts in answers
        ],
        patches,
    )


def wishes(question):
    """[(number, options, places of the wish for an even length)] for each question with EDNS"""
    data, out = question[1][1], []
    while data:
        size = struct.unpack(">H", data[:2])[0]
        q, data = data[2 : 2 + size], data[2 + size :]
        assert q[2:4] == b"\1\0" or not q[11]  # a question, not an answer
        if q[11]:  # has EDNS
            options = q[12 + 15 + 11 :]
            kinds = []
            while options:
                kind, length = struct.unpack(">HH", options[:4])
                kinds, options = kinds + [kind], options[4 + length :]
            out.append((struct.unpack(">H", q[:2])[0], len(kinds), [n for n, kind in enumerate(kinds) if kind == 12]))
    return out


GOT = []


def ask_rsync(answer, question="rule"):
    """(number of lines that rsync got for the folder, whether the words of the request were among them)"""
    got, server = GOT, socket.create_server(("127.0.0.1", 0))

    def serve():
        for _ in range(2):
            with server.accept()[0] as sock:
                sock.sendall(b"@RSYNCD: 31.0 md5\n")
                lines = sock.makefile("rb")
                got[:] = [lines.readline(), lines.readline()]
                if got[1] == b"#list\n":
                    sock.sendall(b"files          \tx\n@RSYNCD: EXIT\n")
                    continue
                sock.sendall(b"@RSYNCD: " + answer + b"\n")
                sock.settimeout(8)
                while more := sock.recv(999):
                    got.append(more)
                    sock.sendall(b"x")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    tcp("127.0.0.1", server.getsockname()[1], question, dict(TCP[873])[question])
    thread.join(9)
    server.close()
    return len(got), any(b"--server" in x for x in got)


def special(patches):
    """Rules that need the name of the question or a clock. Returns the number of wrong ones."""
    forbidden, missing = (
        b"HTTP/1.1 %s\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n" % s for s in (b"403 Forbidden", b"404 Not Found")
    )
    ssh = (22, "banner", UBUNTU)
    php = lambda first, second: ("a", 80, "php8.1") in ask(
        patches, ssh, (80, "http /lab.phps", first), (80, "http /lab-not-there", second)
    )  # noqa: E731
    cache = patches["jammy"]["mosquitto"]
    newest = max(cache["made"][v] for v in cache["fixed"].values() if v in cache["made"])
    first = min(cache["made"].values())
    running = (b"\x20\2\0\0", b"\x90\3\0\1\0\x30\x31\0\x13$SYS/broker/versionmosquitto version 2.0.11"), (
        b"\x20\2\0\0",
        b"\x90\3\0\1\0\x30\x20\0\x12$SYS/broker/uptime100 seconds",
    )
    uptime = lambda now, *more: ask(
        patches, *more, (1883, "version", *running[0]), (1883, "uptime", *running[1]), time=now
    )[
        "a", 1883, "mosquitto"
    ]  # noqa: E731
    quoted = b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\r\nSTAT uptime 90000000\r\nuptime: 90000000\nLinux a 5.15.0-91-generic #101-Ubuntu SMP\nLinux a 6.1.0-25-amd64 #1 SMP Debian 6.1.106-3 (2024-08-26)\n"
    quoted = ask(patches, ssh, (80, "http /", quoted), time=newest)
    runs = lambda question, text: next(
        (k for k in see.kernels({"question": question}, text) if k[0]), None
    )  # noqa: E731
    system = lambda text: runs("sysdescr", b"0\x04" + text)  # noqa: E731
    exporter = b'HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n\r\n# HELP go_gc x\nnode_uname_info{domainname="(none)",machine="x86_64",nodename="a",release="5.15.0-91-generic",sysname="Linux",version="#101-Ubuntu SMP Tue"} 1\n'
    dovecot = lambda text: ask(patches, ssh, (143, "capability", b"* OK Dovecot (Ubuntu) ready.\r\n" + text))[
        "a", 143, "dovecot"
    ]  # noqa: E731
    old, new, both = (
        dovecot(b"d OK NOOP\r\ne BAD Missing ')'\r\n"),
        dovecot(b"d BAD Too many '('\r\ne BAD Too many '('\r\n"),
        dovecot(b"d OK\r\nd BAD x\r\n"),
    )
    samba = lambda text, *more: ask(patches, *more, (445, "comment", text.encode("utf-16le")))[
        "a", 445, "samba"
    ]  # noqa: E731
    thirteen = max(
        (v for v in patches["trixie"]["samba"]["versions"] if "+deb13u" in v),
        key=lambda v: patches["trixie"]["samba"]["times"].get(v, 0),
    ).split(":")[1]
    full = "Samba %s-Debian-%s" % (see.upstream(thirteen), thirteen)
    checks = {
        "PHP behind Apache": php(forbidden, missing),
        "everything forbidden": not php(forbidden, forbidden),
        "no PHP": not php(missing, missing),
        "another web server": not php(
            forbidden.replace(b"Apache/2.4.52 (Ubuntu)", b"nginx"), missing.replace(b"Apache/2.4.52 (Ubuntu)", b"nginx")
        ),
        "started before the fixes": bool(uptime(first + see.DAY, ssh)["likely"]),
        "started today": not uptime(newest + see.DAY, ssh)["likely"],
        "a clock from before the release": not uptime(first - see.DAY, ssh)["likely"],
        "started before the fixes, no SSH": not uptime(first + see.DAY)["likely"],
        "quoted uptime and kernel": not any(
            port == 0 or said["likely"] or said["open"] for (_, port, _), said in quoted.items() if port != 22
        ),
        "Dovecot before both fixes": len(old["likely"]) > len(new["likely"]) and not old["open"],
        "Dovecot after both fixes": not new["likely"] and len(new["maybe"]) < len(old["likely"] | old["maybe"]),
        "Dovecot with two answers": "how" not in both,
        "Samba with its package": samba(full, (22, "banner", DEBIAN13))["kind"] == "exact",
        "Samba from elsewhere": samba("Samba 4.22.8-Debian-4.22.8+dfsg-99", (22, "banner", DEBIAN13))["kind"]
        != "exact",
        "Samba of another release": not samba(full, ssh)["open"] and samba(full, ssh)["kind"] != "exact",
        "Samba alone": not samba("Samba 4.22.8", (22, "banner", DEBIAN13))["open"],
        "kernel of Debian": system(
            b"Linux a 6.1.0-25-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26) x86_64"
        )
        == ("6.1.106-3", "generic"),
        "kernel of Ubuntu": system(b"Linux a 6.8.0-45-generic #45~22.04.1-Ubuntu SMP")
        == ("6.8.0-45.45~22.04.1", "generic"),
        "low latency": system(b"Linux a 6.8.0-163-lowlatency #163.1~22.04.1-Ubuntu SMP")
        == ("6.8.0-163.163.1~22.04.1", "lowlatency"),
        "kernel without its number": system(b"os:Linux 5.15.0-91-generic x86_64") is None,
        "kernel of Red Hat": system(b"Linux a 5.14.0-427.el9.x86_64 #1 SMP") is None,
        "kernel of a monitor": runs("http /metrics", b"\n" + exporter) == ("5.15.0-91.101", "generic"),
        "the same text on a web page": runs("http /", b"\n" + exporter) is None,
    }
    for name, fine in checks.items():
        print("ok   " if fine else "WRONG", name)
    return sum(not fine for fine in checks.values())


def marks(patches):
    """Answers that a fix changed, and things that look like them. Returns the number of wrong ones."""
    ssh = {
        "jammy": UBUNTU,
        "noble": b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
        "trixie": DEBIAN13,
        "bookworm": DEBIAN12,
        "resolute": b"SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3\r\n",
    }

    shared = patches["postgres lines"]["15"]  # {line of the code: the versions of PostgreSQL 15 that have it}

    def group(system, source, port, question, *parts, more=(), closed=None):
        raw = [
            {"ip": "a", "port": p, "kind": "tcp", "question": q, "answers": [base64.b64encode(t).decode() for t in ts]}
            for p, q, *ts in ((22, "banner", ssh[system]), *more, (port, question, *parts))
        ]
        raw[-1].update({} if closed is None else {"closed": closed})
        said = judge(raw, patches).get(("a", 0 if source == "openssl" else see.MAIN.get(port, port), source))
        return said and {
            "likely": len(said["likely"]),
            "mark": said.get("how") == "mark",
            "weak": "weak" in said,
            "only": said.get("weak"),
            "open": len(said["open"]),
            "group": said.get("group"),
        }

    web = lambda status, server, more=b"": b"HTTP/1.1 %s x\r\nServer: %s\r\n%s\r\nbody" % (
        status,
        server,
        more,
    )  # noqa: E731
    dns = lambda code: b"\0\x0c\x12\x34\x81" + bytes([code])  # noqa: E731
    # hides its version
    named = [
        (
            53,
            "authors",
            b"\0\x30\x12\x34\x85\0\0\1\0\1\0\0\0\0\7authors\4bind\0\0\x10\0\3\xc0\x0c\0\x10\0\3\0\0\0\0\0\x0a\x09Evan Hunt",
        )
    ]
    exim = lambda first, second: group(
        "jammy", "exim4", 25, "literal", b"220 a ESMTP Exim 4.95 Ubuntu Mon\r\n", first, second, b"221 a\r\n"
    )  # noqa: E731
    nginx = lambda first, second: group(
        "jammy", "nginx", 80, "heads", first, second, more=[(80, "http /", web(b"200", b"nginx/1.18.0 (Ubuntu)"))]
    )  # noqa: E731
    lines = [x.split(b": ") for x in HEADS[1][2].split(b"\r\n")[4:-2]]
    kerberos = lambda why, system="noble": group(
        system,
        "krb5",
        749,
        "flavour",
        bytes.fromhex("80000014 11111111 00000001 00000001 00000001 000000".replace(" ", "")) + why,
        more=[(88, "service", b"\0\0\0q~o0m\xab\r\x1b\x0bPROCESS_TGS")],
    )  # noqa: E731
    fine, bad = web(b"200", b"nginx/1.18.0 (Ubuntu)"), web(b"400", b"nginx/1.18.0 (Ubuntu)")
    page_400 = (
        b"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: Fri, 01 Jan 2027 13:22:56 GMT\r\nContent-Type: text/html\r\nContent-Length: 226\r\nConnection: close\r\n\r\n<html>\r\n"
        b"<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>Request Header Or Cookie Too Large</center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
    )
    squid = lambda first, second: group(
        "jammy",
        "squid",
        3128,
        "transfer",
        first,
        second,
        more=[(3128, "http /", web(b"400", b"squid/5.9", b"X-Squid-Error: ERR_INVALID_URL 0\r\n"))],
    )  # noqa: E731
    refused, denied = (
        web(c, b"squid/5.9", b"X-Squid-Error: %s 0\r\n" % e)
        for c, e in ((b"501", b"ERR_UNSUP_REQ"), (b"403", b"ERR_ACCESS_DENIED"))
    )
    postfix = lambda size, last, closed=False: group(
        "trixie",
        "postfix",
        25,
        "chunk",
        b"220 a ESMTP Postfix (Debian)\r\n",
        b"250-a\r\n250-SIZE %s\r\n250 CHUNKING\r\n" % size,
        b"503 5.5.1 Error: need RCPT command\r\n",
        last,
        closed=closed,
    )  # noqa: E731
    ready, hello = b"220 a ESMTP Postfix (Ubuntu)\r\n", b"\x16\3\3\0\4\x0e\0\0\0"
    library = lambda alert, banner=ready, more=(), helped=b"500 5.5.2 Error: command not recognized\r\n", system="noble": group(
        system,
        "openssl",
        25,
        "library",
        banner,
        b"250 a\r\n",
        b"220 go\r\n",
        hello,
        b"\x15\3\3\0\2\2" + alert,
        more=[(25, "ehlo", banner, b"250 a\r\n", helped), *more],
    )  # noqa: E731
    other = [(80, "http /", web(b"200", b"Apache/2.4.58 (Ubuntu)")), (80, "library", hello, b"\x15\3\3\0\2\2\x14")]
    broker = lambda closed: group(
        "jammy",
        "mosquitto",
        1883,
        "first",
        b"",
        more=[
            (1883, "version", b"\x20\2\0\0", b"\x90\3\0\1\0\x30\x32\0\x13$SYS/broker/versionmosquitto version 2.0.11")
        ],
        closed=closed,
    )  # noqa: E731
    master = lambda address: group(
        "jammy",
        "squid",
        3128,
        "http /",
        web(b"400", b"squid/5.9", b"X-Squid-Error: ERR_INVALID_URL 0\r\n") + b'<a href="mailto:webmaster%s">' % address,
    )  # noqa: E731
    bind = lambda question, *codes: (
        group("jammy", "bind9", 53, question, *map(dns, codes), more=named) or {"mark": None}
    )[
        "mark"
    ]  # noqa: E731
    mail = lambda greeting, last=b"d OK NOOP completed.\r\n", system="jammy": group(
        system, "dovecot", 143, "capability", b"* OK [CAPABILITY IMAP4rev1] %s ready.\r\n" % greeting, last
    )  # noqa: E731
    icon = lambda control: group("jammy", "squid", 3128, "gopher", control, denied)  # noqa: E731
    zero = lambda alert, other=None: group(
        "bookworm",
        "openssl",
        25,
        "library zero",
        ready.replace(b"Ubuntu", b"Debian/GNU"),
        b"250 a\r\n",
        b"220 go\r\n",
        b"\x15\3\3\0\2\2" + alert,  # noqa: E731
        more=[(25, "ehlo", ready.replace(b"Ubuntu", b"Debian/GNU"), b"250 a\r\n", b"500 5.5.2 x\r\n")]
        + (
            [
                (
                    25,
                    "library",
                    ready.replace(b"Ubuntu", b"Debian/GNU"),
                    b"250 a\r\n",
                    b"220 go\r\n",
                    hello,
                    b"\x15\3\3\0\2\2" + other,
                )
            ]
            if other
            else []
        ),
    )
    local = lambda number, options=b"", size=1232, flags=b"\x85\x80", life=10800: (
        lambda q: struct.pack(">H", len(q)) + q
    )(  # noqa: E731
        struct.pack(">H", number)
        + flags
        + bytes.fromhex("0001000100000001096c6f63616c686f73740000010001c00c00010001")
        + struct.pack(">IH", life, 4)
        + b"\x7f\0\0\1\0\0\x29"
        + struct.pack(">HIH", size, 0, len(options))
        + options
    )
    # without and with an even length, as in the real answers
    short, even = local, lambda number, **other: local(number, b"\0\x0c\1\x9a" + bytes(410), **other)
    named_ = (
        lambda version: b"\0\x3a\x12\x34\x85\0\0\1\0\1\0\0\0\0\x07version\x04bind\0\0\x10\0\3\xc0\x0c\0\x10\0\3\0\0\0\0\0\x0f\x0eunbound "
        + version
    )  # noqa: E731
    unbound_yes = (
        lambda n: bytes.fromhex("003612%02x8580000100010000000109" % n)
        + b"localhost"
        + bytes.fromhex("0000010001c00c0001000100002a3000047f00000100002904d0000000000000")
    )  # noqa: E731
    unbound_no = (
        lambda n: bytes.fromhex("002612%02x8181000100000000000109" % n)
        + b"localhost"
        + bytes.fromhex("000001000100002904d0000000000000")
    )  # noqa: E731
    crowd = lambda last, first=unbound_yes(0x35), second=unbound_no(0x36): group(
        "jammy", "unbound", 53, "crowd", first, second, last, more=[(53, "version", named_(b"1.13.1"))]
    )  # noqa: E731
    unbound = lambda last, system="noble", version=b"1.19.2", none=short(0x1235), first=even(
        0x1236
    ), now=None, named=None: group(
        system,
        "unbound",
        853,
        "padding",
        b"certificate",
        (named or named_(now or version)) + none + first + last,
        more=[(853, "version", b"certificate", named_(version))],
    )  # noqa: E731
    packages = lambda *args: (unbound(*args) or {}).get("group")  # noqa: E731
    noble, trixie = (
        sorted({*patches[r]["unbound"]["versions"], *patches[r]["unbound"].get("past", [])})
        for r in ("noble", "trixie")
    )
    extra = lambda n: group(
        "jammy",
        "bind9",
        53,
        "any",
        b"\0\x7e\x12\x34\x85\0\0\1\0\4\0\0\0" + bytes([n]) + b"\x09localhost\0\0\xff\0\1",
        more=named,
    )  # noqa: E731
    no, yes, unsure = b"501 Syntactically invalid EHLO argument(s)\r\n", b"250-a Hello\r\n", {"mark": False}
    is_ = lambda said, want: bool(said) and all(said[k] == v for k, v in want.items())  # noqa: E731
    page, home = (
        b"<!doctype html><title>HTTP Status %s</title>",
        b"HTTP/1.1 200 \r\n\r\n<title>Apache Tomcat</title><code>/etc/tomcat10/tomcat-users.xml</code>",
    )
    status = lambda code: b"HTTP/1.1 " + code + b" \r\nDate: x\r\n\r\n" + page % code  # noqa: E731
    tomcat = lambda question, *parts, first=home, direct=True: group(
        "bookworm",
        "tomcat10",
        8080,
        question,
        *parts,
        more=[(8080, "http /", first)] + [(8080, "short", page % b"404", b"")] * (direct and question != "short"),
    )  # noqa: E731
    footer = lambda head, *more: group(
        "bookworm",
        "tomcat10",
        8080,
        "http /lab-not-there",
        b"HTTP/1.1 404 \r\n" + head + b"\r\n<html><body><h3>Apache Tomcat/10.1.34 (Debian)</h3></body></html>",
        more=more,
    )  # noqa: E731
    plain = (8080, "short", page % b"404", b"")
    rabbit = lambda file, text: group(
        "jammy",
        "rabbitmq-server",
        15672,
        "http /js/tmpl/%s.ejs" % file,
        b"HTTP/1.1 200 OK\r\n\r\n" + text,
        more=[(5672, "header", b"RabbitMQ\x07versionS\0\0\0\x063.9.27")],
    )  # noqa: E731
    cache = lambda code: b"HTTP/1.1 %s\r\nX-Varnish: 6\r\nVia: 1.1 a (Varnish/7.7)\r\n\r\n" % code  # noqa: E731
    varnish = lambda *parts, system="trixie", port=6081, question="no host": group(
        system,
        "varnish",
        port,
        question,
        *parts,
        more=[(port, "http /", cache(b"200 OK").replace(b"7.7", b"7.7" if system == "trixie" else b"7.1"))],
    )  # noqa: E731
    tls = lambda system, port, question, banner, alert, *first: group(
        system,
        "openssl",
        port,
        question,
        *first,
        b"\x15\3\3\0\2\2" + alert,
        more=[(port, "http /", b"certificate", web(b"200", banner))] if port == 443 else (),
    )  # noqa: E731
    start = lambda name: (b"220 a ESMTP Postfix (%s)\r\n" % name, b"250 a\r\n", b"220 go\r\n")  # noqa: E731
    ftp = lambda control, last: group(
        "jammy",
        "proftpd-dfsg",
        21,
        "quoted",
        b"220 ProFTPD Server (Debian) [a]\r\n",
        control,
        last,
        more=[(21, "banner", b"220 ProFTPD 1.3.7c Server\r\n")],
    )  # noqa: E731
    proxy = lambda system, question, *parts: group(
        system,
        "squid",
        3128,
        question,
        *parts,
        more=[
            (
                3128,
                "http /",
                web(
                    b"400",
                    b"squid/%s" % (b"6.13" if system == "trixie" else b"5.7"),
                    b"X-Squid-Error: ERR_INVALID_URL 0\r\n",
                ),
            )
        ],
    )  # noqa: E731
    asked = lambda end: web(b"501", b"squid/6.13", b"X-Squid-Error: ERR_UNSUP_REQ 0\r\n").replace(
        b"body", b"<pre>GET / HTTP/1.1" + end
    )  # noqa: E731
    copy = lambda line, system="jammy", version=b"3.2.7": group(
        system,
        "rsync",
        873,
        "refusal",
        greet(system, None),
        LIST,
        greet(system, None),
        b"@RSYNCD: OK\n",
        b"\xa1\x8f6k\x1b\0\0\x08ERROR: module is read only\nM\0\0\x08rsync error: syntax or usage error (code 1) at main.c(%s) [Receiver=%s]\n"
        % (line, version),
    )  # noqa: E731
    HELLO, LIST = b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n", b"files\tx\n@RSYNCD: EXIT\n"
    greet = lambda system, greeting: b"@RSYNCD: %s sha512 sha256 sha1 md5 md4\n" % (
        greeting or (b"31.0" if system in ("jammy", "noble") else b"32.0")
    )  # noqa: E731
    rule = lambda system, line, version, greeting=None: group(
        system,
        "rsync",
        873,
        "rule",
        greet(system, greeting),
        LIST,
        greet(system, greeting),
        b"@RSYNCD: OK\n",
        b"\x81\xfe",
        b"$\x8f6k \0\0\x0aUnknown filter rule: `lab rule'\nN\0\0\x0arsync error: syntax or usage error (code 1) at exclude.c(%s) [sender=%s]\n\4\0\0]\1\0\0\0"
        % (line, version),
    )  # noqa: E731
    late = [system for system in ("trixie", "resolute") if system in patches]
    lies = [
        b"@RSYNCD: OK\nrsync error: x (code 1) at %s [%s=3.2.7]\n" % x
        for x in ((b"main.c(1150)", b"Receiver"), (b"exclude.c(1212)", b"sender"))
    ]
    END = b"\0\0\x0arsync error: syntax or usage error (code 1) at exclude.c(1213) [sender=%s]\n\4\0\0]\1\0\0\0"
    WORDS = [base64.b64encode(x).decode() for x in (HELLO, LIST, HELLO)]
    OWNER = [
        x + b"rsync error: syntax or usage error (code 1) at %s [%s]\n" % y
        for x, y in (
            (b"\x1b\0\0\x08ERROR: module is read only\nM\0\0\x08", (b"main.c(1150)", b"Receiver=3.2.7")),
            (b" \0\0\x0aUnknown filter rule: `lab rule'\nN\0\0\x0a", (b"exclude.c(1212)", b"sender=3.2.7")),
            (b" \0\0\x0aUnknown filter rule: `lab rule'\nN\0\0\x0a", (b"exclude.c(1213)", b"sender=3.4.1")),
        )
    ]
    lied = lambda question, lie, last: group(
        "jammy", "rsync", 873, question, HELLO, lie + LIST, HELLO, lie + last
    )  # noqa: E731
    share = lambda kind: group(
        "bookworm",
        "samba",
        445,
        "signing",
        b"\x08\0\x04\0\0\0\0\0\x01\0" + kind,
        more=[(445, "ntlm", b"NTLMSSP\0\2\0\0\0" + b"\0" * 36 + b"\x06\1\0\0\0\0\0\x0f")],
    )  # noqa: E731
    allow = lambda code, names, server: b"HTTP/1.1 %s\r\nServer: %s\r\nAllow: %s\r\n\r\n" % (
        code,
        server,
        names,
    )  # noqa: E731
    php = lambda first, second, last=b"GET,HEAD", control=b"GET,HEAD", server=b"Apache/2.4.72 (Debian)": bool(
        group("trixie", "php8.4", 80, "allowed", allow(first, control, server), allow(second, last, server))
    )  # noqa: E731
    asks = lambda server, question="http /", code=b"200", more=b"": needed(
        80,
        "allowed",
        [{"port": 80, "question": question, "answers": [base64.b64encode(web(code, server, more)).decode()]}],
    )  # noqa: E731
    picture = lambda year, server=b"Apache", **more: asks(
        server, more=b"Last-Modified: Thu, 04 Apr %d 19:54:06 GMT\r\n" % year, **{"question": PICTURE, **more}
    )  # noqa: E731
    framed = b"X-Frame-Options: SAMEORIGIN\r\nContent-Security-Policy: frame-ancestors 'self'\r\n"

    def postgres(line):
        """What is told for a PostgreSQL 15 of Debian 12 that refuses in this line of its code"""
        error = b"E\0\0\0\x9dSFATAL\0VFATAL\0C0A000\0Mx\0Fpostmaster.c\0L%s\0RProcessStartupPacket\0\0" % line.encode()
        raw = [(22, "banner", ssh["bookworm"]), (5432, "startup", error)]
        return ask(patches, *raw)["a", 5432, "postgresql-15"]["version"]

    def clamd(system):
        return group(system, "clamav", 3310, "version", b"COMMAND UNAVAILABLE\0")

    bittorrent = lambda system, more=b"", before=b"": group(
        system,
        "transmission",
        9092,
        "http /transmission/rpc",
        b"HTTP/1.1 403 Forbidden\r\n"
        + before
        + b"Server: Transmission\r\n"
        + more
        + b"Date: Sat, 02 Jan 2027 14:26:22 GMT\r\n\r\n<h1>403: Forbidden</h1>",
    )  # noqa: E731
    repaired = lambda system: patches[system]["transmission"]["fixed"]["CVE-2026-38978"]  # noqa: E731
    before_it = lambda system: sorted(
        v for v in patches[system]["transmission"]["past"] if see.older(v, repaired(system))
    )  # noqa: E731
    small_ssh = lambda system, version, more=b"", end=b"\0\0\0\x0crsa-sha2-512": group(
        system,
        "dropbear",
        2222,
        "banner",
        b"SSH-2.0-dropbear_%s\r\n" % version,
        b"\0\0\1\xfc\x08\x14diffie-hellman-group14-sha256" + more + end,
    )  # noqa: E731
    invalid = web(b"400", b"squid/5.7", b"X-Squid-Error: ERR_INVALID_URL 0\r\n")
    checks = {
        "OpenSSL of a container of another system": not any(
            [
                tls("trixie", 443, "library", b"Apache/2.4.52 (Ubuntu)", b"\x50", hello),
                tls("trixie", 443, "library", b"Apache/2.4.57 (Debian)", b"\x50", hello),
                tls("trixie", 443, "library", b"Apache/2.4.72 (Debian)", b"\x50", hello),
                tls("jammy", 443, "library", b"nginx/1.18.0 (Ubuntu)", b"\x50", hello),
                tls("jammy", 443, "library", b"Apache/2.4.52 (Ubuntu)\r\nVia: 1.1 varnish", b"\x50", hello),
                tls("bookworm", 25, "library", b"", b"\x50", *start(b"Ubuntu"), hello),
                tls("trixie", 25, "library", b"", b"\x50", *start(b"Debian/GNU"), hello),
                tls("jammy", 25, "library", b"", b"\x50", *start(b"Debian/GNU"), hello),
            ]
        ),
        "OpenSSL with a broken control": tls("jammy", 443, "library", b"Apache/2.4.52 (Ubuntu)", b"\x50", b"x") is None,
        "OpenSSL behind a file that two releases have": tls(
            "trixie",
            443,
            "library",
            b"Apache/2.4.67 (Debian)\r\nLast-Modified: " + formatdate(1780656953, usegmt=True).encode(),
            b"\x50",
            hello,
        )
        is None,
        "OpenSSL that took text": tls("trixie", 25, "library plain", b"", b"\x16", *start(b"Debian"))["likely"] > 0
        and tls("trixie", 25, "library plain", b"", b"\x0a", *start(b"Debian")) is None,
        "Dovecot of another system": is_(mail(b"Dovecot (Ubuntu)", system="bookworm"), {"mark": False, "likely": 0}),
        "Dovecot without a name": is_(mail(b"Dovecot", system="trixie"), {"mark": False, "weak": True, "likely": 0}),
        "Dovecot and a second sign": mail(b"Dovecot (Ubuntu)", b"d BAD x\r\ne BAD Missing x\r\n")["likely"]
        > mail(b"Dovecot (Ubuntu)", b"d BAD x\r\ne BAD Too many x\r\n")["likely"],
        "Varnish with two names": is_(
            varnish(
                b"HTTP/1.1 400 Bad Request\r\n\r\n",
                cache(b"404 x").replace(b"7.7", b"7.1"),
                system="bookworm",
                question="two hosts",
            ),
            {"mark": True},
        ),
        "Varnish with two names and a broken control": is_(
            varnish(*[cache(b"404 x").replace(b"7.7", b"7.1")] * 2, system="bookworm", question="two hosts"),
            {"mark": False},
        ),
        # What one port leaves open says nothing about the next one.
        "Varnish behind another server and at its own port": is_(
            group(
                "trixie",
                "varnish",
                6081,
                "no host",
                cache(b"404 x"),
                cache(b"404 x"),
                more=[
                    (6081, "http /", cache(b"200 OK")),
                    (80, "http /", cache(b"200 OK")),
                    (80, "no host", cache(b"404 x"), cache(b"404 x")),
                ],
            ),
            {"mark": True},
        ),
        "Varnish behind another server": is_(varnish(cache(b"404 x"), cache(b"404 x"), port=80), {"mark": False}),
        "Varnish with a broken control": is_(
            varnish(b"HTTP/1.1 400 Bad Request\r\n\r\n", cache(b"404 x")), {"mark": False}
        ),
        "ProFTPD before": is_(
            ftp(b"200 NOOP command successful\r\n", b"200 NOOP command successful\r\n"), {"mark": True}
        ),
        "ProFTPD with a broken control": is_(ftp(b"500 no\r\n", b"500 no\r\n"), {"mark": False}),
        "rsync and its lines": [is_(copy(n), {"mark": True}) and copy(n)["likely"] for n in (b"1150", b"1159", b"1168")]
        == sorted({copy(n)["likely"] for n in (b"1150", b"1159", b"1168")}, reverse=True),
        "rsync 3.4.1 and its lines": all(
            is_(copy(n, system, b"3.4.1"), {"mark": True}) for system in late for n in (b"1150", b"1159")
        )
        and all(
            copy(b"1150", system, b"3.4.1")["likely"] > copy(b"1159", system, b"3.4.1")["likely"] for system in late
        ),
        "rsync and a rule": rule("jammy", b"1212", b"3.2.7")["likely"]
        > rule("jammy", b"1213", b"3.2.7")["likely"]
        > rule("jammy", b"136", b"3.2.8")["likely"]
        == 0
        and rule("bookworm", b"1212", b"3.2.7")["likely"]
        > rule("bookworm", b"1213", b"3.2.7")["likely"]
        > rule("bookworm", b"136", b"3.5.0")["likely"]
        == 0,
        "rsync and a rule on Debian 13": rule("trixie", b"1213", b"3.4.1")["likely"]
        == sum(v >= "3.5" for v in patches["trixie"]["rsync"]["fixed"].values())
        > 0
        and is_(rule("trixie", b"1213", b"3.4.1"), {"mark": True}),
        "rsync of another system": is_(rule("bookworm", b"1212", b"3.2.7", b"31.0"), {"mark": False})
        and is_(rule("jammy", b"1212", b"3.2.7", b"32.0"), {"mark": False}),
        "rsync and a text that the owner wrote": all(
            is_(lied(q, lie, last), {"mark": False, "likely": 0})
            for q in ("rule", "refusal")
            for lie in lies
            for last in (b"@RSYNCD: AUTHREQD abc\n", b"@ERROR: Unknown module 'x'\n", b"")
        ),
        "rsync and a program of the owner": all(
            is_(
                group(
                    system,
                    "rsync",
                    873,
                    q,
                    greet(system, None),
                    LIST,
                    greet(system, None),
                    b"@RSYNCD: OK\n",
                    *[b"\x81\xfe"] * (q == "rule"),
                    before + lie + after,
                ),
                {"mark": False, "likely": 0},
            )
            for system in ("jammy", "noble", "bookworm", "trixie")
            for q in ("rule", "refusal")
            for lie in OWNER
            for before, after in (
                (b"", b"\x2a\0\0\x08@ERROR: pre-xfer exec returned failure (256)\n"),
                (b"\x2a\0\0\x08@ERROR: pre-xfer exec returned failure (256)\n", b""),
            )
        ),
        "every shape of the answer of rsync": all(
            re.search(see.RULED % (rb"1213", v), seed + limit + text % v.replace(b"\\", b""), re.S)
            for v, text in (
                (rb"3\.2\.7", b" \0\0\x0aUnknown filter rule: `lab rule'\nN" + END),
                (rb"3\.5\.0", b"\x1e\0\0\x0aUnknown filter rule: lab rule\nM" + END),
            )
            for seed in (b"", b"\n\n\0k", b"abcd")
            for limit in (b"", b"\4\0\0(\x58\2\0\0")
        ),
        "rsync whose last fix came": copy(b"1159")["likely"] >= copy(b"1168")["likely"]
        and is_(copy(b"1168"), {"mark": True})
        and is_(copy(b"1169"), {"mark": False}),
        "rsync is asked to read and to change nothing": read_here(
            None, WORDS + [base64.b64encode(b"hi\n@RSYNCD: OK\n")]
        )
        == b"--server\0--sender\0-ne.LsfxCIvu\0.\0files/\0\0",
        "rsync that says OK in a text": all(
            step(None, WORDS + [base64.b64encode(t)]) is None
            for step in (read_here, write_here)
            for t in (b"@RSYNCD: OK\n@RSYNCD: AUTHREQD abc\n", b"not @RSYNCD: OK\n", b"@RSYNCD: OK")
        ),
        "rsync on Ubuntu 24.04": rule("noble", b"1213", b"3.2.7")["likely"]
        == sum(v >= "3.2.8" for v in patches["noble"]["rsync"]["fixed"].values())
        > 0,
        "rsync only with --slow": {(873, "rule"), (873, "refusal")} <= SLOW,
        "rsync is asked in the way of each question": ask_rsync(b"AUTHREQD abc", "refusal") == (2, False)
        and ask_rsync(b"OK", "refusal") == (3, True)
        and GOT[0] == b"@RSYNCD: 29\n"
        and ask_rsync(b"OK") == (4, True)
        and GOT[0] == b"@RSYNCD: 31.0 md5\n",
        "rsync 3.4.1 that does not greet like Debian": not (rule("trixie", b"1213", b"3.4.1", b"33.0") or {}).get(
            "mark"
        ),
        "the frame of the rule": RULE[:4] == b"\x03md5"
        and int.from_bytes(RULE[4:8], "little") == 7 << 24 | len(RULE) - 8,
        "the steps of Samba": dict(TCP[445])["comment"][-len(SHARES) :] == SHARES
        and not {open_new, read_here, write_here} & set(filter(callable, dict(TCP[445])["comment"])),
        "rsync with a password": ask_rsync(b"AUTHREQD abc") == (2, False) and ask_rsync(b"OK") == (4, True),
        "Samba that signs in the new way": share(b"\x02\0")["likely"] > share(b"\x01\0")["likely"],
        "Squid and the ends of lines with a broken control": is_(
            proxy("trixie", "transfer", asked(b"\n").replace(b"501", b"400"), b""), {"mark": False}
        ),
        "Squid and the ends of lines": proxy("trixie", "transfer", asked(b"\n"), b"")["likely"]
        > proxy("trixie", "transfer", asked(b"\r\n"), b"")["likely"],
        "Squid and another kind of address": is_(
            proxy("bookworm", "gopher", invalid, web(b"403", b"squid/5.7", b"X-Squid-Error: ERR_ACCESS_DENIED 0\r\n")),
            {"mark": True},
        ),
        "Apache named only in a page": not php(b"200 OK", b"404 Not Found", server=b"nginx\r\n\r\nServer: Apache"),
        "questions for a new Apache": asks(b"Apache/2.4.72 (Debian)")
        and asks(b"Apache/2.4.28")
        and asks(b"Apache/2.4.102 (Unix)"),
        "questions for an old or hidden Apache": not any(
            map(
                asks,
                (
                    b"Apache/2.4.27",
                    b"Apache/2.4.6 (CentOS)",
                    b"Apache/2.2.15",
                    b"Apache",
                    b"nginx\r\n\r\nServer: Apache/2.4.72",
                    b"nginx\n\nServer: Apache/2.4.72",
                    b"Apache/2.4.72\r\nServer: Apache/2.4.6",
                ),
            )
        ),
        "Apache that hides its version gets the question if its package is new enough": [
            picture(2018),
            picture(2024),
            picture(2024, b"Apache/2"),
            picture(2024, b"Apache/2.4"),
            picture(2017),
            picture(2024, b"Apache/2.2"),
            picture(2024, b"Apache-Coyote"),
            picture(2024, question="http /"),
            picture(2024, code=b"404"),
            asks(b"Apache"),
        ]
        == [True] * 4 + [False] * 6,
        "Transmission with and without the repair": [
            [
                is_(bittorrent(system), {"mark": True, "likely": 1, "group": before_it(system)}),
                is_(bittorrent(system, framed), {"mark": True, "likely": 0, "group": [repaired(system)]}),
                # a server in front of it can set one of them, or forget the file of yesterday
                is_(bittorrent(system, framed[:29]), {"mark": False}),
                is_(bittorrent(system, b"Via: 1.1 varnish\r\n"), {"mark": False}),
                is_(bittorrent(system, before=framed), {"mark": False}),
            ]
            for system in ("jammy", "noble", "resolute", "trixie")
        ]
        == [[True] * 5] * 4,
        "the Java of ZooKeeper counts only if Ubuntu made it": [
            bool(
                group(
                    "jammy",
                    "openjdk-lts",
                    2181,
                    "envi",
                    b"Environment:\nhost.name=a\njava.version=11.0.21\njava.vendor=%s\njava.home=/usr\n" % vendor,
                )
            )
            for vendor in (b"Ubuntu", b"Eclipse Adoptium", b"Ubuntu of somebody")
        ]
        == [True, False, False],
        "the end of a conversation with xrdp shows that it is 0.10": [
            bool(
                group(
                    system,
                    "xrdp",
                    3389,
                    "ntlm",
                    b"\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x01\x08\0\x01\0\0\0",
                    b"certificate",
                    b"\x03\0\0\x09\x02\xf0\x80!\x80",
                )
            )
            for system in ("trixie", "bookworm")
        ]
        == [True, False],
        "a line of its code that only one PostgreSQL has": {
            postgres(line) for line, versions in shared.items() if len(versions) == 1
        }
        == {versions[0] for versions in shared.values() if len(versions) == 1},
        "a line that more than one has names none": {
            postgres(line) for line, versions in shared.items() if len(versions) > 1
        }
        == {""},
        "Valkey names a Redis too, but is none": {
            source
            for _, _, source in ask(
                patches, (6379, "info", b"redis_version:7.2.4\r\nserver_name:valkey\r\nvalkey_version:8.1.1\r\n")
            )
        }
        == {"valkey"},
        "ClamAV that hides its version is a new one": [
            {v.split("+")[0] >= "1.5" for v in hidden["group"]} if (hidden := clamd(system)) else None
            for system in ("jammy", "noble", "resolute", "bookworm")
        ]
        == [{True}, {True}, {True}, None],
        "Transmission of Debian 12, which never got it": is_(bittorrent("bookworm"), {"mark": False}),
        "Dropbear with and without the repair": [
            [
                fixed in small_ssh(system, version, more)["group"]
                for more in (b"", b",kex-strict-s-v00@openssh.com")
                for fixed in (old, new)
            ]
            for system, version, old, new in (
                ("jammy", b"2020.81", "2020.81-5", "2020.81-5ubuntu0.1"),
                ("bookworm", b"2022.83", "2022.83-1", "2022.83-1+deb12u1"),
            )
        ]
        == [[True, False, False, True]] * 2,
        "Dropbear whose list broke off": {"2020.81-5", "2020.81-5ubuntu0.1"}
        <= set(small_ssh("jammy", b"2020.81", end=b"")["group"]),
        "questions for SIP": needed(5070, "options", []),
        "no library question for Dovecot": not any(
            n.startswith("library") for p in (110, 143, 993, 995) for n, _ in TCP[p]
        ),
        "PHP inside Apache": php(b"200 OK", b"404 Not Found"),
        "PHP-FPM behind Apache": php(b"200 OK", b"200 OK", b""),
        "Apache without PHP": not php(b"200 OK", b"200 OK"),
        "Apache that passes all on": not php(b"200 OK", b"200 OK", b"", b""),
        "Apache that refuses OPTIONS": not php(b"405 No", b"404 Not Found"),
        "another server and OPTIONS": not php(b"200 OK", b"404 Not Found", server=b"nginx"),
        "the lines for nginx": len(lines) == 1000 == len({n.lower() for n, _ in lines})
        and b"te" not in dict(lines)
        and abs(len(HEADS[1][0]) - len(HEADS[1][2])) < 20,
        "the lines only for nginx": [
            needed(80, "heads", [{"port": 80, "answers": [base64.b64encode(web(b"200", s)).decode()]}])
            for s in (b"nginx", b"nginx/1.18.0 (Ubuntu)", b"Apache\r\n\r\nServer: nginx")
        ]
        == [True, True, False],
        "Kerberos before": is_(kerberos(b"\1"), {"mark": True}) and kerberos(b"\1")["likely"] > 15,
        "Kerberos after": is_(kerberos(b"\2"), {"mark": True}) and kerberos(b"\2")["likely"] == 0,
        "Kerberos and another refusal": not any(kerberos(x)["mark"] for x in (b"\5", b"", b"\1\0")),
        "Kerberos of a release without the fix": is_(kerberos(b"\1", "bookworm"), {"mark": False}),
        "Kerberos of MIT": bool(group("trixie", "krb5", 88, "service", b"\0\0\0q~o0m\xab\r\x1b\x0bPROCESS_TGS")),
        "another Kerberos": group("trixie", "krb5", 88, "service", b"\0\0\0q~o0m\xab\r\x1b\x0bNo PA-DATA") is None,
        "Exim before": is_(exim(no, yes), {"mark": True}) and exim(no, yes)["likely"] > 0,
        "Exim after": is_(exim(no, no), {"mark": True}),
        "Exim that takes everything": is_(exim(yes, yes), unsure),
        "nginx before only helps the guess": is_(
            nginx(fine, fine), {"mark": False, "weak": True, "open": 0, "likely": 0}
        ),
        "nginx after only helps the guess": is_(nginx(fine, page_400), {"mark": False, "weak": True})
        and "1.18.0-6ubuntu14.15" in nginx(fine, page_400)["only"]
        and "1.18.0-6ubuntu14.12" not in nginx(fine, page_400)["only"]
        and "1.18.0-6ubuntu14.12" in nginx(fine, fine)["only"]
        and "1.18.0-6ubuntu14.15" not in nginx(fine, fine)["only"],
        "a program behind nginx refuses": is_(nginx(fine, bad), {"mark": False, "weak": False}),
        "nginx behind a cache": is_(
            nginx(fine.replace(b"\r\nServer", b"\r\nAge: 5\r\nServer"), fine), {"mark": False, "weak": False}
        ),
        "nginx with small buffers": is_(nginx(bad, bad), {"mark": False, "weak": False}),
        "another server before nginx": is_(nginx(fine, web(b"400", b"cloud")), {"weak": False}),
        "Squid before": is_(squid(refused, denied), {"mark": True}),
        "Squid after": is_(squid(refused, refused), {"mark": True}),
        "Squid without the control": is_(squid(denied, denied), unsure),
        "Postfix before only helps the guess": is_(postfix(b"10240000", b""), {"mark": False, "weak": True}),
        "Postfix that hung up": is_(postfix(b"10240000", b"", True), {"weak": False}),
        "Postfix for big mails": is_(postfix(b"90240000", b""), {"weak": False}),
        "OpenSSL before": is_(library(b"\x50"), {"mark": True}) and library(b"\x50")["likely"] > 0,
        "OpenSSL after": is_(library(b"\x14"), {"mark": True, "likely": 0}),
        "OpenSSL of a Postfix of an older release": not any(
            [
                library(b"\x50", helped=b""),
                library(b"\x50", helped=b"502 5.5.2 x\r\n", system="jammy"),
                library(b"\x50", ready.replace(b"Ubuntu", b"Debian/GNU"), helped=b"502 5.5.2 x\r\n", system="bookworm"),
            ]
        ),
        "another alert": library(b"\x28") is None,
        "another library": library(b"\x50", b"220 a ESMTP Exim 4.95 Ubuntu Mon\r\n") is None,
        "OpenSSL of a container": library(b"\x50", b"220 a ESMTP Postfix\r\n") is None,
        "OpenSSL of a web server": is_(
            group(
                "jammy",
                "openssl",
                443,
                "library",
                hello,
                b"\x15\3\3\0\2\2\x50",
                more=[(443, "http /", b"certificate", web(b"200", b"Apache/2.4.52 (Ubuntu)"))],
            ),
            {"mark": True},
        ),
        "OpenSSL behind a page about Ubuntu": group(
            "jammy",
            "openssl",
            443,
            "library",
            hello,
            b"\x15\3\3\0\2\2\x50",
            more=[(443, "http /", b"certificate", web(b"200", b"Apache") + b"(Ubuntu)")],
        )
        is None,
        "one service not started again": is_(library(b"\x50", more=other), {"likely": 0}),
        "the address on a page of Squid only helps the guess": all(
            is_(master(x), {"mark": False, "weak": y, "likely": 0})
            for x, y in ((b"?subject=CacheErrorInfo%20-%20ERR", True), (b"", True), (b"?subject=x", False))
        ),
        "before and after the fix for it": "5.9-0ubuntu0.22.04.2"
        in set(master(b"?subject=CacheErrorInfo")["only"]) - set(master(b"")["only"]),
        "Mosquitto that waits only helps the guess": is_(broker(False), {"mark": False, "weak": True, "likely": 0}),
        "Mosquitto without that sign": is_(broker(None), {"mark": False, "weak": False}),
        "BIND before": bind("labels", 0, 0) and bind("chain", 0, 0) and bind("class", 5),
        "BIND after": bind("labels", 0, 1) and bind("chain", 0, 1) and bind("class", 1),
        "BIND with a broken control": not bind("chain", 1, 1) and not bind("labels", 1, 0),
        "Dovecot of Ubuntu": is_(mail(b"Dovecot (Ubuntu)"), {"mark": True}),
        "Dovecot with a second name": is_(mail(b"Dovecot (mail) Dovecot (Ubuntu)"), {"mark": True}),
        "Dovecot from elsewhere": is_(mail(b"Dovecot"), {"mark": False, "likely": 0}),
        "Tomcat before": is_(tomcat("chunked", status(b"404"), status(b"404")), {"mark": True, "open": 0})
        and tomcat("chunked", status(b"404"), status(b"404"))["likely"] > 0,
        "Tomcat after": is_(tomcat("chunked", status(b"404"), status(b"400")), {"mark": True}),
        "Tomcat behind another server": tomcat("chunked", status(b"404"), web(b"400", b"nginx")) is None,
        "Tomcat and a short question": tomcat("short", page % b"404", page % b"404")["likely"]
        > tomcat("short", page % b"404", page % b"400")["likely"],
        "Tomcat with a broken control": is_(tomcat("short", page % b"400", page % b"400"), {"mark": False}),
        "Tomcat with a broken control for a part": is_(
            tomcat("range", b"HTTP/1.1 200 \r\n\r\n", b"HTTP/1.1 206 \r\n\r\n"), {"mark": False}
        ),
        "Tomcat that refuses all": is_(tomcat("chunked", status(b"400"), status(b"404")), {"mark": False}),
        "Tomcat and a short question with a broken control": is_(
            tomcat("short", page % b"400", page % b"404"), {"mark": False}
        ),
        "Tomcat's page through a cache, with a short page that says the version": is_(
            footer(
                b"X-Cache: MISS\r\n",
                (
                    8080,
                    "short",
                    b"<!doctype html><title>HTTP Status 404</title><h3>Apache Tomcat/10.1.34 (Debian)</h3>",
                    b"",
                ),
            ),
            {"likely": 0, "open": 0},
        ),
        "Tomcat and a part": is_(
            tomcat("range", b"HTTP/1.1 200 \r\nAccept-Ranges: bytes\r\n\r\n", b"HTTP/1.1 206 \r\n\r\n"), {"mark": True}
        ),
        "Tomcat from elsewhere": tomcat(
            "chunked", status(b"404"), status(b"404"), first=b"HTTP/1.1 200 \r\n\r\n<title>Apache Tomcat</title>"
        )
        is None,
        "Tomcat behind a cache": tomcat(
            "chunked",
            status(b"404"),
            status(b"404"),
            first=home.replace(b"200 \r\n", b"200 \r\nVia: 1.1 a (Varnish/7.1)\r\n"),
        )
        is None,
        "one Tomcat at its own port and behind Varnish": [
            port
            for _, port, source in ask(
                patches,
                (22, "banner", DEBIAN12),
                (8080, "short", page % b"404", b""),
                *[
                    (
                        port,
                        "http /lab-not-there",
                        b"HTTP/1.1 404 \r\n"
                        + head
                        + b"\r\n<html><body><h3>Apache Tomcat/10.1.34 (Debian)</h3></body></html>",
                    )
                    for port, head in ((8080, b""), (6081, b"Via: 1.1 a (Varnish/7.1)\r\n"))
                ],
            )
            if source == "tomcat10"
        ]
        == [8080],
        "Tomcat's own page": footer(b"", plain)["likely"] > 0,
        "Tomcat's page through a silent server": is_(footer(b""), {"likely": 0, "open": 0})
        and tomcat("chunked", status(b"404"), status(b"404"), direct=False) is None,
        "Tomcat's page through Varnish": is_(footer(b"Via: 1.1 a (Varnish/7.1)\r\n", plain), {"likely": 0, "open": 0}),
        "Tomcat's page through nginx": is_(footer(b"Server: nginx\r\n", plain), {"likely": 0, "open": 0}),
        "RabbitMQ before": rabbit("overview", b"<%= fmt_string(vhosts[i].name) %> <%= vhosts[i].name %>")["likely"]
        > rabbit("connection", b"<%= connection.peer_cert_issuer %>")["likely"]
        > 0,
        "RabbitMQ after": is_(
            rabbit("connection", b"<%= fmt_string(connection.peer_cert_issuer) %>"), {"mark": True, "likely": 0}
        ),
        "RabbitMQ with another page": is_(rabbit("overview", b"hello"), {"mark": False}),
        "Varnish before": is_(varnish(cache(b"404 x"), cache(b"404 x")), {"mark": True}),
        "Varnish after": is_(
            varnish(cache(b"404 x"), b"HTTP/1.1 400 Bad Request\r\n\r\n"), {"mark": True, "likely": 0}
        ),
        "Varnish that hung up": is_(varnish(cache(b"404 x"), b""), {"mark": False}),
        "OpenSSL with a second sign": is_(zero(b"\x50"), {"mark": True})
        and zero(b"\x50")["likely"] > zero(b"\x2f")["likely"],
        "OpenSSL with signs against each other": is_(zero(b"\x50", b"\x14"), {"likely": 0}),
        "Unbound before": packages(even(0x1237))
        == [v for v in noble if v[15:] in ("", ".1", ".2", ".3", ".4", ".5", ".6", ".7")],
        "Unbound after": packages(short(0x1237)) == [v for v in noble if v[15:] in (".8", ".9", ".10", ".12")],
        "Unbound of Debian 13 before": packages(even(0x1237), "trixie", b"1.22.0")
        == ["1.22.0-2", "1.22.0-2+deb13u1", "1.22.0-2+deb13u2"],
        "Unbound of Debian 13 after": packages(short(0x1237), "trixie", b"1.22.0") == ["1.22.0-2+deb13u3"],
        "Unbound that never does it": is_(unbound(short(0x1237), first=short(0x1236)), {"mark": False}),
        "a program that always does it": is_(unbound(even(0x1237), none=even(0x1235)), {"mark": False}),
        "Unbound with half an answer": not any(
            unbound(x)["mark"]
            for x in (
                b"",
                even(0x1237)[:-9],
                short(0x1237)[:-2],
                b"x" + even(0x1237),
                even(0x1237) + b"x",
                short(0x1237) + b"x",
                even(0x1237)[:-1] + b"x",
            )
        ),
        "Unbound of a later version": packages(short(0x1237), "trixie", b"1.26.1") == ["1.26.1-0+deb13u1"],
        "Unbound before, in a crowd": "1.13.1-1ubuntu5.14" in crowd(unbound_no(0x37))["group"]
        and "1.13.1-1ubuntu5.15" not in crowd(unbound_no(0x37))["group"],
        "Unbound after, in a crowd": "1.13.1-1ubuntu5.15" in crowd(unbound_yes(0x37))["group"]
        and "1.13.1-1ubuntu5.14" not in crowd(unbound_yes(0x37))["group"],
        "a crowd with half an answer": not any(
            crowd(*x)["mark"]
            for x in (
                (b"",),
                (unbound_no(0x37)[:-1],),
                (unbound_no(0x37) + b"x",),
                (unbound_yes(0x37)[:-1],),
                (unbound_no(0x37), unbound_no(0x35)),
                (unbound_no(0x37), unbound_yes(0x35), unbound_yes(0x36)),
                (unbound_yes(0x36),),
                (unbound_no(0x36),),
            )
        ),
        "Kerberos at the fix": all(
            (
                old in kerberos(b"\1", r)["group"],
                new in kerberos(b"\1", r)["group"],
                old in kerberos(b"\2", r)["group"],
                new in kerberos(b"\2", r)["group"],
            )
            == (True, False, False, True)
            for r, old, new in (
                ("jammy", "1.19.2-2ubuntu0.10", "1.19.2-2ubuntu0.12"),
                ("noble", "1.20.1-6ubuntu2.10", "1.20.1-6ubuntu2.12"),
                ("trixie", "1.21.3-5+deb13u1", "1.21.3-5+deb13u2"),
            )
        ),
        # a call of number 0 with nothing in it
        "the question for Kerberos does nothing": struct.unpack(">11I", FLAVOUR)
        == (0x80000028, 0x11111111, 0, 2, 2112, 2, 0, 300001, 0, 0, 0),
        "the crowd only for one Unbound": [
            needed(53, "crowd", [{"port": 53, "answers": [base64.b64encode(x).decode()]}])
            for x in (b"unbound 1.13.1", b"unbound 1.19.2", b"dnsmasq-2.90")
        ]
        == [True, False, False],
        "the question with a crowd": [len(q) for q in CROWD[1][::2]]
        == [2 + 12 + 15 + 11 + 404, 2 + 12 + 15 + 11 + 396 + 6, 2 + 12 + 15 + 11 + 400 + 6],
        "a filter before Unbound": not any(
            unbound(even(0x1237, **x), first=even(0x1236, **x), none=short(0x1235, **x))["mark"]
            for x in ({"size": 4096}, {"flags": b"\x81\x80"}, {"life": 300})
        ),
        "one answer of a filter": not any(
            unbound(even(0x1237, **x))["mark"] for x in ({"size": 4096}, {"flags": b"\x81\x80"}, {"life": 300})
        ),
        "Unbound behind other bytes": is_(unbound(even(0x1237), named=b"\0\0" + named_(b"1.19.2")), {"mark": False}),
        "Unbound with the version of another release": not any(
            (unbound(even(0x1237), r, v) or unsure)["mark"]
            for r, v in (("noble", b"1.22.0"), ("trixie", b"1.19.2"), ("trixie", b"1.26.1"))
        ),
        "Unbound of a release without the fix": is_(unbound(even(0x1237), "bookworm", b"1.17.1"), {"mark": False}),
        "Unbound in another order": is_(unbound(even(0x1236), first=even(0x1237)), {"mark": False}),
        "two Unbounds at one address": is_(unbound(even(0x1237), now=b"1.22.0"), {"mark": False}),
        "the question for Unbound": wishes(PADDING) == [(0x1235, 0, []), (0x1236, 100, [99]), (0x1237, 101, [100])]
        and PADDING[1][0] == "tls"
        and PADDING in TCP[853],
        "the question only for Unbound": [
            needed(853, "padding", [{"port": p, "answers": [base64.b64encode(x).decode()]}])
            for p, x in ((853, b"unbound 1.19.2"), (853, b"dnsdist 1.9"), (5301, b"unbound 1.19.2"))
        ]
        == [True, False, False],
        "BIND with more than asked": is_(extra(2), {"mark": True}) and not extra(0)["mark"],
        "Squid before a web server": not (
            icon(web(b"403", b"squid/5.7", b"X-Squid-Error: ERR_ACCESS_DENIED 0\r\n")) or {}
        ).get("mark"),
    }
    for name, good in checks.items():
        print("ok   " if good else "WRONG", name)
    return sum(not good for good in checks.values())


def nonsense(patches):
    """How many times as long as plain letters the worst beginning of a rule takes that is repeated at every port"""

    def seconds(word):
        begun = time.perf_counter()
        ask(patches, *((port, "http /", HTTP + word * (65000 // len(word))) for port in (21, 25, 53, 80, 3128)))
        return time.perf_counter() - begun

    words = (
        b"node_exporter_build_info{",
        b"mailto:",
        b"\x07authors\x04bind",
        b"ProFTPD",
        b"ESMTP Postfix",
        b"Content-Type: text/plain",
        b"\r\n\r\n<!DOCTYPE",
        b"<h3>Apache Tomcat/1",
    )
    return max(min(seconds(word) for _ in range(2)) for word in words) / min(seconds(b"x") for _ in range(3))


def times(patches):
    """What the time of the last update tells about a program that hides its version"""
    about = patches["jammy"]["rsync"]
    # what March 2026 had misses these
    right = {c for c, v in about["fixed"].items() if see.older("3.2.7-0ubuntu0.22.04.4", v)}
    spring, old = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.14\r\n", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n"
    hello, mysql = b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n", lambda v: b"J\0\0\0\n%s\0" % v  # noqa: E731

    def told(*more, ssh=spring):
        said = ask(patches, (22, "banner", ssh), (873, "greeting", hello), *more)["a", 873, "rsync"]
        return {k: said.get(k) for k in ("guess", "guess fixed", "maybe", "likely")}

    kernel = b'HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n\r\n# HELP go_gc x\nnode_uname_info{domainname="(none)",machine="x86_64",nodename="a",release="5.15.0-91-generic",sysname="Linux",version="#101-Ubuntu SMP Tue"} 1\n'
    java = (2181, "envi", b"Environment:\nhost.name=a\njava.version=11.0.21\njava.vendor=Ubuntu\njava.home=/usr\n")
    date = (
        b"Last-Modified: "
        + email.utils.formatdate(max(map(int, patches["jammy"]["apache2"]["dates"])), usegmt=True).encode()
        + b"\r\n"
    )
    # Three packages of "app", one made each 100 days; "one" is repaired in the second and "two" in the third. "clock" tells the time.
    at = lambda *days: {str(n + 1): d * see.DAY for n, d in enumerate(days)}  # noqa: E731
    small = {
        "jammy": {
            "app": {"versions": ["1", "2", "3"], "times": at(100, 200, 300), "fixed": {"one": "2", "two": "3"}},
            "clock": {"versions": ["1", "2", "3", "4"], "times": at(100, 150, 250, 303), "fixed": {}},
        }
    }
    small["jammy"]["openjdk-lts"] = small["jammy"]["clock"]

    def rabbit(version, server=b"Cowboy"):
        """What is found where the management pages of RabbitMQ have the day of its newest package but one in Ubuntu 22.04.
        "version": what it says at its main port"""
        day = next(int(d) for d, v in patches["jammy"]["rabbitmq-server"]["dates"].items() if v == "3.9.27-0ubuntu0.5")
        page = b"HTTP/1.1 200 OK\r\nlast-modified: %s\r\nserver: %s\r\nvary: origin\r\n\r\n<title>RabbitMQ Management</title>"
        main = b"\1\0\0\0\0\1\0\0\x0a\0\x0a\x07productS\0\0\0\x08RabbitMQ\x07versionS\0\0\0%c%s"
        said = ask(
            patches,
            (22, "banner", UBUNTU),
            (15672, "http /", page % (formatdate(day, usegmt=True).encode(), server)),
            *([(5672, "header", main % (len(version), version))] if version else []),
        )
        return {at: one for at, one in said.items() if at[2] == "rabbitmq-server"}

    def infer(clock, esm=(), port=1, days=(100, 200, 300), source="clock", **more):
        small["jammy"]["app"]["times"] = at(*days)
        app = {
            "kind": "release",
            "version": "",
            "group": ["1", "2", "3", *esm],
            "maybe": {"one", "two"},
            **more.pop("app", {}),
        }
        see.guess(
            small,
            "jammy",
            [
                (port, source, {"kind": "exact", "version": clock, "group": [clock], "maybe": set(), **more}),
                (2, "app", app),
            ],
        )
        return app.get("guess"), app.get("guess fixed")

    # Debian 11 got an update of Apache in the same second as Debian 12.
    shared = (
        80,
        "http /",
        HTTP + b"Server: Apache/2.4.62 (Debian)\r\nLast-Modified: Fri, 04 Oct 2024 15:21:08 GMT\r\n\r\n",
    )
    alone = ask(patches, shared).get(("a", 80, "apache2"), {}).get("guess")
    beside = (
        ask(patches, shared, (53, "version", b"9.16.50-1~deb11u2-Debian")).get(("a", 80, "apache2"), {}).get("guess")
    )
    first = min((int(day), version) for day, version in patches["jammy"]["apache2"]["dates"].items())[0]
    dated = http(
        b"Apache/2.4.52 (Ubuntu)", b"Last-Modified: " + email.utils.formatdate(first, usegmt=True).encode() + b"\r\n"
    )
    # SSH from Ubuntu Pro, which has updates when the free ones have ended
    pro = ask(
        patches,
        (22, "banner", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18+esm12\r\n"),
        (3306, "greeting", mysql(b"8.0.32-0ubuntu0.22.04.2")),
        (80, "http /", http(b"Apache/2.4.52 (Ubuntu)")),
        (8000, "http /", dated),
        (8080, "http /", http(b"nginx/1.18.0 (Ubuntu)")),
    )
    pro = [
        pro["a", port, source]
        for port, source in ((22, "openssh"), (3306, "mysql-8.0"), (80, "apache2"), (8000, "apache2"), (8080, "nginx"))
    ]
    june = (
        b"Last-Modified: "
        + email.utils.formatdate(
            int(next(d for d, v in patches["jammy"]["apache2"]["dates"].items() if v == "2.4.52-1ubuntu4.21")),
            usegmt=True,
        ).encode()
        + b"\r\n"
    )
    # The days of a package: of its security update, or from the first day on that some could have it to its point release.
    made, dsa, point = ((datetime.date(2023, m, 1) - datetime.date(1970, 1, 1)).days * see.DAY for m in (7, 8, 10))
    lists = {
        "DSA": "[01 Aug 2023] DSA-1 app\n\t[bookworm] - app 1-1+deb12u1\n[02 Jul 2002] x\n",
        "DLA": "[02 Jun 2014] x\n",
        "Chan": "Sat, 01 Oct 2023 - Debian 12.2 released\napp (1-1+deb12u2) bookworm; urgency=medium\nSat, 10 Jun 2023 - Debian 12.0 released\n",
    }

    def outcome(call):
        try:
            return call()
        except (ValueError, KeyError, TypeError, SystemExit) as error:
            return type(error)

    def stubbed(name, stub, call):
        given = getattr(data, name)
        setattr(data, name, stub)
        try:
            return outcome(call)
        finally:
            setattr(data, name, given)

    asked = []

    def fetched(*pages, check=json.loads, places="x", needed=False, bad=(), takes=0):
        """What load() gives if the sites answer with these pages, one after another. 0: no answer. "bad": {site: for how
        many files it gave nothing}. "takes": how many seconds each answer takes"""
        pages = list(pages)
        asked.clear()
        clock = [0]

        def site(url, seconds):
            asked.append(url)
            clock[0] += takes
            page = pages.pop(0)
            if page == 0:
                raise OSError("no answer")
            if isinstance(page, int):
                raise urllib.error.HTTPError(url, page, "x", {}, None)
            return page

        return stubbed(
            "bad",
            collections.Counter(bad),
            lambda: stubbed(
                "time",
                types.SimpleNamespace(sleep=lambda wait: None, monotonic=lambda: clock[0]),
                lambda: stubbed("fetch", site, lambda: data.load(places, check, needed)),
            ),
        )

    def ubuntu(entries, total, more=None):
        page = {
            "entries": [
                {"pocket": p, "date_published": "1970-01-%02dT00:00:00+00:00" % d, "source_package_version": v}
                for v, p, d in entries
            ],
            "total_size": total,
            **({"next_collection_link": more} if more else {}),
        }
        return stubbed(
            "load",
            lambda url, check=bytes, needed=False, seconds=60: (
                check(json.dumps(page)) if url != "more" else dict(page, next_collection_link=None)
            ),
            lambda: data.ubuntu_days("jammy", "app"),
        )

    def debian(**other):
        given, data.load = data.load, lambda places, check=bytes, needed=False, seconds=60: (
            check if isinstance(places[0], str) else places[0][1]
        )(next(text for name, text in {**lists, **other}.items() if name in str(places[0])).encode())
        try:
            return stubbed(
                "STALE",
                10**5,
                lambda: data.came(
                    "bookworm",
                    "app",
                    {"1-1+deb12u1": made, "1-1+deb12u2": made, "1-1+deb12u3": None},
                    data.debian_days("bookworm")[0],
                ),
            )
        finally:
            data.load = given

    def down(*_):
        raise data.Down("x")

    day, line = see.DAY, {"times": {"1": 9, "2": 20, "3": 30}}
    noble, apache = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.3\r\n", HTTP + b"Server: Apache/2.4.58 (Ubuntu)\r\n\r\n"
    checks = {
        "the time of SSH tells the package of rsync": right
        and told()["guess"] | told()["likely"] == right
        and told()["guess fixed"]
        and not told()["guess fixed"] & right,
        "an update that came later": told(ssh=old)["guess"] >= told()["guess"],
        "two programs of one time": told((3306, "greeting", mysql(b"8.0.45-0ubuntu0.22.04.1")))["guess"]
        == told()["guess"],
        "two exact programs of different times": told((3306, "greeting", mysql(b"8.0.32-0ubuntu0.22.04.2")))["guess"]
        is None,
        "a version of the project from another time": told(
            (3128, "http /", b"HTTP/1.1 400 x\r\nServer: squid/5.2\r\n\r\n")
        )["guess"]
        is None,
        "the time stays a guess": told()["guess"] <= told()["maybe"] and not told()["guess"] & told()["likely"],
        "without SSH one program speaks only for its own port": "guess"
        not in ask(patches, (3306, "greeting", mysql(b"8.0.45-0ubuntu0.22.04.1")), (873, "greeting", hello)).get(
            ("a", 873, "rsync"), {}
        ),
        "without SSH two programs speak for the computer": "guess"
        in ask(
            patches,
            (3306, "greeting", mysql(b"8.0.45-0ubuntu0.22.04.1")),
            (53, "version", b"9.18.39-0ubuntu0.22.04.3-Ubuntu"),
            (873, "greeting", hello),
        ).get(("a", 873, "rsync"), {}),
        "SSH for subscribers": {said["system"] for said in pro} == {"jammy"}
        and not pro[0]["open"]
        and pro[1]["open"]
        and pro[2]["maybe"]
        and not any(said["likely"] or said.get("guess") for said in pro)
        and not any(said["open"] for said in pro[2:]),
        "a release without data": ask(
            {code: one for code, one in patches.items() if code != "jammy"},
            (22, "banner", b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4~bpo22.04.1\r\n"),
        )["a", 22, "openssh"]["kind"]
        == "unlisted",
        "a date of two releases": alone and beside is None,
        "an old image of PHP does not date its computer": told(
            (8080, "http /", HTTP + b"X-Powered-By: PHP/8.1.2\r\n\r\n")
        )["guess"]
        in (None, told()["guess"]),
        "a kernel that still runs": told(ssh=b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18\r\n")["guess"]
        == (told((9100, "http /metrics", kernel), ssh=b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18\r\n"))["guess"],
        "a Java that still runs, too": told(java, ssh=old)["guess"] == told(ssh=old)["guess"]
        and told(java, ssh=old)["guess"] is not None,
        "PHP from behind another server does not date its computer": all(
            told((80, "http /", HTTP + more + b"X-Powered-By: PHP/8.1.2-1ubuntu2.18\r\n\r\n"), ssh=old)["guess"]
            in (None, told(ssh=old)["guess"])
            for more in (
                b"Via: 1.1 a\r\n",
                b"Age: 5\r\n",
                b"Server: nginx\r\n",
                b"server: nginx\r\n",
                b"Server: Apache\r\nX-Cache-Status: HIT\r\n",
            )
        ),
        "a key exchange that broke off": ask(
            patches,
            (22, "banner", b"SSH-2.0-OpenSSH_9.2p1\r\n"),
            (22, "key exchange", b"SSH-2.0-OpenSSH_9.2p1\r\n", b"diffie-hellman-group14-sha256"),
        )["a", 22, "openssh"].get("how")
        is None,
        "the kernel far down in a long list": [
            ("a", 0, "linux")
            in ask(
                patches,
                (22, "banner", spring),
                (9100, "http /metrics", kernel.replace(b"\nnode_uname", b"\n" + b"x 1\n" * n + b"node_uname")),
            )
            for n in (1, 90000)
        ]
        == [True, True],
        "a long answer and a wild number": bool(
            ask(
                patches,
                (22, "banner", spring),
                (25, "ehlo", b"ESMTP Postfix" * 70000),
                (1883, "uptime", b"mosquitto version 2.0.11 \0\x12$SYS/broker/uptime" + b"9" * 5000 + b" seconds"),
            )
        ),
        "without SSH a program from behind another server": [
            "guess"
            in ask(
                patches,
                (3306, "greeting", mysql(b"8.0.45-0ubuntu0.22.04.1")),
                (80, "http /", HTTP + b"Server: Apache\r\n" + more + b"X-Powered-By: PHP/8.1.2-1ubuntu2.23\r\n\r\n"),
                (873, "greeting", hello),
            ).get(("a", 873, "rsync"), {})
            for more in (b"", b"Via: 1.1 a\r\n")
        ]
        == [True, False],
        "only the beginning of a long answer": [
            ("a", 25, "postfix")
            in ask(
                patches,
                (22, "banner", spring),
                (25, "ehlo", b"220 a\r\n" + b"x" * n + b"\r\n220 a ESMTP Postfix (Ubuntu)\r\n"),
            )
            for n in (9, 70000)
        ]
        == [True, False],
        "without SSH two programs at one port": [
            "guess"
            in ask(
                patches,
                (
                    80,
                    "http /",
                    HTTP
                    + b"Server: Apache/2.4.52 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2-1ubuntu2.24\r\n"
                    + june
                    + b"\r\n",
                ),
                (873, "greeting", hello),
                *more,
            ).get(("a", 873, "rsync"), {})
            for more in ((), ((22, "banner", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.15\r\n"),))
        ]
        == [False, True],
        "the same at many ports": len(
            ask(
                patches,
                (22, "banner", spring),
                *[
                    (9000 + n, "http /", HTTP + b"Server: Apache/2.4.52 (Ubuntu)\r\n" + date + b"\r\n")
                    for n in range(60)
                ],
            )
        )
        > 60,
        "a package that is gone from the archive": ask(
            patches, (22, "banner", b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7\r\n")
        )["a", 22, "openssh"]["open"],
        "the key exchange and a package that is gone": [
            [
                "1:9.2p1-2+deb12u" + n
                in ask(
                    patches,
                    (22, "banner", b"SSH-2.0-OpenSSH_9.2p1\r\n"),
                    (
                        8404,
                        "http /",
                        HTTP
                        + b"\r\n<!DOCTYPE HTML>\n<html><head><title>Statistics Report for HAProxy</title>\n<a>HAProxy version 2.6.12-1+deb12u1, released",
                    ),
                    (
                        22,
                        "key exchange",
                        b"SSH-2.0-OpenSSH_9.2p1\r\n",
                        b"diffie-hellman-group14-sha256" + more + b"\0\0\0\x0crsa-sha2-512",
                    ),
                )["a", 22, "openssh"]["group"]
                for n in "17"
            ]
            for more in (b"", b",kex-strict-s-v00@openssh.com")
        ]
        == [[True, False], [False, True]],
        "the next update ends the time": see.line_up(line) == [("1", 9, 20), ("2", 20, 30), ("3", 30, float("inf"))],
        "a version without a day": see.line_up({"versions": ["1", "2", "3", "4+esm1"], "times": {"1": 9, "3": 30}})
        == [("1", 9, 30), ("2", 9, 30), ("3", 30, float("inf"))],
        "a version that another one overtook": see.line_up({"times": {"1": 9, "2": 30, "3": 20}})[:2]
        == [("1", 9, 20), ("2", 20, 20)],
        "an ordinary update does not": see.line_up(dict(line, secure={"2": None, "3": 40}))
        == [("1", 9, 40), ("2", 20, 40), ("3", 30, float("inf"))],
        "the slack is a week": see.SLACK == 7 * day,
        # the third came 50 days after it, or 3 days before the next one
        "two packages in the time": infer("1") == ({"one", "two"}, set())
        and infer("2") == ({"two"}, set())
        and infer("3") == (set(), {"one"}),
        "a package that came days before the time": infer("4") == (set(), {"one"}),
        "the day of a file and of a build": infer("2", kind="unsure", how="date", group=["1", "2", "3", "4"])
        == infer("2")
        == infer("2", kind="unsure", how="build", group=["1", "2", "3", "4"]),
        "a program that is not exact tells no time": infer("2", kind="upstream") == (set(), set()),
        # the web pages say which package runs at the main port
        "the day of the pages of RabbitMQ": [
            {(port, said["version"], said["kind"]) for (_, port, _), said in rabbit(*one).items()}
            for one in ((b"3.9.27",), (None,), (b"3.9.13",))
        ]
        == [
            {(5672, "3.9.27-0ubuntu0.5", "exact")},
            {(15672, "3.9.27-0ubuntu0.5", "exact")},
            {(15672, "3.9.27-0ubuntu0.5", "exact"), (5672, "3.9.13", "upstream")},
        ],
        "it is never certain": [(said["open"], bool(said["likely"])) for said in rabbit(b"3.9.27").values()]
        == [(set(), True)],
        "pages in small letters that are not of RabbitMQ": rabbit(None, b"HAProxy") == {},
        "one from behind tells no time": infer("2", through=True) == (set(), set()),
        "what still runs tells only the beginning": infer("2", port=0) == (set(), set())
        and infer("4", port=0) == infer("4"),
        "an old Java that still runs does the same": infer("2", source="openjdk-lts") == infer("2", port=0)
        and infer("4", source="openjdk-lts") == infer("4"),
        "an answer that a setting can change": infer("2", app={"weak": ["1"]}) == ({"one", "two"}, set())
        and infer("2", app={"weak": ["3"]}) == (None, None),
        "a package that came days after the time": infer("1", days=(100, 155, 300)) == ({"two"}, set())
        and infer("1", days=(100, 160, 300)) == ({"one", "two"}, set()),
        "the days of a package of Debian": debian()
        == ({"1-1+deb12u1": dsa, "1-1+deb12u2": made}, {"1-1+deb12u1": dsa, "1-1+deb12u2": point}),
        "a site that fails and then answers": fetched(b"<html>", 503, b'{"a": 1}') == {"a": 1}
        and fetched(404) is None
        and fetched(*[b"<html>"] * 4) == data.Down
        and fetched(*[500] * 4) == data.Down,
        "the days of a package of Ubuntu": ubuntu(
            [("1", "Release", 2), ("2", "Security", 4), ("2", "Updates", 3), ("3", "Proposed", 5)], 4
        )
        == {"1": {"Release": 2 * see.DAY - see.DAY}, "2": {"Security": 3 * see.DAY, "Updates": 2 * see.DAY}},
        "half of the packages of Ubuntu": ubuntu([("1", "Release", 2)], 2) == data.Down
        and ubuntu([], 0) == data.Down
        and ubuntu([("1", "Release", 2)], 2, "more") == {"1": {"Release": see.DAY}},
        "each border is at a package that there was": [
            (code, rule, version)
            for code, its in see.SYSTEMS.items()
            if code in patches
            for rule, source, *_ in see.MARKS + see.LIBRARIES
            for version in its.borders.get(rule, ())
            if version not in {*patches[code][source]["versions"], *patches[code][source].get("past", [])}
        ]
        == [],
        "a package that only the release had": data.came(
            "jammy",
            "app",
            {"1": 1, "2": 2, "3": 3},
            {"app": {"1": {"Release": 1}, "2": {"Updates": 2}, "3": {"Security": 1700000000}}},
        )[1]
        == {"1": None, "2": None, "3": 1700000000},
        "a list that broke off": debian(DSA="[01 Aug 2023] DSA-1 app\n")
        == debian(Chan="<html>\n" * 200)
        == debian(DLA="[03 Jun 2014] x\n")
        == ValueError,
        "the date of a file that came through a cache": [
            (
                ask(
                    patches,
                    (22, "banner", spring),
                    (80, "http /", HTTP + b"Server: Apache\r\n" + more + june + b"\r\n"),
                ).get(("a", 80, "apache2"))
                or {}
            ).get("kind")
            == "exact"
            for more in (
                b"",
                *[
                    b"%s: x\r\n" % name
                    for name in (
                        b"Via",
                        b"Age",
                        b"X-Cache",
                        b"X-Varnish",
                        b"X-Cache-Status",
                        b"X-Proxy-Cache",
                        b"CF-Cache-Status",
                        b"X-Served-By",
                    )
                ],
            )
        ]
        == [True] + [False] * 8,
        "a border within a line of a long list": {("a", 9100, "prometheus-node-exporter"), ("a", 0, "linux")}
        <= set(
            ask(
                patches,
                (22, "banner", spring),
                (
                    9100,
                    "http /metrics",
                    kernel.replace(
                        b"node_uname",
                        b"x 1\n" * 90000
                        + b'node_exporter_build_info{branch="a",\r\n800\r\nversion="1.3.1"} 1\nnode_uname',
                    ),
                ),
            )
        ),
        "a border within the line of the kernel": ("a", 0, "linux")
        in ask(
            patches,
            (22, "banner", spring),
            (
                9100,
                "http /metrics",
                kernel.replace(b"node_uname", b"x 1\n" * 2000 + b"node_uname").replace(
                    b"sysname", b"\r\n1f0a\r\nsysname"
                ),
            ),
        ),
        "a long line of a long list": len(
            see.shorter(
                {
                    "question": "http /metrics",
                    "answers": [
                        base64.b64encode(b'x\nnode_uname_info{a="1"}' + b"node_exporter_build_info{" * 9000).decode()
                    ],
                }
            )["answers"][0]
        )
        < 20000,
        "a page that another server brought": [
            (
                bool(re.search(see.PASSED, b"\n" + line + b": x")),
                bool(re.search(see.OWN, b"\nHTTP/1.1 200 \r\n" + line + b": x\r\n\r\n", re.S)),
            )
            for line in (b"Date", b"Server", b"Via", b"X-Cache-Status", b"CF-Cache-Status")
        ]
        == [(False, True)] + [(True, False)] * 4,
        # fetch() itself and load()
        "every download tries again": [
            sum(word in line for line in open(data.__file__)) for word in ("fetch(", "urlopen(")
        ]
        == [2, 1],
        "a packed file that broke off": fetched(b"<html>", b"", PACKED[:-9], PACKED, check=data.packed) == PACKED
        and fetched(*[PACKED[:-9]] * 4, check=data.packed) == data.Down,
        "a list that is too short": fetched(
            b"{}",
            b'{"error": {}}',
            json.dumps(dict.fromkeys(range(1000))).encode(),
            check=lambda page: len(data.many(json.loads(page))),
        )
        == 1000,
        "a changelog or a page with an excuse": [
            fetched(*[page] * 4, check=data.changelog) for page in (b"a (1) b\n\n -- c  d\n", b"<html>\n")
        ]
        == ["a (1) b\n\n -- c  d\n", data.Down],
        "another site if the first one fails": [
            (fetched(*pages, b"{}", places=["https://a/1", "https://b/1"], needed=needed), asked[-1])
            for pages, needed in (([0] * 3, False), ([503] * 3, False), ([b"<html>"] * 3, False), ([404] * 3, True))
        ]
        == [({}, "https://b/1")] * 4,
        "a file that is not there is not looked for elsewhere": fetched(404, places=["https://a/1", "https://b/1"])
        is None
        and asked == ["https://a/1"],
        "a file that a second site lacks": [
            fetched(*[0] * 3, *pages, places=["https://a/1", "https://b/1", "https://c/1"])
            for pages in ((404, b"{}"), (404, 404), (404, 0, 0, 0))
        ]
        == [{}, None, None],
        "a site that gave nothing comes last": fetched(b"{}", places=["https://a/1", "https://b/1"], bad={"a": 1}) == {}
        and asked == ["https://b/1"]
        and fetched(0, places="https://a/1", bad={"a": 1}) == data.Down
        and len(asked) == 1,
        "a site that gave nothing three times is not asked again": fetched(places="https://a/1", bad={"a": 3})
        == data.Down
        and asked == []
        and fetched(0, places=["https://a/1", "https://b/1"], bad={"a": 3, "b": 2}) == data.Down
        and asked == ["https://b/1"],
        "a slow site is asked once": [
            fetched(0, b"{}", places=["https://a/1", "https://b/1"], takes=takes) == {} and asked[-1]
            for takes in (31, 1)
        ]
        == ["https://b/1", "https://a/1"],
        "a page of another form": fetched(
            b"{}",
            b"{}",
            b"{}",
            b'{"id": 1}',
            places=["https://a/1", "https://b/1"],
            check=lambda page: json.loads(page)["id"],
        )
        == 1,
        "no site has it": fetched(*[0] * 6, places=["https://a/1", "https://b/1"]) == data.Down,
        "a list that stands still": [
            stubbed("STALE", 14, lambda: data.fresh(when)) == ValueError
            for n in (1, 20)
            for then in [datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=n)]
            for when in (then.isoformat(), then.timestamp())
        ]
        == [False, False, True, True],
        "the days of the earlier file": [
            outcome(lambda: data.came(system, "app", {"1": 5, "2": 2 * 10**9}, data.Down("x"), before))
            for system, before in (
                ("jammy", {"times": {"1": 7}, "secure": {"1": 8}}),
                ("bookworm", {"times": {"1": 7}, "secure": {"1": 8}}),
                ("jammy", None),
            )
        ]
        == [({"1": 7, "2": 2 * 10**9}, {"1": 8, "2": None})] * 2 + [data.Down],
        "updates that repair no CVE": stubbed(
            "ubuntu_days",
            lambda *_: {
                "1-1": {"Updates": 1},
                "1-2build1": {"Release": 2},
                "1-2ubuntu0.1": {"Security": 3, "Updates": 3},
                "1-2ubuntu0.2": {"Updates": 4},
                "1-3": {"Release": 5},
            },
            lambda: data.ubuntu_updates("jammy", "app", {"1-2build1", "1-2ubuntu0.1+esm1"}, {})[1],
        )
        == {"1-2build1", "1-2ubuntu0.1+esm1", "1-2ubuntu0.1", "1-2ubuntu0.2"},
        "an update without a CVE does not make the computer a mixed one": [
            len(said["a", 80, "apache2"].get("guess", ())) > 50
            for more in (
                [],
                [(9090, "http /version", HTTP + b'\r\n{"version":"2.45.3+ds","revision":"2.45.3+ds-2ubuntu0.9"}')],
            )
            for said in [ask(patches, (22, "banner", noble), (80, "http /", apache), *more)]
        ]
        == [True, True],
        "the first update is newer than the patch data": [
            see.is_foreign({system: {"app": {"versions": [known]}}}, system, "app", version)
            for system, known, version in (
                ("noble", "1-2", "1-2ubuntu0.1"),
                ("noble", "1-2build1", "1-2ubuntu0.3"),
                ("noble", "1-2ubuntu3build1", "1-2ubuntu3.1"),
                ("noble", "1-2ubuntu3", "1-2ubuntu3.4"),
                ("noble", "1-2build1", "1-2ubuntu1"),
                ("noble", "1-2", "1-3ubuntu0.1"),
                ("noble", "1-2ubuntu3", "1-2ubuntu0.1"),
                ("bookworm", "1-2", "1-2ubuntu0.1"),
            )
        ]
        == [False] * 4 + [True] * 4,
        "a container of an Ubuntu that is not known here, on Debian": ask(
            patches,
            (22, "banner", DEBIAN12),
            (80, "http /", HTTP + b"Server: Apache/2.4.65 (Debian)\r\n\r\n"),
            (2181, "srvr", b"Zookeeper version: 3.8.0-11ubuntu0.1--1, built on Tue, 01 Aug 2023"),
        )["a", 80, "apache2"]["likely"]
        == set(),
        "the updates of the earlier file": stubbed(
            "ubuntu_days",
            down,
            lambda: data.ubuntu_updates("jammy", "app", {"1-2"}, {"past": ["1-2", "1-2ubuntu0.1"]})[1],
        )
        == {"1-2", "1-2ubuntu0.1"},
        "a page of Launchpad without the number": ubuntu([("1", "Release", 2)], None) == ValueError,
        "a cache behind a long head": ("a", 9100, "apache2")
        in ask(
            patches,
            (22, "banner", spring),
            (
                9100,
                "http /metrics",
                HTTP
                + b"Server: Apache\r\n"
                + june
                + b"X-Long: "
                + b"a" * 2500
                + b"\r\nVia: 1.1 a\r\n\r\n"
                + b"a" * 5000,
            ),
        )
        and ask(
            patches,
            (22, "banner", spring),
            (
                9100,
                "http /metrics",
                HTTP
                + b"Server: Apache\r\n"
                + june
                + b"X-Long: "
                + b"a" * 2500
                + b"\r\nVia: 1.1 a\r\n\r\n"
                + b"a" * 5000,
            ),
        )["a", 9100, "apache2"]["kind"]
        != "exact",
        "a computer that sends nonsense": nonsense(patches) < 12,
        "a page with the dates of many files": [
            ("a", 80, "apache2")
            in ask(
                patches,
                (22, "banner", spring),
                (
                    80,
                    "http /",
                    HTTP
                    + june
                    + b"".join(b"Last-Modified: Thu, 01 Jan 2026 10:00:%02d GMT\r\n" % n for n in range(more)),
                ),
            )
            for more in (3, 50)
        ]
        == [True, False],
        "a build without a revision": ask(
            patches,
            (
                9100,
                "http /metrics",
                kernel.replace(
                    b"node_uname",
                    b'node_exporter_build_info{goversion="go1.22.2",revision="",version="1.3.1"} 1\nnode_uname',
                ),
            ),
        )["a", 9100, "prometheus-node-exporter"]["version"]
        == "1.3.1",
        "the kernel behind another server": [
            (said["likely"] != set(), said.get("through"))
            for page in (
                kernel,
                kernel.replace(HTTP, HTTP + b"Server: nginx\r\n"),
                kernel.replace(HTTP, HTTP + b"Via: 1.1 a\r\n"),
                kernel.replace(b"Content-Type", b"content-type"),
            )
            for said in [ask(patches, (22, "banner", spring), (9100, "http /metrics", page))["a", 0, "linux"]]
        ]
        == [(True, None)] + [(False, True)] * 3,
        "several kernels": [
            any(
                said["likely"]
                for (_, port, _), said in ask(
                    patches,
                    (22, "banner", spring),
                    *(
                        (
                            9100 + n,
                            "http /metrics",
                            kernel.replace(b"5.15.0-91", b"5.15.0-" + name[0]).replace(b"#101", b"#" + name[1]),
                        )
                        for n, name in enumerate(names)
                    ),
                ).items()
                if port == 0
            )
            for old, new, first, strange in [((b"91", b"101"), (b"100", b"110"), (b"25", b"25"), (b"999", b"999"))]
            for names in (
                (old,),
                (new,),
                (old, old),
                (old, new),
                (new, old),
                (old, new, old),
                (old, new, new),
                (old, new, first),
                (old, strange),
                (strange, old),
                (old, (b"91.el9", b"1")),
            )
        ]
        == [True] * 3 + [False] * 8,
        "two kernels in one page": ask(
            patches,
            (22, "banner", spring),
            (
                9100,
                "http /metrics",
                kernel
                + kernel.split(b"# HELP go_gc x")[1].replace(b"5.15.0-91", b"5.15.0-100").replace(b"#101", b"#110"),
            ),
        )["a", 0, "linux"]["likely"]
        == set(),
        "the same kernel from two sides": [
            ask(patches, (22, "banner", spring), *pages)["a", 0, "linux"].get("through")
            for own in [(9100, "http /metrics", kernel)]
            for other in [(9101, "http /metrics", kernel.replace(HTTP, HTTP + b"Via: 1.1 a\r\n"))]
            for pages in ((own, other), (other, own))
        ]
        == [None, None],
        "telephony and a build tell the time": [
            "guess"
            in ask(patches, *pages, (6081, "http /", HTTP + b"Server: nginx/1.24.0 (Ubuntu)\r\n\r\n")).get(
                ("a", 6081, "nginx"), {}
            )
            for phone in [
                (
                    5060,
                    "options",
                    b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP lab\r\nServer: Asterisk PBX 20.6.0~dfsg+~cs6.13.40431414-2build5\r\n\r\n",
                )
            ]
            for build in [
                (
                    6379,
                    "info",
                    b"$9\r\nvalkey_version:7.2.8\r\nredis_build_id:%s\r\n"
                    % next(
                        k for k, v in patches["noble"]["valkey"]["built"].items() if v == "7.2.8+dfsg1-0ubuntu0.24.04.2"
                    ).encode(),
                )
            ]
            for quoted in [(80, "http /", HTTP + b"\r\n\r\n" + build[2])]
            for other in [(6379, "info", build[2].replace(b"7.2.8", b"7.0.1"))]
            for pages in ((phone,), (phone, build), (phone, quoted), (phone, other))
        ]
        == [False, True, False, False],
        "what is left of long answers": [
            sum(map(len, see.shorter({"question": q, "answers": ["A" * 400000] * n})["answers"])) <= 88000
            for q, n in (("x", 1), ("x", 7))
        ]
        == [True, True],
        "a whole offer": [
            see.offered(x)
            for x in (
                b"mlkem768 rsa-sha2-512",
                b"diffie-hellman ssh-ed25519",
                b"rsa-sha2-512 mlkem768",
                b"mlkem768",
                b"rsa-sha2-512",
            )
        ]
        == [True, True, False, False, False],
        "a package for subscribers": infer("1", esm=["1+esm1"]) == infer("1")
        and infer("1", esm=["2+esm1"]) == ({"two"}, set()),
    }
    for name, good in checks.items():
        print("ok   " if good else "WRONG", name)
    return sum(not good for good in checks.values())


def count_wrong(patches):
    stamp, version = max((int(d), v) for d, v in patches["jammy"]["apache2"]["dates"].items())
    date = b"Last-Modified: " + email.utils.formatdate(stamp, usegmt=True).encode() + b"\r\n"
    # the packages of Debian 11 and of Debian 12 have this date
    both = b"Last-Modified: Fri, 04 Oct 2024 15:21:08 GMT\r\n"
    good = [  # answers by port, port and source that must be exact
        ({22: UBUNTU}, 22, "openssh"),
        ({22: DEBIAN12}, 22, "openssh"),
        ({22: DEBIAN13}, 22, "openssh"),
        ({22: b"SSH-2.0-OpenSSH_8.9p1\r\n", 80: http(b"Apache", date)}, 80, "apache2"),
        (
            {
                22: DEBIAN12,
                80: HTTP
                + b"\r\n2BAB\r\n<!DOCTYPE HTML>\n<html><head><title>Statistics Report for HAProxy</title>\n<a>HAProxy version 2.6.12-1+deb12u1, released",
            },
            80,
            "haproxy",
        ),
        (
            {
                22: DEBIAN12,
                80: HTTP
                + b'\r\n2BAB\r\n<!DOCTYPE html>\n<html lang="en"><head><title>Statistics Report for HAProxy</title>\n<a>HAProxy version 2.6.12-1+deb12u1, released',
            },
            80,
            "haproxy",
        ),
    ]
    _, build = max((v, n) for n, v in patches["jammy"]["redis"]["built"].items())
    info = b"$99\r\n# Server\r\nredis_version:6.0.16\r\nredis_build_id:%s\r\n"
    good.append(({22: UBUNTU, 6379: info % build.encode()}, 6379, "redis"))
    if "mariadb-10.6" in patches["jammy"]:  # the number belongs to the name of the package there
        number, revision = see.plain(patches["jammy"]["mariadb-10.6"]["past"][-1]).split("-", 1)
        good.append(
            (
                {22: UBUNTU, 3306: b"Z\0\0\0\n5.5.5-%s-MariaDB-%s\0" % (number.encode(), revision.encode())},
                3306,
                "mariadb",
            )
        )
    bad = [  # answers by port, port and source that must not be exact and must have no sure CVE
        ({22: DEBIAN12, 3306: b"J\0\0\0\n5.5.5-10.11.3-MariaDB-1:10.11.3+maria~deb12\0"}, 3306, "mariadb"),
        ({22: DEBIAN13, 3306: b"J\0\0\0\n11.8.2-MariaDB-ubu2404\0"}, 3306, "mariadb"),
        ({22: UBUNTU, 3306: b"J\0\0\0\n8.0.36-28\0"}, 3306, "mysql-8.0"),
        ({22: UBUNTU, 3306: b"J\0\0\0\n8.0.42\0"}, 3306, "mysql-8.0"),
        ({22: b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4\r\n"}, 22, "openssh"),
        ({22: b"SSH-2.0-OpenSSH_9.9p1 Debian-3\r\n"}, 22, "openssh"),
        ({22: b"SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3\r\n"}, 22, "openssh"),
        ({22: UBUNTU, 80: HTTP + b"X-Powered-By: PHP/8.1.29-1+ubuntu22.04.1+deb.sury.org+1\r\n"}, 80, "php8.1"),
        # packages of the projects themselves, of the cloud archive, and made again for an older release
        ({22: UBUNTU, 3306: b"Z\0\0\0\n5.5.5-10.6.18-MariaDB-ubu2204\0"}, 3306, "mariadb"),
        ({22: UBUNTU, 3306: b"J\0\0\0\n5.5.5-10.6.18-MariaDB-1:10.6.18+maria~ubu2204\0"}, 3306, "mariadb"),
        ({22: DEBIAN12, 80: HTTP + b"X-Powered-By: PHP/8.2.20-1+0~20240607.50+debian12~1.gbp0d0c2c\r\n"}, 80, "php8.2"),
        (
            {
                22: DEBIAN12,
                80: HTTP
                + b"\r\n2BAB\r\n<!DOCTYPE html>\n<html><head><title>Statistics Report for HAProxy</title>\n<a>HAProxy version 2.6.12-1+deb12u1~bpo11+1, released",
            },
            80,
            "haproxy",
        ),
        (
            {
                22: UBUNTU,
                80: HTTP
                + b"\r\n2BAB\r\n<!DOCTYPE html>\n<html><head><title>Statistics Report for HAProxy</title>\n<a>HAProxy version 2.8.5-1ppa1~jammy, released",
            },
            80,
            "haproxy",
        ),
        (
            {
                22: UBUNTU,
                80: HTTP
                + b"\r\n2BAB\r\n<!DOCTYPE html>\n<html><head><title>Statistics Report for HAProxy</title>\n<a>HAProxy version 2.4.24-0ubuntu0.22.04.1~cloud0, released",
            },
            80,
            "haproxy",
        ),
        ({22: DEBIAN12, 22022: b"SSH-2.0-OpenSSH_10.0p1 Debian-7~bpo12+1\r\n"}, 22022, "openssh"),
        ({22: UBUNTU, 80: http(b"nginx", date)}, 80, "apache2"),
        ({22: UBUNTU, 80: http(b"Apache", b"Age: 9\r\n" + date)}, 80, "apache2"),
        ({22: DEBIAN13, 80: http(b"Apache/2.4.65 (Rocky Linux)")}, 80, "apache2"),
        ({22: UBUNTU, 6379: b"redis_version:6.0.16\r\n"}, 6379, "redis"),
        ({22: UBUNTU, 6379: info % b"0123456789abcdef"}, 6379, "redis"),
        ({6379: info % build.encode()}, 6379, "redis"),
        ({22: DEBIAN12, 6379: info % build.encode()}, 6379, "redis"),
        ({22: UBUNTU, 6379: info.replace(b"6.0.16", b"7.4.1") % build.encode()}, 6379, "redis"),
        ({22: UBUNTU, 80: http(b"Apache/2.4.52")}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3\r\n", 80: http(b"Apache/2.4.62 (Debian)")}, 80, "apache2"),
        ({80: http(b"Apache/2.4.62 (Debian)")}, 80, "apache2"),
        (
            {22: b"SSH-2.0-OpenSSH_8.7\r\n", 80: http(b"Apache/2.4.62 (Amazon Linux)", b"\r\nPackages for Debian")},
            80,
            "apache2",
        ),
        ({80: http(b"Apache/2.4.62 (Unix)", b"\r\nPackages for Debian")}, 80, "apache2"),
        ({22: DEBIAN13, 80: http(b"Apache/2.4.65 (Unix)")}, 80, "apache2"),
        ({80: http(b"nginx", b"\r\n<p>X-Powered-By: PHP/8.1.2-1ubuntu2")}, 80, "php8.1"),
        ({22: DEBIAN12, 80: http(b"nginx", b"\r\n<p>HAProxy version 2.6.12-1+deb12u1")}, 80, "haproxy"),
        ({22: UBUNTU, 80: b"HTTP/1.0 200 OK\nServer: x\n\n<pre>X-Powered-By: PHP/8.1.2-1ubuntu2.14"}, 80, "php8.1"),
        ({22: UBUNTU, 80: b"<html>\nX-Powered-By: PHP/8.1.2-1ubuntu2.14"}, 80, "php8.1"),
        (
            {
                22: DEBIAN12,
                80: HTTP
                + b"\r\n<!DOCTYPE HTML>\n<html><head><title>Statistics Report for HAProxy explained</title>HAProxy version 2.6.12-1+deb12u1",
            },
            80,
            "haproxy",
        ),
        ({22: UBUNTU, 80: http(b"Apache", b"via: 1.1 x\r\n" + date)}, 80, "apache2"),
        ({3306: b"J\0\0\0\n5.5.5-10.11.3-MariaDB-1\0", 80: http(b"Apache", both)}, 80, "apache2"),
        ({22: UBUNTU, 80: http(b"Apache", b"\r\n" + date)}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u3\r\n", 80: http(b"Apache", both)}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_10.0p2 Debian-8\r\n", 80: http(b"Apache/2.4.65 (Debian)")}, 80, "apache2"),
        ({80: http(b"Apache", date)}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u5\r\n", 80: http(b"Apache/2.4.62 (Debian)", both)}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_8.4p1\r\n", 80: http(b"Apache", both)}, 80, "apache2"),
        ({22: DEBIAN12, 80: http(b"Apache/2.4.57 (Debian)", b"X-Powered-By: PHP/8.2.7\r\n")}, 80, "php8.2"),
    ]
    hidden = [  # answers by port, port and source of a program that hides its version, and whether the system is known
        ({22: UBUNTU, 873: b"@RSYNCD: 31.0\n"}, 873, "rsync", True),
        ({873: b"@RSYNCD: 31.0\n"}, 873, "rsync", False),
        ({22: b"SSH-2.0-OpenSSH_8.7\r\n", 873: b"@RSYNCD: 31.0\n"}, 873, "rsync", False),
        ({22: UBUNTU, 445: SAMBA}, 445, "samba", True),
        ({445: SAMBA}, 445, "samba", False),
        ({22: UBUNTU, 143: b"* OK Dovecot ready.\r\n"}, 143, "dovecot", True),
        # an update of 3.2.7 brought it to some releases
        ({22: UBUNTU, 873: b"@RSYNCD: 32.0 sha512\n"}, 873, "rsync", True),
        ({22: UBUNTU, 80: http(b"nginx")}, 80, "nginx", True),
        ({22: UBUNTU, 80: http(b"Apache/2.4.65 (Rocky Linux)")}, 80, "nginx", False),
    ]
    wrong = special(patches) + marks(patches) + times(patches)
    for answers, port, source, known in hidden:
        raw = [
            {"ip": "a", "port": p, "kind": "tcp", "question": "", "answers": [base64.b64encode(t).decode()]}
            for p, t in answers.items()
        ]
        said = judge(raw, patches).get(("a", port, source))
        fine = (said is not None and said["kind"] == "release" and not said["open"]) if known else said is None
        wrong += not fine
        print(
            "ok   " if fine else "WRONG",
            source,
            said and (said["kind"], len(said["likely"]), len(said["maybe"])),
            list(answers.values())[-1][:60],
        )
    for cases, wanted in ((good, True), (bad, False)):
        for answers, port, source in cases:
            raw = [
                {"ip": "a", "port": p, "kind": "tcp", "question": "", "answers": [base64.b64encode(t).decode()]}
                for p, t in answers.items()
            ]
            said = judge(raw, patches).get(
                ("a", port, source), {"kind": "none", "open": set(), "likely": set(), "system": None}
            )
            exact = said["kind"] == "exact"
            fine = exact if wanted else not exact and not said["open"]
            if not wanted and not any(a in (UBUNTU, DEBIAN12, DEBIAN13) for a in answers.values()):
                fine = fine and not said["likely"]  # nothing proves the release
            wrong += not fine
            print(
                "ok   " if fine else "WRONG",
                source,
                said["kind"],
                said["system"],
                len(said["open"]),
                list(answers.values())[-1][:60],
            )
    packages = {name for system in see.SYSTEMS for one in patches.get(system, {}) for name in (one, see.family(one))}
    for answer, source, version in examples.cases():
        said = set()  # the same answer on a computer of each release
        for ssh in (
            UBUNTU,
            b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.3\r\n",
            b"SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.2\r\n",
            DEBIAN12,
            DEBIAN13,
        ):
            raw = [
                {
                    "ip": "a",
                    "port": 22,
                    "kind": "tcp",
                    "question": "banner",
                    "answers": [base64.b64encode(ssh).decode()],
                },
                answer,
                *examples.ALSO.get(answer["port"], []),
            ]
            said |= {name for ip, port, name in judge(raw, patches) if port == answer["port"]}
        found = dict(see.shown(answer)[0])
        # patch data from before a new release has less
        fine = (
            found.get(source) == version
            if version
            else source not in found and (source in {*said, *map(see.family, said)} or source not in packages)
        )
        wrong += not fine
        print("ok   " if fine else "WRONG", "example for", source, version, "" if fine else (found, said))
    for rule in examples.without(answer for raw in CASES for answer in raw):
        wrong += 1
        print("WRONG no example for", rule)
    return wrong


def without_days(patches):
    """The packages whose days the tests need, and which have none: the data is from before they were added"""
    there = [source for source, one in patches["jammy"].items() if one.get("dates")]
    return [name for name in data.DATED if not any(re.fullmatch(name, source) for source in there)]


def main():
    patches = json.load(open(sys.argv[1]))
    if without_days(patches):
        sys.exit(
            "WRONG: %s is too old for these tests, run the lab first. It has no days for: %s"
            % (sys.argv[1], without_days(patches))
        )
    try:
        wrong = count_wrong(patches)
    finally:  # others use the answers too, even if a test breaks off
        if sys.argv[2:]:
            answers = [{**one, "ip": "%d-%s" % (n, one["ip"])} for n, raw in enumerate(CASES) for one in raw]
            with open(sys.argv[2], "w") as file:
                json.dump(answers, file)
    sys.exit(wrong > 0)


if __name__ == "__main__":
    main()
