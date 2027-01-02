"""Asks every open port of the lab one short question per protocol and keeps the raw answers.

  python3 lab/ask.py HOSTS PORTS UDP-PORTS [--slow] > raw.json

One connection per question, no login, no password. HOSTS has lines "address name". The questions in SLOW are
asked only with --slow.
"""

import base64
import concurrent.futures
import contextlib
import json
import os
import re
import socket
import ssl
import string
import struct
import sys
import time
import zlib

HTTP = {80, 631, 2379, 3128, 5000, 6081, 8000, 8080, 8086, 8118, 8200, 8222, 8404, 8888, 9090, 9092, 9095, 9100, 15672}
# asks for the challenge only
NTLM = b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + bytes(16) + bytes([10, 0, 0x61, 0x4A, 0, 0, 0, 15])

# Not for everybody: guards write down the first two; SNMP needs the word "public", which works like a password that
# everybody knows; a printer may print what comes to port 9100; the filter for spam may learn from the mail;
# a forbidden page looks like a failed login to fail2ban; rsync names a line of its source code only when it refuses to let us write.
SLOW = {
    (22, "key exchange"),
    (88, "error"),
    (161, "sysdescr"),
    (9100, "http /metrics"),
    (783, "headers"),
    (873, "refusal"),
    (873, "rule"),
    (80, "http /lab.phps"),
    (8080, "http /lab.phps"),
    (3128, "transfer"),
    (3128, "gopher"),
    (3128, "http /squid-internal-static/icons/SN.png"),
    (445, "comment"),
}


def smb(command, number, body, session=0, tree=0):
    head = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, 0, command, 1, 0, 0, number, 0, tree, session) + bytes(16)
    return struct.pack(">I", len(head + body)) + head + body


SMB = [
    smb(0, 0, struct.pack("<HHHHI", 36, 2, 1, 0, 0) + b"\x11" * 16 + bytes(8) + struct.pack("<HH", 0x0202, 0x0210)),
    smb(1, 1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(NTLM), 0) + NTLM),
]


# Samba tells everybody the text that describes it. By default that is "Samba" and its version.
# The steps are those of a computer that lists the shares: a session without a name and a password, then one question.
NOBODY = (
    b"NTLMSSP\0"
    + struct.pack("<I", 3)
    + struct.pack("<HHI", 1, 1, 64)
    + struct.pack("<HHI", 0, 0, 65) * 5
    + struct.pack("<I", 0x20088A05)
    + b"\0"
)
SRVSVC = bytes.fromhex(
    "c84f324b7016d30112785a47bf6ee188 03000000 045d888aeb1cc9119fe808002b104860 02000000".replace(" ", "")
)


def ids(got):
    """The numbers of the session and of the share. Later answers can carry another number in the place of the share."""
    session = tree = 0
    for answer in map(base64.b64decode, got):
        if len(answer) >= 68 and answer[4:8] == b"\xfeSMB":
            session = struct.unpack("<Q", answer[44:52])[0] or session
            tree = struct.unpack("<I", answer[40:44])[0] if answer[16:18] == b"\3\0" else tree
    return session, tree


def rpc(kind, number, body):
    return struct.pack("<BBBBIHHI", 5, 0, kind, 3, 16, len(body) + 16, 0, number) + body


def pipe(number, got, data):
    file = next((x[132:148] for x in map(base64.b64decode, got) if x[16:18] == b"\5\0"), b"").ljust(16, b"\0")
    return smb(
        11,
        number,
        struct.pack("<HHI", 57, 0, 0x11C017)
        + file
        + struct.pack("<IIIIIIII", 120, len(data), 0, 120, 0, 4096, 1, 0)
        + data,
        *ids(got)
    )


def server_info(ip):
    name = ("\\\\" + ip + "\0").encode("utf-16le")
    size = len(name) // 2
    stub = struct.pack("<IIII", 0x20000, size, 0, size) + name + bytes(-len(name) % 4) + struct.pack("<I", 101)
    return rpc(0, 2, struct.pack("<IHH", len(stub), 0, 21) + stub)


def share(ip, got):
    path = ("\\\\" + ip + "\\IPC$").encode("utf-16le")
    return smb(3, 3, struct.pack("<HHHH", 9, 0, 72, len(path)) + path, ids(got)[0])


# One question of SMB 3.1.1 that offers two ways to sign: GMAC and CMAC
SIGNING = smb(
    0,
    0,
    struct.pack("<HHHHI", 36, 1, 1, 0, 0)
    + b"\x11" * 16
    + struct.pack("<IHHH", 104, 2, 0, 0x0311)
    + bytes(2)
    + struct.pack("<HHIHHH", 1, 38, 0, 1, 32, 1)
    + bytes(34)
    + struct.pack("<HHIHHH", 8, 6, 0, 2, 2, 1),
)


def first_folder(got):
    """The name of the first folder that rsync offers. A greeting text before the list gives a wrong name, and then
    the answer is only that there is no such folder."""
    name = base64.b64decode(got[1]).split(b"\n")[0].split(b"\t")[0].strip()
    return b"" if name.startswith(b"@") else name


def open_old(ip, got):
    return b"@RSYNCD: 29\n" + first_folder(got) + b"\n" if first_folder(got) else None


def open_new(ip, got):
    return b"@RSYNCD: 31.0 md5\n" + first_folder(got) + b"\n" if first_folder(got) else None


def opened(got):
    """Only a folder that is open to everybody says OK. Where it wants a password, whatever comes next would count as one.
    To hang up there sends none, but rsync still writes "auth failed" into its log, once."""
    return (b"\n" + base64.b64decode(got[-1])).endswith(b"\n@RSYNCD: OK\n")


def write_here(ip, got):
    """Asks to write into that folder, and sends nothing. By default it refuses. A folder that everybody may write to
    starts to receive, gets nothing and ends; no file changes."""
    return b"--server\n.\n" + first_folder(got) + b"/\n\n" if opened(got) else None


def read_here(ip, got):
    """Asks to read from that folder, without changing anything."""
    return (
        b"\0".join([b"--server", b"--sender", b"-ne.LsfxCIvu", b".", first_folder(got) + b"/"]) + b"\0\0"
        if opened(got)
        else None
    )


# no version knows it, so the request ends before any file is looked at
RULE = struct.pack("<I", 8) + b"lab rule" + bytes(4)
RULE = b"\x03md5" + struct.pack("<I", 7 << 24 | len(RULE)) + RULE


SHARES = [
    lambda ip, got: smb(1, 2, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(NOBODY), 0) + NOBODY, ids(got)[0]),
    share,
    lambda ip, got: smb(
        5,
        4,
        struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x12019F, 0, 7, 1, 0, 120, 12, 0, 0)
        + "srvsvc".encode("utf-16le"),
        *ids(got)
    ),
    lambda ip, got: pipe(5, got, rpc(11, 1, struct.pack("<HHIIHH", 4280, 4280, 0, 1, 0, 1) + SRVSVC)),
    lambda ip, got: pipe(6, got, server_info(ip)),
]
LATER = [open_old, open_new, write_here, read_here, *SHARES]


def der(tag, *items):
    body = b"".join(items)
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x81, len(body)])
    return bytes([tag]) + size + body


RDP = bytes.fromhex("030000130ee000000000000100080003000000")  # says that it knows TLS and CredSSP
CREDSSP = der(0x30, der(0xA0, der(2, b"\x06")), der(0xA1, der(0x30, der(0x30, der(0xA0, der(4, NTLM))))))
TDS_OPTIONS = (
    b"\x00"
    + struct.pack(">HH", 21, 6)
    + b"\x01"
    + struct.pack(">HH", 27, 1)
    + b"\x02"
    + struct.pack(">HH", 28, 1)
    + b"\x03"
    + struct.pack(">HH", 29, 4)
    + b"\xff"
)
TDS_BODY = TDS_OPTIONS + bytes(6) + b"\x02" + b"\x00" + bytes(4)
TDS = struct.pack(">BBHHBB", 18, 1, len(TDS_BODY) + 8, 0, 0, 0) + TDS_BODY
LDAP = der(
    0x30,
    der(2, b"\x01"),
    der(
        0x63,
        der(4),
        der(10, b"\0"),
        der(10, b"\0"),
        der(2, b"\0"),
        der(2, b"\0"),
        der(1, b"\0"),
        der(0x87, b"objectClass"),
        der(0x30, der(4, b"*"), der(4, b"+")),
    ),
)
MONITOR = der(
    0x30,
    der(2, b"\x01"),
    der(
        0x63,
        der(4, b"cn=Monitor"),
        der(10, b"\0"),
        der(10, b"\0"),
        der(2, b"\0"),
        der(2, b"\0"),
        der(1, b"\0"),
        der(0x87, b"objectClass"),
        der(0x30, der(4, b"monitoredInfo")),
    ),
)
MAIL = b"From: lab@lab.test\r\nTo: lab@lab.test\r\nSubject: lab\r\n\r\nlab\r\n"
SNMP = der(
    0x30,
    der(2, b"\x01"),
    der(4, b"public"),
    der(
        0xA0,
        der(2, b"\x01"),
        der(2, b"\0"),
        der(2, b"\0"),
        der(
            0x30,
            *(
                der(0x30, der(6, bytes.fromhex(oid)), der(5))
                for oid in (
                    # description, kind, version of net-snmp, first installed package
                    "2b06010201010100",
                    "2b06010201010200",
                    "2b060104018f65640200",
                    "2b06010201190603010201",
                )
            )
        ),
    ),
)
# Version 3 begins with this question, which has no name and no password: what is the number of this server?
ENGINE = der(
    0x30,
    der(2, b"\x03"),
    der(0x30, der(2, b"\x01"), der(2, b"\0\xff\xe3"), der(4, b"\x04"), der(2, b"\x03")),
    der(4, der(0x30, der(4), der(2, b"\0"), der(2, b"\0"), der(4), der(4), der(4))),
    der(0x30, der(4), der(4), der(0xA0, der(2, b"\x01"), der(2, b"\0"), der(2, b"\0"), der(0x30))),
)
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE
ANONYMOUS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NRPE encrypts without a certificate
ANONYMOUS.check_hostname, ANONYMOUS.verify_mode, ANONYMOUS.maximum_version = (
    False,
    ssl.CERT_NONE,
    ssl.TLSVersion.TLSv1_2,
)
ANONYMOUS.set_ciphers("ADH:AECDH:ALL:@SECLEVEL=0")
# a used name would throw out its owner
MQTT = bytes([0x10, 20]) + b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x08" + os.urandom(4).hex().encode()
SYS, UPTIME = (
    bytes([0x82, len(t) + 5, 0, 1, 0, len(t)]) + t + b"\0" for t in (b"$SYS/broker/version", b"$SYS/broker/uptime")
)
POSTGRES = struct.pack(">II", 8, 4 << 16)  # asks for protocol 4.0; the refusal names the line of the source code


def dns(name, tcp, kind=b"\x00\x10\x00\x03"):
    q = (
        b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + b"".join(bytes([len(x)]) + x for x in name.split(b"."))
        + b"\x00"
        + kind
    )
    return struct.pack(">H", len(q)) + q if tcp else q


# The library behind TLS. After the first answer of the server comes a message that is too short. It is
# refused before anything is decrypted; a fix of OpenSSL changed the way to refuse it.
EXT = lambda kind, body: struct.pack(">HH", kind, len(body)) + body  # noqa: E731


def hello(*ciphers):
    more = (
        EXT(10, b"\0\2\0\x17") + EXT(11, b"\1\0") + EXT(13, b"\0\x0c\4\3\5\3\4\1\5\1\x08\4\x08\5") + EXT(0xFF01, b"\0")
    )
    body = (
        b"\3\3"
        + b"lab." * 8
        + b"\0"
        + struct.pack(">H", 2 * len(ciphers))
        + struct.pack(">%dH" % len(ciphers), *ciphers)
        + b"\1\0"
        + struct.pack(">H", len(more))
        + more
    )
    return b"\x16\3\1" + struct.pack(">H", len(body) + 4) + b"\1" + len(body).to_bytes(3, "big") + body


# the base point of P-256
POINT = bytes.fromhex(
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
SHORT = [
    hello(0xC02F, 0xC02B, 0xC030, 0xC02C),
    bytes.fromhex("16030300461000004241") + POINT + bytes.fromhex("1403030001011603030010") + bytes(16),
]


# A key for TLS 1.3 that is all zeros, which every server has to refuse, and a greeting without any TLS
ZERO = (
    EXT(10, b"\0\4\0\x1d\0\x17")
    + EXT(13, b"\0\x0e\4\3\5\3\4\1\5\1\x08\4\x08\5\x08\7")
    + EXT(43, b"\2\3\4")
    + EXT(51, struct.pack(">HHH", 36, 29, 32) + bytes(32))
)
ZERO = b"\3\3" + b"lab." * 8 + b"\0\0\6\x13\1\x13\2\x13\3\1\0" + struct.pack(">H", len(ZERO)) + ZERO
ZERO = b"\x16\3\1" + struct.pack(">H", len(ZERO) + 4) + b"\1" + len(ZERO).to_bytes(3, "big") + ZERO
LATE = {993: 143, 995: 110, 465: 25}  # asked last, and not at all where the other port of the same server answered
LIBRARY = lambda *first: [
    ("library", [*first, *SHORT]),
    ("library zero", [*first, ZERO]),
    ("library plain", [*first, b"EHLO lab.test\r\n"]),
]  # noqa: E731


# Questions with something odd in them that a fix refuses. Before each stands almost the same one without the odd part.
# They are about a name in the class CH, which BIND answers to everybody, so it never writes down that it refused a stranger.
AUTHORS = (
    lambda records: struct.pack(">HHHHHH", 0x1234, 0, 1, 0, 0, records)
    + b"\7authors\4bind\0"
    + struct.pack(">HH", 16, 3)
)  # noqa: E731
# each name points to the one before
CHAIN = [struct.pack(">HHHIHBBBB", 0xC000 + place, 16, 3, 0, 4, 3, 97, 97, 97) for place in (12, 30, 46, 62)]
SIGNED = (
    lambda labels: AUTHORS(1)
    + struct.pack(">BHHIHHBBIIIH", 0, 46, 3, 0, 85, 16, 13, labels, 0, 0x70000000, 0x60000000, 1)
    + b"\1a\0"
    + bytes(64)
)  # noqa: E731
ODD = [
    (name, [struct.pack(">H", len(q)) + q for q in both])
    for name, both in {
        "chain": (AUTHORS(3) + b"".join(CHAIN[:3]), AUTHORS(4) + b"".join(CHAIN)),
        "labels": (SIGNED(1), SIGNED(0)),
    }.items()
]


def padded(number, before, wish=True):
    """Asks for the address of localhost, with empty options and then the wish for an answer of even length (RFC 7830)."""
    options = struct.pack(">HH", 65001, 0) * before + struct.pack(">HH", 12, 0) * wish
    q = (
        struct.pack(">6H", number, 0x100, 1, 0, 0, 1)
        + b"\x09localhost\0\0\1\0\1\0"
        + struct.pack(">HHIH", 41, 1232, 0, len(options))
        + options
    )
    return struct.pack(">H", len(q)) + q


# A fixed Unbound reads only the first 100 options (CVE-2026-41292). The wish stands at place 100, then at 101. Before that
# comes the version, in the same connection, so that most often one server answers all, and a question without the wish: some
# programs make every answer even.
PADDING = (
    "padding",
    ["tls", dns(b"version.bind", True) + padded(0x1235, 0, False) + padded(0x1236, 99) + padded(0x1237, 100)],
)


def crowded(number, before, broken):
    """Asks for localhost with many empty options, and with one at the end that only servers send. Unbound refuses that one where it reads it."""
    options = b"\xfd\xe9\0\0" * before + (b"\0\x0b\0\2\0\0" if broken else b"")
    data = (
        struct.pack(">HHHHHH", number, 0x100, 1, 0, 0, 1)
        + b"\x09localhost\0\0\1\0\1"
        + b"\0\0\x29\x04\xd0\0\0\0\0"
        + struct.pack(">H", len(options))
        + options
    )
    return struct.pack(">H", len(data)) + data


CROWD = (
    "crowd",
    [crowded(0x1235, 101, False), "again", crowded(0x1236, 99, True), "again", crowded(0x1237, 100, True)],
)


def nrpe():
    """Asks for the version, which NRPE tells every address that may ask."""
    body = lambda crc: struct.pack(">HHIH", 2, 1, crc, 0) + b"_NRPE_CHECK".ljust(1024, b"\0") + b"\0\0"
    return body(zlib.crc32(body(0)))


def kerberos(realm):
    """A ticket for a name that does not exist, in a realm that does not exist. No password goes with it."""
    name = lambda kind, *parts: der(
        0x30, der(0xA0, der(2, bytes([kind]))), der(0xA1, der(0x30, *(der(0x1B, p) for p in parts)))
    )
    body = der(
        0x30,
        der(0xA0, der(3, bytes(5))),
        der(0xA1, name(1, b"lab-not-there")),
        der(0xA2, der(0x1B, realm)),
        der(0xA3, name(2, b"krbtgt", realm)),
        der(0xA5, der(0x18, b"20370101000000Z")),
        der(0xA7, der(2, b"\x01")),
        der(0xA8, der(0x30, der(2, b"\x12"))),
    )
    request = der(0x6A, der(0x30, der(0xA1, der(2, b"\x05")), der(0xA2, der(2, b"\x0a")), der(0xA4, body)))
    return struct.pack(">I", len(request)) + request


def service(realm):
    """A ticket for the service of a realm that does not exist, with no name of a user and without the ticket that it needs. MIT says at which step it stopped."""
    name = der(0x30, der(0xA0, der(2, b"\x02")), der(0xA1, der(0x30, der(0x1B, b"krbtgt"), der(0x1B, realm))))
    body = der(
        0x30,
        der(0xA0, der(3, bytes(5))),
        der(0xA2, der(0x1B, realm)),
        der(0xA3, name),
        der(0xA5, der(0x18, b"20370101000000Z")),
        der(0xA7, der(2, b"\x01")),
        der(0xA8, der(0x30, der(2, b"\x12"))),
    )
    request = der(0x6C, der(0x30, der(0xA1, der(2, b"\x05")), der(0xA2, der(2, b"\x0c")), der(0xA4, body)))
    return struct.pack(">I", len(request)) + request


def winrm(ip):
    return b"POST /wsman HTTP/1.1\r\nHost: %s\r\nAuthorization: Negotiate %s\r\nContent-Length: 0\r\n\r\n" % (
        ip.encode(),
        base64.b64encode(NTLM),
    )


def line(first, *heads):
    return b"\r\n".join([first, b"Host: lab.invalid", b"User-Agent: lab", b"Connection: close", *heads, b"", b""])


# Apache itself answers OPTIONS for any name; PHP inside it says that the file is not there. With Max-Forwards PHP-FPM is not asked.
# Before 2.4.28 the answer could hold a piece of memory (CVE-2017-9798), so it is asked only where a newer version shows.
ALLOWED = (
    "allowed",
    [
        line(b"OPTIONS /lab-not-there HTTP/1.1", b"Max-Forwards: 0"),
        "again",
        line(b"OPTIONS /lab-not-there.phar HTTP/1.1", b"Max-Forwards: 0"),
    ],
)
# A fixed nginx writes one line about a bad request for it, which is far from what a guard blocks.
# Two requests of the same size: few long lines, then a thousand short ones. Each has its own name, for a program in front
# can make one line of many with the same name. "TE" has a meaning. For Squid a name that cannot exist.
NAMES = [
    a + b
    for a in string.ascii_lowercase + string.digits
    for b in string.ascii_lowercase + string.digits
    if a + b != "te"
][:1000]
HEADS = (
    "heads",
    [
        line(b"GET / HTTP/1.1", *[b"a: " + b"b" * 1745] * 4),
        "again",
        line(b"GET / HTTP/1.1", *[n.encode() + b": 1" for n in NAMES]),
    ],
)
# Three pairs for Tomcat: a body in pieces with HTTP/1.0, HEAD without a version of HTTP, and a part of a page for HEAD.
TOMCAT = [
    (
        "chunked",
        [
            line(b"GET /lab-not-there HTTP/1.1", b"Transfer-Encoding: chunked") + b"0\r\n\r\n",
            "again",
            line(b"GET /lab-not-there HTTP/1.0", b"Transfer-Encoding: chunked") + b"0\r\n\r\n",
        ],
    ),
    ("short", [b"GET /lab-not-there\r\n", "again", b"HEAD /lab-not-there\r\n"]),
    ("range", [line(b"HEAD / HTTP/1.1"), "again", line(b"HEAD / HTTP/1.1", b"Range: bytes=0-0")]),
]
VARNISH = [
    (
        "two hosts",
        [
            b"GET /lab-not-there HTTP/1.1\r\nHost: lab.invalid\r\nHost: lab.invalid\r\n\r\n",
            b"GET /lab-not-there HTTP/1.1\r\nHost: lab.invalid\r\n\r\n",
        ],
    ),
    (
        "no host",
        [line(b"GET http://lab.invalid/lab-not-there HTTP/1.1"), "again", line(b"GET http:///lab-not-there HTTP/1.1")],
    ),
]
# Asked only when an earlier answer at the same port shows that the program is there. A web server before Tomcat would write these down as bad.
ONLY = {
    "padding": rb"unbound \d",
    "crowd": rb"unbound 1\.13\.1",
    "heads": rb"\AHTTP/1\.1 (?:(?!\r?\n\r?\n).)*?\nServer: nginx",
    "allowed": rb"\AHTTP/1\.1 (?:(?!\r?\n\r?\n).)*?\nServer: Apache/2\.4\.(?:2[89]|[3-9]\d|\d{3})\b",
    "literal": rb"Exim",
    "chunk": rb"Postfix",
    **dict.fromkeys(
        (n for n, _ in TOMCAT),
        rb"(?is)\A(?!.*\n(?:Server|Via|Age|X-Varnish|X-Cache):).*(?:Apache Tomcat/|<title>Apache Tomcat</title>)",
    ),
    **dict.fromkeys((n for n, _ in VARNISH), rb"\(Varnish/|\nX-Varnish:"),
    "http /js/tmpl/connection.ejs": rb"RabbitMQ",
    "http /js/tmpl/overview.ejs": rb"RabbitMQ",
}
# Only the packages of Debian and Ubuntu have this picture, and it has the date of the package: so the fix of CVE-2017-9798 is
# also in an Apache that hides its version.
PICTURE = "http /icons/openlogo-75.png"
SINCE_2018 = (
    rb"\AHTTP/1\.1 200 (?:(?!\r?\n\r?\n).)*?\nServer: Apache(?:/2(?:\.4)?)?\r(?:(?!\r?\n\r?\n).)*?"
    rb"\nLast-Modified: \w{3}, \d\d \w{3} 20(?:1[89]|[2-9]\d) "
)
MORE = {
    80: [ALLOWED, HEADS, *TOMCAT, *VARNISH],
    8080: [ALLOWED, HEADS, *TOMCAT],
    6081: VARNISH,
    3128: [
        (
            "transfer",
            [
                line(b"GET http://lab.invalid/ HTTP/1.1", b"Transfer-Encoding: lab"),
                "again",
                line(b"GET http://lab.invalid/ HTTP/1.1", b"Transfer-Encoding: identity"),
            ],
        ),
        ("gopher", [line(b"GET / HTTP/1.1"), "again", line(b"GET gopher://lab.invalid/ HTTP/1.1")]),
    ],
}


def http(path):
    return lambda ip: b"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: lab\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (
        path,
        ip.encode(),
    )


SAFE_WEB = [
    ("http " + p.decode(), ["tls", http(p)])
    for p in (b"/", b"/lab-not-there", b"/icons/README.html", b"/icons/ubuntu-logo.png", b"/icons/openlogo-75.png")
]
IMAP = [
    None,
    b"a CAPABILITY\r\n",
    b"b ID NIL\r\n",
    b"d NOOP ((a))\r\n",
    b"e NOOP " + b"(" * 300 + b"\r\n",
    b"c LOGOUT\r\n",
]
# The administration of Kerberos: a call that does nothing (number 0), in the old way to sign in and with nothing in it. One without the fix writes a line to its log.
FLAVOUR = bytes.fromhex(
    "80000028 11111111 00000000 00000002 00000840 00000002 00000000 000493e1 00000000 00000000 00000000".replace(
        " ", ""
    )
)
# port: [(name of the question, what to send in turn; None waits for the other side first)]
TCP = {
    21: [
        ("banner", [None, b"SYST\r\n", b"FEAT\r\n", b"HELP\r\n", b"QUIT\r\n"]),
        ("quoted", [None, b"NOOP\r\n", b'"NOOP"\r\n', b"QUIT\r\n"]),
    ],
    2121: [("banner", [None, b"SYST\r\n", b"FEAT\r\n", b"HELP\r\n", b"QUIT\r\n"])],
    22: [("banner", [None]), ("key exchange", [None, b"SSH-2.0-lab\r\n"])],
    2222: [("banner", [None])],
    23: [
        (
            "banner",
            [
                None,
                b"\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27\xff\xfc\x1f\xff\xfc\x21\xff\xfc\x22\xff\xfc\x01\xff\xfd\x03",
            ],
        )
    ],
    25: [
        ("ehlo", [None, b"EHLO lab.test\r\n", b"HELP\r\n", b"QUIT\r\n"]),
        ("literal", [None, b"EHLO [300.1.1.1]\r\n", b"EHLO [010.1.1.1]\r\n", b"QUIT\r\n"]),
        ("chunk", [None, b"EHLO lab.test\r\n", b"BDAT 0 LAST\r\n", b"BDAT 20000000 LAST\r\n"]),
        *LIBRARY(None, b"EHLO lab.test\r\n", b"STARTTLS\r\n"),
    ],
    53: [
        ("version", [dns(b"version.bind", True)]),
        ("authors", [dns(b"authors.bind", True)]),
        ("class", [dns(b"localhost", True, b"\0\1\0\xfe")]),
        ("any", [dns(b"localhost", True, b"\0\xff\0\1")]),
        *ODD,
        CROWD,
    ],
    5301: [("version", [dns(b"version.bind", True)]), CROWD],
    **{port: [("version", [dns(b"version.bind", True)])] for port in (5302, 5303, 5304)},
    853: [("version", ["tls", dns(b"version.bind", True)]), PADDING],
    110: [("capa", [None, b"CAPA\r\n", b"QUIT\r\n"])],
    143: [("capability", IMAP)],
    119: [("banner", [None, b"CAPABILITIES\r\n", b"QUIT\r\n"])],
    88: [("service", [service(b"LAB-NOT-THERE")]), ("error", [kerberos(b"LAB-NOT-THERE")])],
    389: [("rootdse", [LDAP]), ("monitor", [MONITOR])],
    445: [("ntlm", SMB), ("signing", [SIGNING]), ("comment", SMB + SHARES)],
    783: [
        ("ping", [b"PING SPAMC/1.2\r\n\r\n"]),
        ("headers", [b"HEADERS SPAMC/1.2\r\nContent-length: %d\r\n\r\n%s" % (len(MAIL), MAIL)]),
    ],
    873: [
        ("greeting", [None]),
        ("refusal", [None, b"@RSYNCD: 29\n#list\n", "again", None, open_old, write_here]),
        ("rule", [None, b"@RSYNCD: 29\n#list\n", "again", None, open_new, read_here, RULE]),
    ],
    1883: [("version", [MQTT, SYS]), ("uptime", [MQTT, UPTIME]), ("first", [b"\xc0"])],
    2181: [("srvr", [b"srvr"]), ("envi", [b"envi"])],
    3306: [("greeting", [None])],
    3310: [("version", [b"zVERSION\0"])],
    3389: [("ntlm", [RDP, "tls", CREDSSP])],
    3493: [("ver", [b"VER\n", b"LOGOUT\n"])],
    3690: [("greeting", [None])],
    4222: [("info", [None])],
    4730: [("version", [b"version\n"])],
    4949: [("version", [None, b"version\n", b"quit\n"])],
    5222: [
        (
            "stream",
            [
                b"<?xml version='1.0'?><stream:stream to='lab.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
            ],
        )
    ],
    5432: [("startup", [POSTGRES])],
    749: [("flavour", [FLAVOUR])],
    5666: [("version", ["anonymous tls", nrpe()])],
    3551: [("status", [b"\x00\x06status"])],
    9418: [("error", [b"002agit-upload-pack /\0host=lab\0\0version=2\0"])],
    64738: [("version", ["tls", None])],
    5672: [("header", [b"AMQP\x00\x00\x09\x01"])],
    5901: [("security", [None, b"RFB 003.008\n"])],
    5070: [
        (
            "options",
            [
                b"OPTIONS sip:lab SIP/2.0\r\nVia: SIP/2.0/TCP lab;branch=z9hG4bK1\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 0\r\nContent-Length: 0\r\n\r\n"
            ],
        )
    ],
    6379: [("info", [b"INFO server\r\n", b"QUIT\r\n"])],
    6432: [("startup", [POSTGRES])],
    6600: [("banner", [None])],
    6667: [("version", [None, b"NICK lab\r\nUSER lab 0 * :lab\r\n", b"VERSION\r\n", b"QUIT\r\n"])],
    10050: [("version", [b"ZBXD\x01\x0d\x00\x00\x00\x00\x00\x00\x00agent.version"])],
    11211: [("version", [b"version\r\n", b"stats\r\n", b"quit\r\n"])],
    11300: [("stats", [b"stats\r\n", b"quit\r\n"])],
    443: [*SAFE_WEB, *LIBRARY()],
    8443: [*SAFE_WEB, *LIBRARY()],
    993: [("capability", ["tls", *IMAP])],
    995: [("capa", ["tls", None, b"CAPA\r\n", b"QUIT\r\n"])],
    465: [("ehlo", ["tls", None, b"EHLO lab.test\r\n", b"HELP\r\n", b"QUIT\r\n"]), *LIBRARY()],
    636: [("rootdse", ["tls", LDAP])],
    1433: [("prelogin", [TDS])],
    5985: [("ntlm", [winrm])],
    135: [("banner", [None])],
}
PATHS = {
    15672: [b"/", b"/js/tmpl/connection.ejs", b"/js/tmpl/overview.ejs"],
    631: [b"/", b"/cups.css"],
    2379: [b"/version"],
    5000: [b"/v2/"],
    8086: [b"/ping"],
    9090: [b"/version"],
    9091: [b"/api/v1/status/buildinfo"],
    9092: [b"/transmission/rpc", b"/transmission/web/index.html"],
    9095: [b"/", b"/cockpit/static/login.css", b"/cockpit/login"],
    9100: [b"/metrics"],
    8000: [b"/status-json.xsl", b"/style.css"],
    8080: [b"/", b"/lab-not-there", b"/lab.phps"],
    80: [
        b"/",
        b"/lab-not-there",
        b"/lab.phps",
        b"/icons/README.html",
        b"/icons/ubuntu-logo.png",
        b"/icons/openlogo-75.png",
    ],
    8404: [b"/"],
    8118: [b"http://config.privoxy.org/"],
    3128: [b"/", b"/squid-internal-static/icons/SN.png"],
}
SIP = b"OPTIONS sip:lab SIP/2.0\r\nVia: SIP/2.0/UDP lab;branch=z9hG4bK1;rport\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\nContact: <sip:lab@lab>\r\nMax-Forwards: 0\r\nContent-Length: 0\r\n\r\n"
# (port, name, what is sent)
UDP = [
    *((port, "version", dns(b"version.bind", False)) for port in (53, 5301, 5302, 5303, 5304)),
    (69, "read", b"\x00\x01lab-not-there\x00octet\x00"),
    (111, "dump", bytes.fromhex("1234567800000000000000020001 86a00000000200000004".replace(" ", "")) + bytes(16)),
    (123, "readvar", bytes([0x16, 2, 0, 1]) + bytes(8)),
    (161, "engine", ENGINE),
    (161, "sysdescr", SNMP),
    (64738, "ping", bytes(4) + b"lab12345"),
    (
        1900,
        "search",
        b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n',
    ),
    (3478, "binding", b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"lab123456789"),
    (5060, "options", SIP),
    (5070, "options", SIP),
    (1812, "status", b"\x0c\x01\x00\x14" + bytes(16)),
    (
        5353,
        "services",
        bytes.fromhex("000000000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001"),
    ),
]


def read(sock, wait):
    out, end = b"", time.time() + wait
    while time.time() < end and len(out) < 1000000:
        sock.settimeout(max(0.05, end - time.time()))
        try:
            data = sock.recv(8192)
        except OSError:
            break
        if not data:
            break
        out += data
        end = min(end, time.time() + 0.7)
    return out


def tcp(ip, port, name, steps):
    got, closed, sock = [], False, socket.create_connection((ip, port), 4)
    with contextlib.closing(sock):
        for step in steps:
            if step == "again":
                sock.close()
                try:
                    sock = socket.create_connection((ip, port), 4)
                except OSError:
                    closed = None  # nobody looked; the first answers still count
                    break
                continue
            if step in ("tls", "anonymous tls"):
                sock.settimeout(5)
                try:
                    sock = (TLS if step == "tls" else ANONYMOUS).wrap_socket(sock)
                except (OSError, ValueError) as error:
                    got.append(base64.b64encode(b"no TLS: " + str(error).encode()).decode())
                    break
                got.append(base64.b64encode(sock.getpeercert(True) or b"").decode())
                continue
            if step is not None:
                data = step(ip, got) if step in LATER else step(ip) if callable(step) else step
                if data is None:
                    break
                try:
                    sock.sendall(data)
                except OSError:
                    if not got:
                        raise
                    break
            got.append(base64.b64encode(read(sock, 6)).decode())
        with contextlib.suppress(OSError, ValueError):
            if closed is not None:
                sock.settimeout(0.1)
                closed = not sock.recv(1)
    return {
        "ip": ip,
        "port": port,
        "kind": "tcp",
        "question": name,
        "time": int(time.time()),
        "answers": got,
        "closed": closed,
    }


def needed(port, name, out):
    """Strict guards count each visit to a mail server that ends without a login, and five are too many. So there nothing is asked twice."""
    seen = lambda at, pattern: any(
        re.search(pattern, base64.b64decode(x), re.S) for a in out if a["port"] == at for x in a.get("answers", [])
    )  # noqa: E731
    if name == "allowed" and seen(port, rb"\nServer: Apache/(?:1|2\.[0-3]|2\.4\.(?:\d|1\d|2[0-7])\b)"):
        return False  # an older one stands before it or behind it
    if name == "allowed" and any(
        re.search(SINCE_2018, base64.b64decode(x), re.S)
        for a in out
        if a["port"] == port and a["question"] == PICTURE
        for x in a.get("answers", [])
    ):
        return True
    if name in ONLY:
        return seen(port, ONLY[name])
    # only Postfix names its release, and nobody uses an answer without that
    if name.startswith("library") and port in (25, 465):
        return seen(
            port,
            {
                "library": rb"Postfix \((?:Ubuntu|Debian)",
                "library zero": rb"Postfix \(Debian/GNU\)",
                "library plain": rb"Postfix \(Debian\)",
            }[name],
        )
    return not (port in LATE and seen(LATE[port], rb"Dovecot|^220 |^\+OK|^\* OK"))


def udp(ip, port, name, data):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((ip, port))
        sock.send(data)
        answer = read(sock, 3)
    return {"ip": ip, "port": port, "kind": "udp", "question": name, "answers": [base64.b64encode(answer).decode()]}


def one_host(line):
    ip, out = line.split()[0], []
    for port in sorted(TCP_PORTS, key=lambda p: p in LATE):
        questions = (
            [("http " + p.decode(), [http(p)]) for p in PATHS.get(port, [b"/"])] + MORE.get(port, [])
            if port in HTTP | set(PATHS)
            else TCP.get(port, [("banner", [None])])
        )
        for name, steps in questions:
            if (port, name) in SKIP or not needed(port, name, out):
                continue
            try:
                out.append(tcp(ip, port, name, steps))
            except OSError as error:
                if isinstance(error, ConnectionRefusedError):
                    break
                out.append({"ip": ip, "port": port, "kind": "tcp", "question": name, "error": str(error)})
    for port, name, data in UDP:
        if port not in UDP_PORTS or (port, name) in SKIP:
            continue
        try:
            out.append(udp(ip, port, name, data))
        except OSError as error:
            out.append({"ip": ip, "port": port, "kind": "udp", "question": name, "error": repr(error)})
    return out


if __name__ == "__main__":
    TCP_PORTS, UDP_PORTS = ([int(x) for x in open(f).read().split(",")] for f in sys.argv[2:4])
    SKIP = set() if "--slow" in sys.argv else SLOW
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        json.dump(
            [a for part in pool.map(one_host, open(sys.argv[1]).read().splitlines()) for a in part],
            sys.stdout,
            indent=0,
        )
