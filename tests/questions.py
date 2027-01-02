"""Checks that the program asks byte for byte what the lab asks (lab/ask.py), for there the questions were measured.

python3 tests/questions.py tests/questions
"""

import base64
import os
import re
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
import ask  # noqa: E402

IP = "192.0.2.7"
# ports where programs are outside of the lab, with questions that the lab asks at others
MORE = {9090, 9091, 5060, 5900}

SAID = [  # the same as in questions.c
    b"220 a ESMTP Postfix (Ubuntu)\r\n",
    b"220 a ESMTP Postfix (Debian/GNU)\r\n",
    b"220 a ESMTP Postfix (Debian)\r\n",
    b"220 a ESMTP Postfix\r\n",
    b"220 a ESMTP Exim 4.95\r\n",
    b"+OK Dovecot ready.\r\n",
    b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.6 (CentOS)\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nServer: Apache\r\nLast-Modified: Thu, 04 Apr 2024 19:54:06 GMT\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nServer: Apache\r\nLast-Modified: Thu, 06 Apr 2017 19:54:06 GMT\r\n\r\n",
    b"HTTP/1.1 404 Not Found\r\nServer: Apache\r\nLast-Modified: Thu, 04 Apr 2024 19:54:06 GMT\r\n\r\n",
    b"HTTP/1.1 404 \r\n\r\n<h3>Apache Tomcat/10.1.40 (Debian)</h3>",
    b"HTTP/1.1 200 OK\r\nX-Varnish: 2\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nserver: Cowboy\r\n\r\n<title>RabbitMQ Management</title>",
    b"unbound 1.13.1",
    b"unbound 1.19.2",
    b"SSH-2.0-OpenSSH_9.7\r\n",
]


def needed(port, name):
    """Whether the lab asks this after each of those answers, at the same port and at the other port of the same server"""
    return "".join(
        str(int(bool(ask.needed(port, name, [{"port": at, "question": to, "answers": [base64.b64encode(said)]}]))))
        for said in SAID
        for at, to in ((port, "http /"), (port, ask.PICTURE), (ask.LATE.get(port, 0), "http /"))
    )


def sample(port):
    """The same answers as in questions.c"""
    if port == 873:
        got = [
            b"@RSYNCD: 31.0 sha512\n",
            b"pub  \tfiles\nother\t\n@RSYNCD: EXIT\n",
            b"@RSYNCD: 31.0 sha512\n",
            b"hello\n@RSYNCD: OK\n",
        ]
    else:
        got = [
            bytes(4)
            + b"\xfeSMB"
            + bytes(8)
            + struct.pack("<H", c)
            + bytes(22)
            + struct.pack("<IQ", 0 if c < 3 else 0x100 + c, 0x1122334455667788 if c else 0)
            + bytes(range(100))
            for c in range(6)
        ]
    return [base64.b64encode(x).decode() for x in got]


def shown(steps, port):
    out = []
    for step in steps:
        if step in ("tls", "again", None):
            out.append(step or "wait")
        elif step == "anonymous tls":
            out.append("anonymous")
        else:
            data = step(IP, sample(port)) if step in ask.LATER else step(IP) if callable(step) else step
            out.append(
                "send:" + base64.b64encode(data.replace(b"User-Agent: lab\r", b"User-Agent: grelvox\r")).decode()
            )
    return " ".join(out)


def same_name(line):
    """The name of a visitor of Mosquitto is random."""
    return re.sub(r"send:EBQABE1RVFQEAgA8AA\S+", "send:CONNECT", line)


ports = sorted({*ask.HTTP, *ask.PATHS, *ask.TCP, *(one[0] for one in ask.UDP), 7})
lab = []
for port in ports:
    web = [("http " + p.decode(), [ask.http(p)]) for p in ask.PATHS.get(port, [b"/"])] + ask.MORE.get(port, [])
    asked = web if port in ask.HTTP | set(ask.PATHS) else ask.TCP.get(port, [("banner", [None])])
    for name, steps in asked:
        lab.append(
            "tcp %d%s %s | %s" % (port, " careful" if (port, name) in ask.SLOW else "", name, shown(steps, port))
        )
    for name, data in [one[1:] for one in ask.UDP if one[0] == port]:
        lab.append(
            "udp %d%s %s | %s" % (port, " careful" if (port, name) in ask.SLOW else "", name, shown([data], port))
        )
    lab += ["needed %d %s | %s" % (port, name, needed(port, name)) for name, _ in asked]
program = (
    subprocess.run([sys.argv[1], IP, *map(str, ports)], stdout=subprocess.PIPE, check=True).stdout.decode().splitlines()
)
bad = 0
for sign, mine, other in (("program", program, lab), ("lab", lab, program)):
    known = set(map(same_name, other))
    for line in mine:
        if same_name(line) not in known and int(line.split()[1]) not in MORE:
            bad += 1
            print(sign, line[:300])
if [x.split(" | ")[0] for x in program if int(x.split()[1]) not in MORE] != [
    x.split(" | ")[0] for x in lab if int(x.split()[1]) not in MORE
]:
    bad += 1
    print("the order differs")
print("%d questions, %d differ" % (sum(not x.startswith("needed") for x in lab), bad))
sys.exit(bad > 0)
