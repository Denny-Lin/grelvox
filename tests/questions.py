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


ports = sorted({*ask.HTTP, *ask.PATHS, *ask.TCP, *ask.UDP, 7})
lab = []
for port in ports:
    web = [("http " + p.decode(), [ask.http(p)]) for p in ask.PATHS.get(port, [b"/"])] + ask.MORE.get(port, [])
    for name, steps in web if port in ask.HTTP | set(ask.PATHS) else ask.TCP.get(port, [("banner", [None])]):
        lab.append(
            "tcp %d%s %s | %s" % (port, " careful" if (port, name) in ask.SLOW else "", name, shown(steps, port))
        )
    if port in ask.UDP:
        name, data = ask.UDP[port]
        lab.append(
            "udp %d%s %s | %s" % (port, " careful" if (port, name) in ask.SLOW else "", name, shown([data], port))
        )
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
print("%d questions, %d differ" % (len(lab), bad))
sys.exit(bad > 0)
