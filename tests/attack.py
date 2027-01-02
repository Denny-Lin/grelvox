"""Gives the program answers of computers that want to harm it, and files that somebody changed.

  python3 tests/attack.py ./grelvox PATCHES

It must end soon, with little memory, with good JSON and without signs that change the screen.
"""

import base64
import email.utils
import gzip
import json
import os
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import time

FOLDER = tempfile.mkdtemp()
PORTS = [
    22,
    80,
    443,
    25,
    53,
    445,
    3306,
    5432,
    110,
    143,
    8080,
    993,
    995,
    21,
    3389,
    6379,
    465,
    111,
    631,
    389,
    9100,
    8443,
    5672,
    15672,
    3128,
    1883,
    873,
    11211,
    9090,
    9091,
]
patches = json.load(open(sys.argv[2]))


def answer(port, *parts, ip="192.0.2.1", question="banner", **more):
    return {
        "ip": ip,
        "port": port,
        "kind": "tcp",
        "question": question,
        "time": 1767225600,
        "answers": [base64.b64encode(p).decode() for p in parts],
        "closed": False,
        **more,
    }


def head(*lines):
    return b"HTTP/1.1 200 OK\r\n" + b"".join(x + b"\r\n" for x in lines) + b"\r\n"


def voices(n):
    """Every port names the same exact packages and days on which packages were made, so that no two programs are apart."""
    about = patches["jammy"]
    version = [
        next(v for v in reversed(about[s]["versions"]) if "-" in v).split(":")[-1].encode()
        for s in ("php8.1", "haproxy")
    ]
    days = [
        b"Last-Modified: " + email.utils.formatdate(int(max(x["dates"], key=int)), usegmt=True).encode()
        for x in about.values()
        if x.get("dates")
    ]
    page = head(b"X-Powered-By: PHP/" + version[0], b"X-A: HAProxy version " + version[1], *days[:9])
    return [answer(PORTS[i] if i < len(PORTS) else 10000 + i, page) for i in range(n)]


def changed(seed):
    """Real forms of answers with parts that are cut, doubled and turned around"""
    dice = random.Random(seed)
    good = [
        b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
        head(b"Server: Apache/2.4.52 (Ubuntu)", b"X-Powered-By: PHP/8.1.2"),
        b"220 mail ESMTP Exim 4.95 Ubuntu\r\n",
        b"@RSYNCD: 31.0 sha512 sha256\n",
        b"J\0\0\0\n8.0.28-0ubuntu4\0" + bytes(60),
        b"\0\0\0\x80\xfeSMB" + bytes(120),
        b"\0\x40\0\0\x84\0\0\1\0\1\0\0\0\0\7version\4bind\0\0\x10\0\3\xc0\x0c\0\x10\0\3\0\0\0\0\0\x0c\x0b9.18.1-1ubu",
        b"VERSION 1.6.14\r\n",
        b"<b>uptime = </b> 999999999d 999999999h999999999m999999999s",
    ]
    out = []
    for port in PORTS:
        parts = []
        for _ in range(dice.randint(0, 6)):
            one = bytearray(dice.choice(good))
            for _ in range(dice.randint(0, 8)):
                at = dice.randrange(len(one) + 1)
                one[at:at] = dice.choice(
                    [
                        b"",
                        bytes([dice.randrange(256)]),
                        b"\x1b[2J",
                        b"+ds-" * dice.randint(1, 50),
                        bytes(one[at : at + 20]),
                    ]
                )
            parts.append(bytes(one[: dice.choice([len(one), len(one), dice.randrange(len(one) + 1)])]))
        out.append(
            answer(port, *parts, question=dice.choice(["banner", "http /", "class", "rule", "headers", "signing"]))
        )
    return out


def listed():
    """Lists that somebody else wrote"""
    for option in ("-iL", "--excludefile"):
        path = os.path.join(FOLDER, "list")
        with open(path, "wb") as file:
            file.write(b"a\x1b[31mX/\xc2\x9b31m/\x9b31m/\xe2\x80\xae/y\n")
        said = subprocess.run(
            [sys.argv[1], option, path, "127.0.0.1", "--dry-run"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        if b"[31mX/" not in said.stderr + said.stdout:
            return "the word is not shown with " + option
        if any(x in said.stderr + said.stdout for x in (b"\x1b", b"\x9b", b"\xe2\x80\xae")):
            return "strange signs on the screen with " + option
    return None


def packed():
    """3 GB of nothing in a file of 13 MB"""
    path = os.path.join(FOLDER, "packed.gz")
    with gzip.open(path, "wb", compresslevel=1) as file:
        for _ in range(300):
            file.write(b" " * 10000000)
    done = subprocess.run(
        [sys.argv[1], "-q", "--data", sys.argv[2], "--recheck", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=120,
    )
    return (
        None
        if done.returncode == 2 and b"too big" in done.stderr
        else "ends with %d: %s" % (done.returncode, done.stderr[:300])
    )


def run(name, answers, data=None, seconds=15, text=None):
    """None, or what is wrong"""
    path, result = os.path.join(FOLDER, name + ".json"), os.path.join(FOLDER, name + "-result.json")
    with open(path, "w") as file:
        file.write(text if text is not None else json.dumps(answers))
    began = time.time()
    done = subprocess.run(
        [sys.argv[1], "-q", "-v", "--data", data or sys.argv[2], "--recheck", path, "-o", result],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=120,
    )
    took = time.time() - began
    if done.returncode not in ((2,) if text is not None else (0, 3)):
        return "ends with %d: %s" % (done.returncode, done.stderr.decode("latin1")[:1500])
    if took > seconds:
        return "needs %.0f s" % took
    if set(done.stdout) - set(range(32, 127)) - {10}:
        return "strange signs on the screen"
    if text is None:
        json.load(open(result))
    return None


odd = json.loads(json.dumps({s: patches[s] for s in patches}))
openssh = odd["jammy"]["openssh"]
openssh["fixed"]['CVE-2099-\x1b]0;x\x07"'] = '1:9.9\x1b[31m"'
openssh["times"] = {v: 9e18 for v in openssh.get("times", {})}
openssh["secure"] = {v: -9e300 for v in openssh.get("secure", {})}
odd["severity"] = {**dict.fromkeys(openssh["fixed"], ["\x1b[31m", -9e300]), "CVE-2024-6387": [["high"], {}], "": None}
odd["exploited"] = ['CVE-2099-\x1b]0;x\x07"', None, [], *["CVE-2024-6387"] * 1000]
with open(os.path.join(FOLDER, "odd"), "w") as file:
    json.dump(odd, file)
ssh = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"
tests = {
    "a version without an end": lambda: run(
        "long", [answer(p, head(b"X-Powered-By: PHP/8.1" + b"+ds-" * 16000), question="http /") for p in PORTS]
    ),
    "every port names many packages": lambda: run("voices", voices(300)),
    "a page with a very long head": lambda: run(
        "head", [answer(80, head(b"Server: Apache/2.4.52 (Ubuntu)", b"X-Long: " + b"a b" * 300000), question="http /")]
    ),
    "many computers": lambda: run(
        "many", [answer(22, ssh, ip="10.%d.%d.%d" % (i >> 16, i >> 8 & 255, i & 255)) for i in range(5000)], seconds=40
    ),
    "signs for the screen": lambda: run(
        "signs",
        [
            answer(22, ssh, ip='\x1b]0;x\x07"'),
            answer(80, head(b"Server: nginx/1.18.0\x1b[2J"), ip='\x1b]0;x\x07"', question="\x1b[2J", error="\x1b[2J"),
        ],
    ),
    "strange patch data": lambda: run(
        "odd-data",
        [answer(22, ssh), answer(1883, b"\0\x12$SYS/broker/uptime999999999999 seconds", time=9e18)],
        data=os.path.join(FOLDER, "odd"),
    ),
    "strange times": lambda: run("times", [answer(22, ssh, time=t) for t in (-9e300, 9e300, 9e18, -1)]),
    "signs in a list of addresses": listed,
    "no list": lambda: run("no-list", None, text='{"ip": 3}'),
    "a text that ends too early": lambda: run("early", None, text='[{"ip": "192.0.2.1", "port": 22, "ki'),
    "too many answers of one computer": lambda: run(
        "answers", None, text=json.dumps([answer(1 + i % 65535, ssh) for i in range(20000)])
    ),
    "packed a thousand times": packed,
    "too many values": lambda: run("values", None, text="[" + "0," * 11000000 + "0]"),
    "very deep": lambda: run("deep", None, text="[" * 2000000),
    **{"changed answers %d" % i: (lambda i=i: run("changed%d" % i, changed(i))) for i in range(40)},
}
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
bad = 0
for name, test in tests.items():
    fault = test()
    if fault or not name.startswith("changed"):
        print("WRONG" if fault else "ok   ", name, fault or "")
    bad += bool(fault)
most = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / (1e6 if sys.platform == "darwin" else 1e3)
print("most memory: %.0f MB" % most)
if most > 1500:
    print("WRONG too much memory")
    bad += 1
shutil.rmtree(FOLDER)
sys.exit(bad > 0)
