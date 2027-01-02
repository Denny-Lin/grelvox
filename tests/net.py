"""Starts small servers on this computer that behave well and badly, and looks at them with the program.

  python3 tests/net.py ./grelvox PATCHES [ADDRESS]

ADDRESS is 127.0.0.1 or ::1.
"""

import base64
import concurrent.futures
import gzip
import json
import os
import resource
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
import result  # noqa: E402
import systems  # noqa: E402

HERE = (sys.argv + ["127.0.0.1"])[3]
FAMILY = socket.AF_INET6 if ":" in HERE else socket.AF_INET
OPEN, QUEUES, UDP = {}, [], {}
FOLDER = tempfile.mkdtemp()


def known():
    """The names of all systems, the way the program says them: Ubuntu 22.04 and 24.04, Debian 12 and 13"""
    numbers = {}
    for its in systems.load().values():
        numbers.setdefault(its.family, []).append(its.number)
    out = []
    for family, (*first, last) in numbers.items():
        out.append("%s %s" % (family, ", ".join(first) + " and " + last if first else last))
    return ", ".join(out)


def serve(port, talk, tls=None):
    """One thread for each visitor; "talk" gets the connection"""
    sock = socket.create_server((HERE, port), family=FAMILY, backlog=50)
    OPEN[port] = {"visits": 0, "got": b"", "socket": sock, "times": []}

    def one(peer):
        try:
            with tls.wrap_socket(peer, server_side=True) if tls else peer as peer:
                talk(peer, OPEN[port])
        except OSError:
            pass

    def loop():
        while True:
            try:
                peer, _ = sock.accept()
            except OSError:
                return
            OPEN[port]["visits"] += 1
            OPEN[port]["times"].append(time.time())
            threading.Thread(target=one, args=(peer,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def lines(greeting, answers, last=b"", ends=False):
    """A server that greets and answers each line that it knows. A greeting in two parts has a pause between them."""

    def talk(peer, state):
        for i, part in enumerate(greeting if isinstance(greeting, list) else [greeting]):
            time.sleep(1.2 if i else 0)
            peer.sendall(part)
        peer.settimeout(8)
        while True:
            data = peer.recv(65536)
            if not data:
                return
            state["got"] += data
            peer.sendall(next((a for q, a in answers.items() if q in data), last))
            if ends:
                return

    return talk


def flood(peer, state):
    """Sends without an end"""
    while True:
        peer.sendall(b"A" * 65536)


def slow(peer, state):
    """One sign each half second, and never a whole line"""
    while True:
        peer.sendall(b"x")
        time.sleep(0.5)


def silent(peer, state):
    time.sleep(30)


def leaves(peer, state):
    """Hangs up at once"""


def once(peer, state):
    """Serves one visitor and then closes the door"""
    state["socket"].shutdown(socket.SHUT_RDWR) if sys.platform == "linux" else None
    state["socket"].close()
    state["got"] += peer.recv(65536)
    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")


def resets(port):
    """Accepts and breaks off at once, often before the visitor knows that the port is open"""
    sock = socket.create_server((HERE, port), family=FAMILY)

    def loop():
        while True:
            peer, _ = sock.accept()
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            peer.close()

    threading.Thread(target=loop, daemon=True).start()


def dropbear(peer, state):
    """Goes on with bytes right after the line with its version"""
    peer.sendall(b"SSH-2.0-dropbear_2022.83\r\n\0\0\2\x1c\x0b\x14" + bytes(range(1, 9)) + b"curve25519-sha256,none")
    time.sleep(3)


def irc(peer, state):
    """Waits until the visitor says who it is"""
    if b"NICK" in peer.recv(65536):
        peer.sendall(b":lab 001 lab :Welcome\r\n")
        while peer.recv(65536):
            peer.sendall(b":lab 351 lab ngircd-26.1 lab :\r\n")


def endless(peer, state):
    """A page that never ends"""
    peer.recv(65536)
    peer.sendall(b"HTTP/1.1 200 OK\r\nServer: squid/5.7\r\nTransfer-Encoding: chunked\r\n\r\n")
    while True:
        peer.sendall(b"5\r\nhello\r\n")
        time.sleep(0.2)


def large(peer, state):
    """A page that is long and slow, then short answers"""
    asked = peer.recv(65536)
    state["got"] += asked
    if asked.startswith((b"GET / ", b"GET http://lab.invalid")):
        peer.sendall(
            b"HTTP/1.1 200 OK\r\nVia: 1.1 varnish (Varnish/7.1)\r\nContent-Length: 90000\r\n\r\n" + b"healthy\n" * 9000
        )
        time.sleep(8)
    else:
        peer.sendall(b"HTTP/1.1 404 Not Found\r\nVia: 1.1 varnish (Varnish/7.1)\r\nContent-Length: 0\r\n\r\n")


def behind_tls(peer, state):
    """A good web server until it gets told to be silent"""
    while True:
        data = peer.recv(65536)
        if not data or "mute" in state:
            time.sleep(0.3)
            return
        if b"GET" in data:
            peer.sendall(web)
        return


def takes_time(peer, state):
    """A good web server that needs a second for each page"""
    peer.recv(65536)
    time.sleep(1)
    peer.sendall(web)


def loses(peer, state):
    """Does not hear the first visitor"""
    visit = state["visits"]
    peer.recv(65536)
    if visit > 1:
        peer.sendall(b"OK 1.1.19.1\r\n")


def breaks_off(text, rest=b""):
    """Sends half a version. The rest comes much too late, or never."""

    def talk(peer, state):
        peer.settimeout(0.3)
        try:
            peer.recv(65536)
        except OSError:
            pass
        peer.sendall(text)
        if rest:
            time.sleep(12)
            peer.sendall(rest)

    return talk


def changes(second):
    """Answers the first visitor well, and the others differently"""

    def talk(peer, state):
        visit = state["visits"]
        peer.recv(65536)
        peer.sendall(web if visit == 1 else second)

    return talk


def patient(peer, state):
    """Lets a visitor wait between two lines of the greeting, as Postfix does, to see whether it speaks too early. Or before the first one."""
    if "mode" in state:
        peer.sendall(state["mode"])
        while True:
            data = peer.recv(65536)
            if not data:
                return
            state["got"] += data
    if "late" in state:
        peer.settimeout(8)
    else:
        peer.sendall(b"220-one moment\r\n")
        peer.settimeout(6)
    try:
        state["early"] = state.get("early", b"") + peer.recv(65536)
    except OSError:
        peer.sendall(b"220 ready\r\n")
        peer.settimeout(8)
        while True:
            data = peer.recv(65536)
            if not data:
                return
            state["got"] += data
            peer.sendall(b"200 fine\r\n")


def full(port):
    """A port that gives no answer, as behind a firewall: its queue of visitors is full"""
    sock = socket.socket(FAMILY)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HERE, port))
    sock.listen(1)
    QUEUES.append(sock)
    for _ in range(6):
        visitor = socket.socket(FAMILY)
        visitor.setblocking(False)
        visitor.connect_ex((HERE, port))
        QUEUES.append(visitor)


def udp_silent(port):
    """Hears the questions and says nothing"""
    sock = socket.socket(FAMILY, socket.SOCK_DGRAM)
    sock.bind((HERE, port))
    sock.setblocking(False)
    UDP[port] = sock


def heard():
    """{port with UDP: its questions since the last time}"""
    out = {}
    for port, sock in UDP.items():
        try:
            while question := sock.recv(65536):
                out.setdefault(port, []).append(question)
        except OSError:
            pass
    return out


def udp_server(peer_port):
    """Answers each question with UDP"""
    sock = socket.socket(FAMILY, socket.SOCK_DGRAM)
    sock.bind((HERE, peer_port))
    OPEN["udp", peer_port] = {"got": b""}

    def loop():
        while True:
            data, peer = sock.recvfrom(65536)
            OPEN["udp", peer_port]["got"] += data
            sock.sendto(data[:2] + b"\x84\0\0\0\0\0\0\0\0\0", peer)

    threading.Thread(target=loop, daemon=True).start()


def start(*options):
    return subprocess.Popen(
        [os.path.abspath(sys.argv[1]), *options], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=FOLDER
    )


def run(*options):
    """The result of one run with everything that it wrote"""
    with tempfile.TemporaryDirectory() as folder:
        path, raw = os.path.join(folder, "r.json"), os.path.join(folder, "raw.json")
        began = time.time()
        process = start(
            "--data",
            os.path.abspath(sys.argv[2]),
            "-q",
            "-o",
            path,
            *([] if "--recheck" in options else ["--save", raw]),
            *options,
        )
        out, errors = process.communicate(timeout=100)
        took = time.time() - began
        kept = os.path.join(FOLDER, "raw-%d.json" % process.pid)
        if os.path.exists(raw):
            os.rename(raw, kept)
        return {
            "code": process.returncode,
            "text": out.decode(),
            "errors": errors.decode(),
            "seconds": took,
            "kept": kept,
            "json": json.load(open(path)) if os.path.exists(path) else None,
            "raw": json.load(open(kept)) if os.path.exists(kept) else [],
        }


def ports_of(one):
    return {s["port"] for h in one["json"]["hosts"] for s in h["services"] if s["port"]}


def why(one):
    return host(one)["not_finished_because"] or ""


def host(one):
    return one["json"]["hosts"][0]


def interrupted(number):
    """Stops a long run from outside. Returns its seconds after the signal, its exit code and its result."""
    path = os.path.join(FOLDER, "stopped-%d.json" % number)
    process = start(
        "--data", os.path.abspath(sys.argv[2]), "-q", "--rate", "3", "-o", path, "-p", "20001-20200,6005", HERE
    )
    time.sleep(3)
    process.send_signal(number)
    began = time.time()
    process.communicate(timeout=60)
    return time.time() - began, process.returncode, json.load(open(path))


def stopped_at_udp():
    """Ctrl-C after the first of three questions with UDP. Returns why the computer is not finished."""
    path = os.path.join(FOLDER, "stopped-udp.json")
    for port in (5070, 64738):
        udp_silent(port)
    process = start(
        "--data", os.path.abspath(sys.argv[2]), "-q", "--rate", "1", "-o", path, "-p", "5060,5070,64738", HERE
    )
    while not (first := heard()) and process.poll() is None:
        time.sleep(0.05)
    process.send_signal(signal.SIGINT)
    process.communicate(timeout=60)
    host = json.load(open(path))["hosts"][0]
    return len(first) == 1 and not heard() and (host["not_finished_because"], host["silent_udp_ports"])


subprocess.run(
    [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        FOLDER + "/key",
        "-out",
        FOLDER + "/cert",
        "-days",
        "2",
        "-subj",
        "/CN=test",
    ],
    check=True,
    stderr=subprocess.DEVNULL,
)
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain(FOLDER + "/cert", FOLDER + "/key")
web = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\nContent-Length: 2\r\n\r\nhi"
ssh = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
SILENT, REFUSING = range(21000, 21020), (6011, 6012, 6013, 6014, 6015, 6016)
resource.setrlimit(
    resource.RLIMIT_NOFILE,
    (min(8192, resource.getrlimit(resource.RLIMIT_NOFILE)[1]), resource.getrlimit(resource.RLIMIT_NOFILE)[1]),
)
serve(2222, lines(ssh + b"\r\n", {}))
serve(8080, lines(b"", {b"GET": web, b"OPTIONS": web, b"HEAD": web}, ends=True))
serve(11211, lines(b"", {b"version": b"VERSION 1.6.14\r\n", b"stats": b"STAT pid 1\r\nEND\r\n"}))
serve(8443, behind_tls, TLS)
serve(6081, large)
serve(6001, lines([ssh, b"3\r\n"], {}))  # 0.13, and the 3 comes late
serve(6002, lines([ssh, b"3"], {}))  # never ends
serve(6003, lines(b"what is this\r\n", {}))
serve(6005, silent)
serve(6379, flood)
serve(3306, slow)
serve(5432, silent)
serve(4222, leaves)
serve(3493, lines(b"", {}, last=b"421 too many visitors\r\n"))
serve(8000, once)
udp_server(3478)
# What breaks off, changes its mind or is hidden
php = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2-1ubuntu2.2"
serve(2223, lines(ssh + b"3\r\n", {}))
HALVES = {
    8888: breaks_off(php, b"3\r\nContent-Length: 0\r\n\r\n"),
    8200: breaks_off(php),
    6006: breaks_off(ssh),
    8222: breaks_off(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nPHP/8.1.2-1ubuntu2.2"),
    8404: breaks_off(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n14\r\nPHP/8.1.2-1ubuntu2.2"),
}
CHANGES = {
    9090: b"",
    9095: b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
    9091: b"HTTP/1.1 403 Forbidden\r\nContent-Length: 36\r\n\r\nYour address is blocked by CrowdSec.",
}
for port, talk in HALVES.items():
    serve(port, talk)
for port, answer in CHANGES.items():
    serve(port, changes(answer))
RESETS = range(6021, 6033)
for port in RESETS:
    resets(port)
serve(9092, takes_time)
serve(6034, dropbear)
# a word about limits far down in a greeting is no refusal: that would stand at the beginning
rules = b"".join(b"220-Rule %d of this house: be kind.\r\n" % i for i in range(12))
serve(6035, lines(rules + b"220 Too many connections are not welcome.\r\n", {}))
serve(3128, endless)
serve(6667, irc)
serve(4730, loses)
serve(2121, patient)
serve(6008, lines(b"SSH-2.0-OpenSSH_9.7\r\n", {}))  # from a container
for port in REFUSING:
    serve(port, lines(b"421 too many connections\r\n", {}))
for port in SILENT:
    full(port)
for port in (5060, 5301, 5302, 1812):
    udp_silent(port)
MANY = range(23000, 24200)
for port in MANY:
    serve(port, leaves)
try:  # a server that refuses at its first port is not asked at the second. Only root can test it on some systems.
    serve(143, lines(b"421 too many connections\r\n", {}))
    serve(993, silent)
    udp_silent(161)
except OSError:
    if "CI" in os.environ:  # on GitHub we are root
        raise
    print("not tested: two ports of one server, SNMP")

with concurrent.futures.ThreadPoolExecutor() as pool:
    jobs = {
        "good": ("-p", "2222,8080,8443,11211"),
        "bad": ("-p", "6379,3306,5432,4222,3493"),
        "none": ("-p", "9,10,11"),
        "coded": ("-p", "2222", "--exit-code", "7"),
        "split": ("-p", "6001"),
        "endless": ("-p", "6002"),
        "strange": ("-p", "6003"),
        "once": ("-p", "8000"),
        "udp": ("-p", "3478"),
        "paced": ("-p", "20001-20021", "--rate", "5"),
        "halves": ("-p", "2223," + ",".join(map(str, HALVES))),
        "resets": ("-p", "2223,%d-%d" % (RESETS[0], RESETS[-1])),
        "patient": ("-p", "2121"),
        "loses": ("-p", "4730"),
        "large": ("-p", "6081"),
        "stream": ("-p", "3128", "--level", "2"),
        "healthy": ("-p", "6034,6667,6035"),
        "container": ("-p", "2223,6008"),
        "many": ("-p", "%d-%d" % (MANY[0], MANY[-1]), "--level", "2", "--rate", "100000"),
        **{"changes %d" % port: ("-p", str(port)) for port in CHANGES},
    }
    done = {name: pool.submit(run, *options, HERE) for name, options in jobs.items()}
    done["name"] = pool.submit(run, "-p", "9", "münchen.invalid", HERE)
    stopped = [pool.submit(interrupted, s) for s in (signal.SIGINT, signal.SIGTERM)]
    at_udp = pool.submit(stopped_at_udp)
    done, stopped = {name: one.result() for name, one in done.items()}, [one.result() for one in stopped]
    at_udp = at_udp.result()
good, bad = done["good"], done["bad"]


def talk_badly():
    """One after the other, for they share a port"""
    OPEN[2121]["late"] = True
    late, greeted = run("-p", "2121", HERE), OPEN[2121]["got"]
    talks = {}
    for name, words in {
        "mute": b"220 (vsFTPd 3.0.5)\r\n",
        "refusal": b"554 5.7.1 blocked using a list\r\n",
        "bye": b"* BYE Access denied\r\n",
        "later": b"220-hello\r\n421 all lines are busy\r\n",
        "load": b"400 load at 99, try later\r\n",
    }.items():
        OPEN[2121].update(mode=words, got=b"")
        talks[name] = run("-p", "2121", HERE), OPEN[2121]["got"]
    OPEN[8443]["mute"] = True
    talks["tls"] = run("-p", "8443", HERE), OPEN[8443]["visits"]
    return late, greeted, talks


talking = concurrent.futures.ThreadPoolExecutor().submit(talk_badly)
# one after the other: they share the silent ports
few = run("-p", "2223,1812,5301,%s" % ",".join(map(str, SILENT[:10])), HERE)
few_heard = heard()
wall = run("-p", "2223,5060,1812,5301,5302,%d-%d" % (SILENT[0], SILENT[-1]), HERE)
wall_heard = heard()
narrow = run("-p", "2223,5060,1812,5301,5302,%s" % ",".join(map(str, SILENT[:12])), HERE)
narrow_heard = heard()
wide = run("-p", "2223,%d-%d" % (SILENT[0], SILENT[-1]), "--level", "2", HERE)
refusing = run("-p", ",".join(map(str, REFUSING)) + ",9092", HERE)
late, greeted, talks = talking.result()


def kept(port, text, question="banner"):
    return {
        "ip": "192.0.2.1",
        "port": port,
        "kind": "tcp",
        "question": question,
        "time": 1767225600,
        "answers": [base64.b64encode(text).decode()],
        "closed": False,
    }


with open(os.path.join(FOLDER, "container.json"), "w") as file:  # Ubuntu 24.04 with a container of 22.04
    json.dump(
        [
            kept(22, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"),
            kept(2222, ssh + b"\r\n"),
            kept(8080, php + b"\r\n\r\n", "http /"),
        ],
        file,
    )
with open(os.path.join(FOLDER, "two.json"), "w") as file:
    json.dump([kept(2222, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"), kept(2223, ssh + b"\r\n")], file)
with open(os.path.join(FOLDER, "forwarded.json"), "w") as file:  # Debian 12, and port 22 leads to a container of Ubuntu
    json.dump(
        [
            kept(22, ssh + b"\r\n"),
            kept(2222, b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"),
            kept(3128, b"HTTP/1.1 400 Bad Request\r\nServer: squid/5.7\r\n\r\n", "http /"),
        ],
        file,
    )
with open(os.path.join(FOLDER, "name.json"), "w") as file:
    json.dump(done["name"]["raw"], file)
named = run("--recheck", os.path.join(FOLDER, "name.json"))
NAMES = [
    (8081, b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Debian)\r\n\r\n", "http /"),
    (8081, b"HTTP/1.1 200 OK\r\nserver: Apache/2.4.57 (Debian)\r\n\r\n", "http /"),
    (25, b"220 a ESMTP Postfix (Debian/GNU)\r\n", "banner"),
    (8080, b"HTTP/1.1 404 \r\n\r\n<h3>Apache Tomcat/10.1.6 (Debian)</h3></body></html>", "http /lab-not-there"),
    (8200, b"HTTP/1.1 200 OK\r\nServer: Debian DLNADOC/1.50 UPnP/1.0 MiniDLNA/1.3.0\r\n\r\n", "http /"),
    (8081, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/7.4.33-1+deb11u5\r\n\r\n", "http /"),
    (445, b"\0" + "Samba 4.17.12-Debian".encode("utf-16-le") + b"\0\0", "smb"),
    (8081, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.5.0-1~bpo13+1\r\n\r\n", "http /"),
    (8081, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.5.0-1~bpo24.04.1\r\n\r\n", "http /"),
    # and with nothing foreign: its own name, a page about another system, a computer with such a name, packages made for this release
    (8081, b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n", "http /"),
    (
        8081,
        b"HTTP/1.1 200 OK\r\n\r\nWe moved from Apache Tomcat/10.1.6 (Debian) and Samba 4.17.12-Debian to this. Server: Apache/2.4.57 (Debian)",
        "http /",
    ),
    (445, b"\0" + "vm-Debian".encode("utf-16-le") + b"\0\0", "smb"),
    (8081, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.2.7-1+deb12u1~bpo22.04.1\r\n\r\n", "http /"),
]
FOREIGN = len(NAMES) - 4
# Ubuntu 22.04 with PHP of somebody: first made for another release, then for this one or nobody knows
PHP = [
    b"7.4.3-4ubuntu2.18",
    b"8.1.2-1ubuntu2.14~focal1",
    b"8.2.7-1+0~20230710.52+debian11~1.gbp",
    b"8.1.2-1ubuntu2.14~24.04.1",
    b"8.2.7-1~deb12",
    b"8.2.7-1~Bullseye",
    b"8.1.2-1ubuntu0.22.04.1~focal1",
    b"8.1.2-1ubuntu2.99",
    b"8.2.10-2+ubuntu22.04.1+deb.sury.org+1",
    b"8.1.2-1ubuntu2.14~jammy1",
    b"8.2.7-1",
    b"8.2.7-1+local1",
    b"8.2.7-1~ubu2204",
    b"8.1.2-1ubuntu0.20.04.1~22.04.1",
    b"8.2.20-1+0~20240606.49+ubuntu22.04.1~1.gbpa1fc12",
    b"8.2.20-1+0~20240606.49+ubuntu22.04.1~1.gbp1deb12",
    b"8.1.2-1ubuntu2.99+esm1",
    b"8.1.2-1ubuntu2.14+local1",
]
with open(os.path.join(FOLDER, "php.json"), "w") as file:
    json.dump(
        [
            dict(a, ip="192.0.2.%d" % i)
            for i, x in enumerate(PHP, 1)
            for a in (
                kept(22, ssh + b"\r\n"),
                kept(
                    8080,
                    b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\nX-Powered-By: PHP/" + x + b"\r\n\r\n",
                    "http /",
                ),
            )
        ],
        file,
    )
made_for = run("--recheck", os.path.join(FOLDER, "php.json"))
with open(os.path.join(FOLDER, "names.json"), "w") as file:  # Ubuntu 22.04 with a program of somebody else
    json.dump(
        [
            dict(a, ip="192.0.2.%d" % (i + 1))
            for i, x in enumerate(NAMES)
            for a in (
                kept(22, ssh + b"\r\n"),
                kept(3128, b"HTTP/1.1 400 Bad Request\r\nServer: squid/5.7\r\n\r\n", "http /"),
                kept(x[0], x[1], x[2]),
            )
        ],
        file,
    )
with open(os.path.join(FOLDER, "older.json"), "w") as file:
    json.dump([kept(22, b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3\r\n")], file)
with open(os.path.join(FOLDER, "torn.json"), "w") as file:
    json.dump(
        [
            kept(22, b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3\r\n"),
            kept(8080, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.2.7-1~deb12u1\r\n\r\n", "http /"),
        ],
        file,
    )
with open(os.path.join(FOLDER, "moved.json"), "w") as file:
    json.dump([kept(22, b"SSH-2.0-OpenSSH_10.0p2 Debian-7~bpo12+1\r\n")], file)
torn, moved = run("--recheck", os.path.join(FOLDER, "torn.json")), run("--recheck", os.path.join(FOLDER, "moved.json"))
with open(os.path.join(FOLDER, "left.json"), "w") as file:
    json.dump(
        [
            dict(a, ip="192.0.2.%d" % i)
            for i, more in enumerate(
                [
                    [kept(8080, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.5.0-1~bpo12+1\r\n\r\n", "http /")],
                    [kept(22, b"SSH-2.0-OpenSSH_9.9\r\n"), kept(8080, php + b"\r\n\r\n", "http /")],
                    [kept(22, b"SSH-2.0-OpenSSH_9.9\r\n"), kept(2222, ssh + b"\r\n")],
                    [kept(22, b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"), kept(8080, php + b"\r\n\r\n", "http /")],
                ],
                1,
            )
            for a in more
        ],
        file,
    )
with open(os.path.join(FOLDER, "counted.json"), "w") as file:
    json.dump(
        [
            kept(22, ssh + b"\r\n"),
            kept(8080, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.5.0-1~bpo22.04.1\r\n\r\n", "http /"),
        ],
        file,
    )
many = {}
for n in (2, 20, 21):  # programs that cannot be judged, beside an SSH server that can be, and alone
    for more in ([], [kept(22, ssh + b"\r\n")]):
        with open(os.path.join(FOLDER, "many.json"), "w") as file:
            json.dump(
                more
                + [
                    kept(7000 + i, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.5.0-1~bpo22.04.1\r\n\r\n", "http /")
                    for i in range(n)
                ],
                file,
            )
        for v in ([], ["-v"]):
            many[n, bool(more), bool(v)] = run("--recheck", os.path.join(FOLDER, "many.json"), *v)["text"]
CHANGED = [
    (b"8.9p1 Ubuntu-3ubuntu0.10+Fips1", php),
    (b"9.9p1 Ubuntu-1ubuntu0.22.04.1", php),
    (b"9.2p1 Debian-2+deb12u3+local1", b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.2.7-1~deb12u1"),
]
with open(os.path.join(FOLDER, "changed.json"), "w") as file:
    json.dump(
        [
            dict(a, ip="192.0.2.%d" % i)
            for i, (x, y) in enumerate(CHANGED, 1)
            for a in (kept(22, b"SSH-2.0-OpenSSH_" + x + b"\r\n"), kept(8080, y + b"\r\n\r\n", "http /"))
        ]
        + [
            dict(a, ip="192.0.2.9")
            for a in (kept(22, ssh + b"\r\n"), kept(2222, b"SSH-2.0-OpenSSH_" + CHANGED[0][0] + b"\r\n"))
        ],
        file,
    )
changed = run("--recheck", os.path.join(FOLDER, "changed.json"))
# in this data nothing is missing for the SSH server, and the web server had one repair, long before
small = json.load(open(sys.argv[2]))
small["jammy"] = {
    "openssh": dict(small["jammy"]["openssh"], fixed={}, notices={}, pro={}, open=[]),
    "lighttpd": {
        "fixed": {"CVE-2022-41556": "1.4.63-1ubuntu3.1"},
        "notices": {},
        "pro": {},
        "open": [],
        "versions": ["1.4.63-1ubuntu3", "1.4.63-1ubuntu3.1"],
        "past": [],
        "made": {},
        "times": {"1.4.63-1ubuntu3": 1650499200, "1.4.63-1ubuntu3.1": 1677527912},
        "secure": {"1.4.63-1ubuntu3": None, "1.4.63-1ubuntu3.1": 1677527912},
        "dates": {},
    },
    "rabbitmq-server": {
        "fixed": {},
        "notices": {},
        "pro": {},
        "open": [],
        "versions": ["3.9.13-1"],
        "past": [],
        "made": {},
        "times": {},
        "secure": {},
        "dates": {"1650499200": "3.9.13-1"},
    },
}
with open(os.path.join(FOLDER, "small.json"), "w") as file:
    json.dump(small, file)
with open(os.path.join(FOLDER, "fixed.json"), "w") as file:
    json.dump(
        [
            kept(22, ssh.split(b"Ubuntu")[0] + b"Ubuntu-3ubuntu0.13\r\n"),
            kept(8080, b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.63\r\n\r\n", "http /"),
        ],
        file,
    )
fixed = run("--data", os.path.join(FOLDER, "small.json"), "--recheck", os.path.join(FOLDER, "fixed.json"))
with open(os.path.join(FOLDER, "pages.json"), "w") as file:
    page = b"HTTP/1.1 200 OK\r\nlast-modified: Thu, 21 Apr 2022 00:00:00 GMT\r\nserver: Cowboy\r\nvary: origin\r\n\r\n"
    json.dump([kept(22, ssh + b"\r\n"), kept(15672, page + b"<title>RabbitMQ Management</title>", "http /")], file)
pages = run("--data", os.path.join(FOLDER, "small.json"), "--recheck", os.path.join(FOLDER, "pages.json"))
with open(os.path.join(FOLDER, "pages.json")) as file:
    both_ports = [*json.load(file), kept(5672, b"AMQP\0\1\0\0", "start")]
with open(os.path.join(FOLDER, "both-ports.json"), "w") as file:
    json.dump(both_ports, file)
both_ports = run("--data", os.path.join(FOLDER, "small.json"), "--recheck", os.path.join(FOLDER, "both-ports.json"))
SHOWN = {
    "jammy": b"8.9p1 Ubuntu-3ubuntu0.10",
    "noble": b"9.6p1 Ubuntu-3ubuntu13.3",
    "bookworm": b"9.2p1 Debian-2+deb12u3",
    "trixie": b"10.0p2 Debian-7",
    "resolute": b"10.2p1 Ubuntu-2ubuntu3.2",
}
with open(os.path.join(FOLDER, "each.json"), "w") as file:  # a computer of each release
    json.dump(
        [
            dict(kept(22, b"SSH-2.0-OpenSSH_" + x + b"\r\n"), ip="192.0.2.%d" % i)
            for i, x in enumerate(SHOWN.values(), 1)
        ],
        file,
    )
lacking = {}
for left_out in (None, *SHOWN, "all of them"):
    with open(os.path.join(FOLDER, "less.json"), "w") as file:
        json.dump(
            {
                name: one
                for name, one in json.load(open(sys.argv[2])).items()
                if name != left_out and (left_out != "all of them" or name not in SHOWN)
            },
            file,
        )
    lacking[left_out] = run("--data", os.path.join(FOLDER, "less.json"), "--recheck", os.path.join(FOLDER, "each.json"))


def update(new, old=None):
    """(number at the end, what it says, whether the file is now the new one or still the old one) of --update"""
    here, there = os.path.join(FOLDER, "here.json"), os.path.join(FOLDER, "there.json")
    for path, data in ((here, old), (there, new)):
        if os.path.exists(path):
            os.remove(path)
        if data is not None:
            with open(path, "wb") as file:
                file.write(data)
    done = subprocess.run(
        [os.path.abspath(sys.argv[1]), "--update", "--data", here],
        env={**os.environ, "GRELVOX_DATA_URL": "file://" + there},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=100,
    )
    now = open(here, "rb").read() if os.path.exists(here) else None
    return (
        done.returncode,
        done.stderr.decode(),
        {new: "new", old: "old"}.get(now) if not os.path.exists(here + ".part") else "a part is left",
    )


def try_files(*options, keep, usual=False, links=(), given=os.devnull, how=""):
    """(number at the end, what it says, whether the file "keep" is as before) if the files of a request are the same one.
    "given" is the file at the standard input, and "how" is what stands behind the command in the shell.
    There are patches.gz (with "usual" also where it is if nobody names it), list, and answers.json and "-" with saved answers.
    Nobody is asked."""
    with tempfile.TemporaryDirectory() as folder:
        place = os.path.join(folder, "grelvox")
        os.mkdir(place)
        files = {
            "answers.json": b"[]",
            "-": b"[]",
            "list": b"127.0.0.1\n",
            "patches.gz": PACKED,
            "old.gz.part": PACKED,
            "grelvox/patches.json.gz": PACKED,
        }
        for name, content in files.items():
            if usual or not name.startswith("grelvox/"):
                with open(os.path.join(folder, name), "wb") as file:
                    file.write(content)
        for name, to in links:
            os.symlink(to, os.path.join(folder, name))
        with open(os.path.join(folder, "new"), "wb") as file:
            file.write(WHOLE)
        with open(os.path.join(folder, given), "rb") as file:
            done = subprocess.run(
                ["sh", "-c", 'exec "$@" ' + how, "sh", os.path.abspath(sys.argv[1]), "-q", *options],
                cwd=folder,
                env={
                    **os.environ,
                    "XDG_DATA_HOME": folder,
                    "GRELVOX_DATA_URL": "file://" + os.path.join(folder, "new"),
                },
                stdin=file,
                capture_output=True,
                timeout=100,
            )
        with open(os.path.join(folder, keep), "rb") as file:
            return done.returncode, done.stderr.decode(), file.read() == files[keep]


def try_closed(how):
    """(how it ends, whether the result is good JSON and whole) if the shell closes the standard input or output"""
    with tempfile.TemporaryDirectory() as folder:
        paths = {name: os.path.join(folder, name) for name in ("patches.gz", "answers.json", "result.json")}
        answers = json.dumps([kept(22, b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u1\r\n")]).encode()
        for name, content in (("patches.gz", PACKED), ("answers.json", answers)):
            with open(paths[name], "wb") as file:
                file.write(content)
        command = [sys.argv[1], "-q", "--data", paths["patches.gz"], "--recheck", paths["answers.json"], "-o"]
        closed = ["sh", "-c", 'exec "$@" ' + how, "sh", *command, paths["result.json"]]
        end = subprocess.run(closed, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=100).returncode
        try:
            with open(paths["result.json"]) as file:
                one = json.load(file)
            return end, bool(one["findings"]) and one["complete"]
        except (OSError, ValueError):
            return end, False


whole_data = json.load(open(sys.argv[2]))
WHOLE, LESS = (
    json.dumps({name: one for name, one in whole_data.items() if name != left_out}).encode()
    for left_out in (None, "noble")
)
PACKED = gzip.compress(WHOLE, 1)
EMPTY = json.dumps(
    {**whole_data, "noble": {name: {**one, "fixed": {}} for name, one in whole_data["noble"].items()}}
).encode()
FEW = json.dumps(
    {**whole_data, "noble": {name: one for name, one in whole_data["noble"].items() if len(one["fixed"]) < 5}}
).encode()
OLDER, LATE, UNDATED = (
    json.dumps({**whole_data, "about": {**whole_data["about"], "date": date}}).encode()
    for date in ("2026-12-01", "2099-01-01", None)
)
updated = {
    "over one without the same release": update(LESS, LESS + b"\n"),
    "over an older one": update(WHOLE, OLDER),
    "over one of a day to come": update(WHOLE, LATE),
    "few repairs": update(FEW, WHOLE),
    "an older one": update(OLDER, WHOLE),
    "a day to come": update(LATE, WHOLE),
    "without a day": update(UNDATED, WHOLE),
}
updated |= {
    "the first": update(WHOLE),
    "the next": update(WHOLE + b"\n", WHOLE),
    "without a release": update(LESS, WHOLE),
    "the first without a release": update(LESS),
    "without repairs": update(EMPTY, WHOLE),
    "another page": update(b"<html>", WHOLE),
    "broken off": update(WHOLE[:-5000], WHOLE),
    "over a broken one": update(WHOLE, b"{"),
    "over one that is cut off": update(WHOLE, PACKED[: len(PACKED) // 2]),
    "without its last bytes": update(PACKED[:-4], WHOLE),
    "packed": update(PACKED, WHOLE),
    "nothing": update(None, WHOLE),
}
USUAL = "grelvox/patches.json.gz"
NEW_DATA = ("--update", "--data")
AGAIN = ("--recheck", "answers.json")
LOOK = ("--data", "patches.gz", "-p", "1")
same_files = {
    "new data into the answers": try_files(*NEW_DATA, "answers.json", *AGAIN, keep="answers.json"),
    "by another name": try_files(*NEW_DATA, "link", *AGAIN, keep="answers.json", links=[("link", "answers.json")]),
    "the first part of it into the answers": try_files(
        *NEW_DATA, "patches.gz", *AGAIN, keep="answers.json", links=[("patches.gz.part", "answers.json")]
    ),
    "new data into a list of targets": try_files(*NEW_DATA, "list", "-iL", "list", "--dry-run", keep="list"),
    "new data into a list without targets": try_files(
        *NEW_DATA, "list", "--excludefile", "list", "--dry-run", "192.0.2.2", keep="list"
    ),
    "the result into the usual data": try_files(*AGAIN, "-o", USUAL, keep=USUAL, usual=True),
    "the result into new usual data": try_files("--update", *AGAIN, "-o", USUAL, keep=USUAL, usual=True),
    "answers into the usual data": try_files("-p", "1", "--save", USUAL, "127.0.0.1", keep=USUAL, usual=True),
    "the result into the named data": try_files(
        "--data", "patches.gz", *AGAIN, "-o", "./patches.gz", keep="patches.gz"
    ),
    "the result into data that is not there yet": try_files(
        *NEW_DATA, "first.gz", *AGAIN, "-o", "./first.gz", keep="answers.json"
    ),
    "the result into the answers": try_files(
        "--data", "patches.gz", *AGAIN, "-o", "./answers.json", keep="answers.json"
    ),
    "answers into the answers": try_files(
        "--data", "patches.gz", *AGAIN, "--save", "./answers.json", keep="answers.json"
    ),
    "answers into the named data": try_files(*LOOK, "127.0.0.1", "--save", "./patches.gz", keep="patches.gz"),
    "the result into the first part of new data": try_files(
        *NEW_DATA, "patches.gz", *AGAIN, "-o", "patches.gz.part", keep="answers.json"
    ),
    "answers into the first part of new data": try_files(
        *NEW_DATA, "patches.gz", "-p", "1", "127.0.0.1", "--save", "patches.gz.part", keep="patches.gz"
    ),
    "the first part of new data into a list": try_files(
        *NEW_DATA, "patches.gz", "-iL", "list", "--dry-run", keep="list", links=[("patches.gz.part", "list")]
    ),
    "the result into a list": try_files(*LOOK, "-iL", "list", "-o", "./list", keep="list"),
    "answers into a list": try_files(*LOOK, "-iL", "list", "--save", "./list", keep="list"),
    "the result into a list at the input": try_files(*LOOK, "-iL", "-", "-o", "list", keep="list", given="list"),
    "answers into a list at the input": try_files(
        *LOOK, "--excludefile", "-", "127.0.0.1", "--save", "list", keep="list", given="list"
    ),
    "new data into a list at the input": try_files(
        *NEW_DATA, "list", "-iL", "-", "--dry-run", keep="list", given="list"
    ),
    "the result into the answers that are open": try_files(
        "--data",
        "patches.gz",
        "--recheck",
        "/dev/fd/3",
        "-o",
        "answers.json",
        keep="answers.json",
        how="3< answers.json",
    ),
    "the table into the answers": try_files("--data", "patches.gz", *AGAIN, keep="answers.json", how=">> answers.json"),
    "the table into the data": try_files("--data", "patches.gz", *AGAIN, keep="patches.gz", how=">> patches.gz"),
    "the table into the list": try_files(*LOOK, "-iL", "list", keep="list", how=">> list"),
    "new data into the file at the input": try_files(*NEW_DATA, "list", keep="list", given="list"),
    "new data beside it": try_files(*NEW_DATA, "old.gz", keep="old.gz.part", given="old.gz.part"),
    **{
        "the result into the answers at the input, "
        + name: try_files(
            "--data",
            "patches.gz",
            "--recheck",
            name,
            "-o",
            "answers.json",
            keep="answers.json",
            given="answers.json",
            links=[("input", "/dev/stdin")],
        )
        for name in ("/dev/stdin", "/dev/fd/0", "//dev/stdin", "./input")
    },
}
# "-" is the screen or the input for some options, and for the others it was a file
dashes = [
    try_files(*NEW_DATA, data, "--recheck", again, keep="-")
    for data, again in (("-", "-"), ("./-", "-"), ("-", "./-"), ("-", "answers.json"))
] + [
    try_files("--data", "patches.gz", "--recheck", "-", "-o", "./-", keep="-"),
    try_files("--data", "patches.gz", *AGAIN, "--save", "-", keep="-"),
    try_files(*NEW_DATA, "-", keep="-"),
]
to_screen = try_files("--data", "patches.gz", *AGAIN, "--save", "/dev/stdout", keep="answers.json")
other_files = [
    try_files(*NEW_DATA, "patches.gz", *AGAIN, "-o", "result.json", keep="answers.json"),
    try_files("--data", "patches.gz", "--recheck", "./-", "-o", "-", keep="-"),
    try_files("--data", "patches.gz", "--recheck", "/dev/stdin", "-o", "-", keep="answers.json", given="answers.json"),
    try_files("--data", "patches.gz", *AGAIN, "-o", os.devnull, "--save", os.devnull, keep="answers.json"),
    try_files("--data", "patches.gz", *LOOK, "-iL", "-", "-o", "./-", keep="list", given="list"),
    try_files("--data", "patches.gz", *AGAIN, "-o", "result.json", keep="patches.gz", given="patches.gz"),
    try_files(*NEW_DATA, "patches.gz", keep="list", links=[("patches.gz.part", "list")]),  # a link that was left there
]


def lacks(system):
    """Without the data of one release nothing changes for the others, and its computers are not called up to date."""
    whole, less = ({h["host"]: h for h in lacking[name]["json"]["hosts"]} for name in (None, system))
    other = [address for address in whole if whole[address] != less[address]]
    return (
        other == ["192.0.2.%d" % (list(SHOWN).index(system) + 1)]
        and less[other[0]]["system"] is None
        and whole[other[0]]["system"] + "," in lacking[system]["errors"]
        and lacking[system]["errors"].count("has nothing about") == 1
    )


RATED = {
    "CVE-1": ["low", 9.8],
    "CVE-2": [None, 9.0],
    "CVE-3": ["high", None],
    "CVE-4": [None, 0],
    "CVE-5": [None, None],
    "CVE-6": ["medium", 3.9],
    "CVE-7": ["odd", 11],
    "CVE-8": 5,
    "CVE-9": ["critical"],
    "CVE-10": [7.5, "high"],
}
EDGES = {"CVE-12": [None, 7.0], "CVE-13": [None, 6.9], "CVE-14": [None, 4.0], "CVE-15": [None, 3.9]}
FILL = {"CVE-1999-%d" % (i * 7919 % 1000): ["low", 1.0] for i in range(1000)}  # not in order
RATINGS = {"severity": {**FILL, **EDGES, **RATED}, "exploited": [*FILL, "CVE-6", 3, "CVE-5"]}
rated = {}
for system, answer, repair in (
    ("jammy", b"8.9p1 Ubuntu-3ubuntu0.1", "1:8.9p1-3ubuntu0.10"),
    ("bookworm", b"9.2p1 Debian-2+deb12u1", "1:9.2p1-2+deb12u3"),
):
    for name, cves, more in (
        ("all", [*RATED, "CVE-11"], RATINGS),
        ("one", ["CVE-3"], {**RATINGS, "exploited": ["CVE-3"]}),
        ("mild", ["CVE-4", "CVE-6"], {**RATINGS, "exploited": []}),
        ("half", ["CVE-4", "CVE-6", "CVE-11"], RATINGS),
        ("edges", [*EDGES], RATINGS),
        ("unrated", ["CVE-7", "CVE-8"], RATINGS),
        ("one unrated", ["CVE-7"], RATINGS),
        ("none", ["CVE-1", "CVE-2"], {}),
        ("odd", ["CVE-1", "CVE-2"], {"severity": ["x"], "exploited": {"CVE-1": 1}}),
    ):
        data = {
            key: value for key, value in json.load(open(sys.argv[2])).items() if key not in ("severity", "exploited")
        }
        data[system]["openssh"] = dict(data[system]["openssh"], fixed=dict.fromkeys(cves, repair), pro={})
        for path, what in (
            ("rated.json", dict(data, **more)),
            ("ssh.json", [kept(22, b"SSH-2.0-OpenSSH_" + answer + b"\r\n")]),
        ):
            with open(os.path.join(FOLDER, path), "w") as file:
                json.dump(what, file)
        rated[system, name] = run(
            "--data", os.path.join(FOLDER, "rated.json"), "--recheck", os.path.join(FOLDER, "ssh.json"), "-v"
        )


def words(system, name):
    """{CVE: what the file says about its severity}, and the rows on the screen"""
    found = rated[system, name]
    return {
        f["cve"][4:]: (f["severity"], f["severity_from"], f["cvss"], f["exploited"]) for f in found["json"]["findings"]
    }, [line for line in found["text"].splitlines() if "CVE" in line]


# beside a web server of Debian 13, Debian 12 and Ubuntu 24.04
OTHER = [b"10.0p2 Debian-7~bpo12+1", b"9.2p1 Debian-2~bpo11+1", b"9.6p1 Ubuntu-3ubuntu13~ubuntu22.04.1"]
beside = [b"8.4.16-1~deb13u1", b"8.2.7-1~deb12u1", b"8.3.6-0ubuntu0.24.04.1"]
with open(os.path.join(FOLDER, "strange.json"), "w") as file:
    json.dump(
        [
            dict(a, ip="192.0.2.%d" % i)
            for i, (x, y) in enumerate(zip(OTHER, beside), 1)
            for a in (
                kept(2222, b"SSH-2.0-OpenSSH_" + x + b"\r\n"),
                kept(8080, b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/" + y + b"\r\n\r\n", "http /"),
            )
        ],
        file,
    )
# packages built again for another release
AGAIN = [
    (x, x + y)
    for x, more in (
        (
            b"9.6p1 Ubuntu-3ubuntu13.5",
            b"~jammy1 +22.04.1 0~22.04.1ubuntu1 ~ubuntu22.04.1 focal1 ~Focal1 _20.04 ~el8 ~u20.04.1 ~deb11 ~debian11 ~hirsute1 +debian11~1 .22.04.1 ~ppa22.04.1 ~local22.04",
        ),
        (b"10.0p2 Debian-7+deb13u1", b"~deb12u1 ~bpo12+1 ~bookworm1 ~ppa12"),
        (b"9.2p1 Debian-2+deb12u3", b"~deb11u1 ~debian11 kali1 ubuntu1 ~local11"),
    )
    for y in more.split()
] + [
    (b"9.6p1 Ubuntu-3ubuntu13.5", b"9.9p1 Ubuntu-1ubuntu0.24.04.1~22.04.1"),
    (b"9.6p1 Ubuntu-3ubuntu13.5", b"9.6p1 Ubuntu-3ubuntu135"),
    (b"8.9p1 Ubuntu-3ubuntu0.10", b"8.9p1 Ubuntu-3ubuntu0.20.04.1"),
    (b"9.2p1 Debian-2+deb12u3", b"9.2p1 Debian-2kali1"),
]
with open(os.path.join(FOLDER, "again.json"), "w") as file:
    json.dump(
        [
            dict(a, ip="192.0.2.%d" % i)
            for i, (x, y) in enumerate(AGAIN, 1)
            for a in (
                kept(22, b"SSH-2.0-OpenSSH_" + x + b"\r\n"),
                kept(2222, b"SSH-2.0-OpenSSH_" + y + b"\r\n"),
                kept(3128, b"HTTP/1.1 400 Bad Request\r\nServer: squid/5.7\r\n\r\n", "http /"),
            )
        ],
        file,
    )
rebuilt = run("--recheck", os.path.join(FOLDER, "again.json"))
listed = {}
for n in (20, 21):
    with open(os.path.join(FOLDER, "ports.json"), "w") as file:
        json.dump([kept(7000 + i, b"who are you\r\n") for i in range(n)], file)
    listed[n] = run("--recheck", os.path.join(FOLDER, "ports.json"))["text"]
strange = run("--recheck", os.path.join(FOLDER, "strange.json"))
counted = run("--recheck", os.path.join(FOLDER, "counted.json"))
left = run("--recheck", os.path.join(FOLDER, "left.json"))
names, older = run("--recheck", os.path.join(FOLDER, "names.json")), run(
    "--recheck", os.path.join(FOLDER, "older.json")
)
forwarded = run("--recheck", os.path.join(FOLDER, "forwarded.json"))
inner, two = run("--recheck", os.path.join(FOLDER, "container.json")), run(
    "--recheck", os.path.join(FOLDER, "two.json")
)
made_up = {
    "two servers": [kept(2, b"SSH-2.0-OpenSSH_8.9p1\r\n"), kept(22, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")],
    "two ports": [
        kept(22, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"),
        kept(5672, b"\x07versionS\0\0\0\x063.9.13\x07productS\0\0\0\x08RabbitMQ", "start"),
        kept(15672, b"x", "http /"),
        kept(9999, b"x"),
    ],
}
for name, answers in made_up.items():
    with open(os.path.join(FOLDER, "made-up.json"), "w") as file:
        json.dump(answers, file)
    made_up[name] = run("--recheck", os.path.join(FOLDER, "made-up.json"))
refused = {
    name: subprocess.run([sys.argv[1], *options], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for name, options in {
        "answers and a target": ("--recheck", os.path.join(FOLDER, "made-up.json"), "192.0.2.1"),
        "no value": ("192.0.2.1", "-p"),
    }.items()
}
everything = subprocess.run([sys.argv[1], "--dry-run", "-p", "-", "192.0.2.1"], stdout=subprocess.PIPE).stdout
new = os.path.join(FOLDER, "new.json")
one_file = subprocess.run(
    [
        sys.argv[1],
        "-q",
        "--data",
        sys.argv[2],
        "--recheck",
        os.path.join(FOLDER, "two.json"),
        "-o",
        new,
        "--save",
        os.path.join(FOLDER, ".", "new.json"),
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
heard()
snmp = {}
for level in ("1", "2") if 161 in UDP else ():
    alone = run("-p", "161", "--level", level, HERE)
    snmp[level] = heard()[161], host(alone)["silent_udp_ports"]
both = run("-p", "143,993", HERE) if 993 in OPEN else None
ports = {s["port"]: s for h in good["json"]["hosts"] for s in h["services"]}
visits = OPEN[2222]["visits"]


def excluded(*options):
    """The program must refuse before it connects"""
    out = start("--data", os.path.abspath(sys.argv[2]), "-q", "-p", "2222", *options).communicate(timeout=60)
    return b"no target is left" in out[1]


again = run("--recheck", done["once"]["kept"])
plain = subprocess.run(
    [sys.argv[1], "-q", "--data", sys.argv[2], "-o", "-", "--recheck", good["kept"]],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
screen = subprocess.run(
    [sys.argv[1], "-q", "--data", sys.argv[2], "-o", "/dev/stdout", "--recheck", good["kept"]], stdout=subprocess.PIPE
).stdout
shown = (
    subprocess.run([sys.argv[1], "--dry-run", "127.0.0.1"], stdout=subprocess.PIPE).stdout
    + b"|"
    + subprocess.run([sys.argv[1], "--dry-run", "--level", "2", "127.0.0.1"], stdout=subprocess.PIPE).stdout
)
certain = {f["cve"] for f in good["json"]["findings"] if f["port"] == 2222 and f["certainty"] == "certain"}
later = {f["cve"] for f in done["split"]["json"]["findings"] if f["certainty"] == "certain"}
tests = {
    "finds the four programs": sorted(p for p in ports if p) == [2222, 8080, 8443, 11211]
    and ports[2222]["version"] == "8.9p1-3ubuntu0.1",
    "knows the system": host(good)["system"] == "Ubuntu 22.04",
    "knows missing updates for sure": len(certain) > 20,
    "a web server behind TLS": ports[8443]["version"] == "2.4.52" if 8443 in ports else False,
    "what is likely is not called certain": {
        f["certainty"] for f in good["json"]["findings"] if f["port"] in (8080, 11211)
    }
    & {"certain"}
    == set(),
    "how bad a hole is": words("jammy", "all")[0]
    == {
        **dict.fromkeys(["7", "8", "9", "10", "11"], (None, None, None, False)),
        "1": ("low", "Ubuntu", 9.8, False),
        "2": ("critical", "CVSS", 9, False),
        "3": ("high", "Ubuntu", None, False),
        "4": ("negligible", "CVSS", 0, False),
        "5": (None, None, None, True),
        "6": ("medium", "Ubuntu", 3.9, True),
    },
    "how bad a hole is on Debian": {n: words("bookworm", "all")[0][n] for n in "136"}
    == {"1": ("critical", "CVSS", 9.8, False), "3": ("high", "Ubuntu", None, False), "6": ("low", "CVSS", 3.9, True)},
    "data without severity": all(
        set(words(system, name)[0].values()) == {(None, None, None, None)}
        and "2 CVEs, update to" in words(system, name)[1][0]
        and "rated" not in rated[system, name]["text"]
        and "fixed in" in words(system, name)[1][1]
        for system in ("jammy", "bookworm")
        for name in ("none", "odd")
    ),
    "what to repair first": [
        words(*which)[1][0].split("ubuntu0.1  ")[-1].split("deb12u1  ")[-1].split(", update to")[0]
        for which in (
            ("jammy", "all"),
            ("bookworm", "all"),
            ("jammy", "one"),
            ("jammy", "mild"),
            ("bookworm", "mild"),
            ("bookworm", "edges"),
            ("jammy", "half"),
            ("jammy", "unrated"),
            ("jammy", "one unrated"),
        )
    ]
    == [
        "11 CVEs (1 critical, 1 high, 6 not rated, 2 USED IN ATTACKS)",
        "11 CVEs (2 critical, 1 high, 6 not rated, 2 USED IN ATTACKS)",
        "1 CVE (high, USED IN ATTACKS)",
        "2 CVEs (at most medium)",
        "2 CVEs (at most low)",
        "4 CVEs (1 high)",
        "3 CVEs (at most medium, 1 not rated, 1 USED IN ATTACKS)",
        "2 CVEs (not rated)",
        "1 CVE (not rated)",
    ],
    "where the words begin": {n: one[0] for n, one in words("bookworm", "edges")[0].items()}
    == {"12": "high", "13": "medium", "14": "medium", "15": "low"},
    "an empty list of attacks": {one[3] for one in words("jammy", "mild")[0].values()} == {False},
    "the worst first": [line.split()[0][4:] for line in words("jammy", "all")[1][1:]]
    == ["6", "5", "2", "3", "1", "4", "11", "10", "9", "8", "7"]
    and [line.endswith("  USED IN ATTACKS") for line in words("jammy", "all")[1][1:]] == [True] * 2 + [False] * 9,
    "says when the free updates end": all(
        host(one)["free_updates_until"] == until
        and ("OUTDATED" in one["text"]) == (time.strftime("%Y-%m-%d", time.gmtime()) > until)
        for one, until in ((rated["jammy", "one"], "2027-06-01"), (rated["bookworm", "one"], "2028-06-30"))
    ),
    "ends with 0": good["code"] == 0 and done["none"]["code"] == 0 and host(good)["finished"],
    "the exit code for findings": done["coded"]["code"] == 7,
    "the first connection is used for the first question": OPEN[11211]["visits"] == 1 and visits == 2,
    "no careful question on level 1": b"SSH-2.0-lab" not in OPEN[2222]["got"] and b"lab.phps" not in OPEN[8080]["got"],
    "every answer is kept": {a["port"] for a in good["raw"]} == {0, 2222, 8080, 8443, 11211},
    "bad servers end in time": bad["seconds"] < 25 and bad["json"]["complete"],
    "a flood is cut": all(len(x) < 2000000 for a in bad["raw"] for x in a.get("answers", [])),
    "a silent, a closing and a refusing service are not finished": bad["code"] == 3
    and all("port %d" % p in why(bad) for p in (5432, 4222, 3493))
    and "NOT FINISHED" in bad["text"],
    "closed ports are no fault": host(done["none"])["answered"] and host(done["none"])["finished"],
    "a version in two parts": later
    and later < certain
    and host(done["split"])["services"][0]["version"] == "8.9p1-3ubuntu0.13",
    "a version without an end is none": not done["endless"]["json"]["findings"]
    and not host(done["endless"])["services"],
    "an unknown program is named": host(done["strange"])["unknown_ports"] == [6003]
    and "6003" in done["strange"]["text"],
    "half a version is none": {
        (f["source_package"], f["certainty"])
        for f in done["halves"]["json"]["findings"]
        if f["port"] in HALVES and f["certainty"] in ("certain", "likely")
    }
    == set()
    and not any(
        s["source_package"].startswith("php") and "ubuntu" in s["version"] for s in host(done["halves"])["services"]
    )
    and all("port %d stopped in the middle" % port in why(done["halves"]) for port in HALVES),
    "a port that breaks off at once is open": host(done["resets"])["open_ports"] == [2223, *RESETS]
    and host(done["resets"])["unknown_ports"] == [*RESETS],
    "a server that changes its mind gets no more questions": all(
        OPEN[port]["visits"] == 2 and done["changes %d" % port]["code"] == 3 for port in CHANGES
    )
    and "answers 503" in why(done["changes 9095"]),
    "it waits until the greeting is whole": not OPEN[2121].get("early")
    and late["code"] == 3
    and b"SYST" in greeted
    and host(done["patient"])["finished"],
    "it asks once more where nothing came": host(done["loses"])["finished"]
    and OPEN[4730]["visits"] == 2
    and done["loses"]["code"] == 0,
    "healthy servers with odd manners are finished": host(done["healthy"])["finished"]
    and done["healthy"]["code"] == 0
    and any(a["port"] == 6667 and len(a["answers"]) > 1 for a in done["healthy"]["raw"])
    and any(a["port"] == 6035 and a["answers"] for a in done["healthy"]["raw"]),
    "a server that stops in the middle of the talk": "no longer answers" in why(talks["mute"][0])
    and talks["mute"][1] == b"SYST\r\n"
    and talks["mute"][0]["code"] == 3,
    "a refusal instead of a greeting": all(
        "turns us away" in why(talks[n][0]) and not talks[n][1] and talks[n][0]["code"] == 3
        for n in ("refusal", "bye", "later", "load")
    ),
    "a page without an end does not hide the others": why(done["stream"]) == "port 3128 sends a page that is too long"
    and OPEN[3128]["visits"] > 1
    and ports_of(done["stream"]) == {3128},
    "the SSH at port 22 tells the system, not a container": host(inner)["system"] == "Ubuntu 24.04"
    and any(f["port"] == 22 and f["certainty"] == "certain" for f in inner["json"]["findings"])
    and not any(f["port"] != 22 and f["certainty"] in ("certain", "likely") for f in inner["json"]["findings"]),
    "where port 22 leads to a container, the rest is not judged by it": any(
        f["port"] == 22 and f["certainty"] == "certain" for f in forwarded["json"]["findings"]
    )
    and not any(f["port"] != 22 and f["certainty"] != "maybe" for f in forwarded["json"]["findings"]),
    "a program that names the other system": all(
        (
            h["host"],
            h["mixed"],
            any(
                f["host"] == h["host"] and f["port"] == 3128 and f["certainty"] == "likely"
                for f in names["json"]["findings"]
            ),
        )
        == ("192.0.2.%d" % (i + 1), i < FOREIGN, i >= FOREIGN)
        for i, h in enumerate(sorted(names["json"]["hosts"], key=lambda h: int(h["host"].split(".")[3])))
    )
    and names["text"].count("A part of it belongs to another release") == FOREIGN,
    "an older release is not known": "is none of %s\n" % known() in older["text"]
    and not older["json"]["findings"]
    and not host(older)["mixed"],
    "a long page does not hide the next question": host(done["large"])["finished"]
    and OPEN[6081]["visits"] > 2
    and any(a["question"] == "no host" and len(a["answers"]) > 1 for a in done["large"]["raw"]),
    "silence behind TLS": "port 8443 says nothing behind TLS" in why(talks["tls"][0]) and talks["tls"][0]["code"] == 3,
    "it says when the services belong to different systems": host(two)["system"] is None
    and "different systems" in two["text"]
    and "is none of Ubuntu" not in two["text"],
    "new patch data takes the place of the old": [
        updated[name][::2]
        for name in (
            "the first",
            "the next",
            "the first without a release",
            "over a broken one",
            "over one that is cut off",
            "packed",
            "over one without the same release",
            "over an older one",
            "over one of a day to come",
        )
    ]
    == [(0, "new")] * 9,
    "bad patch data does not": all(
        updated[name][0] in (2, 3) and updated[name][2] == "old"
        for name in (
            "without a release",
            "without repairs",
            "few repairs",
            "another page",
            "without its last bytes",
            "broken off",
            "nothing",
            "an older one",
            "a day to come",
            "without a day",
        )
    )
    and "nothing about Ubuntu 24.04, so the old data stays" in updated["without a release"][1],
    "each family has its own link": {f["host"]: f["link"].split("CVE-")[0] for f in lacking[None]["json"]["findings"]}
    == {
        "192.0.2.%d"
        % i: "https://ubuntu.com/security/" if b"Ubuntu" in x else "https://security-tracker.debian.org/tracker/"
        for i, x in enumerate(SHOWN.values(), 1)
    },
    "data without one release": all(map(lacks, SHOWN)) and not lacking[None]["errors"],
    "data without any release": lacking["all of them"]["code"] == 2
    and "no data about any system" in lacking["all of them"]["errors"],
    "an older release with a part of a known one": host(torn)["system"] is None
    and host(torn)["mixed"]
    and "different systems" in torn["text"],
    "a package made for an older release tells that release": host(moved)["system"] == "Debian 12"
    and not host(moved)["mixed"]
    and "there is no data for" in moved["text"]
    and "Not judged: " in moved["text"],
    "one left package or an SSH server built at home tell no release": [
        (h["system"], h["mixed"]) for h in sorted(left["json"]["hosts"], key=lambda h: h["host"])
    ]
    == [(None, False)] * 3 + [(None, True)]
    and left["text"].count("not clear") == 3,
    "how many could not be judged": all(
        (t.count("7000/tcp") == 1) == (v or not more)
        and t.count("70%02d/tcp" % (n - 1)) == (v or not more and n <= 20)
        and (" and more (-v)\n" in t) == (n > 20 and not v and not more)
        and ("  %d services could not be judged (-v lists them)\n" % n in t) == (more and not v)
        for (n, more, v), t in many.items()
    ),
    "a changed SSH server of the same release": len(changed["json"]["hosts"]) == 4
    and not any(h["mixed"] for h in changed["json"]["hosts"])
    and "different systems" not in changed["text"],
    "an SSH server made for another release": [h["mixed"] for h in strange["json"]["hosts"]] == [True] * 3,
    "an SSH server built again for another release": all(h["system"] and h["mixed"] for h in rebuilt["json"]["hosts"])
    and len(rebuilt["json"]["hosts"]) == len(AGAIN)
    and not any(
        f["certainty"] in ("likely", "inferred") and f["source_package"] == "squid" for f in rebuilt["json"]["findings"]
    ),
    "a program made for another release": [
        h["mixed"] for h in sorted(made_for["json"]["hosts"], key=lambda h: int(h["host"].split(".")[3]))
    ]
    == [True] * 7 + [False] * 11,
    "how many open ports are not known": "7019 and more" not in listed[20]
    and "7019\n" in listed[20]
    and "7019 and more (-v)\n" in listed[21]
    and "7020" not in listed[21],
    "each hole counts once, as the surest": ", 0 likely, 0 inferred, " in made_up["two servers"]["text"]
    and " INFERRED " in made_up["two servers"]["text"]
    and not made_up["two servers"]["text"].splitlines()[-1].startswith("0 certain"),
    "a second port of a known program": [host(made_up["two ports"])[key] for key in ("open_ports", "unknown_ports")]
    == [[22, 5672, 15672, 9999], [9999]],
    "only the pages of a program answer": [(one["port"], one["version"]) for one in host(pages)["services"]][1:]
    == [(15672, "3.9.13-1")]
    and host(pages)["unknown_ports"] == []
    and "not known" not in pages["text"],
    "a strange program at the main port beside them": host(both_ports)["unknown_ports"] == [5672]
    and "not known: 5672\n" in both_ports["text"],
    "says probably fixed only if something is": "probably fixed" not in made_up["two servers"]["text"]
    and "probably fixed" in fixed["text"],
    "a target that nobody would ask": refused["answers and a target"].returncode == 2
    and b"takes no targets" in refused["answers and a target"].stderr,
    "an option without its value": refused["no value"].returncode == 2
    and b"-p needs a value" in refused["no value"].stderr,
    "a computer where all is probably fixed": fixed["json"]["findings"]
    and all(f["probably_fixed"] for f in fixed["json"]["findings"])
    and "No missing update found" in fixed["text"]
    and "probably fixed, if" in fixed["text"],
    "services that could not be judged are counted": "1 service could not be judged (-v lists them)" in counted["text"],
    "the dry run with all ports": all(x in everything for x in (b"5985/tcp", b"1433/tcp", b"53/udp", b"other 65")),
    "no file is read and written": not [
        name
        for name, (code, said, is_kept) in same_files.items()
        if code != 2 or not is_kept or "different files" not in said and "nothing is written there" not in said
    ],
    "a file is not called -": all(code == 2 and is_kept and "is ./-" in said for code, said, is_kept in dashes),
    "the answers do not go to the screen": to_screen[0] == 2 and "--save needs a file" in to_screen[1],
    "nothing stands in the result if the output is closed": try_closed("1>&-") == (0, True),
    "the input may be closed": try_closed("0<&-") == (0, True),
    "other files are fine": all(code == 0 and is_kept for code, _, is_kept in other_files),
    "two names of one new file": one_file.returncode == 2 and b"different files" in one_file.stderr,
    "a foreign SSH at another port changes nothing": {
        f["cve"] for f in done["container"]["json"]["findings"] if f["certainty"] == "certain"
    }
    == {f["cve"] for f in done["halves"]["json"]["findings"] if f["certainty"] == "certain"}
    != set(),
    "too many open ports are not finished": done["many"]["code"] == 3
    and host(done["many"])["untried_ports"] == len(MANY) - len(host(done["many"])["open_ports"]) > 0
    and "more than" in why(done["many"]),
    "silent ports are counted": host(few)["silent_ports"] == 10
    and host(few)["silent_udp_ports"] == 2 == len(few_heard)
    and host(few)["finished"]
    and "No answer at 10 ports" in few["text"],
    "level 1 stops at 14 silent ports": host(wall)["silent_ports"] == 14
    and host(wall)["untried_ports"] > 0
    and not wall_heard
    and wall["code"] == 3
    and "ports were not tried" in why(wall),
    "UDP counts there too": host(narrow)["silent_ports"] == 12
    and len(narrow_heard) == 2
    and narrow["code"] == 3
    and "2 questions with UDP were left out" in why(narrow),
    "SNMP gets no word on level 1, and two questions are one silent port": not snmp
    or [(len(got), sum(b"public" in one for one in got), silent) for got, silent in snmp.values()]
    == [(1, 0, 1), (2, 1, 1)],
    "level 2 tries all": host(wide)["silent_ports"] == len(SILENT)
    and host(wide)["untried_ports"] == 0
    and wide["code"] == 0,
    "two refusals are enough": "so nothing more was asked" in why(refusing)
    and refusing["code"] == 3
    and OPEN[9092]["visits"] == 1,
    "the second port of a server that refuses": both is None or "so port 993 was not asked" in why(both),
    "a port that closes is not finished": done["once"]["code"] == 3 and not host(done["once"])["finished"],
    "also when judged again": again["code"] == 3 and why(again) == why(done["once"]),
    "asks with UDP": len(OPEN["udp", 3478]["got"]) >= 20
    and any(a["kind"] == "udp" and a["answers"] for a in done["udp"]["raw"]),
    "keeps the pace": done["paced"]["seconds"] > 3.5,
    "letters of other languages stay whole": all(
        "münchen.invalid" in {h["host"] for h in one["json"]["hosts"]} and "münchen.invalid" in one["text"]
        for one in (done["name"], named)
    ),
    "a name without an address is not finished": done["name"]["code"] == 3
    and [h["finished"] for h in done["name"]["json"]["hosts"]] == [False, True]
    or [h["finished"] for h in done["name"]["json"]["hosts"]] == [True, False],
    "stops when told": all(
        seconds < 3 and code == 3 and not result["complete"] and not result["hosts"][0]["finished"]
        for seconds, code, result in stopped
    ),
    "stopped between two questions with UDP": at_udp
    == ("the program was stopped; questions with UDP that were left out: 2", 0),
    "excluded": all(
        excluded(*o)
        for o in [
            ("--exclude", "127.0.0.1", "127.0.0.1"),
            ("--exclude", "127.0.0.0/8", "::ffff:127.0.0.1"),
            ("--exclude", "::ffff:127.0.0.1", "127.0.0.1"),
            ("--exclude", "127.0.0.1", "localhost"),
        ]
    )
    and OPEN[2222]["visits"] == visits,
    "the JSON is as described, and its fields fit together": not [
        fault for one in [*done.values(), again] for fault in result.faults(one["json"])
    ],
    "nothing but JSON": plain.returncode == 0
    and json.loads(screen)["findings"] == json.loads(plain.stdout)["findings"]
    and json.loads(plain.stdout)["hosts"][0]["host"] == HERE,
    "the word of SNMP only on level 2": [b"161/udp  sysdescr" in x for x in shown.split(b"|")] == [False, True],
    "no fault in memory, no message": not any(one["errors"] for name, one in done.items() if name != "name")
    and not plain.stderr,
}
run("-p", "2222,8080", "--level", "2", HERE)
tests["the careful questions on level 2"] = b"lab.phps" in OPEN[8080]["got"]
for name, fine in tests.items():
    print("ok   " if fine else "WRONG", name)
print("good %.1f s, bad %.1f s" % (good["seconds"], bad["seconds"]))
if not tests["no fault in memory, no message"]:
    print("\n".join(one["errors"][:3000] for one in done.values()))
shutil.rmtree(FOLDER)
sys.stdout.flush()
os._exit(not all(tests.values()))
