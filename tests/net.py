"""Starts small servers on this computer that behave well and badly, and looks at them with the program.

  python3 tests/net.py ./grelvox PATCHES
"""
import concurrent.futures
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

OPEN = {}


def serve(port, talk, kind=socket.SOCK_STREAM):
    """One thread for each visitor; "talk" gets the connection"""
    sock = socket.socket(socket.AF_INET, kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(50)
    OPEN[port] = {"visits": 0, "got": b""}

    def one(peer):
        with peer:
            try:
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
            threading.Thread(target=one, args=(peer,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return sock


def lines(greeting, answers, last=b"", ends=False):
    """A server that greets and answers each line that it knows"""
    def talk(peer, state):
        peer.sendall(greeting)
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


def run(*options):
    with tempfile.TemporaryDirectory() as folder:
        result, raw = os.path.join(folder, "r.json"), os.path.join(folder, "raw.json")
        began = time.time()
        done = subprocess.run([sys.argv[1], "--data", sys.argv[2], "-q", "-o", result, "--save", raw, *options], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=100)
        return {"code": done.returncode, "text": done.stdout.decode(), "errors": done.stderr.decode(), "seconds": time.time() - began,
                "json": json.load(open(result)), "raw": json.load(open(raw)) if os.path.getsize(raw) else None}


web = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\nContent-Length: 2\r\n\r\nhi"
serve(2222, lines(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n", {}))
serve(8080, lines(b"", {b"GET": web, b"OPTIONS": web, b"HEAD": web}, ends=True))
serve(11211, lines(b"", {b"version": b"VERSION 1.6.14\r\n", b"stats": b"STAT pid 1\r\nEND\r\n"}))
serve(6379, flood)
serve(3306, slow)
serve(5432, silent)
serve(4222, leaves)
with concurrent.futures.ThreadPoolExecutor() as pool:
    good, bad, none, coded = pool.map(lambda options: run(*options, "127.0.0.1"), [("-p", "2222,8080,11211"), ("-p", "6379,3306,5432,4222"), ("-p", "9,10,11"), ("-p", "2222", "--exit-code", "7")])
ports = {s["port"]: s for h in good["json"]["hosts"] for s in h["services"]}
tests = {
    "finds the three programs": sorted(ports) == [2222, 8080, 11211] and ports[2222]["version"] == "8.9p1-3ubuntu0.1",
    "knows the system": good["json"]["hosts"][0]["system"] == "Ubuntu 22.04",
    "knows missing updates for sure": any(f["certainty"] == "certain" and f["port"] == 2222 for f in good["json"]["findings"]),
    "ends with 0": good["code"] == 0 and none["code"] == 0,
    "the exit code for findings": coded["code"] == 7,
    "the first connection is used for the first question": OPEN[11211]["visits"] == 1 and OPEN[2222]["visits"] == 2,
    "no careful question on level 1": b"SSH-2.0-lab" not in OPEN[2222]["got"] and b"lab.phps" not in OPEN[8080]["got"],
    "every answer is kept": {a["port"] for a in good["raw"]} == {2222, 8080, 11211},
    "a flood, a slow server, silence and a closed door end in time": bad["seconds"] < 25 and bad["json"]["complete"],
    "a flood is cut": all(len(x) < 2000000 for a in bad["raw"] for x in a.get("answers", [])),
    "closed ports are no fault": none["json"]["hosts"][0]["answered"] and none["json"]["hosts"][0]["finished"],
}
careful = run("-p", "2222,8080", "--level", "2", "127.0.0.1")
tests["the careful questions on level 2"] = b"lab.phps" in OPEN[8080]["got"]
for name, fine in tests.items():
    print("ok   " if fine else "WRONG", name)
print("good %.1f s, bad %.1f s" % (good["seconds"], bad["seconds"]))
sys.exit(not all(tests.values()))
