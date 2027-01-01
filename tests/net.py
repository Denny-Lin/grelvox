"""Starts small servers on this computer that behave well and badly, and looks at them with the program.

  python3 tests/net.py ./grelvox PATCHES [ADDRESS]

ADDRESS is 127.0.0.1 or ::1.
"""
import concurrent.futures
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = (sys.argv + ["127.0.0.1"])[3]
FAMILY = socket.AF_INET6 if ":" in HERE else socket.AF_INET
OPEN = {}
FOLDER = tempfile.mkdtemp()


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
    return subprocess.Popen([os.path.abspath(sys.argv[1]), *options], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=FOLDER)


def run(*options):
    """The result of one run with everything that it wrote"""
    with tempfile.TemporaryDirectory() as folder:
        result, raw = os.path.join(folder, "r.json"), os.path.join(folder, "raw.json")
        began = time.time()
        process = start("--data", os.path.abspath(sys.argv[2]), "-q", "-o", result, *([] if "--recheck" in options else ["--save", raw]), *options)
        out, errors = process.communicate(timeout=100)
        took = time.time() - began
        kept = os.path.join(FOLDER, "raw-%d.json" % process.pid)
        if os.path.exists(raw):
            os.rename(raw, kept)
        return {"code": process.returncode, "text": out.decode(), "errors": errors.decode(), "seconds": took, "kept": kept,
                "json": json.load(open(result)) if os.path.exists(result) else None, "raw": json.load(open(kept)) if os.path.exists(kept) else []}


def host(one):
    return one["json"]["hosts"][0]


def interrupted(number):
    """Stops a long run from outside. Returns its seconds after the signal, its exit code and its result."""
    path = os.path.join(FOLDER, "stopped-%d.json" % number)
    process = start("--data", os.path.abspath(sys.argv[2]), "-q", "--rate", "3", "-o", path, "-p", "20001-20200,6005", HERE)
    time.sleep(3)
    process.send_signal(number)
    began = time.time()
    process.communicate(timeout=60)
    return time.time() - began, process.returncode, json.load(open(path))


subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", FOLDER + "/key", "-out", FOLDER + "/cert", "-days", "2", "-subj", "/CN=test"], check=True, stderr=subprocess.DEVNULL)
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain(FOLDER + "/cert", FOLDER + "/key")
web = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\nContent-Length: 2\r\n\r\nhi"
ssh = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
serve(2222, lines(ssh + b"\r\n", {}))
serve(8080, lines(b"", {b"GET": web, b"OPTIONS": web, b"HEAD": web}, ends=True))
serve(11211, lines(b"", {b"version": b"VERSION 1.6.14\r\n", b"stats": b"STAT pid 1\r\nEND\r\n"}))
serve(8443, lines(b"", {b"GET": web}, ends=True), TLS)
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

with concurrent.futures.ThreadPoolExecutor() as pool:
    jobs = {"good": ("-p", "2222,8080,8443,11211"), "bad": ("-p", "6379,3306,5432,4222,3493"), "none": ("-p", "9,10,11"), "coded": ("-p", "2222", "--exit-code", "7"), "split": ("-p", "6001"), "endless": ("-p", "6002"),
            "strange": ("-p", "6003"), "once": ("-p", "8000"), "udp": ("-p", "3478"), "paced": ("-p", "20001-20021", "--rate", "5")}
    done = {name: pool.submit(run, *options, HERE) for name, options in jobs.items()}
    done["name"] = pool.submit(run, "-p", "9", "nowhere.invalid", HERE)
    stopped = [pool.submit(interrupted, s) for s in (signal.SIGINT, signal.SIGTERM)]
    done, stopped = {name: one.result() for name, one in done.items()}, [one.result() for one in stopped]
good, bad = done["good"], done["bad"]
ports = {s["port"]: s for h in good["json"]["hosts"] for s in h["services"]}
visits = OPEN[2222]["visits"]


def excluded(*options):
    """The program must refuse before it connects"""
    out = start("--data", os.path.abspath(sys.argv[2]), "-q", "-p", "2222", *options).communicate(timeout=60)
    return b"no target is left" in out[1]


def fits(value, schema):
    """Whether the value is as docs/output.schema.json says, with exactly the fields that stand there"""
    kinds = {"string": str, "integer": int, "boolean": bool, "null": type(None), "object": dict, "array": list}
    wanted = schema.get("type", [])
    if value not in schema.get("enum", [value]) or value != schema.get("const", value):
        return False
    if wanted and not any(type(value) is kinds[k] for k in ([wanted] if isinstance(wanted, str) else wanted)):
        return False
    if isinstance(value, dict):
        return set(value) == set(schema["properties"]) == set(schema["required"]) and all(fits(v, schema["properties"][k]) for k, v in value.items())
    return not isinstance(value, list) or all(fits(v, schema["items"]) for v in value)


SCHEMA = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "output.schema.json")))
again = run("--recheck", done["once"]["kept"])
plain = subprocess.run([sys.argv[1], "-q", "--data", sys.argv[2], "-o", "-", "--recheck", good["kept"]], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
shown = subprocess.run([sys.argv[1], "--dry-run", "127.0.0.1"], stdout=subprocess.PIPE).stdout + b"|" + subprocess.run([sys.argv[1], "--dry-run", "--level", "2", "127.0.0.1"], stdout=subprocess.PIPE).stdout
certain = {f["cve"] for f in good["json"]["findings"] if f["port"] == 2222 and f["certainty"] == "certain"}
later = {f["cve"] for f in done["split"]["json"]["findings"] if f["certainty"] == "certain"}
tests = {
    "finds the four programs": sorted(p for p in ports if p) == [2222, 8080, 8443, 11211] and ports[2222]["version"] == "8.9p1-3ubuntu0.1",
    "knows the system": host(good)["system"] == "Ubuntu 22.04",
    "knows missing updates for sure": len(certain) > 20,
    "a web server behind TLS": ports[8443]["version"] == "2.4.52" if 8443 in ports else False,
    "what is likely is not called certain": {f["certainty"] for f in good["json"]["findings"] if f["port"] in (8080, 11211)} & {"certain"} == set(),
    "ends with 0": good["code"] == 0 and done["none"]["code"] == 0 and host(good)["finished"],
    "the exit code for findings": done["coded"]["code"] == 7,
    "the first connection is used for the first question": OPEN[11211]["visits"] == 1 and visits == 2,
    "no careful question on level 1": b"SSH-2.0-lab" not in OPEN[2222]["got"] and b"lab.phps" not in OPEN[8080]["got"],
    "every answer is kept": {a["port"] for a in good["raw"]} == {0, 2222, 8080, 8443, 11211},
    "bad servers end in time": bad["seconds"] < 25 and bad["json"]["complete"],
    "a flood is cut": all(len(x) < 2000000 for a in bad["raw"] for x in a.get("answers", [])),
    "a silent, a closing and a refusing service are not finished": bad["code"] == 3 and all("port %d" % p in host(bad)["not_finished_because"] for p in (5432, 4222, 3493)) and "NOT FINISHED" in bad["text"],
    "closed ports are no fault": host(done["none"])["answered"] and host(done["none"])["finished"],
    "a version in two parts": later and later < certain and host(done["split"])["services"][0]["version"] == "8.9p1-3ubuntu0.13",
    "a version without an end is none": not done["endless"]["json"]["findings"] and not host(done["endless"])["services"],
    "an unknown program is named": host(done["strange"])["unknown_ports"] == [6003] and "6003" in done["strange"]["text"],
    "a port that closes is not finished": done["once"]["code"] == 3 and not host(done["once"])["finished"],
    "also when judged again": again["code"] == 3 and host(again)["not_finished_because"] == host(done["once"])["not_finished_because"],
    "asks with UDP": len(OPEN["udp", 3478]["got"]) >= 20 and any(a["kind"] == "udp" and a["answers"] for a in done["udp"]["raw"]),
    "keeps the pace": done["paced"]["seconds"] > 3.5,
    "a name without an address is not finished": done["name"]["code"] == 3 and [h["finished"] for h in done["name"]["json"]["hosts"]] == [False, True] or [h["finished"] for h in done["name"]["json"]["hosts"]] == [True, False],
    "stops when told": all(seconds < 3 and code == 3 and not result["complete"] and not result["hosts"][0]["finished"] for seconds, code, result in stopped),
    "excluded": all(excluded(*o) for o in [("--exclude", "127.0.0.1", "127.0.0.1"), ("--exclude", "127.0.0.0/8", "::ffff:127.0.0.1"), ("--exclude", "::ffff:127.0.0.1", "127.0.0.1"), ("--exclude", "127.0.0.1", "localhost")]) and OPEN[2222]["visits"] == visits,
    "the JSON is as described": all(fits(one["json"], SCHEMA) for one in [*done.values(), again]),
    "nothing but JSON": plain.returncode == 0 and json.loads(plain.stdout)["hosts"][0]["host"] == HERE,
    "the word of SNMP only on level 2": [b"161/udp  sysdescr" in x for x in shown.split(b"|")] == [False, True],
    "no fault in memory, no message": not any(one["errors"] for name, one in done.items() if name != "name") and not plain.stderr,
}
run("-p", "2222,8080", "--level", "2", HERE)
tests["the careful questions on level 2"] = b"lab.phps" in OPEN[8080]["got"]
for name, fine in tests.items():
    print("ok   " if fine else "WRONG", name)
print("good %.1f s, bad %.1f s" % (good["seconds"], bad["seconds"]))
if not tests["no fault in memory, no message"]:
    print("\n".join(one["errors"][:3000] for one in done.values()))
sys.stdout.flush()
os._exit(not all(tests.values()))
