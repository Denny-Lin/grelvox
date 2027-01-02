"""Tries tests/truth.py with made-up computers: it must notice each kind of mistake, and in each of the two results.

python3 tests/test_truth.py
"""

import base64
import json
import os
import subprocess
import sys
import tempfile

import truth

HERE = os.path.dirname(os.path.abspath(__file__))
IP, NAME = "192.0.2.1", "d12-now"
SSH, FTP, DNS, RADIUS, SNMP = (
    ("openssh", 22),
    ("vsftpd", 21),
    ("unbound", 5301),
    ("freeradius", 1812),
    ("net-snmp", 161),
)
DESKTOP, MAIL, IMAP = ("xrdp", 3389), ("postfix", 25), ("dovecot", 143)
FEW = {MAIL: 50, IMAP: 49}  # missing repairs, where it is not 100
LISTENING = "tcp LISTEN 0 128 0.0.0.0:%d 0.0.0.0:* \n"
MISSING = ["CVE-2024-%d" % (1000 + i) for i in range(100)]
REPAIRED = ["CVE-2023-%d" % (1000 + i) for i in range(200)]
PATCHES = {
    release: {
        one[0]: {
            "fixed": {**dict.fromkeys(MISSING[: FEW.get(one)], "3-1"), **dict.fromkeys(REPAIRED, "2-1")},
            "notices": {},
            "open": [],
        }
        for one in (SSH, FTP, DNS, RADIUS, SNMP, DESKTOP, MAIL, IMAP)
    }
    for release in ("bookworm", "trixie")
}


def found(certainty, cves, host=IP, service=SSH, fixed=False):
    one = {"host": host, "port": service[1], "source_package": service[0], "certainty": certainty}
    return [{**one, "cve": cve, "probably_fixed": fixed} for cve in cves]


def host(ip=IP, because=None, answered=True, mixed=False, ports=(22,)):
    about = {"host": ip, "finished": not because, "not_finished_because": because}
    return {**about, "answered": answered, "mixed": mixed, "open_ports": list(ports)}


def result(*findings, hosts=None, complete=True):
    return {"hosts": [host()] if hosts is None else hosts, "findings": sum(findings, []), "complete": complete}


def computer(*services):
    """(its packages, its open ports)"""
    packages = "".join("%s %s 2-1\n" % (source, source) for source, _ in services)
    return packages, "".join(LISTENING % port for _, port in services)


def write(path, what):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as file:
        file.write(what if isinstance(what, str) else json.dumps(what))


def write_work(work, usual, lab, ends=("0", "0"), raw=(), not_built="", computers=None, level="level1"):
    """What the program and the computers leave behind. "computers": {name: (packages, open ports)}, where None is no file"""
    computers = computers or {NAME: computer(SSH)}
    write(os.path.join(work, "hosts"), "".join("192.0.2.%d %s\n" % one for one in enumerate(computers, 1)))
    for name, texts in computers.items():
        for path, text in zip((os.path.join("truth", name), "listening-" + name), texts):
            if text is not None:
                write(os.path.join(work, path), text)
    if not_built:
        write(os.path.join(work, "not-built"), not_built + "\n")
    for which, one, end in (("", usual, ends[0]), ("-lab", lab, ends[1])):
        write(os.path.join(work, level, "raw%s.json" % which), list(raw))
        write(os.path.join(work, level, "code" + which), end + "\n")
        if one:
            write(os.path.join(work, level, "result%s.json" % which), one)


def judge(*works, level="level1"):
    """(how truth.py ends, what it calls wrong) for these folders: each (its name, the two results, and what else there is)"""
    with tempfile.TemporaryDirectory() as folder:
        write(os.path.join(folder, "patches.json"), PATCHES)
        for name, usual, lab, other in works:
            write_work(os.path.join(folder, name), usual, lab, **other)
        folders = [os.path.join(folder, name) for name in dict.fromkeys(work[0] for work in works)]
        done = subprocess.run(
            [sys.executable, os.path.join(HERE, "truth.py"), os.path.join(folder, "patches.json"), level, *folders],
            capture_output=True,
            text=True,
        )
    said = [line[7:] for line in (done.stdout + done.stderr).splitlines() if line.startswith("WRONG: ")]
    return done.returncode, said or done.stderr.splitlines()[-1:]


GOOD = result(found("certain", MISSING))
LITTLE, GAP = "finds too little", "finds too little on one computer or at one port"
BUSY = "port 119 turns us away"
BUSY_RAW = [{"ip": IP, "port": 119, "answers": [base64.b64encode(b"400 load at 31.2, try later").decode()]}]


def both(*wanted):
    return [label + ": " + one for label in ("usual ports", "all ports of the lab") for one in wanted]


def several(*services, names=("d12-a", "d12-b", "d12-c", "d12-d", "d12-e"), last=0, least=0):
    """(result, what else there is): these computers, where all is found, but at the last one only so many at the first
    service, and "least" at the others"""
    hosts = ["192.0.2.%d" % i for i in range(1, len(names) + 1)]
    findings = [
        found("certain", MISSING[: FEW.get(one)], host=ip, service=one) for ip in hosts[:-1] for one in services
    ]
    findings += [
        found("certain", MISSING[: least if i else last], host=hosts[-1], service=one) for i, one in enumerate(services)
    ]
    return result(*findings, hosts=[host(ip, ports=()) for ip in hosts]), {
        "computers": {name: computer(*services) for name in names}
    }


def same_in_both(made, *wanted):
    """A case of several() that gives the same for both lists of ports"""
    return made[0], made[0], made[1], both(*wanted)


def one_silent(service, *wanted, name=NAME):
    """A computer where all is found but this service"""
    return GOOD, GOOD, {"computers": {name: computer(SSH, service)}}, list(wanted)


DEBIAN_13 = ("d12-a", "d12-b", "d12-c", "d12-d", "d13-a")


# name: (the result with the usual ports, the one with all ports of the lab, what else there is, what must be called wrong)
CASES = {
    "all is found": (GOOD, GOOD, {}, []),
    "nothing with the usual ports": (result(), GOOD, {}, both(LITTLE, GAP)[:2]),
    "nothing with the ports of the lab": (GOOD, result(), {}, both(LITTLE, GAP)[2:]),
    "only three quarters": (result(found("likely", MISSING[:75])), GOOD, {}, []),
    "less than three quarters": (result(found("likely", MISSING[:74])), GOOD, {}, both(LITTLE)[:1]),
    "maybe is not found": (result(found("maybe", MISSING)), GOOD, {}, both(LITTLE, GAP)[:2]),
    "found at another port": (
        result(found("certain", MISSING, service=("openssh", 80))),
        GOOD,
        {},
        both(LITTLE, GAP)[:2],
    ),
    "one wrong certain one": (
        result(GOOD["findings"], found("certain", REPAIRED[:1])),
        GOOD,
        {},
        ["usual ports: a wrong certain or likely one"],
    ),
    "one wrong likely one in the lab": (
        GOOD,
        result(GOOD["findings"], found("likely", REPAIRED[:1])),
        {},
        ["all ports of the lab: a wrong certain or likely one"],
    ),
    "the only inferred one is wrong": (
        result(GOOD["findings"], found("inferred", REPAIRED[:1])),
        GOOD,
        {},
        ["usual ports: too many wrong inferred ones"],
    ),
    "one of a hundred inferred ones is wrong": (
        result(found("inferred", MISSING[:99]), found("inferred", REPAIRED[:1])),
        GOOD,
        {},
        [],
    ),
    "one of 99 inferred ones is wrong": (
        result(found("inferred", MISSING[:98]), found("inferred", REPAIRED[:1])),
        GOOD,
        {},
        ["usual ports: too many wrong inferred ones"],
    ),
    "a good result does not hide a bad one": (
        result(found("inferred", MISSING), found("inferred", REPAIRED[:2])),
        result(found("inferred", MISSING)),
        {},
        ["usual ports: too many wrong inferred ones"],
    ),
    "one of a hundred fixed ones is missing": (
        result(found("certain", MISSING[1:]), found("maybe", MISSING[:1] + REPAIRED[:99], fixed=True)),
        GOOD,
        {},
        [],
    ),
    "one of 99 fixed ones is missing": (
        result(found("certain", MISSING[1:]), found("maybe", MISSING[:1] + REPAIRED[:98], fixed=True)),
        GOOD,
        {},
        ["usual ports: too many wrong fixed ones"],
    ),
    "what is called fixed is not found": (
        result(found("certain", MISSING[:49]), found("certain", MISSING[49:], fixed=True)),
        GOOD,
        {},
        both("too many wrong fixed ones", LITTLE)[:2],
    ),
    "a quarter on one of five computers": same_in_both(several(SSH, last=25)),
    "less than a quarter there": same_in_both(several(SSH, last=24), GAP),
    "nothing at one port in one release": same_in_both(several(FTP, SSH, names=DEBIAN_13, least=100), GAP),
    "a quarter there": same_in_both(several(FTP, SSH, names=DEBIAN_13, last=25, least=100)),
    "nothing at one port of one computer": same_in_both(several(FTP, SSH, least=100)),
    "nothing at a port with 50": one_silent(MAIL, *both(LITTLE, GAP), name="d12m-now"),
    "nothing at a port with 49": one_silent(IMAP, *both(LITTLE)),
    "a port that only the lab looks at": one_silent(DNS, *both(LITTLE, GAP)[2:]),
    "a port that says nothing": one_silent(RADIUS),
    "the remote desktop of Debian 13": one_silent(DESKTOP, name="d13-now"),
    "the remote desktop of Debian 12": one_silent(DESKTOP, *both(LITTLE, GAP)),
    "SNMP without the later questions": one_silent(SNMP),
    "no result": (None, GOOD, {}, both("no result", "nothing to compare")[:2]),
    "called mixed": (result(GOOD["findings"], hosts=[host(mixed=True)]), GOOD, {}, both("called mixed")[:1]),
    "silent": (GOOD, result(GOOD["findings"], hosts=[host(answered=False)]), {}, both("silent or not finished")[1:]),
    "not in the result": (GOOD, result(GOOD["findings"], hosts=[]), {}, both("silent or not finished")[1:]),
    "broken off": (GOOD, result(GOOD["findings"], complete=False), {}, both("silent or not finished")[1:]),
    "not finished": (
        result(GOOD["findings"], hosts=[host(because="it refuses us")]),
        GOOD,
        {"ends": ("3", "0"), "raw": BUSY_RAW},
        both("silent or not finished")[:1],
    ),
    "the news server has too much to do": (
        result(GOOD["findings"], hosts=[host(because=BUSY)]),
        GOOD,
        {"ends": ("3", "0"), "raw": BUSY_RAW},
        [],
    ),
    "it only says so": (
        result(GOOD["findings"], hosts=[host(because=BUSY)]),
        GOOD,
        {"ends": ("3", "0")},
        both("silent or not finished")[:1],
    ),
    "another number at the end": (GOOD, GOOD, {"ends": ("0", "3")}, both("the number at the end does not fit")[1:]),
    "its open ports were not read": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(SSH)[0], None)}},
        [NAME + ": No such file or directory"],
    ),
    "the list of them is empty": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(SSH)[0], "")}},
        [NAME + ": no open ports"],
    ),
    "only its own programs can reach them": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(SSH)[0], computer(SSH)[1].replace("0.0.0.0:22", "127.0.0.1:22"))}},
        [NAME + ": no open ports"],
    ),
    "a part of the list is there": (
        result(GOOD["findings"], hosts=[host(ports=(21, 22))]),
        GOOD,
        {},
        [NAME + ": its list of open ports lacks 21"],
    ),
    "only the lab looks at the port that is not in the list": (
        GOOD,
        result(GOOD["findings"], hosts=[host(ports=(22, 5301, 15672))]),
        {},
        [NAME + ": its list of open ports lacks 5301, 15672"],
    ),
    "its packages were not read": (
        GOOD,
        GOOD,
        {"computers": {NAME: (None, computer(SSH)[1])}},
        [NAME + ": No such file or directory"],
    ),
    "the list of packages is empty": (
        GOOD,
        GOOD,
        {"computers": {NAME: ("", computer(SSH)[1])}},
        [NAME + ": no packages"],
    ),
    "a computer was not built": (GOOD, GOOD, {"not_built": "d13-now"}, ["not built: ['d13-now']"]),
}
BAD = result(GOOD["findings"], found("certain", REPAIRED[:1]))
WRONG = both("a wrong certain or likely one")
FOLDERS = {
    "a folder called like a file": ([("results", GOOD, GOOD, {})], []),
    "the first of two folders is bad": ([("a", BAD, BAD, {}), ("b", GOOD, GOOD, {})], WRONG),
    "the second one is bad": ([("a", GOOD, GOOD, {}), ("b", BAD, BAD, {})], WRONG),
    "another level is bad": ([("a", BAD, BAD, {"level": "level2"}), ("a", GOOD, GOOD, {})], []),
    "the level that was asked for is bad": (
        [("a", BAD, BAD, {"level": "level2"}), ("a", GOOD, GOOD, {})],
        WRONG,
        "level2",
    ),
    "SNMP with the later questions": (
        [("a", GOOD, GOOD, {"level": "level2", "computers": {NAME: computer(SSH, SNMP)}})],
        both(LITTLE, GAP),
        "level2",
    ),
    "only another level is good": ([("a", GOOD, GOOD, {"level": "level2"}), ("a", BAD, BAD, {})], WRONG),
}


def borders_without_answers():
    """How tests/borders.py ends if nobody answered"""
    with tempfile.TemporaryDirectory() as folder:
        write_work(folder, GOOD, GOOD)
        raw = os.path.join(folder, "level1", "raw.json")
        return subprocess.run(
            [sys.executable, os.path.join(HERE, "borders.py"), folder, raw], capture_output=True
        ).returncode


def score_lab(*answers):
    """What lab/score.py calls wrong if the lab has these answers: each (port, "tcp" or "udp", the bytes)"""
    with tempfile.TemporaryDirectory() as folder:
        write_work(folder, GOOD, GOOD)
        about = {"ip": IP, "question": "greeting", "time": 1767225600}
        raw = [
            {**about, "port": port, "kind": kind, "answers": [base64.b64encode(text).decode()] if text else []}
            for port, kind, text in answers
        ]
        write(os.path.join(folder, "raw.json"), raw)
        write(os.path.join(folder, "patches.json"), PATCHES)
        command = [
            sys.executable,
            os.path.join(HERE, "..", "lab", "score.py"),
            os.path.join(folder, "patches.json"),
            folder,
        ]
        done = subprocess.run(command, capture_output=True, text=True)
        return done.stderr.strip()[-60:] if done.returncode else ""


GREETING = b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"
LAB = {
    "the lab saw only what is in the list": ([(22, "tcp", GREETING), (21, "tcp", b""), (161, "udp", b"x")], ""),
    "the lab saw a port that is not in the list": (
        [(22, "tcp", GREETING), (21, "tcp", b"220 \r\n")],
        "open ports lacks 21",
    ),
}


# Most of what is found is there, so none of them may be among the ports that say nothing
IMPORTANT = (21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 873, 3306, 5432, 6379, 8080)


def main():
    tries = {name: ([("work", usual, lab, other)], wanted) for name, (usual, lab, other, wanted) in CASES.items()}
    tries.update(FOLDERS)
    wrong = 0
    for name, (works, wanted, *level) in tries.items():
        end, said = judge(*works, **({"level": level[0]} if level else {}))
        right = end == bool(wanted) and len(said) == len(wanted) and all(a.endswith(b) for a, b in zip(said, wanted))
        wrong += not right
        print("ok   " if right else "WRONG", name, "" if right else (end, said))
    places = truth.silent_ports("level1", "usual ports")
    hidden = [port for port in IMPORTANT if port in {one[1] if isinstance(one, tuple) else one for one in places}]
    if hidden:
        wrong += 1
        print("WRONG truth.py wants nothing at", hidden)
    if borders_without_answers() != 1:
        wrong += 1
        print("WRONG borders.py is content with no answers")
    for name, (raw, wanted) in LAB.items():
        said = score_lab(*raw)
        right = said.endswith(wanted) and bool(said) == bool(wanted)
        wrong += not right
        print("ok   " if right else "WRONG", name, "" if right else said)
    print(wrong, "of", len(tries) + len(LAB) + 2, "wrong")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
