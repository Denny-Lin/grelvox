"""Tries tests/truth.py with made-up computers: it must notice each kind of mistake, and in each of the two results.

python3 tests/test_truth.py
"""

import base64
import collections
import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile

import lab_run
import truth

HERE = os.path.dirname(os.path.abspath(__file__))
IP, NAME = "192.0.2.1", "d12-now"
SSH, FTP, DNS, RADIUS, SNMP = (
    ("openssh", 22),
    ("vsftpd", 21),
    ("pdns", 5302),
    ("freeradius", 1812),
    ("net-snmp", 161),
)
MAIL, IMAP = ("postfix", 25), ("dovecot", 143)
RSYNC, TLS = ("rsync", 873), ("apache2", 443)
# {source package: what is installed of it}
BINARY = {"openssh": "openssh-server", "net-snmp": "snmpd", "dovecot": "dovecot-imapd", "pdns": "pdns-server"}
MORE_PORTS = {"dovecot": (993,)}  # where lab/servers wants it too
FEW = {MAIL: 50, IMAP: 49}  # missing repairs, where it is not 100
LISTENING = {"tcp": "tcp LISTEN 0 128 0.0.0.0:%d 0.0.0.0:* \n", "udp": "udp UNCONN 0 0 0.0.0.0:%d 0.0.0.0:* \n"}
PROTOCOLS = {5302: ("tcp", "udp"), 1812: ("udp",), 161: ("udp",)}  # where it is not only TCP
MISSING = ["CVE-2024-%d" % (1000 + i) for i in range(100)]
REPAIRED = ["CVE-2023-%d" % (1000 + i) for i in range(200)]
PATCHES = {
    release: {
        one[0]: {
            "fixed": {**dict.fromkeys(MISSING[: FEW.get(one)], "3-1"), **dict.fromkeys(REPAIRED, "2-1")},
            "notices": {},
            "open": [],
        }
        for one in (SSH, FTP, DNS, RADIUS, SNMP, MAIL, IMAP)
    }
    for release in ("bookworm", "trixie", "jammy", "noble")
}


def found(certainty, cves, host=IP, service=SSH, fixed=False):
    one = {"host": host, "port": service[1], "source_package": service[0], "certainty": certainty}
    return [{**one, "cve": cve, "probably_fixed": fixed} for cve in cves]


def host(ip=IP, because=None, answered=True, mixed=False, ports=(22,), told=(), system="Debian 12"):
    """A computer of a result. "told": [(source package, the version that the program says)]"""
    about = {"host": ip, "finished": not because, "not_finished_because": because, "system": system}
    services = [{"port": 22, "source_package": source, "version": version} for source, version in told]
    return {**about, "answered": answered, "mixed": mixed, "open_ports": list(ports), "services": services}


def tells(*told, **more):
    """A good result that says these versions. Installed is openssh 2-1"""
    return {**GOOD, "hosts": [host(told=told, **more)]}


def result(*findings, hosts=None, complete=True):
    return {"hosts": [host()] if hosts is None else hosts, "findings": sum(findings, []), "complete": complete}


def computer(*services):
    """(its packages, its open ports)"""
    packages = "".join("%s %s 2-1\n" % (BINARY.get(source, source), source) for source, _ in services)
    ports = [port for source, main in services for port in (main, *MORE_PORTS.get(source, ()))]
    return packages, "".join(LISTENING[one] % port for port in ports for one in PROTOCOLS.get(port, ("tcp",)))


def write(path, what):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as file:
        file.write(what if isinstance(what, str) else json.dumps(what))


def write_work(work, usual, lab, ends=("0", "0"), raw=(), not_built="", skipped="", computers=None, level="level1"):
    """What the program and the computers leave behind. "computers": {name: (packages, open ports)}, where None is no file"""
    computers = computers or {NAME: computer(SSH)}
    write(os.path.join(work, "hosts"), "".join("192.0.2.%d %s\n" % one for one in enumerate(computers, 1)))
    for name, texts in computers.items():
        for path, text in zip((os.path.join("truth", name), "listening-" + name), texts):
            if text is not None:
                write(os.path.join(work, path), text)
    if not_built:
        write(os.path.join(work, "not-built"), not_built + "\n")
    if skipped:
        write(os.path.join(work, "skipped-" + NAME), skipped)
    for which, one, end in (("", usual, ends[0]), ("-lab", lab, ends[1])):
        write(os.path.join(work, level, "raw%s.json" % which), list(raw))
        write(os.path.join(work, level, "code" + which), end + "\n")
        if one:
            write(os.path.join(work, level, "result%s.json" % which), one)


def judge(*works, level="level1", options=()):
    """(how truth.py ends, what it calls wrong, the lines with the sums) for these folders: each (its name, the two results, and
    what else there is)"""
    with tempfile.TemporaryDirectory() as folder:
        write(os.path.join(folder, "patches.json"), PATCHES)
        for name, usual, lab, other in works:
            write_work(os.path.join(folder, name), usual, lab, **other)
        folders = [os.path.join(folder, name) for name in dict.fromkeys(work[0] for work in works)]
        done = subprocess.run(
            [sys.executable, os.path.join(HERE, "truth.py"), os.path.join(folder, "patches.json"), level]
            + [*options, *folders],
            capture_output=True,
            text=True,
        )
    said = [line[7:] for line in (done.stdout + done.stderr).splitlines() if line.startswith("WRONG: ")]
    sums = [line for line in done.stdout.splitlines() if re.match("(%s)?level" % truth.NOT_VALID, line)]
    return done.returncode, said or done.stderr.splitlines()[-1:], sums


GOOD = result(found("certain", MISSING))
LITTLE, GAP = "finds too little:", "finds too little on d12-now:"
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


def half_inferred(cves, *wanted):
    """A case with these inferred ones at FTP, beside SSH where all are certain"""
    good, more = several(SSH, FTP, names=(NAME,), last=100)
    sure = found("certain", MISSING)
    usual, lab = (result(sure, found("inferred", some, service=FTP), hosts=good["hosts"]) for some in (cves, MISSING))
    return usual, lab, more, list(wanted)


def same_in_both(made, *wanted):
    """A case of several() that gives the same for both lists of ports"""
    return made[0], made[0], made[1], both(*wanted)


def one_silent(service, *wanted, name=NAME):
    """A computer where all is found but this service"""
    return GOOD, GOOD, {"computers": {name: computer(SSH, service)}}, list(wanted)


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
    "versions that fit": (
        tells(("openssh", "2"), ("openssh", "2-1"), ("openssh", "0:2-1"), ("openssh", None)),
        GOOD,
        {},
        [],
    ),
    "another version": (tells(("openssh", "2-2")), GOOD, {}, ["usual ports: a version that is not installed"]),
    "only a part of the number": (
        GOOD,
        tells(("openssh", "1")),
        {},
        ["all ports of the lab: a version that is not installed"],
    ),
    "a program that is not there": (tells(("vsftpd", "2")), GOOD, {}, ["usual ports: a version that is not installed"]),
    "versions of a system that is not known": (tells(("sshd", "9"), system=None), GOOD, {}, []),
    "one of a hundred inferred ones is wrong": half_inferred(MISSING[:99] + REPAIRED[:1]),
    "one of 99 inferred ones is wrong": half_inferred(
        MISSING[:98] + REPAIRED[:1], "usual ports: too many wrong inferred ones"
    ),
    "a good result does not hide a bad one": half_inferred(
        MISSING + REPAIRED[:2], "usual ports: too many wrong inferred ones"
    ),
    "two fifths are certain or likely": (
        result(found("certain", MISSING[:20]), found("likely", MISSING[20:40]), found("inferred", MISSING[40:])),
        GOOD,
        {},
        [],
    ),
    "less than two fifths are": (
        GOOD,
        result(found("certain", MISSING[:39]), found("inferred", MISSING[39:])),
        {},
        ["all ports of the lab: too little is certain or likely: 39 of 100"],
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
    "less than a quarter there": same_in_both(several(SSH, last=24), "finds too little on d12-e: 24 of 100"),
    "less than a quarter of 49": same_in_both(several(IMAP)),
    "less than a quarter of 50": same_in_both(
        several(MAIL, names=["d12m-" + name for name in "abcde"]), "finds too little on d12m-e: 0 of 50"
    ),
    "nothing at one port of one computer": same_in_both(several(FTP, SSH, least=100)),
    "a port that only the lab looks at": one_silent(DNS, *both(LITTLE)[1:]),
    "a port that says nothing": one_silent(RADIUS),
    "a port that says nothing at level 1": one_silent(SNMP),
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
    "nobody would notice if a server is closed": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(SSH)[0], computer(SSH, FTP)[1])}},
        [NAME + ": lab/servers does not say whose port 21/tcp is"],
    ),
    "the same at a port with TLS, and over UDP": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(SSH)[0], computer(SSH, TLS, RADIUS)[1])}},
        [NAME + ": lab/servers does not say whose port %s is" % port for port in ("1812/udp", "443/tcp")],
    ),
    "a server that only answers over TCP": (
        *one_silent(DNS)[:2],
        {"computers": {NAME: (computer(SSH, DNS)[0], computer(SSH, DNS)[1].replace("udp UNCONN", "udp CLOSED"))}},
        [NAME + ": pdns-server does not listen at port 5302/udp", *both(LITTLE)[1:]],
    ),
    "a package that is installed everywhere and runs on some": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(SSH, RSYNC)[0], computer(SSH)[1])}},
        [],
    ),
    "it does not run on one of those": (
        GOOD,
        GOOD,
        {"computers": {"d12m-now": (computer(SSH, RSYNC)[0], computer(SSH)[1])}},
        ["d12m-now: rsync does not listen at port 873/tcp"],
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
    "only its own programs can reach them with IPv6": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(SSH)[0], computer(SSH)[1].replace("0.0.0.0:22", "[::1]:22"))}},
        [NAME + ": no open ports"],
    ),
    "a service with UDP that is not in the list": (
        GOOD,
        result(GOOD["findings"], hosts=[{**host(), "services": [{"port": 161}, {"port": None}]}]),
        {},
        [NAME + ": its list of open ports lacks 161"],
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
    "a server does not run": (
        GOOD,
        GOOD,
        {"computers": {NAME: (computer(FTP, SSH)[0], computer(SSH)[1])}},
        [NAME + ": vsftpd does not listen at port 21"],
    ),
    "a server could not be installed": (
        GOOD,
        GOOD,
        {"skipped": "inn2 not installed: E: Sub-process /usr/bin/dpkg returned an error code (1)\n"},
        [NAME + ": inn2 not installed: E: Sub-process"],
    ),
    "a server that this release does not have": (
        GOOD,
        GOOD,
        {
            "skipped": "inn2 not in this distribution\nasterisk not installed: E: Package 'asterisk' has no installation candidate\n"
        },
        [],
    ),
    "a computer was not built": (GOOD, GOOD, {"not_built": "d13-now"}, ["not built: ['d13-now']"]),
}
BAD = result(GOOD["findings"], found("certain", REPAIRED[:1]))
WRONG = both("a wrong certain or likely one")
OTHER = {"computers": {"d12-2023": computer(SSH)}}
FOLDERS = {
    "a folder called like a file": ([("results", GOOD, GOOD, {})], []),
    "the first of two folders is bad": ([("a", BAD, BAD, {}), ("b", GOOD, GOOD, OTHER)], WRONG),
    "the second one is bad": ([("a", GOOD, GOOD, {}), ("b", BAD, BAD, OTHER)], WRONG),
    "one computer in two folders": (
        [("a", GOOD, GOOD, {}), ("b", GOOD, GOOD, {})],
        [NAME + " is there 2 times"],
    ),
    "another level is bad": ([("a", BAD, BAD, {"level": "level2"}), ("a", GOOD, GOOD, {})], []),
    "the level that was asked for is bad": (
        [("a", BAD, BAD, {"level": "level2"}), ("a", GOOD, GOOD, {})],
        WRONG,
        "level2",
    ),
    "a port that has to say something at level 2": (
        [("a", *one_silent(SNMP)[:2], {**one_silent(SNMP)[2], "level": "level2"})],
        both(LITTLE),
        "level2",
    ),
    "only another level is good": ([("a", GOOD, GOOD, {"level": "level2"}), ("a", BAD, BAD, {})], WRONG),
}


def together(*made, wanted=()):
    """A case with several folders, each made by several()"""
    return [("folder%d" % i, one, one, other) for i, (one, other) in enumerate(made)], both(*wanted)


def alone(name, *services, last=100, least=100):
    return several(*services, names=(name,), last=last, least=least)


def guessing(name, sure):
    """One computer where only so many of a hundred are certain, and the others inferred"""
    made = alone(name, SSH)
    return {**made[0], "findings": found("certain", MISSING[:sure]) + found("inferred", MISSING[sure:])}, made[1]


ALL_THERE = several(FTP, SSH, last=100, least=100)
MANY_THERE = several(SSH, names=["d12-%d" % i for i in range(10)], last=100)
TOGETHER = {
    "nine tenths in all": together(alone("d12-a", SSH), alone("d12-b", SSH, last=80)),
    "less than nine tenths": together(
        alone("d12-a", SSH), alone("d12-b", SSH, last=79), wanted=["finds too little: 179 of 200"]
    ),
    "three fifths are certain or likely": together(guessing("d12-a", 60), guessing("d12-b", 60)),
    "less than three fifths are": together(
        guessing("d12-a", 60), guessing("d12-b", 59), wanted=["too little is certain or likely: 119 of 200"]
    ),
    "nothing at one port in one release": together(
        ALL_THERE, alone("d13-a", FTP, SSH, last=0), wanted=["finds too little at port 21 of d13: 0 of 100"]
    ),
    "a third there": together(ALL_THERE, alone("d13-a", FTP, SSH, last=34)),
    "less than a third there": together(
        ALL_THERE, alone("d13-a", FTP, SSH, last=33), wanted=["finds too little at port 21 of d13: 33 of 100"]
    ),
    "nothing at a port with 49 in one release": together(MANY_THERE, alone("d12-x", IMAP, SSH, last=0)),
    "nothing there in two releases": together(
        MANY_THERE,
        alone("d12-x", IMAP, SSH, last=0),
        alone("d13-x", IMAP, SSH, last=0),
        wanted=["finds too little at port 143: 0 of 98"],
    ),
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
    "the lab saw only what is in the list": ([(22, "tcp", GREETING), (21, "tcp", b""), (161, "udp", b"")], ""),
    "a UDP port that is not in the list": ([(22, "tcp", GREETING), (161, "udp", b"x")], "open ports lacks 161"),
    "the lab saw a port that is not in the list": (
        [(22, "tcp", GREETING), (21, "tcp", b"220 \r\n")],
        "open ports lacks 21",
    ),
}


def whole_lab(without="", more=""):
    """What truth.py says about a list of folders with all computers of the lab, without one and with one more"""
    with tempfile.TemporaryDirectory() as folder:
        groups = {**lab_run.wanted(), "one more": [more] if more else []}
        for group, names in groups.items():
            write(os.path.join(folder, group, "hosts"), "".join("192.0.2.1%d %s\n" % one for one in enumerate(names)))
        if without:
            path = os.path.join(folder, "web", "hosts")
            write(path, "".join(one for one in truth.read(path).splitlines(True) if one.split()[1] != without))
        folders = [os.path.join(folder, group) for group in groups]
        return list(truth.other_computers(folders, True)), list(truth.other_computers(folders, False))


def with_hosts(text):
    """What truth.py says about a group with this list of computers"""
    with tempfile.TemporaryDirectory() as folder:
        write(os.path.join(folder, "hosts"), text)
        try:
            return list(truth.other_computers([folder], False))
        except SystemExit as end:
            return str(end).replace(folder, "")


TWICE = "u22-now is there 2 times"
ONE_ADDRESS, ONE_NAME = ("WRONG: %s stands two times in /hosts" % one for one in ("an address", "a name"))
WHOLE = {
    "all computers of the lab": (whole_lab(), ([], [])),
    "one is not there": (whole_lab(without="u22-now"), (["web: not there: u22-now"], [])),
    "one that nobody judges is not there": (whole_lab(without="r9-now"), ([], [])),
    "one is there two times": (whole_lab(more="u22-now"), ([TWICE], [TWICE])),
    "two computers with one address": (with_hosts("192.0.2.1 u22-now\n192.0.2.1 u22-better\n"), ONE_ADDRESS),
    "the same in the other order": (with_hosts("192.0.2.1 u22-better\n192.0.2.1 u22-now\n"), ONE_ADDRESS),
    "one name with two addresses": (with_hosts("192.0.2.1 u22-now\n192.0.2.2 u22-now\n"), ONE_NAME),
    "one more than in the list": (
        whole_lab(more="u22-better"),
        (["u22-better is not one of the computers in lab/hosts.sh"], []),
    ),
}


COUNT = {"computers": 2, "missing": 1000, "certain": 400, "likely": 200, "inferred": 250, "maybe": 50, "fixed": 1}
COUNT = collections.Counter({**COUNT, "not named": 99, "said certain": 450, "said likely": 210, "said inferred": 300})
COUNT.update({"wrong certain": 1, "wrong likely": 2, "wrong inferred": 3, "said maybe": 70})
SUMMARY = (
    "2 computers miss 1000 repairs: 600 (60.0 %) certain or likely, 250 (25.0 %) inferred, 50 (5.0 %) maybe, "
    "1 (0.1 %) called probably fixed, 99 (9.9 %) not named. "
    "Wrong: 3 of 660 certain or likely ones, 3 of 300 inferred ones"
)
# Most of what is found is there, so none of them may be among the ports that say nothing
IMPORTANT = (21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 873, 3306, 5432, 6379, 8080)


# a line of lab/servers, and whether it can be one
LINES = {"a 1/tcp": True, "a 1/udp m": True, "a 1": False, "a 1/TCP": False, "a 1/tcp x": False, "a 1/tcp m r": False, "a": False}
# (what a server says, what is installed, whether that fits)
VERSIONS = [
    ("9.2p1", "1:9.2p1-2+deb12u3", True),
    ("9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3", True),
    ("9.2p1-2", "1:9.2p1-2+deb12u3", False),
    ("8.9p1-3", "1:8.9p1-3ubuntu0.13", False),
    ("3.6.1-4", "3.6.1-14", False),
    ("14.1", "14.15-0ubuntu0.22.04.1", False),
    ("14.10", "14.15-0ubuntu0.22.04.1", False),
    ("11.8.10-0+deb13u1", "1:11.8.10+ds-0+deb13u1", True),
]


def main():
    tries = {name: ([("work", usual, lab, other)], wanted) for name, (usual, lab, other, wanted) in CASES.items()}
    tries.update(FOLDERS)
    tries.update(TOGETHER)
    wrong = 0
    for line, good in LINES.items():
        try:
            with contextlib.redirect_stdout(None):
                good_here = bool(truth.read_servers("# a comment\n\n" + line))
        except SystemExit:
            good_here = False
        if good_here != good:
            wrong += 1
            print("WRONG lab/servers with the line", line)
    for told, package, fits in VERSIONS:
        if truth.is_version_of(told, package) != fits:
            wrong += 1
            print("WRONG", told, "and", package)
    for name, (works, wanted, *level) in tries.items():
        end, said, sums = judge(*works, **({"level": level[0]} if level else {}))
        right = end == bool(wanted) and len(said) == len(wanted) and all(b in a for a, b in zip(said, wanted))
        # if it cannot compare anything, there are no sums at all
        right = right and len(sums) in ((0, 2) if wanted else (2,))
        right = right and all(line.startswith(truth.NOT_VALID) == bool(wanted) for line in sums)
        wrong += not right
        print("ok   " if right else "WRONG", name, "" if right else (end, said, sums))
    hidden = [port for port in IMPORTANT if port in truth.silent_ports("level1", "usual ports")]
    if hidden:
        wrong += 1
        print("WRONG truth.py wants nothing at", hidden)
    said = judge(("a", GOOD, GOOD, {}), options=["--all"])[1]
    for start in ("web: not there: ", "no computer has vsftpd"):
        if not any(one.startswith(start) for one in said):
            wrong += 1
            print("WRONG nobody says", start)
    if truth.summary(COUNT) != SUMMARY:
        wrong += 1
        print("WRONG the numbers are written as", truth.summary(COUNT))
    if borders_without_answers() != 1:
        wrong += 1
        print("WRONG borders.py is content with no answers")
    for name, (said, wanted) in WHOLE.items():
        wrong += said != wanted
        print("ok   " if said == wanted else "WRONG", name, "" if said == wanted else said)
    for name, (raw, wanted) in LAB.items():
        said = score_lab(*raw)
        right = said.endswith(wanted) and bool(said) == bool(wanted)
        wrong += not right
        print("ok   " if right else "WRONG", name, "" if right else said)
    print(wrong, "of", len(tries) + len(WHOLE) + len(LAB) + 5, "wrong")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
