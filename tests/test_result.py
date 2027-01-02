"""Tries tests/result.py with the example of docs/output.md and with mistakes in it.

python3 tests/test_result.py
"""

import copy
import json
import os
import re
import subprocess
import sys
import tempfile

import result

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "docs", "output.md")) as its_file:
    EXAMPLE = json.loads(re.search(r"```json\n(.*?)```", its_file.read(), re.S)[1])

UBUNTU = "https://ubuntu.com/security"
NO_SYSTEM = {"system": None, "free_updates_until": None, "updated_after": None, "updated_before": None}


def change(where, example=EXAMPLE, **fields):
    """The example with other fields in the first "findings", "hosts" or "services" """
    new = copy.deepcopy(example)
    one = new["hosts"][0]["services"][0] if where == "services" else new[where][0]
    one.update(fields)
    return new


def double(where, **fields):
    """The example with one entry two times, where the second one has these fields"""
    new = change(where, **fields)
    return {**new, where: EXAMPLE[where] + new[where]}


def no_findings(where, **fields):
    return {**change(where, **fields), "findings": []}


def two_holes(**fields):
    """The example with one more hole, which has these fields"""
    other = {"cve": "CVE-2024-1111", "id": "192.0.2.10/22/tcp/openssh/CVE-2024-1111", "link": UBUNTU + "/CVE-2024-1111"}
    return double("findings", **other, **fields)


def on_debian(**fields):
    """The example on a computer with Debian"""
    debian = {"severity_from": "CVSS", "link": "https://security-tracker.debian.org/tracker/CVE-2024-6387"}
    return change("findings", change("hosts", system="Debian 12"), **{**debian, **fields})


WORDS = {"type", "enum", "const", "properties", "required", "items", "allOf", "minimum", "maximum", "format"}


def unknown_words(schema):
    """What stands in the schema, but tests/result.py does not look at"""
    yield from set(schema) - WORDS - {"$schema", "title"}
    yield from {schema.get("format", "uri")} - {*result.TIMES, "uri"}
    parts = [*schema.get("properties", {}).values(), *([schema["items"]] if "items" in schema else ())]
    for one in parts + [part for rule in schema.get("allOf", ()) for part in rule.values()]:
        yield from unknown_words(one)


LINKS = {  # whether it may stand there
    UBUNTU + "/CVE-2024-6387": True,
    UBUNTU + "?x=1/?#c/?": True,
    UBUNTU + "#a%23b": True,
    "https://ubuntu.com": True,
    "http://ubuntu.com/security": False,
    "https://": False,
    "https:///security/CVE-2024-6387": False,
    "https://ubuntu/security": False,
    "https://ubuntu.com?x": False,
    "CVE-2024-6387": False,
    UBUNTU + "#a#b": False,
    UBUNTU + "##": False,
    UBUNTU + "?x=1#c#d": False,
    UBUNTU + "/%ZZ": False,
    UBUNTU + "/%2": False,
    UBUNTU + "/<CVE-2024-6387>": False,
    UBUNTU + "/CVE 1": False,
    UBUNTU + "/CVE-2024-1111\n": False,
}
OPENSSL = {"id": "192.0.2.10/0/-/openssl/CVE-2024-1111", "cve": "CVE-2024-1111", "link": UBUNTU + "/CVE-2024-1111"}
NO_PORT = {"source_package": "openssl", "port": None}
MAIL = {"port": 143, "source_package": "dovecot"}
SERVICE = EXAMPLE["hosts"][0]["services"][0]
GOOD = {
    "the example": EXAMPLE,
    "nothing is missing": {**EXAMPLE, "findings": []},
    "probably fixed": change("findings", certainty="maybe", probably_fixed=True),
    "no single port": change(
        "findings",
        change("hosts", services=[SERVICE, {**SERVICE, **NO_PORT, "protocol": None}]),
        **OPENSSL,
        **NO_PORT,
        protocol=None,
    ),
    "broken off": {**EXAMPLE, "complete": False},
    "the last port and the most points": change("findings", cvss=10),
    "no points": change("findings", cvss=0),
    "a computer with Debian": on_debian(),
    "the word of a score": change("findings", severity_from="CVSS"),
    "no word and no score": change("findings", severity=None, severity_from=None, cvss=None),
    "answers that were kept": {**EXAMPLE, "level": None, "data_date": None},
    "not finished": change("hosts", finished=False, not_finished_because="it refuses us"),
    "nobody knows the time": change("hosts", updated_after=None, updated_before=None),
    "two ports of one program": change("hosts", open_ports=[22, 143, 993], services=[SERVICE, {**SERVICE, **MAIL}]),
    "a port that nobody knows": change("hosts", open_ports=[22, 80], unknown_ports=[80]),
    "an unknown system": {
        **change("hosts", change("services", judged=False), **NO_SYSTEM),
        "findings": [],
    },
}
BAD = {  # what it has to be refused for
    "certain and probably fixed": ("probably_fixed and certainty", change("findings", probably_fixed=True)),
    "a port without a protocol": ("port and protocol", change("findings", protocol=None)),
    "a protocol without a port": ("port and protocol", change("findings", port=None)),
    "the same finding two times": ("this finding is there two times", double("findings")),
    "one finding with two answers": ("this finding is there two times", double("findings", certainty="likely")),
    "a computer that is not in the list": ("its computer is not in the list", {**EXAMPLE, "hosts": []}),
    "the same computer two times": ("this computer is there two times", double("hosts")),
    "updated after and before": ("updated after 2025", change("hosts", updated_after="2025-01-01T00:00:00Z")),
    "an unknown port that is not open": ("unknown, but not open", change("hosts", unknown_ports=[80])),
    "an open port two times": ("a port is there two times", change("hosts", open_ports=[22, 22])),
    "a port that is in no list": ("nothing is said about port 80", change("hosts", open_ports=[22, 80])),
    "a port that is in two lists": ("its service is known", change("hosts", unknown_ports=[22])),
    "a service two times": ("a service is there two times", change("hosts", services=[SERVICE, SERVICE])),
    "another id": ("the id says", change("findings", id="192.0.2.11/22/tcp/openssh/CVE-2024-6387")),
    "a word without its source": ("only one of severity", change("findings", severity_from=None)),
    "a word of another score": ("8.1 is not low", change("findings", severity="low", severity_from="CVSS")),
    "a word of no score": ("None is not high", change("findings", cvss=None, severity_from="CVSS")),
    "a score without its word": ("without its word", change("findings", severity=None, severity_from=None)),
    "the word of Ubuntu for Debian": ("the word of Ubuntu", on_debian(severity_from="Ubuntu")),
    "the page of Ubuntu for Debian": ("not the page", on_debian(link=UBUNTU + "/CVE-2024-6387")),
    **{
        "the page %s" % page: ("not the page", change("findings", link=UBUNTU + page))
        for page in (
            "/CVE-2024-6388",
            "/CVE-2024-6388?ref=/CVE-2024-6387",
            "/CVE-2024-6388#/CVE-2024-6387",
            "/CVE-2024-6387?ref=doc",
            "/CVE-2024-6387#notes",
            "/notices/CVE-2024-6387",
        )
    },
    "half a list of attacks": ("is there, and is not there", two_holes(exploited=None)),
    "missing on an unknown system": (
        "the system of its computer is not known",
        change("hosts", change("services", judged=False), **NO_SYSTEM),
    ),
    "updates for an unknown system": (
        "only one of the system",
        no_findings("hosts", system=None, updated_after=None, updated_before=None),
    ),
    "a system without an end": ("only one of the system", change("hosts", free_updates_until=None)),
    "updated, but unknown": ("the days", no_findings("hosts", system=None, free_updates_until=None)),
    **{
        "the system %r" % name: (reason, change("hosts", system=name))
        for name, reason in {
            "": "system is empty",
            "   ": "system is empty",
            "\t": "system is empty",
            "\u3000": "system is empty",
            "Ubuntu": "there is no system 'Ubuntu'",
            "Ubuntu 22.04 ": "there is no system",
            "Windows 11": "there is no system",
        }.items()
    },
    "a hole without a name": ("is not the name of a CVE", change("findings", cve="TEST-01")),
    "judged on an unknown system": ("a service is judged", no_findings("hosts", **NO_SYSTEM)),
    "inferred from nothing": (
        "nobody knows when",
        change("findings", change("hosts", updated_after=None), certainty="inferred"),
    ),
    "probably fixed, but who knows when": (
        "nobody knows when",
        change("findings", change("hosts", updated_after=None), certainty="maybe", probably_fixed=True),
    ),
    "missing in a service that is not there": (
        "its service is not in",
        change("hosts", services=[], unknown_ports=[22]),
    ),
    "missing in another version": ("another version", change("services", version="9.6p1")),
    "missing in a service that is not judged": ("another version", change("services", judged=False)),
    "open without an answer": ("a port is open, but nothing", change("hosts", answered=False)),
    "known without an answer": ("something is known", change("hosts", answered=False)),
    "finished with a reason": ("only one of not finished", change("hosts", not_finished_because="it refuses us")),
    "not finished without one": ("only one of not finished", change("hosts", finished=False)),
    "finished with untried ports": ("not all ports were tried", change("hosts", untried_ports=1)),
    "a service at a closed port": ("port 80, which is not open", change("services", port=80)),
    "a service with half a place": ("only one of port and protocol", change("services", protocol=None)),
    "a word as a number": ("port is of another type", change("findings", port="22")),
    "a truth value as a number": ("port is of another type", change("findings", port=True)),
    "an unknown word": ("certainty cannot be", change("findings", certainty="sure")),
    "a port above all": ("port is too small or too big", change("findings", port=65536)),
    "port 0": ("open_ports is too small or too big", change("hosts", open_ports=[0, 22])),
    "a service at port 0": ("port is too small or too big", change("services", port=0)),
    "less than no ports": ("silent_ports is too small", change("hosts", silent_ports=-1)),
    "more than ten": ("cvss is too small or too big", change("findings", cvss=10.1)),
    "less than nothing": ("cvss is too small or too big", change("findings", cvss=-0.1)),
    "no number": ("cvss is too small or too big", change("findings", cvss=float("nan"))),
    "a day that does not exist": ("data_date is no date", {**EXAMPLE, "data_date": "2026-02-30"}),
    "a day without a zero": ("data_date is no date", {**EXAMPLE, "data_date": "2026-2-3"}),
    "a time of another place": ("no date-time", change("hosts", updated_after="2024-01-01T00:00:00+08:00")),
    "a part of a second": ("started is no date-time", {**EXAMPLE, "started": "2026-12-01T10:00:00.5Z"}),
    "a day as a time": ("started is no date-time", {**EXAMPLE, "started": "2026-12-01"}),
    "a field too much": ("findings has other fields", change("findings", more=1)),
    "no end": ("the file has other fields", {name: one for name, one in EXAMPLE.items() if name != "complete"}),
}


FILES = {
    "good": json.dumps(EXAMPLE),
    "bad": json.dumps({**EXAMPLE, "format": 88}),
    "blank": json.dumps(change("hosts", system="   ")),
    "odd": json.dumps(change("hosts", system="\ud800")),
    "half": json.dumps(EXAMPLE)[:-9],
    "twice": json.dumps(EXAMPLE)[:-1] + ', "level": 1}',
    "latin": b"\xff",
    "deep": "[" * 100000,
    "absent": None,
}


def several_files():
    """What is not right if several files are looked at together: each bad one has to be named, in each order"""
    with tempfile.TemporaryDirectory() as folder:
        for name, text in FILES.items():
            if text is not None:
                with open(os.path.join(folder, name), "wb") as file:
                    file.write(text if isinstance(text, bytes) else text.encode())
        for names in (list(FILES), list(FILES)[::-1]):
            done = subprocess.run(
                [sys.executable, os.path.join(HERE, "result.py"), *names], cwd=folder, capture_output=True, text=True
            )
            named = {line.split()[1] for line in done.stdout.splitlines() if line.startswith("WRONG ")}
            if named != FILES.keys() - {"good"} or done.returncode != 1 or done.stderr:
                yield "names %s, ends with %d %s" % (sorted(named), done.returncode, done.stderr[-200:])
            if not done.stdout.splitlines()[-1].startswith("%d results, " % len(FILES)):
                yield "says at the end: " + done.stdout.splitlines()[-1]


def results():
    """Each case with what is wrong about it, or None"""
    for name, case in GOOD.items():
        yield name, "\n".join(result.faults(case)) or None
    for name, (reason, case) in BAD.items():
        found = list(result.faults(case))
        yield name, None if any(reason in fault for fault in found) else "%s, but not: %s" % (found, reason)
    for link, good in LINKS.items():
        yield "the link %r" % link, None if result.is_link(link) == good else "it has to be %s" % good
    yield "several files", "; ".join(several_files()) or None
    for word in unknown_words(result.SCHEMA):
        yield "the schema", "nobody looks at: %s" % word


def main():
    found = list(results())
    for name, fault in found:
        print("WRONG" if fault else "ok   ", name, fault or "")
    wrong = sum(bool(fault) for _, fault in found)
    print(wrong, "of", len(found), "wrong")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
