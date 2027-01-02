"""Tries tests/result.py with the example of docs/output.md and with mistakes in it.

python3 tests/test_result.py
"""

import copy
import json
import os
import re
import sys

import result

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "docs", "output.md")) as its_file:
    EXAMPLE = json.loads(re.search(r"```json\n(.*?)```", its_file.read(), re.S)[1])


def change(where, **fields):
    """The example with other fields in the first "findings", "hosts" or "services" """
    new = copy.deepcopy(EXAMPLE)
    one = new["hosts"][0]["services"][0] if where == "services" else new[where][0]
    one.update(fields)
    return new


def double(where, **fields):
    """The example with one entry two times, where the second one has these fields"""
    new = change(where, **fields)
    return {**new, where: EXAMPLE[where] + new[where]}


WORDS = {"type", "enum", "const", "properties", "required", "items", "allOf", "minimum", "maximum", "format"}


def unknown_words(schema):
    """What stands in the schema, but tests/result.py does not look at"""
    yield from set(schema) - WORDS - {"$schema", "title"}
    yield from {schema.get("format", "uri")} - {*result.TIMES, "uri"}
    parts = [*schema.get("properties", {}).values(), *([schema["items"]] if "items" in schema else ())]
    for one in parts + [part for rule in schema.get("allOf", ()) for part in rule.values()]:
        yield from unknown_words(one)


OPENSSL = {"id": "192.0.2.10/0/-/openssl/CVE-1", "source_package": "openssl", "cve": "CVE-1", "port": None}
GOOD = {
    "the example": EXAMPLE,
    "nothing is missing": {**EXAMPLE, "findings": []},
    "probably fixed": change("findings", certainty="maybe", probably_fixed=True),
    "no single port": change("findings", **OPENSSL, protocol=None),
    "broken off": {**EXAMPLE, "complete": False},
    "the last port and the most points": change("findings", cvss=10),
    "no points": change("findings", cvss=0),
    "answers that were kept": {**EXAMPLE, "level": None, "data_date": None},
    "not finished": change("hosts", finished=False, not_finished_because="it refuses us"),
}
BAD = {
    "certain and probably fixed": change("findings", probably_fixed=True),
    "a port without a protocol": change("findings", protocol=None),
    "a protocol without a port": change("findings", **OPENSSL),
    "the same finding two times": double("findings"),
    "one finding with two answers": double("findings", certainty="likely"),
    "a computer that is not in the list": {**EXAMPLE, "hosts": []},
    "the same computer two times": double("hosts"),
    "updated after and before": change("hosts", updated_after="2025-01-01T00:00:00Z"),
    "an unknown port that is not open": change("hosts", unknown_ports=[80]),
    "an open port two times": change("hosts", open_ports=[22, 22]),
    "another id": change("findings", id="192.0.2.11/22/tcp/openssh/CVE-2024-6387"),
    "a word without its source": change("findings", severity_from=None),
    "missing on an unknown system": change("hosts", system=None),
    "open without an answer": change("hosts", answered=False),
    "finished with a reason": change("hosts", not_finished_because="it refuses us"),
    "not finished without one": change("hosts", finished=False),
    "a service at a closed port": change("services", port=80),
    "a service with half a place": change("services", protocol=None),
    "a word as a number": change("findings", port="22"),
    "a truth value as a number": change("findings", port=True),
    "an unknown word": change("findings", certainty="sure"),
    "a port above all": change("findings", port=65536),
    "port 0": change("hosts", open_ports=[0, 22]),
    "a service at port 0": change("services", port=0),
    "less than no ports": change("hosts", silent_ports=-1),
    "more than ten": change("findings", cvss=10.1),
    "less than nothing": change("findings", cvss=-0.1),
    "no number": change("findings", cvss=float("nan")),
    "a day that does not exist": {**EXAMPLE, "data_date": "2026-02-30"},
    "a day without a zero": {**EXAMPLE, "data_date": "2026-2-3"},
    "a time of another place": change("hosts", updated_after="2024-01-01T00:00:00+08:00"),
    "a part of a second": {**EXAMPLE, "started": "2026-12-01T10:00:00.5Z"},
    "a day as a time": {**EXAMPLE, "started": "2026-12-01"},
    "a link without a site": change("findings", link="CVE-2024-6387"),
    "a link that is only a beginning": change("findings", link="https://"),
    "a link without the name of a site": change("findings", link="https:///security/CVE-2024-6387"),
    "a link with half a name": change("findings", link="https://ubuntu/security/CVE-2024-6387"),
    "a link with a broken sign": change("findings", link="https://ubuntu.com/security/%ZZ"),
    "a link with a letter that cannot stand there": change("findings", link="https://ubuntu.com/<CVE-2024-6387>"),
    "a link with a space": change("findings", link="https://ubuntu.com/security/CVE 1"),
    "a field too much": change("findings", more=1),
    "no end": {name: one for name, one in EXAMPLE.items() if name != "complete"},
}


def main():
    wrong = 0
    for wanted, cases in ((False, GOOD), (True, BAD)):
        for name, case in cases.items():
            found = list(result.faults(case))
            wrong += bool(found) != wanted
            print("ok   " if bool(found) == wanted else "WRONG", name, found[:1])
    for word in unknown_words(result.SCHEMA):
        wrong += 1
        print("WRONG the schema says something that nobody looks at:", word)
    print(wrong, "of", len(GOOD) + len(BAD) + 1, "wrong")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
