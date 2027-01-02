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


OPENSSL = {"id": "192.0.2.10/0/-/openssl/CVE-1", "source_package": "openssl", "cve": "CVE-1", "port": None}
GOOD = {
    "the example": EXAMPLE,
    "nothing is missing": {**EXAMPLE, "findings": []},
    "probably fixed": change("findings", certainty="maybe", probably_fixed=True),
    "no single port": change("findings", **OPENSSL, protocol=None),
    "broken off": {**EXAMPLE, "complete": False},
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
    print(wrong, "of", len(GOOD) + len(BAD), "wrong")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
