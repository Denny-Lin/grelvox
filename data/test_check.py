"""Breaks good patch data in many ways and looks whether data/check.py notices. Ends with 1 if it does not.

  python3 -I data/test_check.py GOOD.json.gz
"""
import copy
import datetime
import gzip
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check  # noqa: E402


def empty(part, *sources):
    def change(data):
        for system in check.SYSTEMS:
            for source in sources or data[system]:
                if part in data[system].get(source, {}):
                    data[system][source][part] = {}
    return change


def few(data):
    """A package loses a tenth of its repairs."""
    fixed = data["jammy"]["apache2"]["fixed"]
    for cve in list(fixed)[:len(fixed) // 10 + 1]:
        del fixed[cve]


def zero(data):
    for source, about in data["trixie"].items():
        if source != "openssh":
            about["fixed"] = dict.fromkeys(about["fixed"], "0:0")


def many(data):
    data["noble"]["nginx"]["fixed"].update({"CVE-1999-%d" % i: "9" for i in range(200)})


def day(data):
    """What a usual day brings"""
    linux = data["trixie"]["linux"]["fixed"]
    for cve in list(linux)[:2]:
        del linux[cve]
    data["bookworm"]["samba"]["fixed"]["CVE-1999-1"] = "2:4.17.12+dfsg-0+deb12u9"
    data["bookworm"]["samba"]["versions"] = [*data["bookworm"]["samba"]["versions"], "2:4.17.12+dfsg-0+deb12u9"]


BROKEN = {
    "no repairs of openssl": empty("fixed", "openssl"), "no repairs of four packages": empty("fixed", "openssl", "nginx", "bind9", "dovecot"),
    "a tenth less of apache2": few, "all versions 0:0": zero, "too much": many,
    **{"no " + part: empty(part) for part in check.PARTS},
    "no nginx": lambda data: data["jammy"].pop("nginx"), "no trixie": lambda data: data.pop("trixie"),
    "no lines of PostgreSQL": lambda data: data.pop("postgres lines"), "less lines of PostgreSQL": lambda data: data["postgres lines"].update({"14": {}}),
    "no date": lambda data: data.pop("about"), "an old date": lambda data: data["about"].update(date="2026-01-01"), "nothing": lambda data: data.clear(),
}


def main():
    good = json.load(gzip.open(sys.argv[1]))
    today = datetime.date.fromisoformat(good["about"]["date"])
    missed = 0
    for name, change in {"nothing changed": lambda data: None, "a usual day": day, **BROKEN}.items():
        data = copy.deepcopy(good)
        change(data)
        found = list(check.faults(data, good, today))
        right = bool(found) == (name in BROKEN)
        missed += not right
        print("ok   " if right else "WRONG", name, "-", found[0] if found else "no fault")
    if list(check.faults(good, {}, today)):
        missed += 1
        print("WRONG the first file is refused")
    sys.exit(bool(missed))


if __name__ == "__main__":
    main()
