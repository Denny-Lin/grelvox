"""Tries tests/truth.py with a made-up computer: it must notice each kind of mistake, and in each of the two results.

python3 tests/test_truth.py
"""

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IP, HOST, VERSION = "192.0.2.1", "d12-now", "1:9.2p1-2+deb12u2"
PACKAGES, LISTENING = "openssh-server openssh %s\n" % VERSION, "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* \n"
MISSING = ["CVE-2024-%d" % (1000 + i) for i in range(100)]
REPAIRED = ["CVE-2023-%d" % (1000 + i) for i in range(100)]
PATCHES = {
    "bookworm": {
        "openssh": {
            "fixed": {**dict.fromkeys(MISSING, "1:9.2p1-2+deb12u3"), **dict.fromkeys(REPAIRED, VERSION)},
            "notices": {},
            "open": [],
        }
    }
}


def found(certainty, cves):
    return [
        {
            "host": IP,
            "port": 22,
            "source_package": "openssh",
            "cve": cve,
            "certainty": certainty,
            "probably_fixed": False,
        }
        for cve in cves
    ]


def result(findings, **computer):
    about = {"host": IP, "finished": True, "not_finished_because": None, "answered": True, "mixed": False, **computer}
    return {"hosts": [about], "findings": findings, "complete": True}


def write(path, what):
    with open(path, "w") as file:
        file.write(what if isinstance(what, str) else json.dumps(what))


def judge(usual, lab, ends=("0", "0"), not_built="", packages=PACKAGES, listening=LISTENING, name="work"):
    """(how truth.py ends, what it calls wrong) for the two results in a folder with this name. "packages" and "listening" are
    what was read from the computer itself, or None if there is no such file"""
    with tempfile.TemporaryDirectory() as folder:
        work = os.path.join(folder, name)
        for path in (work, os.path.join(work, "truth"), os.path.join(work, "level1")):
            os.mkdir(path)
        write(os.path.join(work, "patches.json"), PATCHES)
        write(os.path.join(work, "hosts"), "%s %s\n" % (IP, HOST))
        for path, text in ((os.path.join("truth", HOST), packages), ("listening-" + HOST, listening)):
            if text is not None:
                write(os.path.join(work, path), text)
        if not_built:
            write(os.path.join(work, "not-built"), not_built + "\n")
        for which, one, end in (("", usual, ends[0]), ("-lab", lab, ends[1])):
            write(os.path.join(work, "level1", "raw%s.json" % which), [])
            write(os.path.join(work, "level1", "code" + which), end + "\n")
            if one:
                write(os.path.join(work, "level1", "result%s.json" % which), one)
        done = subprocess.run(
            [sys.executable, os.path.join(HERE, "truth.py"), os.path.join(work, "patches.json"), "level1", work],
            capture_output=True,
            text=True,
        )
    said = [line[7:] for line in (done.stdout + done.stderr).splitlines() if line.startswith("WRONG: ")]
    return done.returncode, said or done.stderr.splitlines()[-1:]


def main():
    good = result(found("certain", MISSING))
    one_wrong = found("inferred", REPAIRED[:1])
    read = ("0", "0"), ""  # the usual ends, and all computers were built
    cases = {
        # name: (the results and what else there is, the words that must be said, or nothing if all is well)
        "all is found": ((good, good), ()),
        "nothing with the usual ports": ((result([]), good), ("usual ports: finds too little",)),
        "nothing with the ports of the lab": ((good, result([])), ("all ports of the lab: finds too little",)),
        "only half": ((result(found("likely", MISSING[:50])), good), ()),
        "less than half": ((result(found("likely", MISSING[:49])), good), ("usual ports: finds too little",)),
        "maybe is not found": ((result(found("maybe", MISSING)), good), ("usual ports: finds too little",)),
        "one wrong certain one": (
            (result(good["findings"] + found("certain", REPAIRED[:1])), good),
            ("usual ports: a wrong certain or likely one",),
        ),
        "one wrong likely one in the lab": (
            (good, result(good["findings"] + found("likely", REPAIRED[:1]))),
            ("all ports of the lab: a wrong certain or likely one",),
        ),
        "the only inferred one is wrong": (
            (result(good["findings"] + one_wrong), good),
            ("usual ports: too many wrong inferred ones",),
        ),
        "one of a hundred inferred ones is wrong": (
            (result(found("inferred", MISSING[:99]) + one_wrong), good),
            (),
        ),
        "one of 99 inferred ones is wrong": (
            (result(found("inferred", MISSING[:98]) + one_wrong), good),
            ("usual ports: too many wrong inferred ones",),
        ),
        "a good result does not hide a bad one": (
            (result(found("inferred", MISSING) + found("inferred", REPAIRED[:2])), result(found("inferred", MISSING))),
            ("usual ports: too many wrong inferred ones",),
        ),
        "no result": ((None, good), ("usual ports: no result", "usual ports: nothing to compare")),
        "called mixed": ((result(good["findings"], mixed=True), good), ("usual ports: called mixed",)),
        "silent": ((good, result(good["findings"], answered=False)), ("all ports of the lab: silent or not finished",)),
        "not finished": (
            (result(good["findings"], finished=False, not_finished_because="it refuses us"), good, ("3", "0")),
            ("usual ports: silent or not finished",),
        ),
        "another number at the end": (
            (good, good, ("0", "3")),
            ("all ports of the lab: the number at the end does not fit",),
        ),
        "a folder called like a file": ((good, good, ("0", "0"), "", PACKAGES, LISTENING, "results"), ()),
        "its open ports were not read": ((good, good, *read, PACKAGES, None), (HOST + ": No such file or directory",)),
        "the list of them is empty": ((good, good, *read, PACKAGES, ""), (HOST + ": no open ports",)),
        "only its own programs can reach them": (
            (good, good, *read, PACKAGES, LISTENING.replace("0.0.0.0:22", "127.0.0.1:22")),
            (HOST + ": no open ports",),
        ),
        "its packages were not read": ((good, good, *read, None), (HOST + ": No such file or directory",)),
        "the list of packages is empty": ((good, good, *read, ""), (HOST + ": no packages",)),
        "a computer is not there": ((good, good, ("0", "0"), "d13-now"), ("not built: ['d13-now']",)),
    }
    wrong = 0
    for name, (given, wanted) in cases.items():
        end, said = judge(*given)
        right = end == bool(wanted) and len(said) == len(wanted) and all(a.endswith(b) for a, b in zip(said, wanted))
        wrong += not right
        print("ok   " if right else "WRONG", name, "" if right else (end, said))
    print(wrong, "of", len(cases), "wrong")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
