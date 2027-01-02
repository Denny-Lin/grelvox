"""Checks that the program judges saved answers exactly as the version of the lab (lab/see.py), which passed the exams.

python3 tests/same.py tests/dump PATCHES RAW.json...
"""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab"))
import see  # noqa: E402

patches = json.load(open(sys.argv[2]))
program = {}
for line in subprocess.run(sys.argv[1:], stdout=subprocess.PIPE, check=True).stdout.decode("latin1").split("\n")[:-1]:
    if line.startswith("== "):
        mine = program.setdefault(line[3:], [])
    else:
        mine.append(line)
bad = total = 0
for path in sys.argv[3:]:
    lab = []
    for (ip, port, source), said in see.read(json.load(open(path)), patches).items():
        levels = {
            "certain": said["open"],
            "likely": said["likely"],
            "maybe": said["maybe"] - said["likely"] - said["open"],
            "guess": said.get("guess", ()),
            "fixed": said.get("guess fixed", ()),
            "group": set(said.get("group", ())),
            **({"weak": set(said["weak"])} if "weak" in said else {}),
        }
        lab.append(
            "%s %d %s %s %s [%s] %s%s %s"
            % (
                ip,
                port,
                source,
                said["system"] or "-",
                said["kind"],
                said["version"],
                said.get("how", "-"),
                " through" if said.get("through") else "",
                " ".join(name + ("=" + ",".join(sorted(x)) if x else "") for name, x in levels.items()),
            )
        )
    total += len(lab)
    for sign, lines in (("program", set(program[path]) - set(lab)), ("lab", set(lab) - set(program[path]))):
        for line in sorted(lines):
            bad += 1
            if bad < 20:
                print(os.path.basename(os.path.dirname(path)), sign, line[:700])
print("%d programs judged, %d lines differ" % (total, bad))
sys.exit(bad > 0 or not total)  # nothing to compare is no good sign either
