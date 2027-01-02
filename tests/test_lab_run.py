"""Tries tests/lab_run.py with made-up runs of the lab.

python3 tests/test_lab_run.py
"""

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ANSWERED = json.dumps([{"ip": "192.0.2.1", "port": 22, "answers": ["U1NI"]}])
SILENT = json.dumps([{"ip": "192.0.2.1", "port": 22, "answers": []}, {"ip": "192.0.2.1", "port": 80}])
GOOD = {"scan (web)": "success", "scan (more)": "success", "windows (windows-2025)": "success", "patches": "success"}
FILES = {name: {"raw.json": ANSWERED} for name in ("web", "more", "windows-2025")}


def judge(jobs, files):
    """(how lab_run.py ends, what it names) for these jobs and {group: {file: text}}"""
    with tempfile.TemporaryDirectory() as folder:
        for group, some in files.items():
            os.mkdir(os.path.join(folder, "answers-" + group))
            for name, text in some.items():
                with open(os.path.join(folder, "answers-" + group, name), "w") as file:
                    file.write(text)
        done = subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "lab_run.py"), folder],
            input="".join("%s\t%s\n" % job for job in jobs.items()),
            capture_output=True,
            text=True,
        )
    said = [line[11:] for line in done.stdout.splitlines() if line.startswith("INCOMPLETE ")]
    return done.returncode, said + done.stderr.splitlines()[-1:]


def main():
    cases = {
        # name: (jobs, files, what is named)
        "a complete run": (GOOD, FILES, []),
        "another job failed": ({**GOOD, "limits (u22-now)": "failure"}, FILES, []),
        "a group failed": ({**GOOD, "scan (more)": "failure"}, FILES, ["more: its job ended with failure"]),
        "a group was cancelled": ({**GOOD, "scan (web)": "cancelled"}, FILES, ["web: its job ended with cancelled"]),
        "a group is not through": ({**GOOD, "scan (web)": ""}, FILES, ["web: its job ended with nothing"]),
        "a group left nothing": (GOOD, {**FILES, "more": {}}, ["more: no answers"]),
        "a group has no folder": ({**GOOD, "scan (rest)": "success"}, FILES, ["rest: no answers"]),
        "an empty file": (GOOD, {**FILES, "more": {"raw.json": ""}}, ["more: no answers"]),
        "half a file": (GOOD, {**FILES, "more": {"raw.json": ANSWERED[:-3]}}, ["more: no answers"]),
        "nobody answered": (GOOD, {**FILES, "windows-2025": {"raw.json": SILENT}}, ["windows-2025: no answers"]),
        "computers were not built": (
            GOOD,
            {**FILES, "web": {"raw.json": ANSWERED, "not-built": "d12-now\nu24-now\n"}},
            ["web: not built: d12-now, u24-now"],
        ),
        "no group at all": ({"patches": "success"}, FILES, ["no job with computers"]),
    }
    wrong = 0
    for name, (jobs, files, wanted) in cases.items():
        end, said = judge(jobs, files)
        right = end == bool(wanted) and said == wanted
        wrong += not right
        print("ok   " if right else "WRONG", name, "" if right else (end, said))
    print(wrong, "of", len(cases), "wrong")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
