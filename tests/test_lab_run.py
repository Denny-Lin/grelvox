"""Tries tests/lab_run.py with a made-up lab and made-up runs of it.

python3 tests/test_lab_run.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HOSTS = "hosts='\nu22-now ubuntu:jammy now no web\nd12-now debian:12 now no web\nd12m-now debian:12 now no more\n'\n"
WORKFLOW = "matrix:\n  role: [web, more]\nwindows:\n  os: [windows-2025]\n"
GOOD = {"scan (web)": "success", "scan (more)": "success", "windows (windows-2025)": "success", "patches": "success"}


def group(*names, silent=(), **more):
    """The files of one group of computers"""
    computers = {"192.0.2.%d" % i: name for i, name in enumerate(names, 1)}
    raw = [
        {"ip": ip, "port": port, "answers": [] if name in silent else ["U1NI"]}
        for ip, name in computers.items()
        for port in (22, 80)
    ] + [{"ip": ip, "port": 23} for ip in computers]
    return {"hosts": "".join("%s %s\n" % one for one in computers.items()), "raw.json": json.dumps(raw), **more}


FILES = {"web": group("u22-now", "d12-now"), "more": group("d12m-now"), "windows-2025": group("Windows-Server-2025")}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as file:
        file.write(text)


def judge(jobs, files):
    """(how lab_run.py ends, what it names) for these jobs and {group: {file: text}}"""
    with tempfile.TemporaryDirectory() as folder:
        write(os.path.join(folder, "lab", "hosts.sh"), HOSTS)
        write(os.path.join(folder, ".github", "workflows", "lab.yml"), WORKFLOW)
        script = os.path.join(folder, "tests", "lab_run.py")
        write(script, "")
        shutil.copy(os.path.join(HERE, "lab_run.py"), script)
        for name, some in files.items():
            for file, text in some.items():
                write(os.path.join(folder, "all", "answers-" + name, file), text)
        done = subprocess.run(
            [sys.executable, "-I", script, os.path.join(folder, "all")],
            input="".join("%s\t%s\n" % job for job in jobs.items()),
            capture_output=True,
            text=True,
        )
    said = [line[11:] for line in done.stdout.splitlines() if line.startswith("INCOMPLETE ")]
    return done.returncode, said + done.stderr.splitlines()[-1:]


def without(table, name):
    return {key: value for key, value in table.items() if key != name}


def main():
    broken = {"raw.json": FILES["web"]["raw.json"][:-3]}
    web, twice = FILES["web"]["hosts"], ("192.0.2.1 u24-now\n", "192.0.2.3 u22-now\n")
    lists = [text for one in twice for text in (one + web, web + one)]
    cases = {
        # name: (jobs, files, what is named)
        "a complete run": (GOOD, FILES, []),
        "the patch data failed": ({**GOOD, "patches": "failure"}, FILES, ["patches: the job ended with failure"]),
        "there is no patch data": (without(GOOD, "patches"), FILES, ["patches: the job ended with nothing"]),
        "another job failed": ({**GOOD, "limits (u22-now)": "failure"}, FILES, []),
        "a group that is not here any more": ({**GOOD, "scan (old)": "failure"}, FILES, []),
        **{
            "an address or a name two times, %d"
            % n: (
                GOOD,
                {**FILES, "web": {**FILES["web"], "hosts": text}},
                ["web: its answers cannot be read: broken"],
            )
            for n, text in enumerate(lists)
        },
        "a group failed": ({**GOOD, "scan (more)": "failure"}, FILES, ["more: its job ended with failure"]),
        "a group was cancelled": ({**GOOD, "scan (web)": "cancelled"}, FILES, ["web: its job ended with cancelled"]),
        "a group is not through": ({**GOOD, "scan (web)": ""}, FILES, ["web: its job ended with nothing"]),
        "the run has no such group": (without(GOOD, "scan (more)"), FILES, ["more: the run has no such job"]),
        "nor one with Windows": (
            without(GOOD, "windows (windows-2025)"),
            FILES,
            ["windows-2025: the run has no such job"],
        ),
        "a group left nothing": (
            GOOD,
            without(FILES, "more"),
            ["more: its answers cannot be read: No such file or directory"],
        ),
        "half a file": (
            GOOD,
            {**FILES, "web": {**FILES["web"], **broken}},
            ["web: its answers cannot be read: broken"],
        ),
        "a computer is not there": (GOOD, {**FILES, "web": group("u22-now")}, ["web: no answer from d12-now"]),
        "a computer is silent": (
            GOOD,
            {**FILES, "web": group("u22-now", "d12-now", silent=["u22-now"])},
            ["web: no answer from u22-now"],
        ),
        "one that nobody wants is silent": (
            GOOD,
            {**FILES, "web": group("u22-now", "d12-now", "new", silent=["new"])},
            ["web: no answer from new"],
        ),
        "Windows is silent": (
            GOOD,
            {**FILES, "windows-2025": group("Windows", silent=["Windows"])},
            ["windows-2025: no answer from Windows"],
        ),
        "no Windows at all": (GOOD, {**FILES, "windows-2025": group()}, ["windows-2025: no computer"]),
        "computers were not built": (
            GOOD,
            {**FILES, "web": group("u22-now", "d12-now", **{"not-built": "d12-now\nu22-now\n"})},
            ["web: not built: d12-now, u22-now"],
        ),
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
