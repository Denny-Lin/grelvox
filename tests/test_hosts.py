"""Starts the lab with a made-up Docker, and looks whether lab/hosts.sh says it when something of a computer is not known.

python3 tests/test_hosts.py
"""

import os
import shutil
import subprocess
import sys
import tempfile

LAB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab")
NAME = "d12-now"
LINE = "tcp LISTEN 0 128 0.0.0.0:%d 0.0.0.0:*"
SOME, ALL = LINE % 22, LINE % 22 + "\n" + LINE % 80
DOCKER = """#!/bin/bash
case $* in
    *State.Pid*) echo 1 ;;
    *"timeout 300 systemctl is-system-running --wait"*) touch "$STATE/started"; exit 1 ;;  # as if a service had failed
    *is-system-running*) echo %s; exit 1 ;;
    cp*packages*) %s ;;
    cp*) exit 1 ;;
esac
"""
# The open ports as the computer lists them: fewer until everything has started
SUDO = """#!/bin/bash
[ -e "$STATE/started" ] || { echo "%s"; exit; }
%s
"""
COPY = 'echo "openssh-server openssh 1:9.2p1-2" > "${@: -1}"'


def start(ports, copy=COPY, state="degraded"):
    """(the list of open ports or None, the computers that are not good, how hosts.sh ends)"""
    with tempfile.TemporaryDirectory() as folder:
        shutil.copytree(LAB, os.path.join(folder, "lab"))
        programs, work = os.path.join(folder, "programs"), os.path.join(folder, "work")
        os.mkdir(programs)
        made_up = {
            "docker": DOCKER % (state, copy),
            "sudo": SUDO % (SOME, ports),
            "sleep": "#!/bin/sh\n",
            "timeout": "#!/bin/sh\nexit 1\n",
        }
        for name, text in made_up.items():
            with open(os.path.join(programs, name), "w") as file:
                file.write(text)
            os.chmod(file.name, 0o755)
        env = {**os.environ, "PATH": programs + os.pathsep + os.environ["PATH"], "STATE": folder}
        done = subprocess.run(
            ["bash", os.path.join(folder, "lab", "hosts.sh"), NAME], env=env, capture_output=True, text=True
        )
        return read(work, "listening-" + NAME), read(work, "not-built"), done.returncode


def read(*path):
    path = os.path.join(*path)
    if not os.path.exists(path):
        return None
    with open(path) as file:
        return file.read().strip()


BAD = (None, NAME, 0)
CASES = {
    "one service failed": (start('echo "%s"' % ALL), (ALL, None, 0)),
    "all is good": (start('echo "%s"' % ALL, state="running"), (ALL, None, 0)),
    "it starts for ever": (start('echo "%s"' % ALL, state="starting"), (ALL, NAME, 0)),
    "nobody knows whether it has started": (start('echo "%s"' % ALL, state="")[1], NAME),
    "the list cannot be read": (start("exit 1"), BAD),
    "the list is empty": (start(":"), BAD),
    "the list breaks off after a line": (start('echo "%s"; exit 1' % SOME), BAD),
    "the packages cannot be read": (start('echo "%s"' % ALL, copy="exit 1")[2] != 0, True),
}


def main():
    wrong = 0
    for name, (got, wanted) in CASES.items():
        wrong += got != wanted
        print("ok   " if got == wanted else "WRONG", name, "" if got == wanted else got)
    print(wrong, "of", len(CASES), "wrong")
    return wrong > 0


sys.exit(main())
