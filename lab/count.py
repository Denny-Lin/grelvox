"""Which questions does fail2ban count as a failure? Reads its own counters before and after 12 repeats.

python3 lab/count.py HOST      a computer of guard.sh
"""

import json
import re
import socket
import subprocess
import sys
import time

import ask


def run(*command):
    return subprocess.run(command, capture_output=True, text=True).stdout


def failures(host):
    """Failures that the jails have counted so far."""
    jails = re.search(r"Jail list:\s*(.*)", run("docker", "exec", host, "fail2ban-client", "status"))
    script = "; ".join("fail2ban-client status %s" % j for j in jails.group(1).split(", ")) if jails else "true"
    text = run("docker", "exec", host, "bash", "-c", script)
    return dict(zip(jails.group(1).split(", "), map(int, re.findall(r"Total failed:\s*(\d+)", text)))) if jails else {}


def polite(ip):
    with socket.create_connection((ip, 22), 5) as sock:
        sock.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")
        return ask.read(sock, 3)


def main():
    host = sys.argv[1]
    ip = next(line.split()[0] for line in open("work/hosts") if line.split()[1] == host)
    for jail in failures(host):
        run("docker", "exec", host, "fail2ban-client", "set", jail, "maxretry", "100000")
    keyscan = ["ssh-keyscan", "-T", "5", "-t", "ed25519", ip]
    # An invented name and no password. It shows that the count works: this one must be counted.
    methods = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "PreferredAuthentications=none",
        "nobodyhere@" + ip,
        "true",
    ]
    questions = [
        ("SSH, says who it is", lambda: polite(ip)),
        ("SSH, reads the host key", lambda: run(*keyscan)),
        ("SSH, asks which logins are allowed (invented name)", lambda: run(*methods)),
    ]
    for port in (int(p) for p in open("lab/ports").read().split(",")):
        try:
            socket.create_connection((ip, port), 2).close()
        except OSError:
            continue
        if port in ask.HTTP | set(ask.PATHS):
            for path in ask.PATHS.get(port, [b"/"]):
                questions.append(
                    (
                        "port %d http %s" % (port, path.decode()),
                        lambda port=port, path=path: ask.tcp(ip, port, "", [ask.http(path)]),
                    )
                )
        else:
            for name, steps in ask.TCP.get(port, [("banner", [None])]):
                questions.append(
                    ("port %d %s" % (port, name), lambda port=port, steps=steps: ask.tcp(ip, port, "", steps))
                )
    time.sleep(3)
    for name, question in questions:
        before, answered = failures(host), 0
        for _ in range(12):
            try:
                answer = question()
                answered += any(answer["answers"]) if isinstance(answer, dict) else bool(answer)
            except OSError:
                pass
            time.sleep(1.2)  # slower than the penalties of OpenSSH grow
        time.sleep(3)
        after = failures(host)
        print(
            "%s | %s | %d of 12 answered | counted: %s"
            % (
                host,
                name,
                answered,
                json.dumps({j: n - before.get(j, 0) for j, n in after.items() if n != before.get(j, 0)}),
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
