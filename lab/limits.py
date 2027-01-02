"""How many visits does each service of a guarded computer take before it refuses? A visit is one question of
ask.py: it reads what the service shows and never logs in.

  python3 lab/limits.py HOST SECONDS-BETWEEN-VISITS VISITS
"""

import base64
import concurrent.futures
import subprocess
import sys
import time

import ask


def ask_once(ip, port):
    if port in ask.HTTP | set(ask.PATHS):
        name, steps = "http", [ask.http(b"/")]
    else:
        name, steps = ask.TCP.get(port, [("banner", [None])])[0]
    try:
        return b"".join(base64.b64decode(a) for a in ask.tcp(ip, port, name, steps)["answers"])
    except OSError as error:
        return b"" if isinstance(error, TimeoutError) else str(error).encode()


def visit(ip, port, gap, visits):
    normal = ask_once(ip, port)
    if normal.startswith(b"[Errno 111]"):
        return None  # nothing listens there
    if not normal or normal.startswith(b"[Errno"):
        return 0, 1, normal
    good, first, words = 1, None, b""
    for i in range(2, visits + 1):
        time.sleep(gap)
        answer = ask_once(ip, port)
        # A refusal is often an answer too ("Host is blocked", "Not allowed at this time", "429"), so an
        # answer only counts when it begins like the first one. HTTP shows its status in these 11 bytes.
        if answer[:11] == normal[:11] or answer[:1] == normal[:1] == b"$":  # Redis starts with a length that changes
            good += 1
        elif first is None:
            first, words = i, answer
    return good, first, words


def main():
    host, gap, visits = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
    ip = next(line.split()[0] for line in open("work/hosts") if line.split()[1] == host)
    ports = [int(p) for p in open("lab/ports").read().split(",")]
    with concurrent.futures.ThreadPoolExecutor(len(ports)) as pool:
        for port, result in zip(ports, pool.map(lambda p: visit(ip, p, gap, visits), ports)):
            if result:
                print(
                    "%s port %d, every %gs: %d of %d visits answered%s"
                    % (
                        host,
                        port,
                        gap,
                        result[0],
                        visits,
                        ", first other answer at visit %d: %r" % (result[1], result[2][:90]) if result[1] else "",
                    )
                )
    status = "for j in $(fail2ban-client status | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ,); do echo $j $(fail2ban-client status $j | sed -n 's/.*Total banned:[[:space:]]*//p'); done"
    print(
        host,
        "bans so far (sshd 1 is the made-up one):",
        subprocess.run(["docker", "exec", host, "bash", "-c", status], capture_output=True, text=True).stdout.split(),
    )
    banned = subprocess.run(
        ["docker", "exec", host, "fail2ban-client", "banned"], capture_output=True, text=True
    ).stdout.strip()
    # 203.0.113.7 is the made-up address of guard.sh.
    print(host, "fail2ban blocks us now:", "172.30.0.1'" in banned, banned.replace("'", "")[:400])
    # The proof that a block would have been seen: made-up failed logins of our own address, then one more visit.
    subprocess.run(["docker", "exec", host, "bash", "/lab/pretend.sh", "172.30.0.1", "sshd", "6"])
    print(host, "after made-up failures of our address SSH says:", ask_once(ip, 22)[:60] or "nothing")


if __name__ == "__main__":
    main()
