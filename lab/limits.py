"""How many visits does each service of a guarded computer take before it refuses? A visit is one question of
ask.py: it reads what the service shows and never logs in.

  python3 lab/limits.py HOST SECONDS-BETWEEN-VISITS VISITS
"""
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
        return any(ask.tcp(ip, port, name, steps)["answers"])
    except OSError:
        return False


def visit(ip, port, gap, visits):
    if not ask_once(ip, port):
        return None
    good, first = 1, None
    for i in range(2, visits + 1):
        time.sleep(gap)
        if ask_once(ip, port):
            good += 1
        elif first is None:
            first = i
    return good, first


def main():
    host, gap, visits = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
    ip = next(line.split()[0] for line in open("work/hosts") if line.split()[1] == host)
    ports = [int(p) for p in open("lab/ports").read().split(",")]
    with concurrent.futures.ThreadPoolExecutor(len(ports)) as pool:
        for port, result in zip(ports, pool.map(lambda p: visit(ip, p, gap, visits), ports)):
            if result:
                print("%s port %d, every %gs: %d of %d visits answered%s" % (
                    host, port, gap, result[0], visits, ", first refusal at visit %d" % result[1] if result[1] else ""))
    banned = subprocess.run(["docker", "exec", host, "fail2ban-client", "banned"], capture_output=True, text=True).stdout.strip()
    # 203.0.113.7 is the made-up address of guard.sh.
    print(host, "fail2ban blocked us:", "172.30.0.1'" in banned, banned.replace("'", "")[:400])


if __name__ == "__main__":
    main()
