"""Puts ports of different computers together, as containers and forwarded ports do, and writes one file of answers.
tests/same.py then shows whether the program and the lab treat them alike.

  python3 -I tests/mix.py OUT RAW.json...
"""

import json
import random
import sys

pick = random.Random(1)
hosts = {}
for path in sys.argv[2:]:
    for answer in json.load(open(path)):
        hosts.setdefault((path, answer["ip"]), []).append(answer)
names = sorted(hosts)
out = []
for n in range(600):
    first, second = pick.sample(names, 2)
    ports = sorted({a["port"] for a in hosts[second]} - {22})
    taken = set(pick.sample(ports, min(len(ports), pick.randint(1, 4))))
    made = [a for a in hosts[first] if a["port"] not in taken] + [a for a in hosts[second] if a["port"] in taken]
    if n % 2:  # its SSH server too, at another port
        made = [a for a in made if a["port"] != 2222] + [dict(a, port=2222) for a in hosts[second] if a["port"] == 22]
    out += [dict(a, ip="10.0.%d.%d" % (n >> 8, n & 255)) for a in made]
json.dump(out, open(sys.argv[1], "w"))
