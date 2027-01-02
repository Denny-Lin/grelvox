"""Looks at new patch data before everybody gets it. Ends with 1 if something is wrong with it.

  python3 -I data/check.py NEW.json.gz [OLD.json.gz]

It has to be of today, to hold all four releases, and not to have lost much since the day before: a server that gives
half an answer must not make holes look closed.
"""
import datetime
import gzip
import json
import sys

SYSTEMS = ("jammy", "noble", "bookworm", "trixie")
KNOWN = {("jammy", "openssh", "CVE-2024-6387"): "1:8.9p1-3ubuntu0.10", ("noble", "openssh", "CVE-2024-6387"): "1:9.6p1-3ubuntu13.3",
         ("bookworm", "openssh", "CVE-2024-6387"): "1:9.2p1-2+deb12u3"}  # repairs that will never change


def counts(data):
    """{(release, what): how many}"""
    out = {}
    for system in SYSTEMS:
        about = data.get(system, {}).values()
        out[system, "packages"] = len(about)
        for what in ("fixed", "versions", "times", "made"):
            out[system, what] = sum(len(a.get(what, ())) for a in about)
    return out


def faults(new, old, today):
    for (system, source, cve), version in KNOWN.items():
        if new.get(system, {}).get(source, {}).get("fixed", {}).get(cve) != version:
            yield "%s is not repaired by %s %s in %s" % (cve, source, version, system)
    date = new.get("about", {}).get("date", "")
    if not (today - datetime.timedelta(days=1)).isoformat() <= date <= today.isoformat():
        yield "it is of %r, not of today" % date
    now, before = counts(new), counts(old)
    for what, n in now.items():
        if not n:
            yield "no %s for %s" % what[::-1]
        elif n < before[what] * 0.97:
            yield "only %d %s for %s, and %d the day before" % (n, what[1], what[0], before[what])


def main():
    new, old = (json.load(gzip.open(path)) if path else {} for path in (sys.argv[1:] + [""])[:2])
    found = list(faults(new, old, datetime.datetime.now(datetime.timezone.utc).date()))
    for fault in found:
        print("WRONG:", fault)
    print({"%s %s" % what: n for what, n in counts(new).items()})
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
