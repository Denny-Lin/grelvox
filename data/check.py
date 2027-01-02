"""Looks at new patch data before everybody gets it. Ends with 1 if something is wrong with it.

  python3 -I data/check.py NEW.json.gz [OLD.json.gz]

It has to be of today and to hold all four releases. Compared with the file before, no package may lose or change much,
because a server that gives half an answer must not make holes look closed. From one day to the next, a package loses
one or two entries at most.
"""
import datetime
import gzip
import json
import sys

SYSTEMS = ("jammy", "noble", "bookworm", "trixie")
NEEDED = ("fixed", "versions", "past", "made", "times", "secure")
PARTS = (*NEEDED, "notices", "pro", "dates", "built")
KNOWN = {("jammy", "openssh", "CVE-2024-6387"): "1:8.9p1-3ubuntu0.10", ("noble", "openssh", "CVE-2024-6387"): "1:9.6p1-3ubuntu13.3",
         ("bookworm", "openssh", "CVE-2024-6387"): "1:9.2p1-2+deb12u3"}  # repairs that will never change


def compare(name, now, before):
    """What is wrong with one list, seen from the one before"""
    lost = before - now
    if lost > max(2, before // 20) or (before > 1 and not now):
        yield "%s: only %d, and %d before" % (name, now, before)
    if -lost > max(100, before // 2):
        yield "%s: %d, and only %d before" % (name, now, before)


def faults(new, old, today):
    for (system, source, cve), version in KNOWN.items():
        if new.get(system, {}).get(source, {}).get("fixed", {}).get(cve) != version:
            yield "%s is not repaired by %s %s in %s" % (cve, source, version, system)
    date = new.get("about", {}).get("date", "")
    if not (today - datetime.timedelta(days=1)).isoformat() <= date <= today.isoformat():
        yield "it is of %r, not of today" % date
    for system in SYSTEMS:
        now, before = new.get(system, {}), old.get(system, {})
        for part in NEEDED:
            if not any(about.get(part) for about in now.values()):
                yield "%s: no %s at all" % (system, part)
        for source, was in before.items():
            if source not in now:
                yield "%s %s: is gone" % (system, source)
                continue
            for part in PARTS:
                yield from compare("%s %s %s" % (system, source, part), len(now[source].get(part) or ()), len(was.get(part) or ()))
            fixed = now[source]["fixed"]
            other = [cve for cve, version in was["fixed"].items() if fixed.get(cve, version) != version]
            if len(other) > max(5, len(was["fixed"]) // 10):
                yield "%s %s: %d of %d repairs have another version than before" % (system, source, len(other), len(was["fixed"]))
    lines, before = new.get("postgres lines", {}), old.get("postgres lines", {})
    if not lines:
        yield "no lines of PostgreSQL"
    for major, was in before.items():
        yield from compare("PostgreSQL " + major, len(lines.get(major, ())), len(was))


def main():
    new, old = (json.load(gzip.open(path)) if path else {} for path in (sys.argv[1:] + [""])[:2])
    found = list(faults(new, old, datetime.datetime.now(datetime.timezone.utc).date()))
    for fault in found[:40]:
        print("WRONG:", fault)
    print(len(found), "faults.", {system: "%d packages, %d repairs" % (len(new.get(system, {})), sum(len(a["fixed"]) for a in new.get(system, {}).values())) for system in SYSTEMS})
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
