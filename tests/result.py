"""Looks whether a result is as docs/output.schema.json says, and whether its fields fit together.

python3 tests/result.py RESULT.json...

This is for results of this version only: no other field may be there. Whoever reads results should let new fields pass.
"""

import collections
import datetime
import json
import os
import re
import sys

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "output.schema.json")) as its_file:
    SCHEMA = json.load(its_file)
KINDS = {
    "string": [str],
    "integer": [int],
    "number": [int, float],
    "boolean": [bool],
    "null": [type(None)],
    "object": [dict],
    "array": [list],
}
# Times are always in UTC and without parts of a second, so they can be compared as words.
TIMES = {"date": "%Y-%m-%d", "date-time": "%Y-%m-%dT%H:%M:%SZ"}


def is_time(value, form):
    try:
        return datetime.datetime.strptime(value, form).strftime(form) == value
    except ValueError:
        return False


PAGES = {"Ubuntu": "https://ubuntu.com/security/", "Debian": "https://security-tracker.debian.org/tracker/"}
SAME_PROGRAM = {993: 143, 995: 110, 465: 25, 636: 389, 15672: 5672, 749: 88}  # as in src/ports.c
# The name of a site, then the path, the question and the place in the page (RFC 3986)
LINK = r"https://[a-z\d-]+(\.[a-z\d-]+)+(/{0}*(\?({0}|\?)*)?(#({0}|\?)*)?)?".replace(
    "{0}", r"([\w.~!$&'()*+,;=:@/-]|%[\dA-Fa-f]{2})"
)


def is_link(value):
    return bool(re.fullmatch(LINK, value, re.A))


def is_formed(value, form):
    return is_link(value) if form == "uri" else is_time(value, TIMES[form])


def same(a, b):
    return type(a) is type(b) and a == b  # for Python, 1 is the same as True


def is_part(value, schema):
    """Whether those fields that the schema names are as it says"""
    return all(not list(unlike(value[name], one, name)) for name, one in schema["properties"].items())


def unlike(value, schema, place):
    """Where the value is not as the schema says. All fields that stand there must be there, and no other."""
    wanted = schema.get("type", [])
    kinds = [kind for name in ([wanted] if isinstance(wanted, str) else wanted) for kind in KINDS[name]]
    if kinds and type(value) not in kinds:
        yield "%s is of another type: %r" % (place, value)
    elif "enum" in schema and not any(same(value, one) for one in schema["enum"]):
        yield "%s cannot be %r" % (place, value)
    elif "const" in schema and not same(value, schema["const"]):
        yield "%s must be %r" % (place, schema["const"])
    elif isinstance(value, str) and not value.strip():
        yield "%s is empty" % place
    elif (
        kinds
        and type(value) in (int, float)
        and not schema.get("minimum", value) <= value <= schema.get("maximum", value)
    ):
        yield "%s is too small or too big: %r" % (place, value)
    elif isinstance(value, str) and "format" in schema and not is_formed(value, schema["format"]):
        yield "%s is no %s: %r" % (place, schema["format"], value)
    elif isinstance(value, dict):
        names = set(schema["properties"])
        if set(value) != names or names != set(schema["required"]):
            yield "%s has other fields" % place
            return
        for name, one in value.items():
            yield from unlike(one, schema["properties"][name], name)
        for rule in schema.get("allOf", ()):
            then = rule.get("then" if is_part(value, rule["if"]) else "else")
            if then and not is_part(value, then):
                yield "%s breaks a rule about %s" % (
                    place,
                    " and ".join([*rule["if"]["properties"], *then["properties"]]),
                )
    elif isinstance(value, list):
        for one in value:
            yield from unlike(one, schema["items"], "an entry of " + place)


def twice(names):
    return sorted(str(name) for name, number in collections.Counter(names).items() if number > 1)


def word_for(score):
    """The word that belongs to a score of CVSS 3"""
    steps = ((9, "critical"), (7, "high"), (4, "medium"), (0.1, "low"))
    return next((word for least, word in steps if score >= least), "negligible")


def finding_faults(one, hosts):
    place = one["host"], one["port"] or 0, one["protocol"] or "-", one["source_package"], one["cve"]
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", one["cve"], re.A):
        yield "%r is not the name of a CVE" % one["cve"]
    if one["id"] != "%s/%d/%s/%s/%s" % place:
        yield "the id says something else than the fields"
    if (one["severity"] is None) != (one["severity_from"] is None):
        yield "only one of severity and severity_from"
    if one["severity_from"] == "CVSS" and (one["cvss"] is None or word_for(one["cvss"]) != one["severity"]):
        yield "the score %s is not %s" % (one["cvss"], one["severity"])
    if one["severity"] is None and one["cvss"] is not None:
        yield "a score without its word"
    if one["host"] in hosts:
        yield from misfits(one, hosts[one["host"]])
    else:
        yield "its computer is not in the list"


def pages_of(system):
    """Where the pages about the CVEs of this system stand, or None if there is no such system"""
    return next((page for family, page in PAGES.items() if re.fullmatch(family + r" \d+(\.\d+)?", system, re.A)), None)


def misfits(one, host):
    """Where a finding and its computer do not fit"""
    place = one["port"], one["protocol"], one["source_package"]
    services = {(its["port"], its["protocol"], its["source_package"]): its for its in host["services"]}
    if host["system"] is None:
        yield "the system of its computer is not known"
    if place not in services:
        yield "its service is not in the list"
    elif not services[place]["judged"] or services[place]["version"] != one["version"]:
        yield "its service has another version, or nothing can be said about it"
    if (
        host["system"]
        and host["system"].startswith("Debian")
        and one["severity_from"] == "Ubuntu"
        and one["cvss"] is not None
    ):
        yield "the word of Ubuntu, although CVSS comes first on Debian"
    pages = pages_of(host["system"] or "")
    if pages and one["link"] != pages + one["cve"]:
        yield "the link is not the page about this CVE"
    if (one["certainty"] == "inferred" or one["probably_fixed"]) and host["updated_after"] is None:
        yield "nobody knows when its computer was updated"


def host_faults(one):
    """Where the fields of a computer do not fit together"""
    if one["system"] is not None and not pages_of(one["system"]):
        yield "there is no system %r" % one["system"]
    if (one["system"] is None) != (one["free_updates_until"] is None):
        yield "only one of the system and the end of its updates"
    if one["system"] is None and (one["updated_after"] or one["updated_before"]):
        yield "the days of a system that is not known"
    if one["system"] is None and any(service["judged"] for service in one["services"]):
        yield "a service is judged, but the system is not known"
    if not one["answered"] and (one["system"] or one["services"]):
        yield "something is known, but nothing answered"
    if one["untried_ports"] and one["finished"]:
        yield "finished, but not all ports were tried"
    after, before = one["updated_after"], one["updated_before"]
    if after and before and after > before:
        yield "updated after %s and before %s" % (after, before)
    if not set(one["unknown_ports"]) <= set(one["open_ports"]):
        yield "a port is unknown, but not open"
    if twice(one["open_ports"]) or twice(one["unknown_ports"]):
        yield "a port is there two times"
    if one["open_ports"] and not one["answered"]:
        yield "a port is open, but nothing answered"
    if (one["finished"] is False) != (one["not_finished_because"] is not None):
        yield "only one of not finished and the reason"
    places = [(service["port"], service["protocol"], service["source_package"]) for service in one["services"]]
    if twice(places):
        yield "a service is there two times"
    known = {port for port, protocol, _ in places if protocol == "tcp"}
    if known & set(one["unknown_ports"]):
        yield "a port is unknown, and its service is known"
    for port in set(one["open_ports"]) - set(one["unknown_ports"]) - known:
        if SAME_PROGRAM.get(port) not in known:
            yield "nothing is said about port %d" % port
    for service in one["services"]:
        if (service["port"] is None) != (service["protocol"] is None):
            yield "only one of port and protocol of a service"
        if service["protocol"] == "tcp" and service["port"] not in one["open_ports"]:
            yield "a service at port %s, which is not open" % service["port"]


def faults(result):
    """What is wrong, with the place"""
    other = list(unlike(result, SCHEMA, "the file"))
    if other:
        yield from other
        return
    hosts = {one["host"]: one for one in result["hosts"]}
    for name, ids in (("finding", result["findings"]), ("computer", result["hosts"])):
        for one in twice(one["id" if name == "finding" else "host"] for one in ids):
            yield "%s: this %s is there two times" % (one, name)
    if len({one["exploited"] is None for one in result["findings"]}) > 1:
        yield "the list of holes that are used in attacks is there, and is not there"
    for one in result["findings"]:
        yield from ("%s: %s" % (one["id"], fault) for fault in finding_faults(one, hosts))
    for one in result["hosts"]:
        yield from ("%s: %s" % (one["host"], fault) for fault in host_faults(one))


def no_field_twice(fields):
    """One of them would be lost, and nobody would hear of it"""
    if twice(name for name, _ in fields):
        raise ValueError("a field is there two times: %s" % twice(name for name, _ in fields))
    return dict(fields)


def faults_in(path):
    """A file that cannot be read must not hide the faults of the next ones"""
    try:
        with open(path, encoding="utf-8") as file:
            result = json.load(file, object_pairs_hook=no_field_twice)
    except (OSError, ValueError, RecursionError) as error:
        return ["cannot be read: %s" % error]
    return list(faults(result))


def main():
    if not sys.argv[1:]:
        sys.exit(__doc__)
    sys.stdout.reconfigure(errors="backslashreplace")
    number = 0
    for path in sys.argv[1:]:
        wrong = faults_in(path)
        number += len(wrong)
        for fault in wrong[:20]:
            print("WRONG", path, fault)
    print("%d results, %d faults" % (len(sys.argv) - 1, number))
    sys.exit(number > 0)


if __name__ == "__main__":
    main()
