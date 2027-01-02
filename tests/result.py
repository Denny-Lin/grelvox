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


def is_link(value):
    """Whether it has the name of a site, and then only letters that may stand in a link"""
    return bool(
        re.fullmatch(r"https://[a-z\d-]+(\.[a-z\d-]+)+(/([\w.~!$&'()*+,;=:@/?#-]|%[\dA-Fa-f]{2})*)?", value, re.A)
    )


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


def finding_faults(one, hosts):
    place = one["host"], one["port"] or 0, one["protocol"] or "-", one["source_package"], one["cve"]
    if one["id"] != "%s/%d/%s/%s/%s" % place:
        yield "the id says something else than the fields"
    if (one["severity"] is None) != (one["severity_from"] is None):
        yield "only one of severity and severity_from"
    if one["host"] not in hosts:
        yield "its computer is not in the list"
    elif hosts[one["host"]]["system"] is None:
        yield "the system of its computer is not known"


def host_faults(one):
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
    for one in result["findings"]:
        yield from ("%s: %s" % (one["id"], fault) for fault in finding_faults(one, hosts))
    for one in result["hosts"]:
        yield from ("%s: %s" % (one["host"], fault) for fault in host_faults(one))


def main():
    if not sys.argv[1:]:
        sys.exit(__doc__)
    number = 0
    for path in sys.argv[1:]:
        with open(path) as file:
            wrong = list(faults(json.load(file)))
        number += len(wrong)
        for fault in wrong[:20]:
            print("WRONG", path, fault)
    print("%d results, %d faults" % (len(sys.argv) - 1, number))
    sys.exit(number > 0)


if __name__ == "__main__":
    main()
