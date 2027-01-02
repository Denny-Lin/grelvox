"""Compares two package versions the way dpkg does."""

import functools
import re


def parts(text):
    """Splits a version the way dpkg does: texts and numbers in turn."""
    return [(a, int(n or 0)) for a, n in re.findall(r"([^0-9]*)([0-9]*)", text)]


def order(char):
    return -1 if char == "~" else ord(char) if char.isalpha() else ord(char) + 256


def compare_part(a, b):
    a, b = parts(a), parts(b)
    for i in range(max(len(a), len(b))):
        (ta, na), (tb, nb) = (a[i] if i < len(a) else ("", 0)), (b[i] if i < len(b) else ("", 0))
        for j in range(max(len(ta), len(tb))):
            x, y = (order(ta[j]) if j < len(ta) else 0), (order(tb[j]) if j < len(tb) else 0)
            if x != y:
                return -1 if x < y else 1
        if na != nb:
            return -1 if na < nb else 1
    return 0


@functools.lru_cache(None)
def older(a, b):
    def split(v):
        epoch, _, rest = v.partition(":") if ":" in v else ("0", "", v)
        upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(epoch), upstream, revision

    a, b = split(a), split(b)
    if a[0] != b[0]:
        return a[0] < b[0]
    return (compare_part(a[1], b[1]) or compare_part(a[2], b[2])) < 0
