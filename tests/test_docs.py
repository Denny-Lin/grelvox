"""Looks whether the pages about the JSON file and its description for programs name the same fields, and whether the links
between the pages lead somewhere.

python3 tests/test_docs.py
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*path):
    with open(os.path.join(ROOT, *path)) as file:
        return file.read()


def first_columns(text):
    """The fields that the tables of a page explain: what is in backquotes in the first column"""
    rows = re.findall(r"^\| ([^|]*) \|", text, re.M)
    return {name for row in rows for name in re.findall(r"`([a-z_]+)`", row)}


def sections(text):
    """{heading: text below it}"""
    parts = re.split(r"^## (.*)$", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def compare(name, said, real):
    """The fields that only one of both has"""
    for field in sorted(said - real):
        yield "%s names `%s`, which does not exist" % (name, field)
    for field in sorted(real - said):
        yield "%s does not explain `%s`" % (name, field)


def lost_links(name):
    """Links of this page to files that are not there"""
    for link in re.findall(r"\]\((?!https?:)([^)#]+)", read(name)):
        if not os.path.exists(os.path.join(ROOT, os.path.dirname(name), link)):
            yield "%s links to %s, which is not there" % (name, link)


def faults():
    schema = json.loads(read("docs", "output.schema.json"))
    whole = schema["properties"]
    finding, host = (set(whole[name]["items"]["properties"]) for name in ("findings", "hosts"))
    page = sections(read("docs", "output.md"))
    yield from compare("output.md", first_columns(page["The file"]), set(whole))
    words = {"certain", "likely", "inferred", "maybe"}  # the second table explains these
    yield from compare("output.md, A finding", first_columns(page["A finding"]) - words, finding)
    yield from compare("output.md, A host", first_columns(page["A host"]), host)
    unknown = first_columns(read("docs", "connect.md")) - finding - set(whole)
    yield from ("connect.md names `%s`, which does not exist" % field for field in sorted(unknown))
    pages = ["README.md"] + [os.path.join("docs", name) for name in sorted(os.listdir(os.path.join(ROOT, "docs")))]
    for name in pages:
        if name.endswith(".md"):
            yield from lost_links(name)


def main():
    wrong = list(faults())
    for fault in wrong:
        print("WRONG", fault)
    print(len(wrong), "faults in the pages")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
