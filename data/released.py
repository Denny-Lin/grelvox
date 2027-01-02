"""Makes data/released.json new: the version that each release had of each package when it came out, or null.

  python3 -I data/released.py data/released.json

Needed after a change to data/sources.txt and for a new release. Without it lab/patches.py works as well, but gets the
lists of all packages again each day. .github/workflows/released.yml runs this and keeps the file to copy it from there.
Ends with 1 if a release has a new package that should stand in data/sources.txt, such as php8.6.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lab"))
import patches  # noqa: E402
import see  # noqa: E402


# Servers that have the number of their version in the name of the package. If the patch data lacks such a name, the program
# thinks that the package comes from another release.
NUMBERED = r"(?:firebird|mariadb-|mysql-|php|postgresql-|tomcat)\d+(?:\.\d+)?"


def new_names(sources, wanted):
    """Those of these packages that data/sources.txt lacks"""
    return sorted(source for source in sources if re.fullmatch(NUMBERED, source) and source not in wanted)


def main():
    with open(os.path.join(HERE, "sources.txt")) as file:
        wanted = sorted(file.read().split())
    out, lacks = {}, []
    for system in sorted(see.SYSTEMS):
        known = patches.at_release(system)
        lacks += ["%s, which %s has" % (source, system) for source in new_names(known, wanted)]
        out[system] = {source: known.get(source) for source in wanted}
        print(
            system, "had", sum(version is not None for version in out[system].values()), "of", len(wanted), "packages"
        )
    with open(sys.argv[1], "w") as file:
        json.dump(out, file, indent=0)
        file.write("\n")
    if lacks:
        sys.exit("WRONG: data/sources.txt lacks " + "; ".join(lacks))


if __name__ == "__main__":
    main()
