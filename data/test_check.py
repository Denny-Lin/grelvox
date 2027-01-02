"""Breaks good patch data in many ways and looks whether data/check.py notices. Ends with 1 if it does not. The data is made
up, so it is the same each day: see data/example.py."""

import datetime
import functools
import gzip
import json
import os
import pickle
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check  # noqa: E402
import example  # noqa: E402
import older  # noqa: E402

MADE = pickle.dumps(example.make())


def fresh():
    """The good data once more. This is the fastest way to get a copy."""
    return pickle.loads(MADE)


def empty(part, *sources):
    def change(data):
        for system in check.SYSTEMS:
            for source in sources or data[system]:
                if part in data[system].get(source, {}):
                    data[system][source][part] = {}

    return change


def with_updates(packages):
    """The names of those that had an update"""
    return [
        source for source, about in sorted(packages.items()) if source != "linux" and len(about.get("past") or ()) > 1
    ]


def kernel_holes(number):
    """A new kernel repairs so many more, and none of them has a score yet."""

    def change(data):
        for system in check.SYSTEMS:
            fixed = data[system]["linux"]["fixed"]
            fixed.update(dict.fromkeys(("CVE-1999-%d" % i for i in range(number)), check.newest(fixed.values())))

    return change


def no_scores(data):
    data["severity"] = {
        cve: [word, score if cve == "CVE-2024-6387" else None] for cve, (word, score) in data["severity"].items()
    }


def few(data):
    """A package loses a tenth of its repairs."""
    fixed = data["jammy"]["apache2"]["fixed"]
    for cve in list(fixed)[: len(fixed) // 10 + 1]:
        del fixed[cve]


def zero(data):
    for source, about in data["trixie"].items():
        if source != "openssh":
            about["fixed"] = dict.fromkeys(about["fixed"], "0:0")


def many(data):
    data["noble"]["nginx"]["fixed"].update({"CVE-1999-%d" % i: "9" for i in range(200)})


def each(part, change):
    """Does something to this part of every package."""

    def all_of_them(data):
        for system in check.SYSTEMS:
            for about in data[system].values():
                if about.get(part):
                    about[part] = change(about[part])

    return all_of_them


def newest(fixed):
    """Without the newest repairs, but not more of them than one package may lose"""
    return dict(sorted(fixed.items())[: -max(1, min(2, len(fixed) - 1))]) if len(fixed) > 1 else fixed


def few_zero(fixed):
    return {**fixed, **dict.fromkeys(list(fixed)[:5], "0:0")}


def replaced(data):
    """Ubuntu puts a second update in the place of the first."""
    about = data["jammy"]["dovecot"]
    last = about["fixed"][max(about["fixed"])]
    about["versions"] = [*about["versions"], last + ".1"]
    about["fixed"] = {cve: last + ".1" if version == last else version for cve, version in about["fixed"].items()}


def taken_back(data):
    """A package loses its last update, and the repairs of that name the one before."""
    about = data["bookworm"]["haproxy"]
    last = check.newest(about["past"])
    about["past"] = [version for version in about["past"] if version != last]
    before = check.newest(about["past"])
    about["fixed"] = {cve: before if version == last else version for cve, version in about["fixed"].items()}


def older_repair(data):
    """Every repair of a package names the first update that there was, so nearly all computers seem to have them."""
    about = data["jammy"]["apache2"]
    about["fixed"] = dict.fromkeys(about["fixed"], "2.4.52-1ubuntu4.1")


def some_older(data):
    """The same for a few repairs in many packages"""
    left = 40
    for about in data["bookworm"].values():
        first = next(
            (v for v in about.get("past") or () if all(v == w or check.older(v, w) for w in about["past"])), None
        )
        for cve in [cve for cve, version in about["fixed"].items() if first and check.older(first, version)][
            : min(2, left)
        ]:
            about["fixed"][cve] = first
            left -= 1


def few_everywhere(data):
    """A dozen packages lose one repair each."""
    for about in [
        about for source, about in sorted(data["bookworm"].items()) if len(about["fixed"]) > 2 and source != "linux"
    ][:12]:
        del about["fixed"][max(about["fixed"])]


def before(number, repairs=2, **days):
    """The state of some days ago: the newest version of some packages and its repairs are gone."""

    def change(data):
        data["about"].update(days)
        for system in check.SYSTEMS:
            for source in with_updates(data[system])[:number]:
                about = data[system][source]
                last = check.newest(about["past"])
                for part in ("past", "versions"):
                    about[part] = [version for version in about[part] if version != last]
                for cve in [cve for cve, version in about["fixed"].items() if version == last][:repairs]:
                    del about["fixed"][cve]

    return change


def no_package(repairs, number=1):
    """Some packages with so many repairs are gone in one release."""

    def change(data):
        for source in [source for source, about in sorted(data["jammy"].items()) if len(about["fixed"]) == repairs][
            :number
        ]:
            del data["jammy"][source]

    return change


def seconds(data, days):
    """The noon so many days after the day of the file, as the clock of a computer counts"""
    noon = datetime.datetime.fromisoformat(data["about"]["date"] + "T12:00:00+00:00")
    return int((noon + datetime.timedelta(days=days)).timestamp())


def to_come(part, days):
    """One version will come after so many days."""

    def change(data):
        about = data["jammy"]["openssh"]
        about[part] = {**about[part], about["past"][0]: seconds(data, days)}

    return change


def kernel(data):
    """A new kernel repairs most of its open holes at once."""
    about = data["noble"]["linux"]
    about["versions"] = [*about["versions"], "6.8.0-999.999"]
    about["fixed"] = {**about["fixed"], **dict.fromkeys(about["open"], "6.8.0-999.999")}
    about["open"] = []


def other_kernel(data):
    """Another kernel comes in the place of the last one."""
    about = data["noble"]["linux"]
    last = max(about["fixed"].values(), key=list(about["fixed"].values()).count)
    about["versions"] = [*about["versions"], last + ".1"]
    about["fixed"] = {cve: last + ".1" if version == last else version for cve, version in about["fixed"].items()}


def two_each(data):
    """Some packages lose the newest repairs, but the versions are still there."""
    for source in ("apache2", "bind9", "openssh", "nginx", "openssl"):
        about = data["jammy"][source]
        about["versions"] = [*about["versions"], *about["fixed"].values()]
        for cve in sorted(about["fixed"])[-2:]:
            if cve != "CVE-2024-6387":
                del about["fixed"][cve]


def some_back(number, *sources):
    """Repairs of some packages name the release again."""

    def change(data):
        for source in sources:
            about = data["jammy"][source]
            first = min(about["past"], key=functools.cmp_to_key(lambda a, b: -1 if check.older(a, b) else 1))
            for cve in [
                cve for cve in sorted(about["fixed"])[::-1] if cve != "CVE-2024-6387" and about["fixed"][cve] != first
            ][:number]:
                about["fixed"][cve] = first

    return change


def several(*changes):
    def change(data):
        for one in changes:
            one(data)

    return change


def older_package(data):
    """The newest version of one package is not there yet, and its repairs name the one before."""
    about = data["bookworm"]["openssh"]
    last = check.newest(about["past"])
    for part in ("past", "versions"):
        about[part] = [version for version in about[part] if version != last]
    for part in ("made", "times", "secure"):
        about[part].pop(last, None)
    about["fixed"] = {
        cve: check.newest(about["past"]) if version == last else version for cve, version in about["fixed"].items()
    }


def newest_everywhere(data):
    """Every repair of a package names its last version, so nobody seems to have them."""
    about = data["jammy"]["apache2"]
    about["fixed"] = dict.fromkeys(about["fixed"], check.newest(about["past"]))


def new_postgres(data, system="jammy", source="postgresql-14", version="14.99-0ubuntu0.22.04.1"):
    """A new version came, and no site told its line."""
    about = data[system][source]
    for part in ("past", "versions"):
        about[part] = [*about[part], version]


def pro_kernel(data):
    """After the free updates there are only kernels of Ubuntu Pro."""
    kernels = {"CVE-1999-%d" % i: "5.15.0-999.999+esm1" for i in range(900)}
    data["jammy"]["linux"]["pro"] = {**data["jammy"]["linux"].get("pro", {}), **kernels}


def paid(data):
    """Most open holes are repaired for Ubuntu Pro."""
    for source, about in data["jammy"].items():
        about["pro"] = {
            **about.get("pro", {}),
            **dict.fromkeys(about["open"] if source == "linux" else [], "5.15.0-999.999+esm1"),
        }
        about["open"] = [] if source == "linux" else about["open"]


def some_lost(number, least=3):
    """So many packages lose one repair each, but no version."""

    def change(data):
        for about in [
            about
            for source, about in sorted(data["bookworm"].items())
            if len(about["fixed"]) >= least and source != "linux"
        ][:number]:
            cve = max(about["fixed"])
            about["versions"] = [*about["versions"], about["fixed"].pop(cve)]

    return change


def one_each(part, number, value=None, least=60):
    """So many packages lose the first entry of a part, or have another value there."""

    def change(data):
        for about in [
            about
            for source, about in sorted(data["bookworm"].items())
            if len(about.get(part) or ()) >= least
            and source != "linux"
            and not (value and {*about[part].values()} == {value(about)})
        ][:number]:
            first = min(about[part])
            if value:
                about[part][max(cve for cve in about[part] if about[part][cve] != value(about))] = value(about)
            elif isinstance(about[part], dict):
                del about[part][first]
            else:
                about[part].remove(first)

    return change


def first_repairs(data, number=150):
    """A package that had one repair gets many."""
    about = data["noble"]["tomcat10"]
    about["fixed"] = {**about["fixed"], **{"CVE-1999-%d" % i: max(about["versions"]) for i in range(number)}}


def withdrawn(data):
    """The newest update of a package with its nine repairs"""
    about = data["jammy"]["openssh"]
    last = about["past"][0] if len(about["past"]) == 1 else check.newest(about["past"])
    for part in ("past", "versions"):
        about[part] = [version for version in about[part] if version != last]
    for cve in [cve for cve in sorted(about["fixed"])[::-1] if cve != "CVE-2024-6387"][:9]:
        del about["fixed"][cve]


def other_times(data):
    """Eight versions of a package came an hour later."""
    about = data["jammy"]["openssh"]["times"]
    about.update({version: about[version] + 3600 for version in sorted(about)[:8]})


def other_repairs(data):
    """Nearly all repairs of a package come with its last version."""
    about = data["jammy"]["openssh"]
    about["fixed"] = {
        cve: version if cve == "CVE-2024-6387" else check.newest(about["past"])
        for cve, version in about["fixed"].items()
    }


def attacked(data, number):
    data["exploited"] = [*data["exploited"], *["CVE-1999-%d" % i for i in range(number)]]


def young(data, version="6.8.0-31.31"):
    """A new release: one kernel has all repairs."""
    about = data["noble"]["linux"]
    about["versions"] = [*about["versions"], version]
    about["fixed"] = dict.fromkeys(about["fixed"], version)


def last_of(about):
    return check.newest(about.get("past") or about["versions"])


def first_of(about):
    return min(about["versions"], key=functools.cmp_to_key(lambda a, b: check.older(b, a) - check.older(a, b)))


def rated(change):
    return lambda data: data.update(
        severity={
            cve: change(i, *about) if cve != "CVE-2024-6387" else about
            for i, (cve, about) in enumerate(data["severity"].items())
        }
    )


def ago(data, key, days):
    return (datetime.date.fromisoformat(data["about"][key]) - datetime.timedelta(days=days)).isoformat()


def affects_nobody(data):
    """Every hole without a repair is said to be none."""
    for about in data["bookworm"].values():
        about["open"] = []


def minor(data):
    """PostgreSQL brings new versions, which mostly stand on a line that was there before."""
    for lines in data["postgres lines"].values():
        lines[list(lines)[-1]] = [*lines[list(lines)[-1]], 99]
    data["postgres lines"]["17"]["9999"] = [100]


def day(data):
    """What a usual day brings"""
    linux = data["trixie"]["linux"]["fixed"]
    for cve in list(linux)[:2]:
        del linux[cve]
    data["bookworm"]["samba"]["fixed"]["CVE-1999-1"] = "2:4.17.12+dfsg-0+deb12u9"
    data["bookworm"]["samba"]["versions"] = [*data["bookworm"]["samba"]["versions"], "2:4.17.12+dfsg-0+deb12u9"]


GOOD = {
    "another rating of a known hole": lambda data: data["severity"].update({"CVE-2024-6387": ["critical", 9.1]}),
    "many kernels of Ubuntu Pro": pro_kernel,
    "open holes that Ubuntu Pro repairs": paid,
    "a hundred other ratings": rated(lambda i, word, score: [word, 1.1] if i < 100 else [word, score]),
    "three repairs less": some_lost(3),
    "ten repairs of the kernel less": lambda data: [
        data["bookworm"]["linux"]["fixed"].pop(cve) for cve in sorted(data["bookworm"]["linux"]["fixed"])[:10]
    ],
    "one version withdrawn": before(1, repairs=0),
    "five repairs of a package went back": some_back(5, "apache2"),
    "ten in some packages": some_back(5, "apache2", "bind9"),
    "a kernel that repairs much": kernel,
    "another kernel in its place": other_kernel,
    "another site that is a day behind": lambda data: data["about"].update(
        {key: ago(data, key, 1) for key in ("newest", "debian")}
    ),
    "nothing changed": lambda data: None,
    "a usual day": day,
    "twenty thousand repairs of the kernel without a score": kernel_holes(20000),
    "an update that was replaced": replaced,
    "new versions of PostgreSQL": minor,
    "a new PostgreSQL that has no lines": lambda data: (new_postgres(data), data["postgres lines"].update({"14": {}})),
}
BROKEN = {
    "the newest repairs of every package gone": each("fixed", newest),
    "five repairs of every package 0:0": each("fixed", few_zero),
    "packages with one repair lose it": each("fixed", lambda fixed: {} if len(fixed) == 1 else fixed),
    "other names in past": each("past", lambda past: ["9:%d" % i for i, _ in enumerate(past)]),
    "other names in versions": each("versions", lambda versions: ["9:%d" % i for i, _ in enumerate(versions)]),
    "secure all null": each("secure", dict.fromkeys),
    "times all 1": each("times", lambda times: dict.fromkeys(times, 1)),
    "no repairs of openssl": empty("fixed", "openssl"),
    "no repairs of four packages": empty("fixed", "openssl", "nginx", "bind9", "dovecot"),
    "a tenth less of apache2": few,
    "all versions 0:0": zero,
    "too much": many,
    **{"no " + part: empty(part) for part in check.PARTS},
    "no nginx": lambda data: data["jammy"].pop("nginx"),
    "no trixie": lambda data: data.pop("trixie"),
    "no lines of PostgreSQL": lambda data: data.pop("postgres lines"),
    "a PostgreSQL less": lambda data: data["postgres lines"].pop("14"),
    "a PostgreSQL loses its lines": lambda data: data["postgres lines"].update({"14": {}}),
    "every PostgreSQL loses its lines": lambda data: (
        new_postgres(data),
        data["postgres lines"].update(dict.fromkeys(data["postgres lines"], {})),
    ),
    "nothing about the lines of a PostgreSQL": lambda data: data["postgres lines"].pop("18"),
    "less lines of PostgreSQL": lambda data: data["postgres lines"]["14"].popitem(),
    "an invented line of PostgreSQL": lambda data: data["postgres lines"].update(
        {"17": {"1": [0], "2": [1], "3": [2], "4": [3]}}
    ),
    "repairs of apache2 in an old version": older_repair,
    "a few repairs in old versions": some_older,
    "nothing new from Ubuntu": lambda data: data["about"].update(newest="2026-06-01"),
    "nothing new from Debian": lambda data: data["about"].update(debian="2026-06-01"),
    "Ubuntu of a week ago": lambda data: data["about"].update(newest=ago(data, "newest", 7)),
    "Debian of a week ago": lambda data: data["about"].update(debian=ago(data, "debian", 7)),
    "the state of some days ago": before(5),
    "a day that will come from Debian": lambda data: data["about"].update(debian=ago(data, "debian", -40)),
    "a version and its repairs gone": before(1),
    "two repairs less in some packages": two_each,
    "six repairs of a package went back": some_back(6, "apache2"),
    "eleven repairs went back": several(some_back(5, "apache2", "bind9"), some_back(1, "nginx")),
    "a package of the day before": older_package,
    "three repairs in some packages went back": some_back(3, "apache2", "bind9", "openssh", "nginx"),
    "the newest versions of three packages gone": before(3, repairs=0),
    "one version and a day less": lambda data: before(
        1, repairs=0, newest=ago(data, "newest", 1), debian=ago(data, "debian", 1)
    )(data),
    "the state of yesterday": lambda data: before(1, newest=ago(data, "newest", 1), debian=ago(data, "debian", 1))(
        data
    ),
    "the last update of a package taken back": taken_back,
    "all repairs in the newest version": newest_everywhere,
    "a new PostgreSQL without its line": new_postgres,
    "the same in Debian": lambda data: new_postgres(data, "trixie", "postgresql-17", "17.99-0+deb13u1"),
    "a version of next year": lambda data: data["bookworm"]["samba"]["times"].update(
        {max(data["bookworm"]["samba"]["times"]): seconds(data, 400)}
    ),
    "a tenth of the severities gone": rated(lambda i, word, score: [None, None] if i % 10 == 0 else [word, score]),
    "five repairs less": some_lost(5),
    "one version less in forty packages": one_each("versions", 40, least=3),
    "a repair in many packages went back": one_each("fixed", 28, first_of, least=3),
    "all holes critical": rated(lambda i, word, score: ["critical", score]),
    "all scores the same": rated(lambda i, word, score: [word, 5.1]),
    "every hole used in attacks": lambda data: data.update(exploited=sorted({*data["exploited"], *data["severity"]})),
    "no severity": lambda data: data.pop("severity"),
    "no list of attacks": lambda data: data.pop("exploited"),
    "a short list of attacks": lambda data: data.update(exploited=["CVE-2023-44487"]),
    "no words of Ubuntu": lambda data: data.update(
        severity={
            **{cve: [None, score] for cve, (_, score) in data["severity"].items()},
            "CVE-2024-6387": ["high", 8.1],
        }
    ),
    "a third of the scores gone": lambda data: data.update(
        severity={
            cve: [word, score if i % 3 or cve == "CVE-2024-6387" else None]
            for i, (cve, (word, score)) in enumerate(data["severity"].items())
        }
    ),
    "another severity of a known hole": lambda data: data["severity"].update({"CVE-2024-6387": ["low", 8.1]}),
    "one repair less in many packages": few_everywhere,
    "no hole without a repair": affects_nobody,
    "one repair with the version 0": lambda data: data["bookworm"]["samba"]["fixed"].update({"CVE-1999-2": "0"}),
    "no date": lambda data: data.pop("about"),
    "an old date": lambda data: data["about"].update(date="2026-01-01"),
    "nothing": lambda data: data.clear(),
}
# what the fault must say, where another rule finds one as well
WORDS = {
    "the last update of a package taken back": "went back, and its version",
    "every PostgreSQL loses its lines": "no lines of PostgreSQL",
    "nothing about the lines of a PostgreSQL": "nothing about its lines",
    "a PostgreSQL loses its lines": "its lines are gone",
    "a new PostgreSQL without its line": "no line for version",
    "less lines of PostgreSQL": "a version is gone from its line",
    "a tenth less of apache2": "apache2 fixed: 7 of",
    "a package of the day before": "its newest version is gone",
    "a tenth of the severities gone": "severities are gone",
}


def try_older(now, before, ends=(0, 0)):
    """How data/older.py ends if the older program finds so much in the new file and in the one before (None: there is none),
    and "ends" with these codes"""
    with tempfile.TemporaryDirectory() as folder:
        program, *files = (os.path.join(folder, name) for name in ("program", "answers", "new", "old"))
        with open(program, "w") as file:
            file.write('#!/bin/sh\ncp "$3" "$7"\ncase "$3" in */new) exit %d ;; esac\nexit %d\n' % ends)
        os.chmod(program, 0o700)
        for path, number in zip(files, (0, now, before or 0)):
            with open(path, "w") as file:
                json.dump({"hosts": [{"host": "a", "system": "Debian 12"}], "findings": [{"host": "a"}] * number}, file)
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "older.py")
        files = files[:2] if before is None else files
        return subprocess.run([sys.executable, "-I", script, program, *files], capture_output=True).returncode


def try_check(change, *accept, is_first=False, is_old=False, before=None):
    """How data/check.py ends, and what it says, if the file of today has a change. "is_first": there is none of yesterday.
    "is_old": that one has the change too. "before": that one has this change"""
    days = [datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=i) for i in (0, 1)]
    with tempfile.TemporaryDirectory() as folder:
        paths = [os.path.join(folder, name) for name in ("new.json.gz", "old.json.gz")]
        for path, day_of_file in zip(paths, days):
            data = fresh()
            data["about"] = dict.fromkeys(data["about"], day_of_file.isoformat())
            if is_old or day_of_file == days[0]:
                change(data)
            elif before:
                before(data)
            with gzip.open(path, "wt", compresslevel=1) as file:
                json.dump(data, file)
        done = subprocess.run(
            [sys.executable, "-I", check.__file__, *paths[: 1 if is_first else 2], *accept],
            capture_output=True,
            text=True,
        )
    return done.returncode, done.stdout


def with_repairs(number):
    """Samba of Ubuntu 22.04 has only so many repairs"""

    def change(data):
        samba = data["jammy"]["samba"]
        samba["fixed"] = dict(list(samba["fixed"].items())[:number])

    return change


def count_wrong_accepts():
    """What "accept" lets through, and what it does not, as docs/maintenance.md says"""
    wrong = 0
    no_lines = lambda data: data["postgres lines"].update({"14": {}})  # noqa: E731
    for name, change, before, alone, accepted in (
        ("a server loses its only repair", with_repairs(0), with_repairs(1), 0, 0),
        ("a server loses both repairs", with_repairs(0), with_repairs(2), 1, 0),
        ("a server loses all three", with_repairs(0), with_repairs(3), 1, 1),
        ("another package loses all", lambda data: data["jammy"]["curl"].update(fixed={}), None, 1, 1),
        ("another package is gone", lambda data: data["jammy"].pop("curl"), None, 1, 0),
        ("a server is gone", lambda data: data["jammy"].pop("samba"), None, 1, 1),
        ("a PostgreSQL loses all its lines", no_lines, None, 1, 0),
        ("a new PostgreSQL has no line", new_postgres, None, 1, 1),
    ):
        ends = [try_check(change, *accept, before=before)[0] for accept in ((), ("accept",))]
        right = ends == [alone, accepted]
        wrong += not right
        print("ok   " if right else "WRONG", "alone and with accept:", name, "" if right else ends)
    return wrong


def count_wrong_rules(today):
    """How often the rules for the main servers and for young releases are wrong"""
    wrong = {}
    for name, system, source, is_fine in (
        ("an old release without a server", "jammy", "samba", False),
        ("a new release of Debian without a server", "trixie", "samba", False),
        ("a new release of Ubuntu without a server", "resolute", "samba", True),
        ("a whole release", "jammy", None, True),
    ):
        data, before = fresh(), fresh()
        data[system].pop(source, None)
        del before[system]
        found = [fault for fault in check.faults(data, before, today) if "no repairs of" in fault]
        wrong[name + " is added"] = is_fine == bool(found)
    for number, is_fine in ((2, True), (3, False)):
        data, before = fresh(), fresh()
        fixed = before["jammy"]["squid"]["fixed"]
        before["jammy"]["squid"]["fixed"] = dict(list(fixed.items())[:number])
        data["jammy"]["squid"]["fixed"] = {}
        wrong["all %d repairs are taken back" % number] = is_fine == bool(list(check.unrepaired(data, before, today)))
    for system, is_fine in (("resolute", True), ("trixie", False)):
        found = [fault for fault in check.size(system, {}, today) if fault.endswith("packages")]
        wrong["%s with few packages" % system] = is_fine == bool(found)
    # OpenSSH got its first repair in Ubuntu 22.04 after 459 days
    released = datetime.date.fromisoformat(check.SYSTEMS["resolute"].released)
    young = [check.is_young("resolute", released + datetime.timedelta(days=days)) for days in (0, 540, 729, 730)]
    wrong["how long a release is young"] = young != [True, True, True, False]
    for name, is_wrong in wrong.items():
        print("WRONG" if is_wrong else "ok   ", name)
    return sum(wrong.values())


def main():
    good, today = fresh(), example.DAY
    missed = 0
    for name, change in {**GOOD, **BROKEN}.items():
        data = fresh()
        change(data)
        found = [fault for fault in check.faults(data, good, today) if WORDS.get(name, "") in fault]
        right = bool(found) == (name in BROKEN)
        missed += not right
        print("ok   " if right else "WRONG", name, "-", found[0] if found else "no fault")
    some = {"Ubuntu 22.04": 1000, "Debian 12": 100}
    for name, today_finds, day_before, wrong in (
        ("as before", some, some, False),
        ("no file before", some, {}, False),
        ("a little less", {**some, "Debian 12": 91}, some, False),
        ("one more system", {**some, "Debian 13": 1}, some, False),
        ("the older program refuses it", None, some, True),
        ("the same without a file before", None, {}, True),
        ("the older program refuses the file before", some, None, True),
        ("nothing is found", {}, {}, True),
        ("less for one system", {**some, "Debian 12": 89}, some, True),
        ("nothing for one system", {"Ubuntu 22.04": 1000}, some, True),
    ):
        said = older.fault(today_finds, day_before)
        missed += bool(said) != wrong
        print("ok   " if bool(said) == wrong else "WRONG", "the older program:", name, "-", said or "no fault")
    for name, tried, end in (
        ("as before", (100, 100), 0),
        ("some computers were not finished", (100, 100, (3, 3)), 0),
        ("less", (89, 100), 1),
        ("it ends with an error", (100, 100, (1, 1)), 1),
        ("only the new file is refused", (100, 100, (2, 0)), 1),
        ("only the file before is refused", (100, 100, (0, 2)), 1),
        ("the file before has nothing", (100, 0), 0),
        ("there is no file before", (100, None), 0),
    ):
        right = try_older(*tried) == end
        missed += not right
        print("ok   " if right else "WRONG", "the trial with an older program:", name)
    first = {
        **{"no " + part: (empty(part), "no %s at all" % part) for part in check.NEEDED},
        "no lines of PostgreSQL": (lambda data: data.pop("postgres lines"), "no lines"),
        "a kernel with few repairs": (
            lambda data: data["noble"]["linux"].update(fixed=dict(list(data["noble"]["linux"]["fixed"].items())[:99])),
            "noble: only",
        ),
        "no samba": (lambda data: data["noble"].pop("samba"), "noble: no repairs of samba"),
        "no repairs of two servers": (empty("fixed", "nginx", "squid"), "jammy: no repairs of nginx, squid"),
        "most packages are gone": (
            lambda data: data.update(jammy={name: data["jammy"][name] for name in ("linux", *check.SERVERS)}),
            "jammy: only 10 of",
        ),
        "another repair of openssh": (
            lambda data: data["noble"]["openssh"]["fixed"].update({"CVE-2024-6387": "1:1"}),
            "is not repaired by",
        ),
        "an old entry from Ubuntu": (
            lambda data: data["about"].update(newest=ago(data, "newest", 40)),
            "last entry from Ubuntu",
        ),
        "an old entry from Debian": (
            lambda data: data["about"].update(debian=ago(data, "debian", 40)),
            "last entry from Debian",
        ),
        "a day that will come": (lambda data: data["about"].update(date="2099-01-01"), "not of today"),
        "no words of Ubuntu": (
            lambda data: data.update(severity={cve: [None, score] for cve, (_, score) in data["severity"].items()}),
            "too few CVEs have a word",
        ),
        "no scores": (
            lambda data: data.update(severity={cve: [word, None] for cve, (word, _) in data["severity"].items()}),
            "too few CVEs have a score",
        ),
        "no scores for Debian": (
            lambda data: data.update(
                severity={
                    cve: about
                    for cve, about in data["severity"].items()
                    if any(cve in of["fixed"] for of in data["jammy"].values())
                }
            ),
            "bookworm: too few CVEs have a score",
        ),
        "an odd score": (
            lambda data: data["severity"].update({"CVE-2024-6387": ["high", None]}),
            "the severity of CVE-2024-6387",
        ),
        "an old list of attacks": (
            lambda data: data["exploited"].remove("CVE-2023-44487"),
            "not in the list of attacks",
        ),
    }
    for name, (change, words) in first.items():  # here nothing can be compared
        data = fresh()
        change(data)
        right = any(words in fault for fault in check.faults(data, {}, today))
        missed += not right
        print("ok   " if right else "WRONG", "the first file:", name)
    for name, days, change, fine in (
        ("twelve repairs less after five days", 5, some_lost(12), True),
        ("twelve after two", 2, some_lost(12), False),
        ("a version withdrawn for four days", 4, before(1, repairs=1), True),
        ("two versions withdrawn for a month", 30, before(2, repairs=1), False),
        ("the state of some days ago after a month", 30, before(5), False),
        ("three packages went back after four days", 4, before(3, repairs=0), True),
        ("four packages went back after a month", 30, before(4, repairs=0), False),
        ("three packages went back after three days", 3, before(3, repairs=0), False),
        ("eight repairs of a package went back after four days", 4, some_back(8, "apache2"), True),
        ("after three days", 3, some_back(8, "apache2"), False),
        (
            "sixteen repairs went back in three days",
            3,
            several(some_back(5, "apache2", "bind9", "nginx"), some_back(1, "openssh")),
            False,
        ),
        ("fifteen repairs went back in three days", 3, some_back(5, "apache2", "bind9", "nginx"), True),
        ("in two days", 2, some_back(5, "apache2", "bind9", "nginx"), False),
        ("fifteen after a month", 30, some_back(15, "apache2"), False),
        ("an update withdrawn with nine repairs for a week", 7, withdrawn, True),
        ("for two days", 2, withdrawn, False),
        ("eight other times in two days", 2, other_times, True),
        ("in one day", 1, other_times, False),
        ("other repairs of a package in two days", 2, other_repairs, True),
        ("other repairs in one day", 1, other_repairs, False),
        ("a program that is new for the data", 1, first_repairs, False),
        ("the same after two days", 2, first_repairs, True),
        ("much more after a month", 30, lambda data: first_repairs(data, 800), False),
        ("all holes critical after a month", 30, rated(lambda i, word, score: ["critical", score]), False),
        (
            "many other words in two days",
            2,
            rated(lambda i, word, score: ["negligible", score] if i % 12 == 0 else [word, score]),
            True,
        ),
        (
            "the same in one day",
            1,
            rated(lambda i, word, score: ["negligible", score] if i % 12 == 0 else [word, score]),
            False,
        ),
        ("thirty new attacks in two days", 2, lambda data: attacked(data, 30), True),
        ("thirty in one day", 1, lambda data: attacked(data, 30), False),
        ("seventy versions less in three days", 3, one_each("versions", 70, least=3), True),
        ("seventy in two days", 2, one_each("versions", 70, least=3), False),
        ("a package whose only hole was taken back four days ago", 4, no_package(1), True),
        ("three days ago", 3, no_package(1), False),
        ("two such packages", 30, no_package(1, 2), False),
        ("a package with more repairs gone", 30, no_package(2), False),
        ("twenty-eight repairs less after a week", 7, some_lost(28), True),
        ("after six days", 6, some_lost(28), False),
        ("a version withdrawn for three days", 3, before(1, repairs=1), False),
        ("a file before without a day", None, lambda data: None, True),
        ("seven repairs went back in two days", 2, one_each("fixed", 9, first_of, least=3), True),
        (
            "a hundred and ten repairs with other versions in two days",
            2,
            one_each("fixed", 110, last_of, least=1),
            True,
        ),
        ("a hundred and ten in one day", 1, one_each("fixed", 110, last_of, least=1), False),
    ):
        data, old = fresh(), fresh()
        change(data)
        old["about"] = {**old["about"], "date": ago(good, "date", days)} if days else {}
        found = list(check.faults(data, old, today))
        missed += bool(found) == fine
        print("ok   " if bool(found) != fine else "WRONG", name, "-", found[0] if found else "no fault")
    for part in ("made", "times", "secure"):
        for days, fine in ((1, True), (4, False)):
            data = fresh()
            to_come(part, days)(data)
            right = all(
                any("still to come" in fault for fault in check.faults(data, old, today)) != fine for old in (good, {})
            )
            missed += not right
            print("ok   " if right else "WRONG", "%s of a version %d days ahead, also in a first file" % (part, days))
    data, old = fresh(), fresh()
    young(old)
    young(data, "6.8.0-999.999")
    if list(check.faults(data, old, today)):
        missed += 1
        print("WRONG another kernel for a new release")
    old = fresh()
    rated(lambda i, word, score: [word, None] if i % 3 == 0 else [word, score])(old)
    if list(check.faults(good, old, today)):
        missed += 1
        print("WRONG a third of the scores came in one day")
    wrong = fresh()
    wrong["about"]["debian"] = ago(good, "debian", -40)
    right = not list(check.faults(good, wrong, today))
    missed += not right
    print("ok   " if right else "WRONG", "after a file with a day that will come")
    data = fresh()
    short = next(source for source, about in data["jammy"].items() if len(about["pro"]) == 2)
    data["jammy"][short]["pro"] = {}
    if not any("%s pro: 2 of 2 are gone" % short in fault for fault in check.faults(data, good, today)):
        missed += 1
        print("WRONG a short list that is empty now")
    data = fresh()
    for source in ("linux", "curl"):
        data["severity"].update({cve: ["high", None] for cve in data["trixie"][source]["fixed"]})
    if list(check.faults(good, {}, today)) or list(check.faults(data, {}, today)):
        missed += 1
        print("WRONG the first file is refused, or one without scores for the kernel")
    for name, change, is_first in (
        ("a young release whose servers had no repair yet", empty("fixed", "nginx", "squid"), True),
        ("a young release with few scores", no_scores, True),
        ("a server that never had a repair", empty("fixed", "nginx"), False),
        ("the day after few scores were accepted", no_scores, False),
    ):
        data = fresh()
        change(data)
        found = list(check.faults(data, {} if is_first else data, today))
        right = not [fault for fault in found if not is_first or fault.startswith("resolute")]
        missed += not right
        print("ok   " if right else "WRONG", name)
    missed += count_wrong_rules(today) + count_wrong_accepts()
    data, later = fresh(), today.replace(year=2099)
    data["about"] = {"date": later.isoformat(), "newest": "", "debian": ""}
    if list(check.faults(data, data, later)):
        missed += 1
        print("WRONG nothing new comes when all releases have ended")
    for name, change, accept, end, words in (
        ("a usual day", day, (), 0, "0 faults, 0 accepted"),
        ("a package is gone", lambda data: data["jammy"].pop("curl"), (), 1, "WRONG: jammy curl: is gone"),
        ("it is accepted", lambda data: data["jammy"].pop("curl"), ("accept",), 0, "ACCEPTED: jammy curl: is gone"),
        ("few scores are accepted", no_scores, ("accept",), 0, "ACCEPTED: jammy: too few CVEs have a score"),
        ("no server may be gone", lambda data: data["jammy"].pop("samba"), ("accept",), 1, "WRONG: jammy: no repairs"),
        ("nor of a new one", lambda data: data["resolute"].pop("samba"), ("accept",), 1, "WRONG: resolute: no repairs"),
    ):
        code, said = try_check(change, *accept)
        right = code == end and words in said
        missed += not right
        print("ok   " if right else "WRONG", "the whole script:", name)
    code, said = try_check(no_scores, "accept", is_first=True)
    right = code == 0 and "ACCEPTED: jammy: too few CVEs have a score" in said
    missed += not right
    print("ok   " if right else "WRONG", "the whole script: few scores are accepted in a first file")
    right = try_check(empty("fixed", "nginx"), "accept", is_first=True)[0] == 1
    missed += not right
    print("ok   " if right else "WRONG", "the whole script: a first file without repairs of a server")
    right = try_check(empty("fixed", "nginx"), "accept", is_old=True)[0] == 0
    missed += not right
    print("ok   " if right else "WRONG", "the whole script: a server that never had a repair")
    tenth = fresh()
    each("fixed", lambda fixed: dict(list(fixed.items())[: max(1, len(fixed) // 10)]))(tenth)
    tenth["jammy"]["openssh"], tenth["noble"]["openssh"], tenth["bookworm"]["openssh"] = (
        good[s]["openssh"] for s in ("jammy", "noble", "bookworm")
    )
    if not list(check.faults(tenth, {}, today)):
        missed += 1
        print("WRONG a first file with a tenth of the repairs is taken")
    sys.exit(bool(missed))


if __name__ == "__main__":
    main()
