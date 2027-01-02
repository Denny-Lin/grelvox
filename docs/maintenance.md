# Keeping grelvox up to date

The program rarely has to change. What changes each day is the patch data, and GitHub makes that by itself. Nothing has to
run on your own computer.

## What runs by itself

| When | Workflow | What it does |
|---|---|---|
| each day | [Patch data](../.github/workflows/data.yml) | makes the file for `grelvox --update`, compares it with the one of the day before, lets this program and the first published one use it, and puts it in its place. If something is wrong, the old file stays |
| each Monday | the same | also leaves some sites out and looks whether the others give the same |
| on the 1st of a month | [Lab](../.github/workflows/lab.yml), [Program](../.github/workflows/program.yml) | builds all test computers, asks them everything, and counts what is found and what is wrong |
| on the 3rd of a month | [README](../.github/workflows/readme.yml) | installs the program by following the README |
| when the list of packages or of releases changes | [Versions at the release](../.github/workflows/released.yml) | makes `data/released.json` again and looks whether it is the same |
| when the program or a script changes | [Format](../.github/workflows/format.yml) | looks whether all files have the same form: C like the Linux kernel, Python with black. If not, the artifact "format" puts it right with `git apply format.patch` |

No failure sends a mail, and a run is shown as successful even if a job in it failed. So once a month:

1. Open the last run of each workflow. Red marks at a job, yellow notes and lines with `WRONG` need a look.
2. A yellow note "Another site was used" that is there for weeks: one source is gone. Put another one in its place in
   `lab/patches.py`.
3. If nobody changes anything for 60 days, GitHub stops the daily runs, usually with a mail some days before. Then press "Enable workflow"
   on the page of the workflow. People who use the program see it too: it says when its patch data is older than 7 days.

If the daily check refuses a file that is right, start "Patch data" by hand with "accept". Read first what it refuses:
the lines with `WRONG`, `gone` and `back`. Some things stop a file also with "accept": far too few repairs, a famous repair
that is wrong, no news of a family for 30 days, a day that is still to come, a repair by version 0, a version of PostgreSQL
without its line, a file that is not of today, and a package that had more than two repairs and lost all of them. A package that is gone altogether stops it only if it is one of the main servers (`SERVERS` in
`data/check.py`). In the first file with a release each main server must have some, and at least half of the
packages must always be there. Only a release of Ubuntu that is younger than two years may lack them. If such a file is right
all the same, change the rule: `SERVERS` or `unrepaired()` in `data/check.py`, or `REPAIRS` and `REPAIRED` in the file of the
release. Until then everybody keeps the last good file. For a single change, such as an update that the distribution took back,
the other rule is only needed for one day: after that, the new file is the one to compare with.

"accept" lets all other differences through: each difference from the file of the day before, also the one that the first program
sees, and too few words or scores for how bad the holes are. So look at each line with `ACCEPTED`. If a package is gone, a
server lost most of its repairs, or a PostgreSQL has no lines any more, the program says less about it or nothing at all, and
nobody learns of an update that is missing there.

Never delete the release "data". When the updates of a Debian release have ended, nobody else has its part of the patch data.
If the release is lost all the same, each computer with grelvox still has the last file that it got: make the release "data"
again and put that file there as `patches.json.gz`.

## A new release of Ubuntu or Debian

Wait until it is out, and best until it had some security updates.

1. Copy the file of the nearest release in `src/systems/`, change each line, and add it to `src/systems/list.h`. That file
   says what each line means, and which few places outside of the folder name a release. Without a `BORDER` a rule is not
   used for this release, so they can come later.
2. Add packages with a new name, such as `php8.6`, to `data/sources.txt`. "Versions at the release" names those of servers
   that are missing.
3. Add computers with it to `lab/hosts.sh`: one as it came out, one of today, and some of random days between.
4. Push it to a branch. "Versions at the release" makes the new `data/released.json`; copy it from there. "Lab" shows how
   the computers answer. Then start "Program" by hand for this branch: it takes those answers and shows what the program
   makes of them.
5. Look at `WRONG` in both, and write the `BORDER` lines: the last package with the old answer, and the first one with the
   new answer. Where the computers saw both, a line with `NEW` in "Program" has it ready. `tests/releases.py` looks for
   mistakes, and for places outside of the folder that were forgotten.
6. After the merge "Program" fails on `main` until "Lab" is through there, because no complete run has the new computers
   before. Then start it by hand once more.

"Program" takes the answers of the last complete run of "Lab": each computer that `lab/hosts.sh` names now must have been
built and have answered. It looks at that itself (`tests/lab_run.py`), says what a run lacks, and names the run and the commit
that it uses. If the newest run lacks something, start the failed jobs of "Lab" again. The same holds after each change of the
list of computers.

If a computer cannot be built any more, for example because its old image is gone, take its line out of `lab/hosts.sh`. If that
was the last computer of a group, take the group out of `role:` in `lab.yml` and `program.yml` too. Until then "Program" uses an
older run if one of the last ten is complete. Without any, it still builds the program and runs the tests that need no answers.

`tests/truth.py` says how much must be found, and that all servers in `lab/servers` must listen. It names the computer or the
port where that is not so. If new programs say less than the old ones did, and nothing can be done about it, its port belongs into
`SILENT` there.

The other releases stay as they are: each has its own file, and the tests compare the answers of all of them.

## A release that gets no free updates any more

Nothing has to be done. From the day after `UPDATES_UNTIL` the program says so. Debian then takes a release off its lists, so
its part of the patch data stays as it was on the last day. Never take it out: programs that people installed long ago
still want it.

## Another program to judge

1. Add its source package to `data/sources.txt`, and to one of the lists in `lab/patches.py` (`DATED`, `SHOWN`, `BUILT`,
   `TIMED`), so that the patch data has all its versions. Install it on the computers of the lab (`lab/host/`), write its
   port into `PORTS` of `lab/score.py`, so that its missing repairs count, and into `lab/servers`, so that somebody hears of it if
   it never starts.
2. Add the question to the file of its kind in `src/ask/`, and a rule to `src/rules.c` that reads the version from the answer.
   `lab/ask.py` and `lab/see.py` do the same in Python: the tests compare both, so that a mistake in one of them shows.
3. Only ask what an old server survives and what the usual guards do not count. Anything that looks like a login belongs to
   `--level 2`. Never send a password.

## The form of the patch data

Programs that are installed somewhere get the same file as new ones. So only add to it, and never change what is there.
If that cannot be avoided, give the new file another name and keep making the old one.
