# grelvox

**See from the network which of your Debian and Ubuntu computers miss security updates. No login needed.**

```
$ grelvox 172.30.0.11

172.30.0.11  Ubuntu 22.04, probably last updated between 2022-04-17 and 2022-05-06
  CERTAIN   22/tcp       openssh 8.9p1-3  36 CVEs (1 high), update to 1:8.9p1-3ubuntu0.18
  CERTAIN   53/tcp       bind9 9.18.1-1ubuntu1  56 CVEs (at most medium), update to 1:9.18.39-0ubuntu0.22.04.8
  CERTAIN   80/tcp,443/tcp  apache2 2.4.52-1ubuntu4  96 CVEs (3 high, 2 USED IN ATTACKS), update to 2.4.52-1ubuntu4.29
  CERTAIN   3306/tcp     mysql-8.0 8.0.28-0ubuntu4  446 CVEs (at most medium), update to 8.0.46-0ubuntu0.22.04.6
  LIKELY    -            openssl (version not shown)  10 CVEs (1 high), update to 3.0.2-0ubuntu1.31
  INFERRED  -            openssl (version not shown)  65 CVEs (4 high), update to 3.0.2-0ubuntu1.29
  INFERRED  80/tcp       php8.1 (version not shown)  85 CVEs (2 critical, 2 USED IN ATTACKS), update to 8.1.2-1ubuntu2.32
  ...
```

(A computer of the lab with packages of 2022. `-v` lists each CVE with its link.)

Debian and Ubuntu repair old versions without changing the version number that a service shows. A scanner
that only compares that number reports holes that are already closed. grelvox checks against the patch data
of the distribution, and looks for small differences in the answers that a repair left behind.

## Features

- Puts the answers of all services together: one service tells the system, which helps to judge the others
- Says how sure it is: certain, likely, inferred or maybe
- Tells when the computer was probably updated last
- Names the version that closes each hole
- Says how bad each hole is, and whether it is known to be used in attacks (list of the American agency CISA)
- Tries no passwords and changes nothing
- No account, no cloud. Your results stay with you
- One JSON file with a fixed description, for your own tools

## Install

There are no packages yet. Build it on Ubuntu or Debian:

```sh
sudo apt install git gcc make pkg-config libpcre2-dev libssl-dev libcurl4-openssl-dev zlib1g-dev
git clone https://github.com/Denny-Lin/grelvox && cd grelvox
make && sudo make install
```

## Use

Use it only on computers that you own or are allowed to test.

```sh
grelvox --update                     # get the patch data, once a day is enough
grelvox 192.0.2.10                   # one computer
grelvox 192.0.2.0/24 -o result.json  # a network, into a file
grelvox --dry-run 192.0.2.10         # only show what would be asked
```

All options: `man grelvox`.

## Read the result

| Word | Meaning |
|---|---|
| CERTAIN | The exact package is known, and it misses the repair |
| LIKELY | The exact package is not known, but every package that fits the answers misses the repair. Wrong if the service runs in a container with another release, or on a computer behind this one, and nothing shows it |
| INFERRED | The other services show when the computer was last updated, and the repair came later. Wrong if a program was installed alone, held back, runs in a container or on a computer behind this one |
| MAYBE | Some packages that fit have the repair, some do not. Look on the computer itself |
| NOT FINISHED | The computer or a service stopped answering or turned us away, or (without `--level 2`) a firewall dropped many questions. This does **not** mean that it is safe |

Behind the number of CVEs stands how many are critical and high. For Ubuntu this is the word that Ubuntu gives, for Debian
the one that belongs to the CVSS score, or the word of Ubuntu if there is no score. Some holes are not rated. **USED IN ATTACKS** means that somebody is known to use this hole: repair it first.

**Nothing found?** Either all repairs are there, or the service does not show enough. The last lines for
each computer say how many services could not be judged (`-v` names all of them), and which open ports have a program that is
not known. If a part of the computer belongs to another release, for example a container, it says so and marks fewer results as LIKELY.

To check a result on the computer itself: `dpkg -l openssh-server` shows the version that is installed. If it is older than
the one after "update to", an update is missing; `-v` shows for each CVE the version that repaired it. If it is not older,
the old program may still be running: restart the service and look again. If the service runs in a container, look inside the container.

## How good is it?

Measured on more than 200 test computers with Debian and Ubuntu, from old packages to new ones, with the ports that
grelvox looks at by itself. Together they missed about 48,700 repairs in services that can be reached (45,400 without SSH). It found:

| | Certain or likely | Together with inferred |
|---|---|---|
| Normal | 66 % | 90 % |
| With `--level 2` | 71 % | 94 % |
| With `--level 2`, but SSH cannot be reached | 24 % | 87 % |

The rest is maybe or not seen. In the first two rows none of these results was wrong. In the last row, certain and likely
were right too, but almost only for databases and the DNS server BIND. Of the inferred ones, 198 were wrong, all on one
computer: it had Debian 11, which grelvox does not know, and was taken for Debian 12.

**Real life is harder than this.** These were computers in a lab, mostly of kinds that the rules were made with, and each
was updated on one day. Proxies, containers or changed settings give fewer answers and can give wrong ones. There is no
such measurement for real servers yet. So look on the computer before you trust an inferred result. The computers
are built by [lab](lab), and [this job](.github/workflows/program.yml) scans them. The lines with
"usual ports" in its log are the numbers of the first two rows (GitHub shows logs only to people who are signed in, for 90 days).

## What it does not do

- It does not install updates and does not attack
- It sees only services that it can reach. Programs without an open port stay unseen, and the kernel nearly always
- It lists only holes for which there is a normal update. Holes that are still open, or repaired only in Ubuntu Pro, are
  not in the list
- It judges about 70 programs: SSH, web, mail, file, database, name and print servers, the best known of each, and OpenSSL
  and PHP behind them. Others are not judged
- It knows Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04. Other systems are usually recognised and not judged. If SSH cannot be
  reached, an older one can be taken for one of these, and then its inferred results are wrong
- It does not hide. Your computers may write the questions into their logs. With the default level, the usual
  settings of fail2ban, CrowdSec and sshguard did not count it in the lab; `--level 2` can be counted. A firewall that
  logs what it refuses, or a guard for a whole network, sees that somebody tries many ports. MySQL and MariaDB can block
  the computer that runs grelvox after 100 visits in a row

## Use the result in other tools

`grelvox 192.0.2.0/24 -o result.json` writes one JSON file. Each CVE at each port is one entry, also those that
are only maybe missing:

```json
{"id": "192.0.2.10/22/tcp/openssh/CVE-2024-6387", "host": "192.0.2.10", "port": 22, "protocol": "tcp",
 "source_package": "openssh", "version": "8.9p1-3ubuntu0.6", "cve": "CVE-2024-6387",
 "certainty": "certain", "probably_fixed": false, "fixed_in": "1:8.9p1-3ubuntu0.10",
 "severity": "high", "severity_from": "Ubuntu", "cvss": 8.1, "exploited": false,
 "link": "https://ubuntu.com/security/CVE-2024-6387"}
```

[The description](docs/output.md) explains every field, and a [JSON Schema](docs/output.schema.json) is next to it. A list of
what to repair, one line for each package (needs `jq`):

```sh
jq -r '.findings[] | select(.certainty == "certain" or .certainty == "likely")
       | [.host, .source_package] | @tsv' result.json | sort -u
```

grelvox only finds. It has no converters, so that it stays small. A short script of your own can connect it, for example:

| You want to | Take | Give it to |
|---|---|---|
| Install the updates | `host` | Ansible, or your own update script |
| Keep a list of open work | `id`, `cve`, `severity`, `certainty`, `link` | A ticket system, or DefectDojo (Generic Findings Import; it also wants a title and a text) |
| Check a finding in a second way | `host`, `port`, `cve` | `dpkg -l` on the computer, or Nuclei if it has a template that really tries that CVE, and does not only compare the version |
| Get a warning when something is missing | the number at the end, see below | A CI job, your monitoring |
| See what is new since last time | `id` in two files, after choosing by `certainty` | a few lines of script. An `id` that is gone can also mean: not reached this time |

The number at the end (`echo $?`):

| Number | Meaning |
|---|---|
| 0 | Nothing went wrong. It does **not** mean that no update is missing |
| 1 | Only with `--exit-code 1`: an update is certainly or likely missing |
| 2 | Wrong use, a file that cannot be read, or no patch data yet |
| 3 | A computer was not finished, or `--update` failed. If an update is missing too, it is 1 |

Such a script should know:

- Act on its own only for `certain` and `likely`. Let a person look at `inferred` and `maybe`. `"probably_fixed": true` is a
  `maybe` whose repair is most likely there already
- No finding does not mean that a computer is safe. Look at these as well:
  - `complete`, `answered` and `finished`: whether everything could be asked
  - `system`: `null` if it is not known, then nothing can be judged
  - `judged` of each service, and `unknown_ports`: programs that grelvox cannot judge
  - `silent_ports`: a firewall hides what is there. Some silent ports alone leave `finished` at `true`
- Silent addresses of a network do not change the number at the end. A single computer that you named does (3)
- `version` and `name` come from the network. Treat them as untrusted text
- `source_package` is not the name for `apt install`: the source `openssh` makes `openssh-server`, and `openssl` makes
  `libssl3`. The simplest way is to update the whole computer
- `severity` is the word of Ubuntu, or for Debian the one that belongs to the CVSS score (`severity_from` says which), and can be `null`. `exploited` says whether the hole is known to be used in attacks

Did you build a connection to another tool? Tell us in an issue, and it can be listed here.

## License

The program: GPL 3.0, see [LICENSE](LICENSE).

The patch data that `--update` gets is usually made new each day ([how](docs/maintenance.md)); grelvox says so if its file is older than 7 days.
It comes from public data of Canonical (Ubuntu,
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)) and of the Debian security team, with scores from NVD and the
list of used holes of CISA.
[Where it comes from](data/NOTES.md). None of them has checked it or stands behind this program.
