# The JSON file

`grelvox -o result.json TARGET` writes one file with everything that the program found out, also what the screen leaves
out. [`output.schema.json`](output.schema.json) describes it for programs. Messages and progress go to the standard error output and never into this file.

A small example:

```json
{
"format": 1,
"program": "grelvox 0.1",
"started": "2027-01-02T09:00:00Z",
"data_date": "2027-01-02",
"level": 1,
"findings": [
{"id": "192.0.2.10/22/tcp/openssh/CVE-2024-6387", "host": "192.0.2.10", "port": 22, "protocol": "tcp", "source_package": "openssh", "version": "8.9p1-3ubuntu0.6", "cve": "CVE-2024-6387", "certainty": "certain", "probably_fixed": false, "fixed_in": "1:8.9p1-3ubuntu0.10", "severity": "high", "severity_from": "Ubuntu", "cvss": 8.1, "exploited": false, "link": "https://ubuntu.com/security/CVE-2024-6387"}
],
"hosts": [
{"host": "192.0.2.10", "name": null, "answered": true, "system": "Ubuntu 22.04", "free_updates_until": "2027-06-01", "updated_after": "2024-02-10T00:00:00Z", "updated_before": "2024-04-15T00:00:00Z", "mixed": false, "finished": true, "not_finished_because": null, "silent_ports": 0, "silent_udp_ports": 0, "untried_ports": 0, "open_ports": [22], "unknown_ports": [], "services": [{"port": 22, "protocol": "tcp", "source_package": "openssh", "version": "8.9p1-3ubuntu0.6", "judged": true, "maybe_behind": false}]}
],
"complete": true
}
```

## The file

| Field | Meaning |
|---|---|
| `format` | Number of this format. It grows when a field changes its meaning or goes away. New fields can come without that. |
| `program` | Name and version of the program |
| `started` | When it began, in UTC |
| `data_date` | Day of the patch data. Repairs that came later are not in it. `null` if the data does not say it |
| `level` | The level of the questions; `null` for `--recheck` |
| `findings` | One entry for each repair that is missing or may be missing |
| `hosts` | One entry for each address that was looked at. A name with several addresses has one for each. Excluded addresses are not here. |
| `complete` | `false` if the program was stopped. A file without this line broke off. |

## A finding

| Field | Meaning |
|---|---|
| `id` | The same in each run, for comparisons: host, port, protocol, source package and CVE |
| `host`, `port`, `protocol` | Where. `port` and `protocol` are `null` if several services together show it, for example the library OpenSSL |
| `source_package` | Name of the source package in Ubuntu or Debian. One source makes several packages: `openssh` makes `openssh-server`. |
| `version` | What the service says about its version, `null` if it says nothing. This is often not the whole version of the package. |
| `cve` | The hole |
| `certainty` | `certain`, `likely`, `inferred` or `maybe`, see below |
| `probably_fixed` | `true`: only possible, and the time of the last update says that the repair is probably there. Always with `maybe`. |
| `fixed_in` | The first version of the package that has the repair |
| `severity` | `critical`, `high`, `medium`, `low` or `negligible`; `null` if nobody did, or only with CVSS 4, or if the patch data is from before January 2027 |
| `severity_from` | `Ubuntu`: its own word, which fits how Ubuntu builds the program. `CVSS`: the word that belongs to the score in `cvss` (9 critical, 7 high, 4 medium, 0 negligible). Ubuntu comes first on a computer with Ubuntu, and CVSS on one with Debian, which gives no word of its own. If one of them says nothing, the other one counts. `null` if `severity` is. |
| `cvss` | Base score of CVSS 3, mostly from NVD; `null` if there is none |
| `exploited` | `true`: somebody is known to use this hole in attacks, in any system, says the [list of CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Repair these first. `false` does not mean that nobody does. `null`: the patch data has no such list |
| `link` | The page of the distribution about this CVE |

| Certainty | Meaning |
|---|---|
| `certain` | The exact package is known, and it misses the repair. |
| `likely` | The exact package is not known, but each package that fits the answers misses the repair. The SSH server at port 22 decides the release. Wrong if the service runs in a container with another release, or on a computer behind this one, and nothing shows it. |
| `inferred` | Other services show when the computer was last updated, and the repair came later. This is wrong if a program was installed alone, is held back, runs in a container or on a computer behind this one. |
| `maybe` | Some packages that fit have the repair, some do not, or a part of the computer belongs to another release. |

## A host

| Field | Meaning |
|---|---|
| `host`, `name` | The address, and the name if the target was a name. If a name has no address, `host` is the name and `name` is `null`. |
| `answered` | `false`: nothing at this address answered. Maybe there is no computer, maybe a firewall drops everything. |
| `system` | For example `Ubuntu 22.04`; `null` if it is not known. Then nothing can be judged. |
| `free_updates_until` | The last day on which this release gets free updates, for example `2027-06-01`; `null` if `system` is. After that day holes come that are **not in this file**, because there is no normal update for them. |
| `updated_after`, `updated_before` | Between these times the computer was probably updated for the last time; `null` if it is not known |
| `mixed` | `true`: a part of it belongs to another release, for example a service in a container. Which services do is not known, so much is only `maybe`, or nothing is judged if `system` is `null`. `false`: nothing shows such a part; if `system` is `null`, it proves nothing. |
| `finished` | `false`: a service said nothing, stopped answering, turned us away, answered 503 although it had answered before, broke off or sent too much, or ports were left out (`not_finished_because` tells which). **This does not mean that the computer is safe.** `null`: kept answers from a file that does not say it |
| `not_finished_because` | The reason, for people |
| `silent_ports` | How many ports with TCP gave no answer at all, as behind a firewall that drops. What is there stays unknown. They alone set `finished` to `false` only if grelvox stopped because of them (`untried_ports` is not 0), which `--level 2` never does. |
| `silent_udp_ports` | The same for questions with UDP. Closed ports often say nothing there. |
| `untried_ports` | How many ports were left out after too many silent ones |
| `open_ports` | The open ports with TCP |
| `unknown_ports` | Those of them where the program was not recognised. Nothing can be said about it. |
| `services` | Every program that was recognised. `judged: false`: nothing can be said about its repairs. `maybe_behind: true`: it may run on a computer behind this one. |

## Use it in another program

- Look at `complete`, and at `answered`, `finished`, `silent_ports` and `unknown_ports` of each host before you treat "no finding" as good news.
- Act on `certain` and `likely`. Let a person, or the computer itself (`dpkg -l`), check the others.
- To repair: update the package of `source_package` at least to `fixed_in`, then restart the service.
- To see what is new, compare the `id` of two files.

With `jq`, all missing repairs that are certain or likely, as lines:

```sh
jq -r '.findings[] | select(.certainty == "certain" or .certainty == "likely") | [.host, .port, .source_package, .cve, .severity, .fixed_in] | @tsv' result.json
```

The texts in `version` and `name` come from the network. Treat them as untrusted.

## Kept answers

`--save FILE` keeps the raw answers, and `--recheck FILE` judges them again, for example with newer patch data. It is a
list with one entry for each question: `ip`, `port`, `kind` (`tcp` or `udp`), `question`, `time`, `answers` (Base64) and
`closed` (whether the service hung up), or `error`. One more entry for each computer, with `"kind": "host"`, says what was not asked. This file can hold names of computers, people and folders that the services show.
Share it with care. `--recheck` reads at most 300 MB (unpacked) and 5 million values, which is enough for a few thousand computers. For more, save each network to its own file.
