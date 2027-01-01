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
{"id": "192.0.2.10/22/tcp/openssh/CVE-2024-6387", "host": "192.0.2.10", "port": 22, "protocol": "tcp", "source_package": "openssh", "version": "8.9p1-3ubuntu0.6", "cve": "CVE-2024-6387", "certainty": "certain", "probably_fixed": false, "fixed_in": "1:8.9p1-3ubuntu0.10", "link": "https://ubuntu.com/security/CVE-2024-6387"}
],
"hosts": [
{"host": "192.0.2.10", "name": null, "answered": true, "system": "Ubuntu 22.04", "updated_after": "2024-02-10T00:00:00Z", "updated_before": "2024-04-15T00:00:00Z", "finished": true, "not_finished_because": null, "services": [{"port": 22, "protocol": "tcp", "source_package": "openssh", "version": "8.9p1-3ubuntu0.6", "judged": true, "maybe_behind": false}]}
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
| `hosts` | One entry for each target |
| `complete` | `false` if somebody stopped the program. A file without this line broke off. |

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
| `link` | The page of the distribution about this CVE |

| Certainty | Meaning |
|---|---|
| `certain` | The exact package is known, and it misses the repair. |
| `likely` | The exact package is not known, but each package that fits the answers misses the repair. |
| `inferred` | Other services show when the computer was last updated, and the repair came later. This is wrong if a program was installed alone, is held back, runs in a container or on a computer behind this one. |
| `maybe` | Some packages that fit have the repair, some do not. |

## A host

| Field | Meaning |
|---|---|
| `host`, `name` | The address, and the name if the target was a name |
| `answered` | `false`: nothing at this address answered |
| `system` | For example `Ubuntu 22.04`; `null` if it is not known. Then nothing can be judged. |
| `updated_after`, `updated_before` | Between these times the computer was probably updated for the last time; `null` if it is not known |
| `finished` | `false`: some questions were not asked. **This does not mean that the computer is safe.** |
| `not_finished_because` | The reason, for people |
| `services` | Every program that was recognised. `judged: false`: nothing can be said about its repairs. `maybe_behind: true`: it may run on a computer behind this one. |

## Use it in another program

- Look at `complete` and at `finished` of each host before you treat "no finding" as good news.
- Act on `certain` and `likely`. Let a person, or the computer itself (`dpkg -l`), check the others.
- To repair: update the package of `source_package` at least to `fixed_in`, then restart the service.
- To see what is new, compare the `id` of two files.

With `jq`, all missing repairs that are certain or likely, as lines:

```sh
jq -r '.findings[] | select(.certainty == "certain" or .certainty == "likely") | [.host, .port, .source_package, .cve, .fixed_in] | @tsv' result.json
```

The texts in `version` and `name` come from the network. Treat them as untrusted.

## Kept answers

`--save FILE` keeps the raw answers, and `--recheck FILE` judges them again, for example with newer patch data. It is a
list with one entry for each question: `ip`, `port`, `kind` (`tcp` or `udp`), `question`, `time`, `answers` (Base64) and
`closed` (whether the service hung up), or `error`. This file can hold names of computers, people and folders that the services show.
Share it with care.
