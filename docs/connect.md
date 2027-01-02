# Connect grelvox to another program

grelvox writes one JSON file (`-o result.json`). Most other programs have a format of their own, so a small converter stands
between. grelvox does not bring one. This page has what you need to write it: what each program reads, the official page
about that, which of our fields goes where, and what our file does not have.

Read [the description of the file](output.md) first. There is a [JSON Schema](output.schema.json) too. If nothing else is
said, the fields below are those of one entry in `findings`. We read the official pages in January 2027, but did not try each
program. Please tell us in an issue if something is wrong here.

## Rules for every converter

- **How sure it is.** Act without a person only on `certain` and `likely`. Show `inferred` to a person, or ask the computer
  itself (`dpkg -l`). `maybe` only means: look there.
- **Probably repaired.** Leave out findings with `"probably_fixed": true`.
- **What was left out.** Keep `result.json` beside what the converter writes, and say how many findings it left out and why. Else
  it looks as if they were repaired.
- **No value.** `port`, `protocol`, `version`, `severity`, `severity_from`, `cvss` and `exploited` can be `null`. Leave the field out then. Do
  not write 0 or "false".
- **No finding does not mean safe.** Look at `complete`, and for each entry of `hosts` at `answered`, `finished`, `system`
  (`null`: nothing can be judged), `silent_ports` and `unknown_ports`. `judged` of each service says whether its repairs are
  known. Do not close the old findings of a computer that was not finished.
- **Name of the package.** `source_package` is not the name for `apt install`. The source `openssh` makes `openssh-server`, and
  `openssl` makes `libssl3`. The simplest way is to update the whole computer.
- **Text from the network.** `version` was sent by the computer that was looked at. Never put it into a command.
- **What is new.** Compare the `id` of two files, after choosing by `certainty`. An `id` that is gone can also mean that the
  computer was not reached this time.
- **What comes first.** Take `exploited` first, then `severity`. `severity_from` says whose word that is.

## Install the updates

### Ansible

Reads: [a list of computers](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/yaml_inventory.html) as a
file that ends in `.json`: `all`, in it `hosts`, in it one entry for each computer.

| grelvox | Ansible |
|---|---|
| `host` | name of the entry |
| `source_package`, `fixed_in` | one variable of that computer with a list, if you want to show them. One computer can have dozens |

Not in our file: how to log in, and the names of the installed packages. So update the whole computer, with the
[module apt](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/apt_module.html) (`upgrade` and
`update_cache`). Restart the services after that.

### Landscape

Reads: [a call of its API](https://ubuntu.com/landscape/docs/reference/api/legacy-api-endpoints/packages/), `UpgradePackages`, with
`query` (which computers), `packages` and `security_only`.

| grelvox | Landscape |
|---|---|
| `host` | helps to find the computer for `query` |

Not in our file: the name of the computer in Landscape, and the names of the installed packages. With `security_only` no names of
packages are needed.

## Test whether a hole is really there

Only on computers that are yours, or with a written permission. grelvox only asks questions. These programs can really attack: a
template or a module can stop a service or change something. Try it on a copy first.

### Nuclei

Reads: [a list of targets](https://docs.projectdiscovery.io/opensource/nuclei/input-formats), one in each line (`-l`), and
[names of templates](https://docs.projectdiscovery.io/opensource/nuclei/running) (`-id`).

| grelvox | Nuclei |
|---|---|
| `host`, `port` | a line in the list of targets, such as `192.0.2.10:8080`. Without the port, a service at an unusual port may never be tried |
| `cve` | `-id` |

Make one pair of lists for each computer, or each CVE is tried on all of them. Most CVEs have no template, so no answer does
not mean repaired. Some templates only compare the version. That is wrong for Debian and Ubuntu, which repair without a new
version of the program.

### Metasploit

Reads: [a list of addresses, or the XML of Nmap](https://docs.rapid7.com/metasploit/importing-data/)
([how that looks](https://nmap.org/book/output-formats-xml-output.html), [all its fields](https://nmap.org/book/nmap-dtd.html)).

| grelvox | XML of Nmap |
|---|---|
| `host` | `addr` of `address`. It needs `addrtype="ipv4"` or `"ipv6"` too, or the import stops |
| `port`, `protocol` | `portid` and `protocol` of `port`, with `state="open"` |
| `version` | `version` of `service` |

Each `host` there also needs `<status state="up"/>`, or Metasploit takes it for switched off. Not in our file: the `name` of the
service, which that XML wants. And that XML has no place for the CVE, so keep the list of CVEs beside it. A finding without `port`
gives only an address.

## Keep a list of open work

### DefectDojo

Reads: [JSON](https://docs.defectdojo.com/supported_tools/parsers/file/generic/) with a list `findings` ("Generic Findings
Import"). A key that it does not know stops the import.

| grelvox | DefectDojo |
|---|---|
| `cve`, `source_package`, `host` and `port` in one text | `title` (must be there) |
| `version` and `protocol` in one text | `description` (must be there) |
| `severity` | `severity` (must be there): `Critical`, `High`, `Medium`, `Low` or `Info`. `negligible` and `null` are `Info`; write "not rated" into the description for `null` |
| `cve` | `cve` |
| `cvss` | `cvssv3_score` |
| `source_package`, `version` | `component_name`, `component_version` |
| `fixed_in` | `fix_version`, with `fix_available`: `true` |
| `link` | `references` |
| `exploited` | `known_exploited` |
| `host`, `port` | `endpoints`: a list of `{"host": ..., "port": ...}`. Its `protocol` means for example `https`, not `tcp` |
| `id` | `unique_id_from_tool` |
| `certainty` | `tags`, a list |
| `started` of the file | `date` |

DefectDojo compares title and description to find out what it has already. So the port belongs into the title, or the same hole at
two ports becomes one. And `certainty` does not belong into the description, because it can change from run to run.

### Faraday

Reads: what [a plugin](https://docs.faradaysec.com/Basic-plugin-development/) in Python gives to it.

| grelvox | Faraday |
|---|---|
| `host` | `createAndAddHost` |
| `port`, `protocol`, `version` | `ports`, `protocol` and `version` of `createAndAddServiceToHost` |
| `cve`, `severity`, `link`, `fixed_in` | `cve`, `severity`, `ref` and `resolution` of `createAndAddVulnToService`, or of `createAndAddVulnToHost` without a `port`. `cve` and `ref` are lists |

Write `negligible` as `info`. Not in our file: a name for the service, where `source_package` will do, and a name for the finding. Make
that one from `cve` and `source_package`.

### Jira

Reads: [CSV](https://support.atlassian.com/jira-cloud-administration/docs/import-data-from-a-csv-file/). Only the column Summary must
be there.

| grelvox | Jira |
|---|---|
| `host`, `source_package` | Summary |
| `cve`, `fixed_in`, `link`, `id` | Description |
| `severity` | Priority |
| `certainty` | Labels |

Make one ticket for each computer and package, and not one for each CVE: one package can have hundreds. A text with a comma or a
line break needs double quotes.

## Search and draw charts

### Splunk

Reads: [JSON events](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.0/get-data-with-http-event-collector/format-events-for-http-event-collector),
`{"time": ..., "host": ..., "event": ...}`.

| grelvox | Splunk |
|---|---|
| `host` | `host` |
| the whole finding | `event` |
| `started` of the file | `time`, in seconds since 1970 |

### Elasticsearch

Reads: [two lines for each finding](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk). The first is
`{"index": {"_index": "...", "_id": "..."}}`, the second the finding in one line. The last line must end with a line break.

| grelvox | Elasticsearch |
|---|---|
| `id` | `_id`. A new run then takes the place of the old entry |
| the whole finding | the second line |

A finding has no time of its own. Add `started` of the file. What was repaired stays there as well: the entries that have an older
`started` than the last run are not missing any more, or the computer was not reached.

## In your own script

Take the fields with `jq`. All repairs that are certainly or likely missing, one in each line:

```sh
jq -r '.findings[] | select(.certainty == "certain" or .certainty == "likely")
       | [.host, .port, .source_package, .cve, .severity, .fixed_in] | @tsv' result.json
```

A warning in a monitoring or a CI job needs no file: with `--exit-code 1`, the number at the end says that an update is
missing. The [README](../README.md) lists those numbers. Silent addresses of a network do not change the number. A single computer
that you named does (3).
