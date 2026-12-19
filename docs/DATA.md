# Pwnorama data

Everything the dashboard shows is published as static JSON next to it. There
is no server-side API and no key: fetch the files, or read the feeds.

Two kinds of data exist:

- **Live files** describe the current reporting window (30 days of reports).
  They are rebuilt on every collector run and overwritten.
- **The archive** holds every incident ever recorded. Records are added and
  amended, never removed. This is the part to cite and to build studies on.

All timestamps are ISO 8601 in UTC. Paths are relative to the site root.

## Archive

| Path | Content |
|---|---|
| `data/archive/index.json` | Catalogue: every record id with its month file, month totals, aliases of merged ids |
| `data/archive/incidents/YYYY-MM.json` | The records first filed in that month, as one JSON object keyed by id |
| `incident/<id>.html` | The same record as a plain HTML page with citation metadata |
| `incident/` | Month-by-month list of all records |

The archive also exists as the `data` branch of the repository, with its full
change history, and as monthly tagged releases (`data-YYYY-MM`).

### `index.json`

| Field | Meaning |
|---|---|
| `schema` | Format version of the archive, currently `1` |
| `updated` | Time of the last change to any record |
| `total` | Number of record ids, merged ones included |
| `months[]` | `{ month, count }` for every month file |
| `ids` | Record id → month file that holds it |
| `aliases` | Merged id → id of the record that now covers the event |

### Incident record

| Field | Meaning |
|---|---|
| `id` | Eight characters, stable for the lifetime of the record |
| `title` | Headline of the lead report. Belongs to its publisher |
| `summary` | Feed summary of the best-ranked report that has one, shortened. Not always the report the title comes from |
| `type` | Main classification: `breach`, `ransomware`, `supply-chain`, `exploitation`, `espionage`, `malware`, `fraud`, `disruption`, `vulnerability`, `law-enforcement`, `policy`, `other` |
| `types[]` | Further classifications that reports support |
| `firstSeen`, `lastSeen` | Publication time of the earliest and latest report. A report without a usable date carries the time the collector first saw it |
| `reportCount`, `sourceCount` | Number of reports, and of distinct publishers among them |
| `cves[]` | CVE ids named in the reports |
| `entities[]` | Organisation and product names taken from headlines |
| `breach` | Only for breach-like types: `victim`, `affected { count, unit }`, `data[]` (kinds of data named), `vector`. Extracted by pattern rules; any part can be `null` |
| `items[]` | The reports: `id`, `src` (source id), `source` (source name), `title`, `url`, `date`, `lang`. A run lists at most the 40 earliest reports of an incident; `reportCount` is the full number |
| `official[]` | Advisories by vendors and CERTs that name one of the record's CVEs: `src`, `source`, `title`, `url`, `date` |
| `archived` | When the record was first written |
| `updated` | When its content last changed |
| `revision` | Starts at 1 and goes up by one with every content change |
| `mergedInto` | Set when the event is now covered by another record. The record stays readable |

Rules the archive follows:

- A record keeps the month file it was first written to.
- A record never loses a report. The collector forgets reports after 30 days;
  the archive does not.
- When two incidents turn out to be the same event, the absorbed id becomes an
  alias and its record gets `mergedInto`. Old links keep working.
- Grouping and classification are automatic and can be wrong. A record is a
  finding aid for the reports it lists, not a statement of fact.

## Live files

| Path | Content |
|---|---|
| `data/meta.json` | Time of the run, collector version, per-source health and refresh interval, window lengths, archive totals |
| `data/overview.json` | Figures and chart series of the overview page |
| `data/incidents.json` | Incidents of the last 30 days, without report lists |
| `data/d/i-N.json` | Full incident records, sharded by id |
| `data/vulns.json` | One compact row per tracked vulnerability |
| `data/d/v-N.json` | Full vulnerability records, sharded by id |
| `data/breaches.json` | `breaches`: recent additions to Have I Been Pwned; `filings`: SEC 8-K Item 1.05 filings |
| `data/ransomware.json` | Leak-site claims from ransomware.live, 45 days |
| `data/supply-chain.json` | `malware`: malicious packages (OSV `MAL-`); `advisories`: high and critical package advisories |
| `data/news.json`, `data/advisories.json` | The classified feed items behind the incident and advisory pages |

Shard number for an id: start with `h = 0`; for every character `h = (h * 31 + code) mod 2^32`; the shard is `h mod shards`, with `shards` from `meta.json`.

### `vulns.json` row

| Key | Meaning |
|---|---|
| `id` | CVE id |
| `t`, `v`, `p` | Title, vendor, product |
| `d` | Publication day |
| `s` | CVSS base score (preferring v3.1, then v4.0, v3.0, v2), or `null` |
| `e` | EPSS probability 0–1, or `null` |
| `k`, `kd` | Day added to CISA KEV and remediation due date, or `null` |
| `r` | `1` if KEV lists known ransomware use |
| `x` | `1` if any source reports exploitation in the wild |
| `xp` | Public exploit code, bit mask: 1 Metasploit, 2 Nuclei, 4 Exploit-DB, 8 GitHub proof of concept |
| `m`, `m7` | Mentions in reports over 30 and 7 days |
| `h` | Heat, 0–100 (see [METHODOLOGY.md](METHODOLOGY.md)) |
| `c` | First CWE id |
| `n` | `1` if exploitable over the network without authentication, per the CVSS vector |

The full record in `d/v-N.json` spells these out and adds description, all CVSS
ratings, affected products and packages, exploit references, KEV details, CISA
SSVC, mentions, linked advisories and incidents, and the parts of the heat score.

### `meta.json` sources

Each entry of `sources[]` reports one upstream: `status`, `fetchedAt` (time
of the last answer), `count`, `interval` (minutes between requests to it)
and, on failure, `error`.

| `status` | Meaning |
|---|---|
| `ok` | The source answered, on this run or on an earlier one that is still inside its interval |
| `stale` | The request failed and a complete earlier copy is shown |
| `error` | The request failed. Feeds then add nothing new; sources with a rolling window (NVD, OSV, ransomware claims) keep showing what they collected before |

## Feeds

Atom and JSON Feed under `feeds/`, German edition under `feeds/de/`. The
dashboard lists all of them on its Feeds page.

## Using the data

- Cite a single record by its page address, id and revision; cite the dataset
  through `CITATION.cff`. The dashboard's About page has ready-made references.
- Titles and summaries are quoted from the linked publishers and stay theirs.
  Catalogue data (CVE, NVD, CISA KEV, EPSS, OSV and the others) remains under
  the terms of its source; see the Sources page for each one.
- The files are meant to be polled. Once per collector interval is enough;
  `meta.json` is small and tells you whether anything changed.
