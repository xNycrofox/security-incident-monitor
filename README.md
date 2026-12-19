# Pwnorama

**Who got breached, what is being attacked right now, and what does it mean for you?**

Live: <https://xnycrofox.github.io/security-incident-monitor/> · data archive on the [`data` branch](https://github.com/xnycrofox/security-incident-monitor/tree/data)

Pwnorama is an open-source security incident and vulnerability monitor. It reads
about a hundred public sources every 15 minutes, cross-references them, and
publishes the result as a static dashboard with one detail page per
vulnerability and per incident, plus Atom and JSON feeds. Every incident is
kept in a permanent archive with a stable address, so it can be cited.

It is built for people who have to act on this information: admins, developers,
security teams, and anyone who wants to know which of this week's headlines
affects the software they run. It is also meant for people who received a
breach notice and want to understand it, and for journalists and researchers
who need a record they can refer to.

There is no backend, no database, no tracking and no account. The collector is
a Node.js script; the dashboard is a folder of static files.

## What you get

| View | Content |
| --- | --- |
| **Overview** | Breach board, key figures with 14-day sparklines, hottest vulnerabilities, latest incidents, a wire of the newest reports, newly exploited flaws, remediation deadlines and a dozen charts |
| **Incidents** | News, research and community reports about the same event merged into one incident, typed (supply chain, ransomware, breach, exploitation, espionage, malware, …) |
| **Incident page** | Summary, timeline of reports with archived copies, linked CVEs, official advisories, named organisations and products, all sources, and a reference to cite |
| **Vulnerabilities** | Every tracked CVE with filters for severity, age, vendor, exploitation, ransomware use, public exploit code and news coverage |
| **Vulnerability page** | What an attacker can do (in plain language, derived from CVSS), what to do, affected products and versions, exploitation status, exploit availability, scores, timeline, references |
| **Exploited** | The CISA Known Exploited Vulnerabilities catalogue with deadlines |
| **Ransomware** | Victim claims posted by ransomware groups, by group, country and sector |
| **Supply chain** | Malicious packages on npm, PyPI and other registries, and serious advisories for open-source dependencies |
| **Breaches** | Reported breaches and data exposures with the organisation hit, the number of people affected, the kinds of data exposed and the entry route, as far as the reports state them; plus newly catalogued breaches (Have I Been Pwned) and SEC cybersecurity incident disclosures |
| **Advisories** | Official advisories from national CERTs and vendors |
| **News** | Everything else from the monitored news and research feeds |
| **Trends** | Charts over the collected windows |
| **Archive** | Every incident ever recorded, by month, with CSV export |
| **Sources** | Health and refresh interval of every source, and the method |
| **About** | Where to start for different readers, what to do after a breach notice, a glossary, and how to cite |

The interface is English by default and has a German mode (the EN/DE switch in
the header). Headlines and summaries are shown as their source wrote them.

### Heat

Every tracked vulnerability gets a *heat* score from 0 to 100. It answers
"how urgently should I look at this today", not "how bad is it in theory":

| Signal | Max. points |
| --- | --- |
| Confirmed exploitation (CISA KEV, ransomware use, SSVC "active") | 37 |
| Predicted exploitation (EPSS) | 16 |
| Exploit code available (Metasploit, Nuclei, Exploit-DB, public PoC) | 12 |
| Current reporting (news, research and community feeds) | 22 |
| Severity (CVSS) | 10 |
| Recently published | 8 |

The parts add up to more than 100; the score is capped there. The detail page
shows the breakdown for each CVE, and [docs/METHODOLOGY.md](docs/METHODOLOGY.md)
has the formulas.

### Which CVEs are tracked

Roughly 40,000 CVEs are published per year; most never matter to most people.
Pwnorama tracks:

- everything in the CISA KEV catalogue,
- critical CVEs published in the last 30 days,
- high-severity CVEs that are remotely exploitable without a login, from the last 10 days,
- flaws that ENISA's EUVD lists as exploited or critical, and recent critical
  or high advisories for open-source packages,
- any CVE named by a monitored news, research or community feed in the last 30 days.

## Sources

Structured data:

| Source | Used for |
| --- | --- |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Confirmed exploitation, ransomware use, remediation deadlines |
| [NVD](https://nvd.nist.gov/) (API 2.0, with the [fkie-cad mirror](https://github.com/fkie-cad/nvd-json-data-feeds) as fallback) | New and changed CVEs, CVSS, CWE |
| [CVE Program record list](https://github.com/CVEProject/cvelistV5) | Authoritative CVE records, affected products, vendor scores, CISA Vulnrichment (SSVC) |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days |
| [ENISA EU Vulnerability Database](https://euvd.enisa.europa.eu/) | EU view: exploited and critical vulnerabilities |
| [OSV.dev](https://osv.dev/) | GitHub Security Advisories and OpenSSF Malicious Packages |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb), [Metasploit](https://github.com/rapid7/metasploit-framework), [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates), [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Exploit availability |
| [Ransomware.live](https://www.ransomware.live/) | Ransomware victim claims |
| [Have I Been Pwned](https://haveibeenpwned.com/) | Catalogued data breaches |
| [SEC EDGAR](https://www.sec.gov/edgar/search/) | Form 8-K Item 1.05 cybersecurity incident disclosures |
| [Hacker News](https://news.ycombinator.com/) | Security stories with traction |

Plus about 90 RSS and Atom feeds, listed in
[`collector/feeds.config.mjs`](collector/feeds.config.mjs):

- **News**: BleepingComputer, The Record, The Hacker News, SecurityWeek, Krebs on Security, Dark Reading, Help Net Security, and others
- **Breach reporting**: DataBreaches.net, Troy Hunt, Hackread, and for German-language cases heise Security, Borns IT- und Windows-Blog, Tarnkappe.info and Dr. Datenschutz
- **Research**: SANS ISC, Cisco Talos, Unit 42, Securelist, Google Threat Intelligence, Project Zero, Socket, StepSecurity, Wiz, watchTowr, Rapid7, GreyNoise, Huntress, and others
- **National CERTs and agencies**: CISA, FBI IC3, BSI / CERT-Bund, CERT-EU, NCSC UK, CERT-FR, ACSC, CCCS, JPCERT/CC, NCSC-NL
- **Vendors**: Microsoft, Cisco, Fortinet, Palo Alto Networks, Chrome, Ubuntu, Debian, GitLab, Jenkins, Drupal, Node.js, Zero Day Initiative
- **Community**: oss-security, Full Disclosure, r/netsec, r/cybersecurity

Adding a feed is one line in that file.

Every source is fetched independently and has its own refresh interval, from
10 minutes for feeds to two hours for NVD, which asks automated clients for
that. Feeds and index files are requested with `ETag`/`Last-Modified`, so an
unchanged source costs one small `304` answer. If a source fails, what was
collected from it before stays on the dashboard and the failure is shown on
the Sources page; one broken feed never takes the dashboard down.

## Feeds

The collector writes syndication feeds next to the dashboard:

| File | Content |
| --- | --- |
| `feeds/incidents.xml` | All incidents of the eight event types (breach, ransomware, supply chain, exploitation, espionage, malware, fraud, disruption) |
| `feeds/incidents-supply-chain.xml` | Supply-chain incidents |
| `feeds/incidents-ransomware.xml` | Ransomware incidents |
| `feeds/incidents-breach.xml` | Breaches |
| `feeds/incidents-exploitation.xml` | Active exploitation |
| `feeds/exploited.xml` | New additions to CISA KEV, with what to do |
| `feeds/hot.xml` | Vulnerabilities whose heat crosses 60 |
| `feeds/all.json` | Everything, as [JSON Feed 1.1](https://www.jsonfeed.org/version/1.1/) |

Every feed also exists in a German edition under `feeds/de/` (for example
`feeds/de/incidents-breach.xml`). The generated text is German there; headlines
stay in the language of the outlet that wrote them.

Set `PWNORAMA_SITE_URL` so that entries link back to your deployment.

Each feed also exists in German under `feeds/de/`.

The dashboard's own data files (`data/*.json`) are plain JSON and can be used
as a read-only API. [docs/DATA.md](docs/DATA.md) describes every file and field.

## Archive and citing

The dashboard shows 30 days. Incidents do not disappear after that:

- Every incident is written to an archive that only grows
  (`data/archive/`, one JSON file per month). A record keeps every report it
  ever held, carries a revision number, and an id that was merged into
  another one stays resolvable.
- Every record has a plain HTML page at a permanent address,
  `incident/<id>.html`. It needs no script, carries citation metadata
  (Highwire, Dublin Core, schema.org) and offers the reference as text, BibTeX
  and RIS. Each source report is listed with a link to its copy in the
  Wayback Machine.
- In the dashboard, incident and vulnerability pages have a reference block
  with copy and download buttons; the source reports of an incident can be
  exported to a reference manager. Lists export to CSV.
- The archive is also the `data` branch of the repository, with the history
  of every change, and is tagged once a month (`data-YYYY-MM`).

Pwnorama groups reports; it does not verify them. Cite a record to say what
was reported and where, and cite the original reports for what happened.
[docs/METHODOLOGY.md](docs/METHODOLOGY.md) describes how records come to be,
with every threshold and the known sources of error. To cite the project
itself, use [CITATION.cff](CITATION.cff).

To get a DOI for each monthly snapshot, link the repository to
[Zenodo](https://zenodo.org/account/settings/github/) and put the concept DOI
into the repository variable `PWNORAMA_DOI`; the dashboard then shows it.

## Run it yourself

Requirements: Node.js 22 or newer and the `xz` command-line tool.

```sh
npm ci
npm run collect     # fetch all sources, write site/data, site/feeds and site/incident
npm run serve       # http://localhost:8080
```

The first run downloads the NVD records of the last 30 days and takes a few
minutes. Later runs only fetch changes, and only from sources whose refresh
interval has passed. State lives in `.state/`, the incident archive in
`archive/`.

### Configuration

| Variable | Purpose |
| --- | --- |
| `PWNORAMA_SITE_URL` | Public base URL of the deployment, used for links in feeds, canonical addresses and references |
| `PWNORAMA_ARCHIVE_DIR` | Where the incident archive is kept (default `archive`) |
| `PWNORAMA_INTERVAL_MINUTES` | How often the collector is scheduled; shown on the dashboard and used to flag a late update |
| `PWNORAMA_REPOSITORY_URL` | Address of the source repository, linked from the About page |
| `PWNORAMA_DOI` | DOI of the dataset, shown in the reference on the About page |
| `PWNORAMA_FORCE=1` | Ignore the refresh intervals and ask every source again |
| `PWNORAMA_USER_AGENT` | User-Agent for outgoing requests. SEC EDGAR asks automated clients to identify themselves with a contact address; set this if you want that source. |
| `NVD_API_KEY` | Optional [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) for higher rate limits |
| `PWNORAMA_NVD_MIRROR_ONLY=1` | Skip the NVD API and read the GitHub mirror only |
| `PWNORAMA_ALLOW_HOSTS` | Comma-separated egress allowlist for restricted networks. `example.org` matches that host, `.example.org` also matches its subdomains. Sources on other hosts are skipped without a request. |

Command-line options: `--out`, `--feeds-out`, `--pages-out`, `--state`,
`--archive`, `--site-url`, `--nvd-mirror-only`, `--force`.

### Deploy

`site/` is a self-contained static site. Any static host works.

The included workflow
[`.github/workflows/update.yml`](.github/workflows/update.yml) runs the
collector every 15 minutes, commits the incident archive to the `data` branch
and publishes `site/` to GitHub Pages:

1. In the repository settings, set **Pages → Source** to **GitHub Actions**.
   Without a Pages site the workflow still collects and archives; it just
   does not publish.
2. Optionally add the secret `NVD_API_KEY` and the variable `PWNORAMA_USER_AGENT`.
3. Run the workflow once by hand; after that it runs on schedule.

The schedule runs on public repositories, where Actions minutes are free. In
a private repository it stays off unless the variable `PWNORAMA_SCHEDULE` is
set to `on`; pushes and manual runs always work. GitHub starts scheduled
workflows late when it is busy, so the real interval varies.

Collector state is carried between runs with the Actions cache. If the cache
is lost, the next run backfills and takes incident ids from the archive.

[`.github/workflows/snapshot.yml`](.github/workflows/snapshot.yml) tags the
`data` branch once a month and attaches that month's records to a release.

## How it works

```
collector/
  index.mjs           orchestrates a run, records per-source health
  feeds.config.mjs    the RSS/Atom feed registry
  sources/            one module per structured source
  pipeline/
    classify.mjs      keyword rules: what kind of event is a report about
    incidents.mjs     clusters reports into incidents (TF-IDF cosine, shared CVEs, shared victim)
    archive.mjs       permanent incident archive: revisions, aliases, month files
    pages.mjs         static, citable page per archived incident
    breachfacts.mjs   reads people affected, data types and entry route out of breach reports
    vulns.mjs         selects, merges and scores tracked vulnerabilities
    stats.mjs         overview and chart aggregates
    syndication.mjs   Atom and JSON Feed output, in English and German
  lib/                HTTP with conditional requests, feed parsing, CVSS, CWE names, text helpers, state
site/                 the dashboard: static HTML, CSS and ES modules, no build step
  js/cite.js          references (text, BibTeX, RIS) and CSV, shared with the collector
  js/i18n/            German interface strings, keyed by the English text
  fonts/              self-hosted typefaces (SIL Open Font License)
docs/                 METHODOLOGY.md (how the data comes to be), DATA.md (files and fields)
test/                 unit tests (node --test)
```

**Incidents** are built from articles, not from a hand-curated list. Reports
from different outlets are merged when their headlines are similar enough
within a few days of each other; naming the same CVE, or the same rare name
such as a victim or product, lowers the bar. Weekly digests and catalogue
announcements stay in the news list and never form an incident. A report from
a single outlet only becomes an incident when its headline describes an actual
event. An incident's score grows with the number of independent sources,
official advisories, the heat of linked vulnerabilities, and recency.

**Breach facts** are read from the headlines and teaser texts of an incident's
reports: the organisation named in the headline, the largest head count that
stands next to a word such as "customers" or "patients", the kinds of data
mentioned, and the entry route. Nothing is filled in when the reports do not
say it, and the figures change when later reports correct them.

**Vulnerability pages** merge the CVE record, NVD, KEV, EPSS, CISA's SSVC
assessment, GitHub advisories, exploit indexes and any coverage. The "what an
attacker can do" section is generated from the CVSS vector, so it says what the
scoring authority asserted and nothing more.

## Limits you should know about

- Pwnorama aggregates; it does not verify. Every item links to its source.
  Check there before you act.
- Clustering and classification are heuristic. Two reports about the same event
  can end up as two incidents, and a headline can be mistyped.
- Breach figures are extracted from report text, not from filings. A victim
  name, head count or data type can be missing or wrong; open the incident
  and read the sources.
- The dashboard covers 30 days. A breach only appears once one of the
  monitored sources reports it; older incidents move to the archive, which
  starts on the day the collector first ran.
- Most sources are in English, some in German. Events that are only reported
  elsewhere are missing.
- Ransomware entries are claims made by criminals on leak sites. They are
  listed as reported by Ransomware.live and are often unconfirmed. Pwnorama
  does not link to leak sites.
- Public proof-of-concept repositories are not vetted. Some are fake or
  malicious.
- A missing EPSS or CVSS score means "not scored yet", not "harmless".
- CISA deadlines are binding for US federal agencies only; for everyone else
  they are a useful priority signal.

## Accessibility

The dashboard works with the keyboard and has a dark and a light theme and an
English and a German interface. Its views pass the automated WCAG 2.1 A and
AA checks of axe-core in both themes; that covers contrast, names, roles and
landmarks, not everything a person with a screen reader would notice. The incident archive
under `incident/` is plain HTML and needs no script. No cookies, no
analytics, no third-party requests.

## Contributing

Issues and pull requests are welcome, especially new sources, better
classification rules, and fixes for feeds that changed their address.
Run `npm test` before opening a pull request.

## License

[MIT](LICENSE). Headlines and summaries are quoted from their publishers and
remain theirs; catalogue data stays under the terms of its source. The bundled fonts (Barlow, Chakra Petch, JetBrains
Mono) are licensed under the SIL Open Font License, see
[`site/fonts/OFL.txt`](site/fonts/OFL.txt).
