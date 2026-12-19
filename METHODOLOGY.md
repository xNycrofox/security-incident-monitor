# Pwnorama methodology

This document describes how Pwnorama data comes to be, so that it can be
judged and cited. It covers collector version 0.2.0 and archive schema 1;
`meta.json` names the version that produced a given data set. Field names and
file layouts are in [DATA.md](DATA.md). Every number below is taken from the
code under [`collector/`](../collector). Where this text and the code differ,
the code is right.

Pwnorama aggregates and groups. It does not verify, investigate or report.
No part of the data is written or checked by a person.

## 1. Scope and unit of observation

**Incident record.** An incident record is a group of published reports that
the collector judged to be about the same event. It is not a verified event.
A record exists because monitored outlets wrote about something and their
headlines were similar enough. Its title and summary are quoted from the
reports. Its type, victim, head count and other attributes come from keyword
and pattern rules. A record is a finding aid for the reports it lists.

Records are built only from feed items of the kinds news, research and
community, plus Hacker News stories. Any group of reports from two or more
sources becomes a record, whatever its type, so the archive also holds records
typed `vulnerability`, `law-enforcement`, `policy` and `other`. Overview
figures and outgoing feeds count only the eight event types `supply-chain`,
`ransomware`, `breach`, `exploitation`, `espionage`, `malware`, `fraud` and
`disruption`.

**Tracked vulnerability.** A tracked vulnerability is a CVE id that meets one
of the selection rules in section 3.6 at the time of a run. Its record merges
what several catalogues say about that CVE. The set is a selection made for
triage, not a sample of all CVEs.

**Other lists.** Ransomware leak-site claims, Have I Been Pwned additions, SEC
8-K filings and malicious-package reports are republished as separate lists.
They are not incident records and are not linked to them.

## 2. Sources

### 2.1 Categories, languages and selection

A run reports on 101 sources: 87 RSS or Atom feeds and 14 structured sources
(Hacker News; the catalogues and scores CISA KEV, NVD, CVE Program record
list, ENISA EUVD, OSV.dev and FIRST EPSS; four exploit indexes; and the
incident lists Ransomware.live, Have I Been Pwned and SEC EDGAR).

Language is a property of the feed as set in
[`feeds.config.mjs`](../collector/feeds.config.mjs). It is not detected per
item. A feed without a language tag counts as English.

| Feed kind | Feeds | English | German | French | Dutch | Use |
|---|---|---|---|---|---|---|
| `news` | 30 | 25 | 5 | 0 | 0 | Clustered into incidents; CVE mentions |
| `research` | 27 | 27 | 0 | 0 | 0 | Clustered into incidents; CVE mentions |
| `community` | 4 | 4 | 0 | 0 | 0 | Clustered into incidents; CVE mentions |
| `cert` | 14 | 9 | 2 | 2 | 1 | Official advisories; never clustered |
| `vendor` | 12 | 12 | 0 | 0 | 0 | Official advisories; never clustered |
| Total | 87 | 77 | 7 | 2 | 1 | |

Incidents can form from 56 English and 5 German feeds plus Hacker News. The
French and Dutch feeds are CERT feeds and only appear as official advisories.
Only CERT feeds carry a region tag: US 3, DE 2, UK 2, FR 2, EU 1, AU 1, CA 1,
JP 1, NL 1.

The registry is a hand-maintained list. The code holds no inclusion rule and
no record of why a feed was added. Each feed has an editorial weight from 1 to
10 (news 3 to 9, research 5 to 8, cert 6 to 10, vendor 6 to 9, community 3 to
6, Hacker News 4). The weight is a judgement by the maintainers. It enters the
type vote and the choice of headline and summary, not the clustering.

### 2.2 Structured sources and polling

Each source has a minimum interval between requests (`REFRESH` in
[`index.mjs`](../collector/index.mjs)). A source is asked again once its last
successful answer is older than the interval, less two minutes of slack for
structured sources. In between, the stored answer is used.

| Source | What is taken | Kept | Interval (min) |
|---|---|---|---|
| RSS and Atom feeds | Title, link, date, summary, categories of each item | 30 days by report date | 10 |
| Hacker News | Stories of the last 4 days with more than 40 points that match one of 12 search terms; 30 newest hits per term | 30 days by report date | 30 |
| CISA KEV | Whole catalogue: CVE id, vendor, product, date added, due date, required action, ransomware-use flag, CWEs | Complete | 30 |
| NVD (API 2.0, mirror as fallback) | CVSS, CWE, products, references. Rejected CVEs are skipped. Full records for high and critical only; the rest is counted by day and severity | 35 days by publication date | 120 |
| CVE Program record list | One record per tracked CVE with selection priority 20 or more: description, CNA and ADP CVSS, products, CISA SSVC, references. At most 1500 fetches per run | Cached per record | 24 hours if published under 45 days ago, else 7 days |
| FIRST EPSS | Probability and percentile for tracked CVEs | Current scores | 180 |
| ENISA EUVD | Three lists: exploited, critical, latest | Current lists | 60 |
| OSV.dev | `GHSA-` and `MAL-` records modified in the last 14 days in 12 package ecosystems; withdrawn records are dropped | Published in the last 30 days | 30 |
| Exploit-DB, Metasploit, Nuclei templates, PoC-in-GitHub | Mapping from CVE id to exploits, modules, templates, repositories | Current index | 180 |
| Ransomware.live | Recent victim claims: victim, group, discovery date, country, sector, domain | 45 days by discovery date | 30 |
| Have I Been Pwned | Breaches added to the catalogue: title, domain, breach date, account count, data classes | 120 days by date added | 180 |
| SEC EDGAR | 8-K filings found by full-text search for "Item 1.05" whose item list includes 1.05 | 120 days by filing date | 180 |

Feeds and exploit indexes are requested conditionally. The collector stores
`ETag` and `Last-Modified` and sends them back; a `304 Not Modified` answer
transfers nothing and adds no items. NVD is read by modification date (last
two days; 30 days by publication date when no state exists or the state is
older than six days). OSV is read from the first 400,000 bytes of each
ecosystem's modification index.

### 2.3 Failures

Every source is fetched independently. `meta.json` reports a status per
source for the last run only.

| Source | On a failed request | Reported status |
|---|---|---|
| Feed, Hacker News | No new items. Items read on earlier runs stay in the report store | `error` |
| KEV, EUVD, EPSS, Have I Been Pwned, SEC EDGAR | The last stored answer is used | `stale`, or `error` if none is stored |
| NVD, OSV.dev, Ransomware.live | The rolling store built by earlier runs is used | `error` |
| Exploit indexes | The mappings saved for tracked CVEs by the last successful run are used | `error` |
| CVE Program records | A failed record keeps its cached copy. If every request of a run fails, that run builds vulnerability records without this source | `error` |

`ok` also covers a source that was not asked because its interval had not
elapsed; `fetchedAt` gives the time of the answer in use. KEV, NVD and EPSS
each have a second address that is tried before the request counts as failed.
A run in which no source has the status `ok` exits with an error.

## 3. Processing pipeline

### 3.1 Normalisation and de-duplication

RSS 2.0, Atom 1.0 and RSS 1.0 are parsed. An item without a title or link is
dropped. HTML is removed, entities are decoded and whitespace is collapsed.
Titles are cut at 240 characters and summaries at 420. Trailing feed
boilerplate ("The post … appeared first on …", "Read more") is removed. Links
must be `http` or `https`; tracking parameters such as `utm_*`, `fbclid` and
`ref` are stripped. CVE ids are found with a regular expression in title,
summary and item body, up to 40 per item. Only what the feed carries is read.
The article page is never fetched.

A report's id is a 10-character hash of its cleaned URL. The same URL is the
same report, whichever feed delivered it. There is no de-duplication by
content: the same text under two URLs is two reports. A Hacker News story gets
its id from the story number, so a story that links to an article already read
from a feed counts as a second report with the source `hackernews`.

Reports are kept in a rolling store. When a feed delivers a report again, its
title and summary are replaced and its date stays. A report is removed once
its date is more than 30 days old.

### 3.2 Classification

Every report is classified on every run by keyword rules
([`classify.mjs`](../collector/pipeline/classify.mjs)). Each type has a list
of regular expressions. A pattern that matches the lower-cased headline scores
3; one that matches only the summary scores 1. The sum is multiplied by the
type's boost. The highest score wins; on a tie, the type that comes first in
the rule file. Without any match the type is `other`.

| Type | Boost | Type | Boost | Type | Boost |
|---|---|---|---|---|---|
| `supply-chain` | 1.4 | `exploitation` | 1.25 | `disruption` | 1.0 |
| `law-enforcement` | 1.3 | `espionage` | 1.1 | `vulnerability` | 0.9 |
| `ransomware` | 1.15 | `malware` | 1.0 | `policy` | 0.8 |
| `breach` | 1.1 | `fraud` | 1.0 | | |

A report whose best type is `vulnerability` becomes `exploitation` if its
exploitation score is 3 or more. A classification is *headline-backed* when a
pattern of the winning type matched the headline. Other types with a score of
2.5 or more are kept as secondary types (at most 3). The patterns are English
with a smaller set of German terms and four French ones.

### 3.3 Clustering into incidents

Clustering is recomputed from scratch on every run over all news, research and
community reports in the 30-day store
([`incidents.mjs`](../collector/pipeline/incidents.mjs)). Reports whose
headline matches a round-up pattern are left out: KEV catalogue announcements,
weekly or monthly reviews, digests, newsletters, podcasts and webinars.

**Similarity measure.** TF-IDF cosine similarity. Headline tokens weigh 1,
tokens from the first 220 characters of the summary 0.35. The weight doubles
for a capitalised word that is not the first word and for a token that mixes
letters and digits. Stop words (English, German, French and generic security
vocabulary) are dropped; English suffixes (`'s`, `-ing`, `-ed`, `-es`, `-s`)
are stripped. Weights are multiplied by `ln(1 + N / df)`, with `N` the number
of reports and `df` the number of reports that contain the token.

**Greedy pass.** Reports are processed oldest first. A report joins the
cluster with the highest similarity that meets the threshold; otherwise it
starts a new cluster. The similarity to a cluster is the highest cosine to any
of its probes: all members if there are six or fewer, otherwise the first
three and the last three.

**Merge passes.** Three passes then join clusters that share a key. Two
clusters merge when the highest cosine between their first six members
reaches the threshold and their time spans lie no further apart than the gap.
Merges are transitive.

| Step | Condition | Cosine threshold | Time gap |
|---|---|---|---|
| Greedy pass | Default | 0.44 | 5 days after the cluster's latest report |
| Greedy pass | Report shares a CVE with the cluster and names at most 3 CVEs | 0.20 | 5 days |
| Merge 1 | Clusters share a CVE (from reports naming at most 3 CVEs) | 0.20 | 5 days |
| Merge 2 | Clusters share a rare name in a headline | 0.30 | 3 days |
| Merge 3 | Breach-typed reports in both clusters name the same victim (section 3.5) | 0.10 | 5 days |

A token found in more than max(25, 4 % of reports) reports does not make a
cluster a candidate. A rare name is a headline token of at least four
characters that occurs in 2 to max(8, 0.3 % of reports) reports and never
appears with a lower-case initial anywhere in the store. A key shared by more
than 12 clusters is ignored in the merge passes.

### 3.4 From cluster to incident record

| Step | Rule |
|---|---|
| Filter | A cluster with reports from two or more sources always becomes a record. A single-source cluster is kept only if its type is one of the eight event types and one of its reports is headline-backed for that type and matches no commentary pattern (questions, "how" and "why" headlines, lists of tips, explainers, interviews, survey results, sentencing news). "Source" means feed id |
| Type | Each report votes for its own type with the weight of its feed. `other` is discarded when any other type has votes. Ties go to the higher type weight (section 3.8). An event type needs at least one headline-backed report; otherwise the next type is tried. A `vulnerability` cluster becomes `exploitation` if exploitation holds 25 % or more of the votes or one of its CVEs is in CISA KEV |
| Lead headline | Rank = feed weight, plus 2 if the feed is English, plus 2 for kind news, minus 3 for kind community. With one or two reports the highest rank wins, the earlier report on a tie. With three or more the score is `rank + 20 × centrality`: the mean share of the other headlines that contain each of the headline's tokens (CVE ids excluded; 0 for headlines with fewer than three tokens). The title is that headline, unchanged |
| Summary | Taken from the highest-ranked non-community report whose summary is longer than 80 characters. It can come from a different publisher than the title |
| CVE linking | CVE ids are counted over the reports that name at most 6 CVEs. The 12 most frequent are kept |
| Official advisories | A cert or vendor feed item is linked when it names at most 8 CVEs and shares one with the record's CVE list. The 10 newest are kept. A record without a CVE never has official advisories |
| Entities | Capitalised name sequences from the headlines, at most 6 |
| Report list | The 40 earliest reports of the run; `reportCount` gives the full number |

### 3.5 Breach fact extraction

For records typed `breach`, `ransomware`, `supply-chain` or `disruption`,
four facts are read from headlines and summaries by regular expressions
([`breachfacts.mjs`](../collector/pipeline/breachfacts.mjs)). Article bodies
and filings are not read.

| Fact | Rule |
|---|---|
| `victim` | Up to five capitalised words that open a headline and are followed by a trigger word ("confirms", "discloses", "breach", "hit"), or the name after "breach at", "attack on", "Datenleck bei" and similar. Headlines that open with an attacker or an authority are skipped. The name found in most headlines wins |
| `affected` | The largest number followed within four words by a unit word. Headlines are searched first, then headlines and summaries together. Scale words (k, million, Mio., billion) are applied. Dropped: money amounts, years, numbers under 100, bare numbers under 1000 |
| `data` | Up to 8 of 16 data categories whose keywords occur anywhere in the reports |
| `vector` | The first of seven causes whose keywords occur, in fixed order: ransomware, phishing or social engineering, third party, exposed system, stolen credentials, exploited vulnerability, insider |

The units are `people`, `customers`, `users`, `accounts`, `patients`,
`employees` (also students and staff) and `records` (also files and
documents).

### 3.6 Which vulnerabilities are tracked

A CVE is tracked while at least one rule holds
([`vulns.mjs`](../collector/pipeline/vulns.mjs)). There is no upper limit.

| Rule | Condition |
|---|---|
| CISA KEV | Every entry of the catalogue |
| Reporting | Named in a news, research or community report in the 30-day store that names at most 10 CVEs |
| ENISA EUVD | On the exploited or the critical list |
| NVD critical | CVSS 9.0 or higher, published in the last 30 days |
| NVD high | CVSS 7.0 to 8.9, published in the last 10 days, vector with `AV:N` and `PR:N` |
| OSV.dev | GitHub advisory with a CVE alias, severity critical or high |

A CVE named only by a cert or vendor feed is not tracked for that reason.

The record merges the sources by fixed precedence. Description: CVE Program,
NVD, KEV, EUVD, OSV. Publication date: CVE Program, NVD, EUVD, KEV date
added. CVSS: version 3.1 before 4.0, 3.0 and 2.0; within a version NVD before
the CNA before CISA; then the higher score. `exploited` is set by KEV
membership, a CISA SSVC assessment of "active", or the EUVD exploited list.

### 3.7 Heat score

Heat is a triage score from 0 to 100, recomputed on every run. It is the sum
of the parts below, capped at 100 and rounded to an integer. The weights were
set by hand; the repository contains no calibration against outcomes.

| Part | Formula | Maximum |
|---|---|---|
| `exploited`, in KEV | `32 × max(0.12, 0.5^(d/30))`, `d` = days since added to KEV; plus 5 if KEV lists known ransomware use | 37 |
| `exploited`, not in KEV | `22 × max(0.12, 0.5^(d/30))`, `d` = days since publication | 22 |
| `epss` | `16 × p`, `p` = EPSS probability | 16 |
| `exploits` | `min(12, 6·[Metasploit] + 4·[Nuclei] + 3·[Exploit-DB] + min(5, 1.5 × log2(1 + PoC repositories)))` | 12 |
| `coverage` | `min(22, 6 × log2(1 + m7) + 2 × log2(1 + m30))` | 22 |
| `severity` | CVSS base score | 10 |
| `recency` | 8 if published in the last 7 days, 4 if in the last 30 days, else 0 | 8 |

`m30` is the number of news, research and community reports in the store that
name the CVE; `m7` counts those of the last 7 days. Official advisories do not
count. The maxima add up to 105. Heat is not archived and has no published
history.

### 3.8 Incident score and overview figures

The score orders the live incident list. It is not stored in the archive.

```
score = 12 × log2(1 + sources) + 2 × typeWeight + 5 × [official advisory linked]
        + 0.15 × maxHeat + 25 × 0.5^(age / 3)
```

`sources` is the number of distinct sources, `maxHeat` the highest heat among
the linked CVEs, `age` the days since the latest report.

| Type | Weight | Type | Weight | Type | Weight |
|---|---|---|---|---|---|
| `supply-chain` | 9 | `espionage` | 7 | `fraud` | 4 |
| `exploitation` | 9 | `malware` | 6 | `law-enforcement` | 3 |
| `ransomware` | 8 | `disruption` | 6 | `policy` | 2 |
| `breach` | 8 | `vulnerability` | 5 | `other` | 1 |

The figures in `overview.json` are counts over the live windows
([`stats.mjs`](../collector/pipeline/stats.mjs)). Incident counts cover the
eight event types and are binned by `firstSeen`. Week-over-week values for
incidents and ransomware claims are `null` until the collector has 14 days of
history. `affected30` adds up the `affected` counts of all records first
reported in the last 30 days, whatever their unit.

## 4. Identifiers, versioning and persistence

**Incident ids.** An id has eight characters. A new cluster gets the first
eight characters of a hash of its earliest report's id. On later runs a
cluster takes the id that most of its reports carried on the previous run,
unless another cluster has already claimed it in the same run. The id follows
the reports, not the title or the type. If the collector's state is lost, the
report-to-id map is rebuilt from the archive.

**Archive.** Every incident of a run is written to the archive
([`archive.mjs`](../collector/pipeline/archive.mjs)), into the file of the
month of its `firstSeen`. The record stays in that file for good.

| Situation | Effect on the stored record |
|---|---|
| First appearance | Written with `revision` 1; `archived` and `updated` are set to the time of the run |
| All stored reports are still in the incident | Replaced by the current state if any content differs; `revision` goes up by 1 and `updated` is set |
| Stored reports are missing and no new report came | Left unchanged |
| Stored reports are missing and new reports came | Report lists and CVE lists are united and the earlier `firstSeen` is kept; title, summary and type come from the current state; `revision` goes up by 1 |
| Incident no longer produced | Left unchanged |

Records are never deleted and never lose a report. A record holds only its
latest revision; earlier revisions exist in the git history of the `data`
branch. Title, summary, type and breach facts can change between revisions,
because they are recomputed while reports arrive.

**Aliases.** When an id is no longer produced and at least half of its stored
reports now belong to one other incident, the record gets `mergedInto` and
`index.json` gets an alias. Alias chains are resolved to their final target.
The merged record and its page stay readable.

**Vulnerabilities** are identified by their CVE id. Pwnorama does not archive
them. Their records exist only in the live files and are overwritten on every
run.

## 5. Timing

The workflow shipped with the repository starts a run every 15 minutes, at
minutes 7, 22, 37 and 52 of each hour
([`update.yml`](../.github/workflows/update.yml)). The hosting scheduler does
not guarantee exact start times. Runs do not overlap. Other deployments can
use another interval; `meta.json` states it in `interval` (0 for a run
started by hand). With the intervals of section 2.2 and a 15-minute tick,
feeds are asked on every run and NVD on every eighth.

| Timestamp | Meaning |
|---|---|
| Report `date` | Publication time as stated by the feed (Atom `published`, else `updated`; RSS `pubDate`, else `dc:date`). Times without a zone are read as UTC. If the date is missing, unreadable or more than 36 hours in the future, the time of the run that first saw the report is used. The date never changes afterwards |
| Incident `firstSeen`, `lastSeen` | Earliest and latest report `date`. Despite the name, `firstSeen` is not the time the collector first saw the incident |
| Record `archived` | Time of the run that first wrote the record; the closest published value to "first seen by Pwnorama" |
| Record `updated` | Time of the run that last changed the record's content |
| `meta.json` `generatedAt` | Start time of the run |
| Source `fetchedAt` | Time of the answer in use for that source |
| Vulnerability `published` | From the CVE Program record, else NVD, else EUVD, else the KEV date added |

The time at which an individual report was first seen is not published. The
time of the event itself is unknown to the collector; all dates are dates of
reporting.

## 6. Known limitations and biases

**Language and region.** 77 of 87 feeds are English and 7 are German.
Incidents form only from English and German reports. The CERT feeds cover
North America, Europe, Australia and Japan. Events reported only in other
languages or regions are absent. The lead headline rule adds 2 points for
English, so titles favour English outlets.

**Media attention.** An incident exists only if a monitored outlet wrote about
it. Counts measure coverage by these outlets, not the number of events. The
incident score grows with the number of sources, so heavily covered events
rank first. The feed list changes over time; its only change log is the git
history of the registry file.

**Source counts.** `sourceCount` counts feed ids, not independent newsrooms.
The collector cannot tell original reporting from a rewrite of another
outlet's story. Hacker News and Reddit entries point to third-party pages and
still count as sources. One publisher can run two feeds.

**Clustering errors.** False merges: two events at the same organisation or in
the same product within a few days, in particular through the victim pass
(threshold 0.10) and the rare-name pass. False splits: reports with different
wording and no shared CVE or name; German and English reports about one event,
which share few tokens; follow-up reports more than 5 days after the previous
one, which start a new record. Title-case headlines mark every word as a name
and blur the weighting. Clusters are recomputed on each run from a changing
store, so membership can shift between runs. A report that moves to another
incident stays listed in its old archive record and can appear in two records.

**Classification errors.** Types come from keywords. A report is typed by
whichever rule set scores highest: "Police arrest ransomware suspect" is
`law-enforcement`, with `ransomware` as a secondary type. Negation ("no breach
found") and context are not understood. German has fewer patterns than
English, French has four terms and Dutch none.

**Breach facts.** These are claims read from headlines and summaries, not
verified figures.

- The largest number wins, so a cumulative or speculative figure in one
  headline replaces more careful ones.
- Units vary between records (people, accounts, records) and are not
  comparable. Sums such as `affected30` mix them.
- One breach can sit in two records, and its figure is then counted twice.
- A number with one separator and three digits after it is ambiguous. Before
  a scale word it is read as a decimal ("1.234 million"), otherwise as
  grouped thousands ("12.500").
- The victim rule can return the organisation that reported or commented
  ("Microsoft says …") or a generic noun in a title-case headline
  ("Hospital").
- Data categories match single words such as "names" or "emails" in any
  context. Only one cause is recorded, chosen by list order.
- Later reports can change or remove a value. The earlier value survives only
  in git history.

**Ransomware claims.** Entries from Ransomware.live are statements posted by
criminals on leak sites. They are unverified and can be false. An entry is
keyed by group, victim name and discovery day, so a victim claimed by two
groups or listed again on another day appears more than once.

**Windows and history.** Live files cover 30 days of reports, 45 days of
ransomware claims and 120 days of catalogued breaches and filings. The archive
starts with the first run of a deployment and reaches back only as far as the
feeds did on that day. No earlier history exists. Counts for the most recent
days are incomplete, and counts for past days can change as late reports
arrive.

**Upstream outages.** A feed that fails or changes its address contributes
nothing until it is fixed. Items that scroll out of a feed during an outage
are lost. A gap in the data can be a gap in collection. Source health is
published for the last run only.

**Third-party text.** Titles and summaries are written by the linked
publishers and remain theirs. They can be wrong, promotional or later
corrected at the source. Only the feed teaser is read, not the article.

**Vulnerability data.** The tracked set depends on reporting and on the
selection windows, so it leans towards recent and publicised CVEs. Public
proof-of-concept repositories are counted without inspection. A missing CVSS
or EPSS value means the source has not scored the CVE. A CVE that becomes
tracked between two EPSS fetches can lack an EPSS value for up to three hours.

## 7. Recommended use in research

The data supports:

- finding the published reports about an event, across outlets and over time;
- measuring coverage volume in the monitored outlets, by type and by day;
- building reporting timelines: who reported when, and when advisories
  followed.

The data does not support:

- estimates of how often incidents happen, or comparisons between countries
  or sectors;
- verified victim names, victim counts or causes;
- conclusions from the absence of a record, or about events before the
  archive of a deployment began.

**Facts.** For any factual claim, read and cite the primary reports listed in
a record. Record pages link each report and a Wayback Machine lookup for its
date. Pwnorama does not create those captures, so one may not exist.

**Citing.** Cite the project or the data set through
[`CITATION.cff`](../CITATION.cff). Cite a single incident by its record page
`incident/<id>.html` and quote the id, the revision and the retrieval date.
Each record page carries a ready reference as text, BibTeX and RIS. If a
deployment has a DOI, `meta.json` gives it in `doi`. For a vulnerability, cite
the CVE record as the primary source and name the `generatedAt` time of the
Pwnorama snapshot used.

**Reproducibility.** The code is open, and `meta.json` states the collector
version of each run. The archive is the `data` branch of the repository; each
run that changes a record adds a commit, so every revision can be recovered.
On the second day of each month the archive is tagged `data-YYYY-MM` for the
month that ended ([`snapshot.yml`](../.github/workflows/snapshot.yml)). The
tagged tree holds the complete archive as of that day. Records of a month can
still change after its tag, so name the tag or commit used.

Past output cannot be regenerated. The collector's working state is not
published, the live files are overwritten on every run, and the same code run
later reads different feeds and forms different clusters. Analyses that need a
fixed data set should work from a tagged snapshot.
