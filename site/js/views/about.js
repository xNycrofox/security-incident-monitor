import { load, esc, extLink, fmtDateTime, fmtNum, ago, siteRoot } from '../lib.js';
import { panel, citeBlock } from '../common.js';
import { citeDataset } from '../cite.js';
import { t } from '../i18n.js';

// Who comes here and where they should start. Text is translated at render time.
const STARTS = [
  ['A company told me my data was affected', 'Look the company up under Breaches. Each entry links the original reports and shows what kind of data was named. The steps further down this page apply to almost every breach.', '#breaches', 'Breaches'],
  ['I run servers, networks or devices', 'Start with Exploited: these flaws are being used in attacks right now, and each one states what to do. Sort Vulnerabilities by heat to see what is most urgent, and subscribe to a feed.', '#exploited', 'Exploited'],
  ['I write or ship software', 'Supply chain lists malicious packages and serious advisories for npm, PyPI, Go, Maven and other registries as they are published.', '#supply-chain', 'Supply chain'],
  ['I report on security or study it', 'Every incident has a permanent record with all reports behind it, a revision number and a ready-made reference. The archive goes back to the first day of collection and can be downloaded.', '#archive', 'Archive'],
  ['I just want to know what is going on', 'The overview shows today at a glance: what was breached, what is being exploited and what the security press is writing about.', '#overview', 'Overview'],
];

const TERMS = [
  ['Incident', 'A group of reports about the same event, such as one breach or one attack campaign. Pwnorama groups reports automatically; it does not investigate or confirm anything itself.'],
  ['Report', 'One article or advisory from one of the monitored sources. Titles and summaries are the publisher’s.'],
  ['Sources', 'The number of different publishers that covered an incident. More sources mean more attention, not more certainty.'],
  ['Breach figures', 'The number of people or records affected, as stated in headlines. These are claims at the time of reporting and often change later.'],
  ['CVE', 'The public catalogue number of one specific security flaw, for example CVE-2021-44228. The same number is used by every vendor and tool.'],
  ['CVSS', 'A severity score from 0 to 10 that describes how bad a flaw would be if it were used. It says nothing about whether anyone is using it.'],
  ['EPSS', 'An estimate of how likely a flaw is to be attacked within the next 30 days, from 0 to 100 percent. Updated daily by FIRST.'],
  ['Exploited / KEV', 'Attackers are confirmed to be using the flaw. KEV is the list of such flaws kept by the US agency CISA; ENISA keeps a European one.'],
  ['Heat', 'Pwnorama’s own 0–100 urgency score for a flaw. It combines confirmed exploitation, EPSS, severity, public exploit code and current reporting.'],
  ['Ransomware claim', 'A statement on a criminal group’s leak site that it attacked an organisation. Unverified, and sometimes false.'],
  ['Advisory', 'An official notice from a vendor or a national security agency (CERT), usually with instructions for fixing the problem.'],
  ['Supply-chain attack', 'An attack that reaches its victims through software or a service they trust, for example a poisoned package in a public registry.'],
];

const STEPS = [
  'Read the notice from the organisation itself. It is the authority on what was taken; news reports and this site can lag behind or be wrong.',
  'Change the password for that service, and for every other account where you used the same one. A password manager makes unique passwords practical.',
  'Turn on two-step login where the service offers it.',
  'Expect phishing. Criminals use leaked names, addresses and order details to write convincing messages. Do not follow links in messages about the breach; open the site yourself.',
  'If payment or identity data was involved, watch your statements and ask your bank or the relevant authority about blocking or replacing what was exposed.',
  'Check whether your email address appears in known leaks, for example at haveibeenpwned.com.',
];

const LIMITS = [
  'An incident only appears if one of the monitored sources wrote about it. Most sources are in English or German.',
  'Grouping and classification are automatic. Two events can be merged, one event can be split, and a type can be wrong.',
  'Numbers of affected people are read from headlines by pattern rules and are not verified.',
  'The dashboard shows 30 days. Older incidents are in the archive, which starts on the first day of collection.',
  'When a source cannot be reached, its last good copy is shown and marked on the Sources page.',
];

export async function render(main) {
  const meta = await load('meta');
  const root = siteRoot(meta);
  const today = new Date().toISOString();
  const cite = citeDataset({ siteUrl: root, version: meta.version || '0', doi: meta.doi, snapshot: meta.generatedAt, retrieved: today });
  const repo = meta.repository;
  const doc = (file, label) => (repo ? extLink(`${repo}/blob/main/docs/${file}`, label) : `<code>docs/${esc(file)}</code>`);
  const archive = meta.archive || { total: 0, months: [] };
  const since = archive.months[0]?.month;
  const interval = meta.interval;

  const starts = STARTS.map(
    ([who, what, href, label]) => `<div class="start">
      <h3>${esc(t(who))}</h3>
      <p>${esc(t(what))}</p>
      <a class="more" href="${href}">${esc(t(label))} →</a>
    </div>`,
  ).join('');

  main.innerHTML = `
    <div class="page-head">
      <p class="kicker">${esc(t('Guide'))}</p>
      <h1>${esc(t('About Pwnorama'))}</h1>
      <p>${esc(t('Pwnorama collects what official bodies, vendors, researchers and the security press publish about breaches, attacks and software flaws, and puts it in one place: one page per incident, one page per vulnerability. It is free, open source, has no accounts and does not track its readers.'))}</p>
    </div>

    ${panel({ title: t('Where to start'), body: `<div class="starts">${starts}</div>`, id: 'start' })}

    <div class="grid split">
      <div class="stack">
        ${panel({
          title: t('If your data was in a breach'),
          sub: esc(t('General steps that fit most cases. They do not replace the instructions of the organisation concerned or advice for your own situation.')),
          body: `<ol class="steps">${STEPS.map((s) => `<li>${esc(t(s))}</li>`).join('')}</ol>`,
          id: 'affected',
        })}
        ${panel({
          title: t('The terms used here'),
          body: `<dl class="glossary">${TERMS.map(([term, text]) => `<dt>${esc(t(term))}</dt><dd>${esc(t(text))}</dd>`).join('')}</dl>`,
          id: 'terms',
        })}
        ${panel({
          title: t('Citing Pwnorama'),
          sub: esc(t('For scientific and journalistic work.')),
          id: 'cite',
          body: `
            <h3 class="sub-h">${esc(t('A single incident'))}</h3>
            <p>${t('Every incident has a record page at a permanent address ({path}). It works without scripts, carries citation metadata for reference managers, and offers the reference as text, BibTeX and RIS. A record can still grow while new reports arrive, so quote its id, its revision and the day you retrieved it.', { path: '<code>incident/&lt;id&gt;.html</code>' })}</p>
            <p>${esc(t('Pwnorama is a finding aid, not a primary source. For a statement of fact, cite the original report; the record lists all of them with links to archived copies, and exports them for your reference manager.'))}</p>
            <h3 class="sub-h">${esc(t('A vulnerability'))}</h3>
            <p>${esc(t('Cite the CVE record itself for the flaw. Cite the Pwnorama page, with the time of the snapshot, only for what Pwnorama adds: the combined view, the heat score and the linked reporting. Each vulnerability page offers both references.'))}</p>
            <h3 class="sub-h">${esc(t('The dataset as a whole'))}</h3>
            ${citeBlock({
              cite,
              slug: 'pwnorama',
              extra: `<p class="note">${
                meta.doi
                  ? t('DOI: {doi}', { doi: extLink(`https://doi.org/${meta.doi}`, meta.doi) })
                  : esc(t('Monthly snapshots of the archive are tagged in the repository. A snapshot is the right thing to cite when your analysis must be reproducible.'))
              }</p>`,
            })}`,
        })}
      </div>
      <div class="stack">
        ${panel({
          title: t('How current it is'),
          id: 'fresh-info',
          body: `<dl class="kv">
            <dt>${esc(t('Last run'))}</dt><dd>${esc(fmtDateTime(meta.generatedAt))} · ${esc(ago(meta.generatedAt))}</dd>
            <dt>${esc(t('Schedule'))}</dt><dd>${interval ? esc(t('every {n} minutes', { n: interval })) : esc(t('started by hand'))}</dd>
            <dt>${esc(t('Sources'))}</dt><dd>${esc(t('{ok} of {total} sources reached', { ok: fmtNum(meta.counts.sourcesOk), total: fmtNum(meta.counts.sources) }))}</dd>
          </dl>
          <p class="note" style="margin-top:10px">${esc(t('This page checks for a newer snapshot every few minutes and reloads the figures by itself. Each source is asked only as often as it publishes; the Sources page lists every interval and the time of the last answer.'))} <a href="#sources">${esc(t('Source status'))}</a></p>`,
        })}
        ${panel({
          title: t('Archive and data'),
          id: 'data',
          body: `<dl class="kv">
            <dt>${esc(t('Archived incidents'))}</dt><dd>${esc(fmtNum(archive.total))}${since ? ` · ${esc(t('since {month}', { month: since }))}` : ''}</dd>
            <dt>${esc(t('Format'))}</dt><dd>JSON, CSV, Atom, JSON Feed</dd>
          </dl>
          <ul class="linklist" style="margin-top:10px">
            <li><a href="#archive">${esc(t('Browse the archive'))}</a><div class="src">${esc(t('By month, with CSV export'))}</div></li>
            <li><a href="incident/">${esc(t('Archive as plain pages'))}</a><div class="src">${esc(t('No scripts needed; suited to screen readers, printing and web archives'))}</div></li>
            <li><a href="data/archive/index.json">data/archive/index.json</a><div class="src">${esc(t('Catalogue of all records; one JSON file per month next to it'))}</div></li>
            <li><a href="#feeds">${esc(t('Feeds'))}</a><div class="src">${esc(t('Atom and JSON Feed, in English and German'))}</div></li>
            <li>${doc('DATA.md', t('Data dictionary'))}<div class="src">${esc(t('Every file and field'))}</div></li>
            <li>${doc('METHODOLOGY.md', t('Method'))}<div class="src">${esc(t('How reports are grouped, classified and scored, with all thresholds'))}</div></li>
            ${repo ? `<li>${extLink(repo, t('Source code'))}<div class="src">${esc(t('MIT licence'))} · ${esc(t('Version {v}', { v: meta.version || '–' }))}</div></li>` : ''}
          </ul>
          <p class="note" style="margin-top:10px">${esc(t('Headlines and summaries belong to their publishers and are quoted to identify the reports. Catalogue data stays under the terms of its source.'))}</p>`,
        })}
        ${panel({
          title: t('What it cannot tell you'),
          id: 'limits',
          body: `<ul class="plain-list">${LIMITS.map((s) => `<li>${esc(t(s))}</li>`).join('')}</ul>`,
        })}
        ${panel({
          title: t('Access'),
          id: 'access',
          body: `<ul class="plain-list">
            <li>${esc(t('Everything can be reached with the keyboard; charts have a text alternative and a table of their values.'))}</li>
            <li>${esc(t('Dark and light theme, English and German interface. Headlines stay in the language of their source.'))}</li>
            <li>${esc(t('No cookies, no analytics, no third-party requests. Your settings stay in your browser.'))}</li>
          </ul>`,
        })}
      </div>
    </div>`;
}
