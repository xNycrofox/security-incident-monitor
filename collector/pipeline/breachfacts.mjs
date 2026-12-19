// Pulls the facts people ask first about a breach out of headlines and teaser
// text: who was hit, how many people, which data, and how it happened.

const SCALE = {
  k: 1e3, thousand: 1e3, tausend: 1e3, tsd: 1e3,
  m: 1e6, mn: 1e6, million: 1e6, millionen: 1e6, mio: 1e6, mln: 1e6,
  b: 1e9, bn: 1e9, billion: 1e9, milliarde: 1e9, milliarden: 1e9, mrd: 1e9,
};

const UNITS = [
  ['people', /^(people|persons?|individuals?|victims?|citizens?|residents?|households?|personen|menschen|betroffenen?|bürger(n|innen)?)$/i],
  ['customers', /^(customers?|clients?|guests?|shoppers?|subscribers?|members?|kund(en|innen)|mitglieder|abonnenten|gäste)$/i],
  ['users', /^(users?|players?|nutzer(n|innen)?|anwender(n)?|benutzer(n)?)$/i],
  ['accounts', /^(accounts?|logins?|konten|nutzerkonten|kundenkonten|zugänge)$/i],
  ['patients', /^(patients?|patienten)$/i],
  ['employees', /^(employees?|workers?|staff|students?|teachers?|mitarbeiter(n|innen)?|beschäftigte(n)?|schüler(n)?)$/i],
  ['records', /^(records?|rows|entries|files|documents?|datensätze(n)?|einträge|dokumente)$/i],
];

const NUMBER = String.raw`(\d{1,3}(?:[.,\u00a0 ]\d{3})+|\d+(?:[.,]\d+)?)`;
const SCALE_WORD = String.raw`(k|m|mn|bn|b|thousand|million|billion|tausend|tsd\.?|mio\.?|mln\.?|millionen|milliarden?|mrd\.?)`;
const COUNT_RE = new RegExp(String.raw`(?<![$€£]\s?|[\d.,])${NUMBER}\s?${SCALE_WORD}?\+?(?![\p{L}\d])((?:\s+[\p{L}'’-]+){1,4})`, 'giu');

function parseNumber(raw, scaleWord) {
  let n;
  // "1.234 million" is a decimal; "1,234,567" and a bare "1.234" are grouped thousands.
  if (scaleWord && /^\d{1,3}[.,]\d{3}$/.test(raw)) n = Number(raw.replace(',', '.'));
  else if (/^\d{1,3}([.,\u00a0 ]\d{3})+$/.test(raw)) n = Number(raw.replace(/[.,\u00a0 ]/g, ''));
  else n = Number(raw.replace(',', '.'));
  if (!Number.isFinite(n)) return null;
  const scale = scaleWord ? SCALE[scaleWord.toLowerCase().replace(/\.$/, '')] : 1;
  return Math.round(n * (scale || 1));
}

/** Largest head count mentioned next to a word for people, accounts or records. */
export function affectedCount(...texts) {
  let best = null;
  for (const text of texts) {
    if (!text) continue;
    for (const m of String(text).matchAll(COUNT_RE)) {
      const count = parseNumber(m[1], m[2]);
      // Small figures are usually dates, versions or prices, not head counts.
      if (!count || count < 100 || (!m[2] && count < 1000 && !/[.,]/.test(m[1]))) continue;
      // A bare four-digit number in this range is a year.
      if (!m[2] && /^(19|20)\d\d$/.test(m[1])) continue;
      const words = m[3].trim().split(/\s+/);
      let unit = null;
      for (const w of words) {
        const hit = UNITS.find(([, re]) => re.test(w));
        if (hit) {
          unit = hit[0];
          break;
        }
        // A currency or time word right after the number means it counts something else,
        // and a preposition starts a new phrase ("$400 million from US victims").
        if (/^(dollars?|usd|euros?|eur|pounds?|days?|hours?|years?|tage|jahre|percent|prozent|gb|tb|mb|from|in|for|to|per|but|while|when|after|which|that|von|aus|pro|aber|als)$/i.test(w)) break;
      }
      if (!unit) continue;
      if (!best || count > best.count) best = { count, unit };
    }
  }
  return best;
}

const DATA_TYPES = [
  ['Email addresses', /e-?mail(-| )?(address|adress)|\bemails?\b|e-mail-adressen/i],
  ['Passwords', /passw(or|ö)r?t|password hash|hashed passwords|kennw(o|ö)rt/i],
  ['Names', /\b(full )?names?\b|\bnamen\b/i],
  ['Phone numbers', /phone number|telefonnummer|handynummer|mobile numbers?/i],
  ['Postal addresses', /(home|postal|physical|street|mailing) address|anschrift|wohnadress|postadress/i],
  ['Dates of birth', /dates? of birth|birth ?dates?|\bdob\b|geburtsdat/i],
  ['Government IDs', /social security|\bssns?\b|national id|passports?|driver'?s licen[cs]e|id (card|document|verification)|identity document|ausweis|reisepass|sozialversicherungsnummer|steuer-?id/i],
  ['Payment cards', /(credit|debit|payment) cards?|card (numbers?|details|data)|kreditkart/i],
  ['Bank details', /bank (account|details|information)|\biban\b|bankverbindung|kontodaten|kontonummer/i],
  ['Health data', /health (data|records|information)|medical (records|data|information)|patient (data|records)|gesundheitsdaten|patientendaten/i],
  ['Credentials and keys', /api keys?|access tokens?|\btokens?\b|\bsecrets?\b|signing keys?|credentials|ssh keys?|zugangsdaten|anmeldedaten/i],
  ['Source code', /source code|quellcode|repositories|repos\b/i],
  ['Financial data', /financial (data|records|information)|payroll|salary|tax (data|records)|gehaltsdaten|finanzdaten/i],
  ['Messages', /private messages|chat (logs|messages)|emails? (content|inbox|mailbox)|call (logs|records)|nachrichten/i],
  ['Location data', /location data|\bgps\b|geolocation|standortdaten/i],
  ['Backups and databases', /database backups?|\bbackups?\b|database dump|datenbank/i],
];

const VECTORS = [
  ['Ransomware', /ransomware|extortion|erpress/i],
  ['Phishing or social engineering', /phishing|social engineering|vishing|fake job|impersonat|helpdesk|help desk/i],
  ['Third party or supplier', /third[- ]party|supplier|vendor|contractor|service provider|supply chain|dienstleister|zulieferer/i],
  ['Exposed or misconfigured system', /misconfigur|unsecured|unprotected|publicly (accessible|exposed)|exposed (database|bucket|server)|open (database|bucket)|offen im netz|ungeschützt|fehlkonfigur/i],
  ['Stolen credentials', /stolen credentials|credential stuffing|compromised (account|credentials)|infostealer|password reuse|gestohlene zugangsdaten/i],
  ['Exploited vulnerability', /exploit(ed|ing)?|zero-day|vulnerabilit|\bflaw\b|\bcve-\d|sicherheitslücke|schwachstelle/i],
  ['Insider', /insider|former employee|rogue employee|ehemalige[rn]? mitarbeiter/i],
];

/**
 * @param {{title: string, summary?: string}[]} reports
 * @returns {{affected: {count:number, unit:string}|null, data: string[], vector: string|null}}
 */
export function breachFacts(reports) {
  const titles = reports.map((r) => r.title || '');
  const text = reports.map((r) => `${r.title || ''}. ${r.summary || ''}`).join(' ');
  // Headlines are checked first: the teaser often repeats older, unrelated totals.
  const affected = affectedCount(...titles) || affectedCount(text);
  const data = DATA_TYPES.filter(([, re]) => re.test(text)).map(([label]) => label);
  const vector = VECTORS.find(([, re]) => re.test(text))?.[0] || null;
  return { affected, data: data.slice(0, 8), vector };
}
