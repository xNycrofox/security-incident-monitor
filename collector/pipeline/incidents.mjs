import { classify, INCIDENT_TYPES } from './classify.mjs';
import { shortHash, truncate } from '../lib/text.mjs';
import { breachFacts } from './breachfacts.mjs';

const STOPWORDS = new Set(
  `a an and are as at be been but by can could did do does for from had has have he her his how i if in into is it its
  may more most new not now of on or our out over said say says she so than that the their them then there these they
  this to up was we were what when which who will with would you your after before about against amid among also
  just via per vs using used use uses within without while during under across between through still again
  der die das den dem des ein eine einer einen einem eines und oder aber auf aus bei bis durch für gegen im in ist
  mit nach nicht noch nur sich sind um von vor wie wird werden zu zum zur über auch als am an es
  le la les un une des du de et en dans pour par sur au aux est sont
  security cyber cybersecurity hackers hacker attackers attack attacks researchers warns warn warning alert report
  reports reported says update updates latest news week weekly daily roundup critical multiple several users
  could allows allow lets how why what`.split(/\s+/),
);

const tokenRe = /[\p{L}\p{N}][\p{L}\p{N}.+#_-]*/gu;

function stem(tok) {
  if (/^cve-\d{4}-\d+$/.test(tok)) return tok;
  let t = tok.replace(/[._+#-]+$/g, '').replace(/^[._-]+/, '');
  if (t.length > 5 && t.endsWith("'s")) t = t.slice(0, -2);
  if (t.length > 6 && t.endsWith('ing')) t = t.slice(0, -3);
  else if (t.length > 5 && t.endsWith('ed')) t = t.slice(0, -2);
  else if (t.length > 4 && t.endsWith('es')) t = t.slice(0, -2);
  else if (t.length > 3 && t.endsWith('s') && !t.endsWith('ss')) t = t.slice(0, -1);
  return t;
}

/** Bag of weighted tokens for one article. Proper nouns and identifiers count double. */
export function tokenize(title, summary = '') {
  const weights = new Map();
  const add = (text, base) => {
    const words = String(text).match(tokenRe) || [];
    words.forEach((raw, idx) => {
      const lower = raw.toLowerCase();
      if (STOPWORDS.has(lower)) return;
      const tok = stem(lower);
      if (tok.length < 2 || STOPWORDS.has(tok)) return;
      if (/^\d+$/.test(tok) && tok.length < 4) return;
      const proper = /^[\p{Lu}]/u.test(raw) && idx > 0;
      const ident = /\d/.test(tok) && /[a-z]/.test(tok);
      const w = base * (proper || ident ? 2 : 1);
      if ((weights.get(tok) || 0) < w) weights.set(tok, w);
    });
  };
  add(title, 1);
  // Only the opening of the summary: later sentences drift into background material.
  add(String(summary).slice(0, 220), 0.35);
  return weights;
}

function cosine(a, b) {
  let dot = 0;
  const [small, large] = a.vec.size <= b.vec.size ? [a, b] : [b, a];
  for (const [tok, w] of small.vec) {
    const o = large.vec.get(tok);
    if (o) dot += w * o;
  }
  return dot / (a.norm * b.norm || 1);
}

const ENTITY_STOP = new Set(
  `The A An New How Why What When Who Is Are Was Were This That These Those It Its In On At For From With Without By
  To Of And Or But As After Before Over Under Into Out Up More Most Not No Now Top Best First Last Big Major Critical
  High Severe Update Updates Patch Patches Fix Fixes Flaw Flaws Bug Bugs Hackers Hacker Attackers Researchers Experts
  Police Officials Security Cyber Data Breach Attack Attacks Ransomware Malware Exploit Exploits Zero Day Zero-Day
  Vulnerability Vulnerabilities Warning Alert Report Week Weekly Daily Monday Tuesday Wednesday Thursday Friday
  Saturday Sunday January February March April May June July August September October November December Million
  Billion Thousand Users Customers Emergency Urgent Massive Active Actively Remote Code Execution RCE PoC CVE CVSS
  Here There Over Multiple Several Some Many All Two Three Four Five Six Latest Researcher Advisory Threat Actors
  Group Gang Campaign Incident Systems Services Server Servers Devices Accounts Records Company Firm Giant Maker
  Says Said Confirms Confirmed Discloses Disclosed Reveals Warns Hit Hits Could Can Will May Should Must Ein Eine
  Exploitation Exploited Tracker Guide Review Analysis Everything Frequently
  Der Die Das Neue Kritische Sicherheitslücke Sicherheitslücken Schwachstelle Schwachstellen Angreifer Lücke Lücken`.split(/\s+/),
);

/** Capitalised name sequences from a headline, e.g. "Palo Alto Networks", "MOVEit". */
export function extractEntities(title) {
  const out = [];
  const re = /(?:\b[\p{Lu}][\p{L}\p{N}]*(?:[.&'-][\p{L}\p{N}]+)*|\b[\p{Ll}]+[\p{Lu}][\p{L}\p{N}]*)(?:\s+(?:[\p{Lu}][\p{L}\p{N}]*(?:[.&'-][\p{L}\p{N}]+)*|\d+(?:\.\d+)*))*/gu;
  for (const m of String(title).matchAll(re)) {
    const words = m[0].split(/\s+/);
    while (words.length && ENTITY_STOP.has(words[0])) words.shift();
    while (words.length && ENTITY_STOP.has(words[words.length - 1])) words.pop();
    if (!words.length) continue;
    const name = words.join(' ');
    if (name.length < 3 || /^\d/.test(name) || /^CVE(-\d+)*$/i.test(name)) continue;
    out.push(name);
  }
  return out;
}

function topEntities(members, limit = 6) {
  const counts = new Map();
  for (const m of members) {
    for (const e of new Set(extractEntities(m.title))) counts.set(e, (counts.get(e) || 0) + 1);
  }
  const min = members.length >= 4 ? 2 : 1;
  const ranked = [...counts]
    .filter(([, n]) => n >= min)
    .sort((a, b) => b[1] - a[1] || b[0].length - a[0].length)
    .map(([e]) => e);
  // Drop names that are part of a longer kept name ("Palo Alto" vs "Palo Alto Networks").
  const kept = [];
  for (const e of ranked) {
    if (kept.some((k) => k.includes(e) || e.includes(k))) continue;
    kept.push(e);
    if (kept.length >= limit) break;
  }
  return kept;
}

/**
 * Group articles that report the same event.
 *
 * Articles are processed oldest first. Each one joins the existing cluster it
 * is most similar to (TF-IDF cosine on headline tokens), provided the cluster
 * was active within `maxGapDays`. Sharing a CVE id lowers the bar, because two
 * reports naming the same CVE in the same week almost always cover one story.
 */
export function clusterArticles(articles, feedsById, opts = {}) {
  const { threshold = 0.44, cveThreshold = 0.2, nameThreshold = 0.3, victimThreshold = 0.1, maxGapDays = 5 } = opts;
  const docs = articles
    .slice()
    .sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : a.id < b.id ? -1 : 1))
    .map((a) => ({ a, raw: tokenize(a.title, a.summary) }));

  const df = new Map();
  for (const d of docs) for (const tok of d.raw.keys()) df.set(tok, (df.get(tok) || 0) + 1);
  const N = docs.length || 1;
  for (const d of docs) {
    d.vec = new Map();
    let sq = 0;
    for (const [tok, w] of d.raw) {
      const idf = Math.log(1 + N / (df.get(tok) || 1));
      const v = w * idf;
      d.vec.set(tok, v);
      sq += v * v;
    }
    d.norm = Math.sqrt(sq);
    d.t = Date.parse(d.a.date);
  }

  const clusters = [];
  const index = new Map(); // token -> Set(cluster index)
  const cveIndex = new Map();
  const gapMs = maxGapDays * 86_400_000;
  // Tokens present in over 4% of headlines carry no identifying power.
  const commonCut = Math.max(25, N * 0.04);

  for (const d of docs) {
    const candidates = new Map();
    for (const tok of d.vec.keys()) {
      if ((df.get(tok) || 0) > commonCut) continue;
      for (const ci of index.get(tok) || []) candidates.set(ci, false);
    }
    for (const cve of d.a.cves) for (const ci of cveIndex.get(cve) || []) candidates.set(ci, true);

    let best = -1;
    let bestScore = 0;
    for (const [ci, sharesCve] of candidates) {
      const c = clusters[ci];
      if (d.t - c.last > gapMs) continue;
      // Compare with the seed and the most recent members to limit chaining.
      const probes = c.members.length <= 6 ? c.members : [...c.members.slice(0, 3), ...c.members.slice(-3)];
      let sim = 0;
      for (const p of probes) sim = Math.max(sim, cosine(d, p));
      const need = sharesCve && d.a.cves.length <= 3 ? cveThreshold : threshold;
      if (sim >= need && sim > bestScore) {
        best = ci;
        bestScore = sim;
      }
    }
    if (best === -1) {
      best = clusters.length;
      clusters.push({ members: [], last: d.t });
    }
    const c = clusters[best];
    c.members.push(d);
    c.last = Math.max(c.last, d.t);
    for (const tok of d.vec.keys()) {
      let set = index.get(tok);
      if (!set) index.set(tok, (set = new Set()));
      set.add(best);
    }
    // Round-ups listing dozens of CVEs must not glue unrelated stories together.
    if (d.a.cves.length <= 3) {
      for (const cve of d.a.cves) {
        let set = cveIndex.get(cve);
        if (!set) cveIndex.set(cve, (set = new Set()));
        set.add(best);
      }
    }
  }

  // Second pass: the greedy pass depends on arrival order, so two clusters
  // about the same CVE can start separately before either has indexed it.
  const parent = clusters.map((_, i) => i);
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const span = (c) => [c.members[0].t, c.last];
  const mergeWithin = (groups, need, gap) => {
    for (const set of groups) {
      const ids = [...set];
      if (ids.length < 2 || ids.length > 12) continue;
      for (let i = 0; i < ids.length; i++) {
        for (let j = i + 1; j < ids.length; j++) {
          const a = find(ids[i]);
          const b = find(ids[j]);
          if (a === b) continue;
          const [aStart, aEnd] = span(clusters[ids[i]]);
          const [bStart, bEnd] = span(clusters[ids[j]]);
          if (aStart - bEnd > gap || bStart - aEnd > gap) continue;
          let sim = 0;
          for (const x of clusters[ids[i]].members.slice(0, 6)) {
            for (const y of clusters[ids[j]].members.slice(0, 6)) sim = Math.max(sim, cosine(x, y));
          }
          if (sim >= need) parent[b] = a;
        }
      }
    }
  };
  mergeWithin(cveIndex.values(), cveThreshold, gapMs);

  // Headlines that share a rare word, usually the name of the victim or the
  // product, are about the same event more often than their wording suggests.
  // A word that also occurs in lower case somewhere in the corpus is ordinary
  // vocabulary, not a name; teaser texts are sentence case, so they tell.
  const ordinary = new Set();
  for (const d of docs) {
    for (const raw of `${d.a.title} ${d.a.summary || ''}`.match(tokenRe) || []) {
      if (/^\p{Ll}/u.test(raw)) ordinary.add(stem(raw));
    }
  }
  const rareCut = Math.max(8, N * 0.003);
  const nameIndex = new Map();
  clusters.forEach((c, ci) => {
    for (const d of c.members) {
      for (const [tok, w] of d.raw) {
        const n = df.get(tok) || 0;
        if (w < 1 || n < 2 || n > rareCut || tok.length < 4 || /^\d+$/.test(tok) || ordinary.has(tok)) continue;
        let set = nameIndex.get(tok);
        if (!set) nameIndex.set(tok, (set = new Set()));
        set.add(ci);
      }
    }
  });
  mergeWithin(nameIndex.values(), nameThreshold, Math.min(gapMs, 3 * 86_400_000));

  // Two breach headlines that name the same organisation within a few days are
  // almost always the same breach, even when the wording differs a lot.
  const victimIndex = new Map();
  clusters.forEach((c, ci) => {
    for (const d of c.members) {
      if (d.a.type !== 'breach' && !(d.a.types || []).includes('breach')) continue;
      const victim = victimOf(d.a.title);
      if (!victim) continue;
      const key = victim.toLowerCase();
      let set = victimIndex.get(key);
      if (!set) victimIndex.set(key, (set = new Set()));
      set.add(ci);
    }
  });
  mergeWithin(victimIndex.values(), victimThreshold, gapMs);
  const merged = new Map();
  clusters.forEach((c, i) => {
    const root = find(i);
    const list = merged.get(root);
    if (list) list.push(...c.members);
    else merged.set(root, [...c.members]);
  });

  return [...merged.values()].map((members) => members.sort((x, y) => x.t - y.t).map((m) => m.a));
}

/**
 * Digests and catalogue announcements mention many unrelated events. They stay
 * in the news list but must not seed or join an incident.
 */
const ROUNDUP_PATTERNS = [
  /\bknown exploited vulnerabilit(y|ies)\b.*\bcatalog/i,
  /\bCISA (adds|flags) (a record[- ]breaking )?\d+\b/i,
  /\b(week|month|year) in (review|security|ransomware)\b/i,
  /\bweekly (recap|round-?up|update|digest|summary|threat|intelligence|bulletin)\b/i,
  /\bthreat intelligence report\b/i,
  /\b(newsletter|podcast|webinar|stormcast|round-?up)\b/i,
  /\bin other news\b/i,
  /\bthis week in\b/i,
];

export const isRoundup = (title) => ROUNDUP_PATTERNS.some((re) => re.test(title || ''));

const VICTIM_TRIGGER = /^(breach(ed|es)?|hack(ed)?|leak(s|ed)?|confirms?|disclos(es|ed)|warns?|suffers?|admits?|says|reports?|notif(y|ies)|investigat(es|ing)|links|hit|pays|faces|cyberattack|datenleck|datenpanne)$/i;
const VICTIM_LEADIN = /^(data|security|customer|payroll)$/i;
const AFTER_EVENT = /^(breach|hack|attack|cyberattack|intrusion|leak|incident|datenleck|datenpanne|cyberangriff|hackerangriff|angriff)$/i;
const AFTER_PREP = /^(at|of|on|against|bei|auf)$/i;
const NAME_WORD = /^[\p{Lu}\d][\p{L}\p{N}.&'’-]*$/u;
const NAME_JOIN = /^(of|de|der|und|and|&)$/;
const NAME_END = /^(exposes?|exposed|affects?|impacts?|leaks?|hits?|confirms?|discloses?|after|amid|as|data|customers?|users?|systems?|accounts?|breach|hack|attack)$/i;

// Title-case headlines capitalise everything, so these are checked by word.
// The subject of such a headline is the attacker or an authority, not a victim.
const NOT_VICTIM = /^(hackers?|attackers?|scammers?|criminals?|cybercriminals?|spies|gang|gangs|group|groups|actors?|researchers?|experts?|police|feds|fbi|cisa|europol|interpol|regulators?|court|judge|lawmakers?|senators?|doj|cyberattacks?|attacks?|can|could|may|will|issues?|urges?|urging|first-ever|fake|how|why|what|when|ai|chinese|russian|iranian|korean|state-sponsored)$/i;
// Names that begin with "New"; elsewhere a leading "New" is just an adjective.
const PLACE_AFTER_NEW = /^(Zealand|York|Jersey|Mexico|Hampshire|Orleans|South|Delhi|Brunswick|Caledonia|Balance|Relic)$/;

function cleanName(words) {
  const out = words.slice();
  while (out.length && (VICTIM_LEADIN.test(out[out.length - 1]) || NAME_JOIN.test(out[out.length - 1]))) out.pop();
  while (out.length && ENTITY_STOP.has(out[0]) && !(out[0] === 'New' && PLACE_AFTER_NEW.test(out[1] || ''))) out.shift();
  const name = out.join(' ').replace(/[,:;]+$/, '');
  return name.length >= 2 && !/^\d+$/.test(name) && NAME_WORD.test(out[0] || '') ? name : null;
}

/** The organisation a breach headline is about, when the headline names one in a recognisable position. */
export function victimOf(title) {
  const words = String(title || '').split(/\s+/).filter(Boolean);
  // "Konami breach impacts…", "Deloitte Payroll Breach Exposes…", "Booking.com warns of…"
  const at = words.findIndex((w) => VICTIM_TRIGGER.test(w.replace(/[,:;]+$/, '')));
  if (at > 0 && at <= 5) {
    const head = words.slice(0, at);
    const named = head.every((w) => NAME_WORD.test(w) || NAME_JOIN.test(w) || VICTIM_LEADIN.test(w));
    const subjectIsVictim = !head.some((w) => NOT_VICTIM.test(w));
    if (named && subjectIsVictim) {
      const name = cleanName(head);
      if (name) return name;
    }
  }
  // "Datenleck bei Flaconi", "Cyberangriff auf Orlen", "breach at Acme exposes…"
  for (let i = 0; i < words.length - 2; i++) {
    if (!AFTER_EVENT.test(words[i]) || !AFTER_PREP.test(words[i + 1])) continue;
    const tail = [];
    for (const w of words.slice(i + 2, i + 7)) {
      const bare = w.replace(/[,:;.]+$/, '');
      if (NAME_END.test(bare) || !(NAME_WORD.test(bare) || (tail.length && NAME_JOIN.test(bare)))) break;
      tail.push(bare);
      if (/[,:;.]$/.test(w)) break;
    }
    const name = cleanName(tail);
    if (name) return name;
  }
  return null;
}

const FACT_TYPES = new Set(['breach', 'ransomware', 'supply-chain', 'disruption']);

const COMMENTARY_PATTERNS = [
  /^(how|why|what|when|where|should|can|is|are|do|does)\b/i,
  /^(\d+|five|six|seven|eight|nine|ten) (ways|tips|steps|things|reasons|lessons|best)\b/i,
  /\b(explained|lessons learned|best practices|buyer'?s guide|what you need to know|what to know|q&a|interview|opinion)\b/i,
  /\b(show|episode|ep\.?\s?\d+)\s*[:#]/i,
  // Statistics and public guidance read like incidents but describe none in particular.
  /\b\d{1,3}\s?% of\b/i,
  /\b(survey|study|research|report) (finds|shows|reveals|suggests|says)\b/i,
  /\bwarning\b[^.]*\burg(es|ing)\b/i,
  /strafmaß|gesetzentwurf|\b(sentenc(e|es|ed|ing)|penalt(y|ies)|bill would)\b/i,
  /^(beyond|rethinking|understanding|introducing|announcing|collaborating|building|securing|protecting)\b/i,
];

const isCommentary = (title) => COMMENTARY_PATTERNS.some((re) => re.test(title || ''));

/** Pick the headline that shares the most vocabulary with the rest of its cluster. */
function leadArticle(members, rank) {
  const byRank = (a, b) => rank(b) - rank(a) || (a.date < b.date ? -1 : 1);
  if (members.length < 3) return members.slice().sort(byRank)[0];
  const sets = members.map((m) => new Set(tokenize(m.title).keys()));
  const df = new Map();
  for (const set of sets) for (const tok of set) df.set(tok, (df.get(tok) || 0) + 1);
  const central = new Map();
  members.forEach((m, i) => {
    let sum = 0;
    let count = 0;
    for (const tok of sets[i]) {
      // Identifiers alone make a poor headline, however often they repeat.
      if (tok.startsWith('cve-')) continue;
      sum += (df.get(tok) - 1) / (members.length - 1);
      count++;
    }
    central.set(m, count >= 3 ? sum / count : 0);
  });
  return members.slice().sort((a, b) => central.get(b) * 20 + rank(b) - (central.get(a) * 20 + rank(a)) || byRank(a, b))[0];
}

const TYPE_WEIGHT = {
  'supply-chain': 9, exploitation: 9, ransomware: 8, breach: 8, espionage: 7, malware: 6,
  disruption: 6, fraud: 4, vulnerability: 5, 'law-enforcement': 3, policy: 2, other: 1,
};

/**
 * Turn clusters into incident records and keep their ids stable between runs.
 */
export function buildIncidents(articles, { feedsById, advisories, vulnHeat, exploited = new Set(), state, now }) {
  const clusterable = articles.filter(
    (a) => (a.kind === 'news' || a.kind === 'research' || a.kind === 'community') && !isRoundup(a.title),
  );
  const groups = clusterArticles(clusterable, feedsById);

  const idMap = state.load('incident-ids', {});
  const claimed = new Set();
  const nextIdMap = {};

  const advisoriesByCve = new Map();
  for (const adv of advisories) {
    if (adv.cves.length > 8) continue;
    for (const cve of adv.cves) {
      const list = advisoriesByCve.get(cve);
      if (list) list.push(adv);
      else advisoriesByCve.set(cve, [adv]);
    }
  }

  const incidents = [];
  for (const members of groups) {
    const typeVotes = new Map();
    for (const m of members) {
      const w = feedsById.get(m.src)?.weight || 3;
      typeVotes.set(m.type, (typeVotes.get(m.type) || 0) + w);
    }
    // "other" only wins when no member says anything more specific.
    if (typeVotes.size > 1) typeVotes.delete('other');
    const ranked = [...typeVotes].sort((a, b) => b[1] - a[1] || (TYPE_WEIGHT[b[0]] || 0) - (TYPE_WEIGHT[a[0]] || 0)).map(([t]) => t);
    // An incident type needs at least one headline that says so outright; a
    // passing mention in the teaser text of an opinion piece does not make an event.
    const backed = (t) => !INCIDENT_TYPES.has(t) || members.some((m) => m.type === t && m.strong);
    let type = ranked.find(backed) || 'other';
    const focusedCves = new Set(members.filter((m) => m.cves.length <= 3).flatMap((m) => m.cves));
    if (type === 'vulnerability') {
      // A flaw that is being attacked is an exploitation story, however the headlines phrase it.
      const votes = [...typeVotes.values()].reduce((a, b) => a + b, 0);
      const exploitShare = (typeVotes.get('exploitation') || 0) / votes;
      if (exploitShare >= 0.25 || [...focusedCves].some((c) => exploited.has(c))) type = 'exploitation';
    }
    const sources = new Set(members.map((m) => m.src));
    // A single report only counts as an incident when its headline describes an
    // actual event. Opinion pieces and product posts often mention attacks in passing.
    if (sources.size < 2) {
      const lone = members.some((m) => m.type === type && m.strong && !isCommentary(m.title));
      if (!INCIDENT_TYPES.has(type) || !lone) continue;
    }

    const rank = (m) =>
      (feedsById.get(m.src)?.weight || 3) + (m.lang === 'en' ? 2 : 0) + (m.kind === 'news' ? 2 : 0) + (m.kind === 'community' ? -3 : 0);
    const lead = leadArticle(members, rank);
    const summarySource =
      members
        .filter((m) => m.kind !== 'community' && m.summary && m.summary.length > 80)
        .sort((a, b) => rank(b) - rank(a) || b.summary.length - a.summary.length)[0] || lead;

    const cveCounts = new Map();
    for (const m of members) {
      if (m.cves.length > 6) continue;
      for (const cve of m.cves) cveCounts.set(cve, (cveCounts.get(cve) || 0) + 1);
    }
    const cves = [...cveCounts].sort((a, b) => b[1] - a[1]).map(([c]) => c).slice(0, 12);

    const official = [];
    const seenAdv = new Set();
    for (const cve of cves) {
      for (const adv of advisoriesByCve.get(cve) || []) {
        if (seenAdv.has(adv.id)) continue;
        seenAdv.add(adv.id);
        official.push(adv);
      }
    }

    const firstSeen = members[0].date;
    const lastSeen = members.reduce((mx, m) => (m.date > mx ? m.date : mx), firstSeen);

    const previous = new Map();
    for (const m of members) {
      const prev = idMap[m.id];
      if (prev) previous.set(prev, (previous.get(prev) || 0) + 1);
    }
    let id = [...previous].sort((a, b) => b[1] - a[1]).map(([p]) => p).find((p) => !claimed.has(p));
    if (!id) {
      id = shortHash(`incident:${members[0].id}`).slice(0, 8);
      while (claimed.has(id)) id = shortHash(`${id}:x`).slice(0, 8);
    }
    claimed.add(id);
    for (const m of members) nextIdMap[m.id] = id;

    const ageDays = Math.max(0, (now - Date.parse(lastSeen)) / 86_400_000);
    const heat = cves.reduce((mx, c) => Math.max(mx, vulnHeat.get(c) || 0), 0);
    const score =
      12 * Math.log2(1 + sources.size) +
      (TYPE_WEIGHT[type] || 1) * 2 +
      (official.length ? 5 : 0) +
      heat * 0.15 +
      25 * 0.5 ** (ageDays / 3);

    const secondary = new Set();
    for (const m of members) for (const t of [m.type, ...(m.types || [])]) if (t !== type && t !== 'other') secondary.add(t);

    let breach = null;
    if (FACT_TYPES.has(type)) {
      const facts = breachFacts(members);
      const votes = new Map();
      for (const m of members) {
        const v = victimOf(m.title);
        if (v) votes.set(v, (votes.get(v) || 0) + 1);
      }
      const victim = [...votes].sort((a, b) => b[1] - a[1] || a[0].length - b[0].length)[0]?.[0] || null;
      if (victim || facts.affected || facts.data.length) breach = { victim, ...facts };
    }

    incidents.push({
      id,
      title: lead.title,
      ...(breach ? { breach } : {}),
      summary: truncate(summarySource.summary || '', 420),
      type,
      types: [...secondary].slice(0, 4),
      firstSeen,
      lastSeen,
      sourceCount: sources.size,
      reportCount: members.length,
      score: Math.round(score * 10) / 10,
      cves,
      entities: topEntities(members),
      items: members
        .slice()
        .sort((a, b) => (a.date < b.date ? -1 : 1))
        .slice(0, 40)
        .map((m) => ({ id: m.id, src: m.src, title: m.title, url: m.url, date: m.date, lang: m.lang, ...(m.discussion ? { discussion: m.discussion } : {}) })),
      official: official
        .sort((a, b) => (a.date < b.date ? 1 : -1))
        .slice(0, 10)
        .map((a) => ({ src: a.src, title: a.title, url: a.url, date: a.date })),
    });
  }

  state.save('incident-ids', nextIdMap);
  incidents.sort((a, b) => b.score - a.score);
  return { incidents, articleToIncident: nextIdMap };
}
