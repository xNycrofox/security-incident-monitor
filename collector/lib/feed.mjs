import { XMLParser } from 'fast-xml-parser';
import { stripHtml, toIso, decodeEntities } from './text.mjs';

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  textNodeName: '#text',
  cdataPropName: '#cdata',
  trimValues: true,
  parseTagValue: false,
  parseAttributeValue: false,
  processEntities: false,
  isArray: (name) => ['item', 'entry', 'link', 'category', 'dc:subject'].includes(name),
});

const arr = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);

/** Collapse the parser's text/CDATA/attribute node shapes into a string. */
function text(node) {
  if (node === undefined || node === null) return '';
  if (typeof node === 'string') return node;
  if (typeof node === 'number' || typeof node === 'boolean') return String(node);
  if (Array.isArray(node)) return node.map(text).filter(Boolean).join(' ');
  if (typeof node === 'object') {
    const parts = [];
    if (node['#cdata'] !== undefined) parts.push(text(node['#cdata']));
    if (node['#text'] !== undefined) parts.push(text(node['#text']));
    if (parts.length) return parts.join(' ');
    // XHTML content: concatenate nested text nodes.
    return Object.entries(node)
      .filter(([k]) => !k.startsWith('@_'))
      .map(([, v]) => text(v))
      .filter(Boolean)
      .join(' ');
  }
  return '';
}

function atomLink(links) {
  const list = arr(links);
  if (!list.length) return '';
  const pick =
    list.find((l) => typeof l === 'object' && (l['@_rel'] === 'alternate' || !l['@_rel']) && l['@_href']) ||
    list.find((l) => typeof l === 'object' && l['@_href']) ||
    list[0];
  return typeof pick === 'string' ? pick : pick['@_href'] || text(pick);
}

function categories(node) {
  return arr(node)
    .map((c) => (typeof c === 'object' ? c['@_term'] || c['@_label'] || text(c) : String(c)))
    .map((c) => stripHtml(c))
    .filter((c) => c && c.length <= 60);
}

function cleanUrl(u) {
  if (!u) return '';
  let s = decodeEntities(String(u).trim());
  try {
    const url = new URL(s);
    for (const k of [...url.searchParams.keys()]) {
      if (/^(utm_|fbclid$|mc_cid$|mc_eid$|ref$|source$|cmpid$|wt\.mc_id$)/i.test(k)) url.searchParams.delete(k);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
    s = url.toString();
  } catch {
    return '';
  }
  return s;
}

/**
 * Parse RSS 2.0, Atom 1.0 or RSS 1.0 (RDF) into a flat item list.
 * @returns {{title: string, items: Array<{title, url, date, summary, categories, author, guid}>}}
 */
export function parseFeed(xml) {
  if (typeof xml !== 'string' || !xml.trim()) throw new Error('Empty feed body');
  const head = xml.slice(0, 600).toLowerCase();
  if (head.includes('<!doctype html') || head.includes('<html')) {
    throw new Error('Got an HTML page instead of a feed');
  }
  const doc = parser.parse(xml);
  let rawItems = [];
  let title = '';
  let kind;

  if (doc.rss?.channel) {
    kind = 'rss';
    const ch = Array.isArray(doc.rss.channel) ? doc.rss.channel[0] : doc.rss.channel;
    title = stripHtml(text(ch.title));
    rawItems = arr(ch.item);
  } else if (doc.feed) {
    kind = 'atom';
    title = stripHtml(text(doc.feed.title));
    rawItems = arr(doc.feed.entry);
  } else if (doc['rdf:RDF']) {
    kind = 'rdf';
    const rdf = doc['rdf:RDF'];
    title = stripHtml(text(rdf.channel?.title));
    rawItems = arr(rdf.item);
  } else {
    throw new Error('Unrecognised feed format');
  }

  const items = [];
  for (const it of rawItems) {
    if (!it || typeof it !== 'object') continue;
    let url;
    let date;
    let summaryRaw;
    if (kind === 'atom') {
      url = atomLink(it.link);
      date = it.published || it.updated || it.issued;
      summaryRaw = text(it.summary) || text(it.content);
    } else {
      url = text(arr(it.link)[0]) || (typeof it.guid === 'object' ? text(it.guid) : it.guid) || it['@_rdf:about'];
      date = it.pubDate || it['dc:date'] || it.date || it.updated;
      summaryRaw = text(it.description) || text(it['content:encoded']) || text(it.summary);
    }
    const item = {
      title: stripHtml(text(it.title)),
      url: cleanUrl(text(url)),
      date: toIso(text(date)),
      summary: stripHtml(summaryRaw),
      // Kept separately so CVE ids deep inside long advisory bodies are not lost by truncation.
      body: stripHtml(text(it['content:encoded']) || text(it.content) || ''),
      categories: categories(kind === 'atom' ? it.category : [...arr(it.category), ...arr(it['dc:subject'])]),
      author: stripHtml(text(it.author?.name ?? it['dc:creator'] ?? it.author)).slice(0, 80),
      guid: text(typeof it.guid === 'object' ? it.guid : it.guid || it.id || ''),
    };
    if (item.title && item.url) items.push(item);
  }
  return { title, kind, items };
}
