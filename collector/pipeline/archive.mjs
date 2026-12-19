// Permanent incident archive. The live dataset only covers the reporting
// window; a reference to an incident has to keep working after that. Every
// incident is written to a month file once and updated while reports come in.
// Records are never deleted, and an id that was merged into another one stays
// resolvable through an alias.
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const ARCHIVE_SCHEMA = 1;

const readJson = (file, fallback) => {
  if (!existsSync(file)) return fallback;
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
};

// One record per line keeps version-control diffs small and readable.
const writeRecords = (file, records) => {
  const ids = Object.keys(records).sort();
  const lines = ids.map((id) => `${JSON.stringify(id)}:${JSON.stringify(records[id])}`);
  writeFileSync(file, `{\n${lines.join(',\n')}\n}\n`);
};

/** The part of an incident that is worth keeping: no scores that drift with time. */
export function toRecord(incident, sourceName = (id) => id) {
  return {
    id: incident.id,
    title: incident.title,
    summary: incident.summary,
    type: incident.type,
    types: incident.types,
    firstSeen: incident.firstSeen,
    lastSeen: incident.lastSeen,
    sourceCount: incident.sourceCount,
    reportCount: incident.reportCount,
    cves: incident.cves,
    entities: incident.entities,
    ...(incident.breach ? { breach: incident.breach } : {}),
    items: incident.items.map((it) => ({ ...it, source: sourceName(it.src) })),
    official: incident.official.map((a) => ({ ...a, source: sourceName(a.src) })),
  };
}

const sameContent = (a, b) => {
  const strip = ({ revision, updated, archived, mergedInto, ...rest }) => rest;
  return JSON.stringify(strip(a)) === JSON.stringify(strip(b));
};

const union = (prev, next, key) => {
  const seen = new Map(prev.map((it) => [it[key], it]));
  for (const it of next) seen.set(it[key], it);
  return [...seen.values()].sort((a, b) => (a.date < b.date ? -1 : 1));
};

/**
 * Combine the stored record with the incident as the collector sees it now.
 * Reports leave the collector's window after a while, so the live incident
 * shrinks and finally disappears. The archive only ever grows: a record keeps
 * every report it has held, and once no new report arrives it is left alone.
 */
export function mergeRecord(prev, next) {
  const kept = new Set(next.items.map((it) => it.id));
  const lost = prev.items.some((it) => !kept.has(it.id));
  if (!lost) return next;
  const known = new Set(prev.items.map((it) => it.id));
  if (!next.items.some((it) => !known.has(it.id))) return prev;
  const items = union(prev.items, next.items, 'id');
  return {
    ...next,
    firstSeen: prev.firstSeen < next.firstSeen ? prev.firstSeen : next.firstSeen,
    sourceCount: new Set(items.map((it) => it.src)).size,
    reportCount: Math.max(prev.reportCount, next.reportCount, items.length),
    cves: [...new Set([...prev.cves, ...next.cves])],
    ...(next.breach || prev.breach ? { breach: next.breach || prev.breach } : {}),
    items,
    official: union(prev.official, next.official, 'url'),
  };
}

/**
 * Merge the current incidents into the archive directory.
 * @returns {{ index: object, months: Map<string, object>, changed: string[], added: number, revised: number, merged: number }}
 */
export function updateArchive({ dir, incidents, nowIso, sourceName }) {
  const monthDir = join(dir, 'incidents');
  mkdirSync(monthDir, { recursive: true });
  const index = readJson(join(dir, 'index.json'), { schema: ARCHIVE_SCHEMA, ids: {}, aliases: {} });
  index.ids ||= {};
  index.aliases ||= {};

  const months = new Map();
  const loadMonth = (month) => {
    if (!months.has(month)) months.set(month, readJson(join(monthDir, `${month}.json`), {}));
    return months.get(month);
  };
  const changed = new Set();
  let added = 0;
  let revised = 0;

  const live = new Set();
  const articleOwner = new Map();
  for (const incident of incidents) {
    live.add(incident.id);
    for (const it of incident.items) articleOwner.set(it.id, incident.id);
    // A record stays in the month it was first filed under, even if a merge
    // later moves its first report to an earlier date.
    const month = index.ids[incident.id] || incident.firstSeen.slice(0, 7);
    const records = loadMonth(month);
    const prev = records[incident.id];
    const next = prev ? mergeRecord(prev, toRecord(incident, sourceName)) : toRecord(incident, sourceName);
    if (!prev) {
      records[incident.id] = { ...next, archived: nowIso, updated: nowIso, revision: 1 };
      index.ids[incident.id] = month;
      added++;
      changed.add(month);
    } else if (next !== prev && !sameContent(prev, next)) {
      records[incident.id] = { ...next, archived: prev.archived, updated: nowIso, revision: (prev.revision || 1) + 1 };
      revised++;
      changed.add(month);
    }
    // An id that comes back to life is no longer an alias.
    if (index.aliases[incident.id]) delete index.aliases[incident.id];
    if (records[incident.id].mergedInto) {
      delete records[incident.id].mergedInto;
      changed.add(month);
    }
  }

  // Ids that vanished because their reports now belong to another incident.
  let merged = 0;
  const recentMonths = [...new Set(incidents.map((i) => index.ids[i.id]))];
  for (const month of recentMonths) {
    const records = loadMonth(month);
    for (const record of Object.values(records)) {
      if (live.has(record.id) || record.mergedInto) continue;
      const votes = new Map();
      for (const it of record.items) {
        const owner = articleOwner.get(it.id);
        if (owner) votes.set(owner, (votes.get(owner) || 0) + 1);
      }
      const [target, count] = [...votes].sort((a, b) => b[1] - a[1])[0] || [];
      if (!target || count * 2 < record.items.length) continue;
      record.mergedInto = target;
      index.aliases[record.id] = target;
      merged++;
      changed.add(month);
    }
  }
  // Follow alias chains so a lookup never needs more than one hop.
  for (const from of Object.keys(index.aliases)) {
    let to = index.aliases[from];
    for (let hops = 0; index.aliases[to] && hops < 8; hops++) to = index.aliases[to];
    index.aliases[from] = to;
  }

  for (const month of changed) writeRecords(join(monthDir, `${month}.json`), months.get(month));

  const counts = {};
  for (const month of Object.values(index.ids)) counts[month] = (counts[month] || 0) + 1;
  const next = {
    schema: ARCHIVE_SCHEMA,
    updated: changed.size ? nowIso : index.updated || nowIso,
    total: Object.keys(index.ids).length,
    months: Object.keys(counts).sort().map((month) => ({ month, count: counts[month] })),
    ids: Object.fromEntries(Object.entries(index.ids).sort(([a], [b]) => (a < b ? -1 : 1))),
    aliases: Object.fromEntries(Object.entries(index.aliases).sort(([a], [b]) => (a < b ? -1 : 1))),
  };
  if (changed.size || !existsSync(join(dir, 'index.json'))) writeFileSync(join(dir, 'index.json'), `${JSON.stringify(next, null, 1)}\n`);

  return { index: next, months, changed: [...changed].sort(), added, revised, merged };
}

/** Every archived record, month by month, oldest first. */
export function* archivedRecords(dir) {
  const monthDir = join(dir, 'incidents');
  if (!existsSync(monthDir)) return;
  for (const file of readdirSync(monthDir).filter((f) => /^\d{4}-\d{2}\.json$/.test(f)).sort()) {
    const records = readJson(join(monthDir, file), {});
    for (const record of Object.values(records)) yield { month: file.slice(0, 7), record };
  }
}

/**
 * Report-to-incident assignments from the archive. Used to keep incident ids
 * stable when the collector's working state was lost between runs.
 */
export function idMapFromArchive(dir, sinceIso) {
  const map = {};
  for (const { record } of archivedRecords(dir)) {
    if (record.mergedInto || record.lastSeen < sinceIso) continue;
    for (const it of record.items) map[it.id] = record.id;
  }
  return map;
}
