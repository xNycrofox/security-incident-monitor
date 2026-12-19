// Conditional HTTP for sources that are polled often. Validators (ETag,
// Last-Modified) are kept next to the response body, so an unchanged file
// costs the remote side one 304 and no transfer.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { request } from './http.mjs';

const readJson = (file) => {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
};

/** Request headers that make the server answer 304 when nothing changed. */
export function validators(entry) {
  const headers = {};
  if (entry?.etag) headers['if-none-match'] = entry.etag;
  if (entry?.lastModified) headers['if-modified-since'] = entry.lastModified;
  return headers;
}

export const validatorsFrom = (headers) => ({
  etag: headers.get('etag') || undefined,
  lastModified: headers.get('last-modified') || undefined,
});

/**
 * Text of `url`, read from disk while the copy is younger than `minAgeMs` and
 * revalidated with the server afterwards.
 * @returns {Promise<{ text: string, cached: boolean, checkedAt: string }>}
 */
export async function cachedText(url, { dir, now = Date.now(), minAgeMs = 0, force = false, fetcher = request, ...opts } = {}) {
  if (!dir) return { text: (await fetcher(url, { ...opts, as: 'text' })).body, cached: false, checkedAt: new Date(now).toISOString() };
  mkdirSync(dir, { recursive: true });
  const key = createHash('sha1').update(url).digest('hex').slice(0, 20);
  const metaFile = join(dir, `${key}.json`);
  const bodyFile = join(dir, `${key}.body`);
  const entry = existsSync(bodyFile) ? readJson(metaFile) : null;

  if (entry && !force && now - Date.parse(entry.checkedAt) < minAgeMs) {
    return { text: readFileSync(bodyFile, 'utf8'), cached: true, checkedAt: entry.checkedAt };
  }
  const res = await fetcher(url, {
    ...opts,
    as: 'text',
    headers: { ...opts.headers, ...validators(entry) },
    allowStatus: entry ? [304] : [],
  });
  const checkedAt = new Date(now).toISOString();
  if (res.status === 304) {
    writeFileSync(metaFile, JSON.stringify({ ...entry, checkedAt }));
    return { text: readFileSync(bodyFile, 'utf8'), cached: true, checkedAt };
  }
  writeFileSync(bodyFile, res.body);
  writeFileSync(metaFile, JSON.stringify({ url, ...validatorsFrom(res.headers), checkedAt }));
  return { text: res.body, cached: false, checkedAt };
}
