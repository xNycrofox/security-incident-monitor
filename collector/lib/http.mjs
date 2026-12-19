import { gunzipSync } from 'node:zlib';
import { spawn } from 'node:child_process';

const DEFAULT_UA =
  process.env.PWNORAMA_USER_AGENT || 'Pwnorama/0.2 (open security feed aggregator)';

export class HttpError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Optional egress allowlist for locked-down networks: comma-separated hosts.
// "example.org" matches that host only, ".example.org" also its subdomains.
// Requests to any other host fail immediately instead of timing out.
const ALLOW_HOSTS = (process.env.PWNORAMA_ALLOW_HOSTS || '')
  .split(',')
  .map((h) => h.trim().toLowerCase())
  .filter(Boolean);

function hostAllowed(url) {
  if (!ALLOW_HOSTS.length) return true;
  const host = new URL(url).hostname.toLowerCase();
  return ALLOW_HOSTS.some((h) => (h.startsWith('.') ? host === h.slice(1) || host.endsWith(h) : host === h));
}

/**
 * Fetch with timeout, bounded retries and a size cap.
 * Retries only on network errors, 429 and 5xx; other statuses fail fast.
 */
export async function request(url, opts = {}) {
  const {
    headers = {},
    timeout = 30_000,
    retries = 2,
    maxBytes = 80 * 1024 * 1024,
    as = 'text',
    allowStatus = [],
  } = opts;

  if (!hostAllowed(url)) {
    throw new HttpError(`Host ${new URL(url).hostname} is not in PWNORAMA_ALLOW_HOSTS`, 0);
  }

  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    if (attempt > 0) await sleep(800 * 2 ** (attempt - 1));
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeout);
    try {
      const res = await fetch(url, {
        headers: { 'user-agent': DEFAULT_UA, accept: '*/*', ...headers },
        signal: ctrl.signal,
        redirect: 'follow',
      });
      if (allowStatus.includes(res.status)) {
        return { status: res.status, headers: res.headers, body: null };
      }
      if (!res.ok) {
        const err = new HttpError(`HTTP ${res.status} for ${url}`, res.status);
        if (res.status === 429 || res.status >= 500) {
          lastErr = err;
          continue;
        }
        throw err;
      }
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > maxBytes) {
        throw new HttpError(`Response too large (${buf.length} bytes) for ${url}`, res.status);
      }
      let body;
      if (as === 'buffer') body = buf;
      else if (as === 'json') body = JSON.parse(buf.toString('utf8'));
      else body = buf.toString('utf8');
      return { status: res.status, headers: res.headers, body };
    } catch (err) {
      if (err instanceof HttpError && err.status && err.status < 500 && err.status !== 429) {
        throw err;
      }
      lastErr = err.name === 'AbortError' ? new Error(`Timeout after ${timeout} ms for ${url}`) : err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr;
}

export const getText = async (url, opts) => (await request(url, { ...opts, as: 'text' })).body;
export const getJson = async (url, opts) => (await request(url, { ...opts, as: 'json' })).body;
export const getBuffer = async (url, opts) => (await request(url, { ...opts, as: 'buffer' })).body;

export async function getGzipText(url, opts) {
  const buf = await getBuffer(url, opts);
  // Some servers transparently decode; only gunzip when the magic bytes are present.
  if (buf[0] === 0x1f && buf[1] === 0x8b) return gunzipSync(buf).toString('utf8');
  return buf.toString('utf8');
}

/** Decompress an .xz buffer with the system `xz` binary. */
export function unxz(buf) {
  return new Promise((resolve, reject) => {
    const child = spawn('xz', ['-dc'], { stdio: ['pipe', 'pipe', 'pipe'] });
    const chunks = [];
    let stderr = '';
    child.stdout.on('data', (c) => chunks.push(c));
    child.stderr.on('data', (c) => (stderr += c));
    child.on('error', (e) => reject(new Error(`xz not available: ${e.message}`)));
    child.on('close', (code) => {
      if (code === 0) resolve(Buffer.concat(chunks));
      else reject(new Error(`xz exited with ${code}: ${stderr.trim()}`));
    });
    child.stdin.end(buf);
  });
}

/** Run `fn` over `items` with at most `limit` promises in flight. */
export async function mapPool(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

export { sleep };
