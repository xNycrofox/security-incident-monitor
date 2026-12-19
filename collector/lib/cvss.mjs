export function severityFromScore(score) {
  if (score === null || score === undefined || Number.isNaN(score)) return 'unknown';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}

const round1 = (x) => {
  // CVSS "round up to one decimal" as defined in the v3.1 specification.
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
};

const V3 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } },
};

/** Split "CVSS:3.1/AV:N/AC:L/..." into { version, metrics }. */
export function parseVector(vector) {
  if (!vector || typeof vector !== 'string') return null;
  const parts = vector.trim().split('/');
  let version = null;
  const metrics = {};
  for (const p of parts) {
    const [k, v] = p.split(':');
    if (!k || v === undefined) continue;
    if (k === 'CVSS') version = v;
    else metrics[k] = v;
  }
  if (!version) version = 'Au' in metrics ? '2.0' : null;
  return { version, metrics };
}

/** Base score for a CVSS v3.x vector; null when the vector is incomplete. */
export function scoreV3(vector) {
  const parsed = parseVector(vector);
  if (!parsed || !/^3/.test(parsed.version || '')) return null;
  const m = parsed.metrics;
  const scope = m.S;
  const av = V3.AV[m.AV];
  const ac = V3.AC[m.AC];
  const ui = V3.UI[m.UI];
  const pr = V3.PR[scope]?.[m.PR];
  const c = V3.CIA[m.C];
  const i = V3.CIA[m.I];
  const a = V3.CIA[m.A];
  if ([av, ac, ui, pr, c, i, a].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return scope === 'U'
    ? round1(Math.min(impact + exploitability, 10))
    : round1(Math.min(1.08 * (impact + exploitability), 10));
}

/** Drop the "not defined" environmental and supplemental metrics some CNAs emit. */
export function compactVector(vector) {
  if (!vector) return vector;
  return vector
    .split('/')
    .filter((p) => !p.endsWith(':X'))
    .join('/');
}
