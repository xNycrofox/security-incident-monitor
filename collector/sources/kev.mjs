import { getJson } from '../lib/http.mjs';

const URLS = [
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  // CISA's own GitHub mirror of the catalogue.
  'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
];

export const meta = {
  id: 'cisa-kev',
  name: 'CISA Known Exploited Vulnerabilities',
  kind: 'catalogue',
  official: true,
  home: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  description: 'Vulnerabilities CISA has confirmed as exploited in the wild, with remediation deadlines for US federal agencies.',
};

export async function collect() {
  let lastErr;
  for (const url of URLS) {
    try {
      const doc = await getJson(url, { timeout: 45_000 });
      if (!Array.isArray(doc?.vulnerabilities)) throw new Error('Unexpected KEV document shape');
      const items = doc.vulnerabilities
        .filter((v) => v.cveID)
        .map((v) => ({
          id: v.cveID.trim().toUpperCase(),
          vendor: v.vendorProject || '',
          product: v.product || '',
          name: v.vulnerabilityName || '',
          desc: v.shortDescription || '',
          added: v.dateAdded || null,
          due: v.dueDate || null,
          action: v.requiredAction || '',
          ransomware: (v.knownRansomwareCampaignUse || 'Unknown').toLowerCase() === 'known',
          cwes: Array.isArray(v.cwes) ? v.cwes.filter(Boolean) : [],
          notes: (v.notes || '')
            .split(/\s*;\s*/)
            .map((s) => s.trim())
            .filter(Boolean),
        }));
      return {
        items,
        count: items.length,
        info: { catalogVersion: doc.catalogVersion, dateReleased: doc.dateReleased, via: new URL(url).hostname },
      };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}
