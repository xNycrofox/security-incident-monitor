/**
 * Feed registry.
 *
 * kind:   news       – security journalism
 *         research   – vendor / lab research blogs
 *         cert       – national CERTs and government agencies (official)
 *         vendor     – product security advisories published by the vendor (official)
 *         community  – discussion boards and mailing lists
 * weight: editorial priority (1-10) used when choosing the headline and
 *         summary that represent a cluster of related reports.
 */
export const FEEDS = [
  // ── News ────────────────────────────────────────────────────────────────
  { id: 'bleepingcomputer', name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/', kind: 'news', weight: 9 },
  { id: 'therecord', name: 'The Record', url: 'https://therecord.media/feed', kind: 'news', weight: 9 },
  { id: 'thehackernews', name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews', kind: 'news', weight: 7 },
  { id: 'securityweek', name: 'SecurityWeek', url: 'https://www.securityweek.com/feed/', kind: 'news', weight: 8 },
  { id: 'krebs', name: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/', kind: 'news', weight: 9 },
  { id: 'darkreading', name: 'Dark Reading', url: 'https://www.darkreading.com/rss.xml', kind: 'news', weight: 7 },
  { id: 'helpnetsecurity', name: 'Help Net Security', url: 'https://www.helpnetsecurity.com/feed/', kind: 'news', weight: 6 },
  { id: 'cyberscoop', name: 'CyberScoop', url: 'https://cyberscoop.com/feed/', kind: 'news', weight: 8 },
  { id: 'theregister', name: 'The Register – Security', url: 'https://www.theregister.com/security/headlines.atom', kind: 'news', weight: 7 },
  { id: 'arstechnica', name: 'Ars Technica – Security', url: 'https://arstechnica.com/security/feed/', kind: 'news', weight: 8 },
  { id: 'techcrunch', name: 'TechCrunch – Security', url: 'https://techcrunch.com/category/security/feed/', kind: 'news', weight: 7 },
  { id: 'wired', name: 'WIRED – Security', url: 'https://www.wired.com/feed/category/security/latest/rss', kind: 'news', weight: 6 },
  { id: 'securityaffairs', name: 'Security Affairs', url: 'https://securityaffairs.com/feed', kind: 'news', weight: 6 },
  { id: 'databreaches', name: 'DataBreaches.net', url: 'https://databreaches.net/feed/', kind: 'news', weight: 7 },
  { id: 'infosecmag', name: 'Infosecurity Magazine', url: 'https://www.infosecurity-magazine.com/rss/news/', kind: 'news', weight: 6 },
  { id: 'csoonline', name: 'CSO Online', url: 'https://www.csoonline.com/feed/', kind: 'news', weight: 5 },
  { id: 'cyberexpress', name: 'The Cyber Express', url: 'https://thecyberexpress.com/feed/', kind: 'news', weight: 4 },
  { id: 'gbhackers', name: 'GBHackers', url: 'https://gbhackers.com/feed/', kind: 'news', weight: 3 },
  { id: 'cybersecuritynews', name: 'Cyber Security News', url: 'https://cybersecuritynews.com/feed/', kind: 'news', weight: 3 },
  { id: 'grahamcluley', name: 'Graham Cluley', url: 'https://grahamcluley.com/feed/', kind: 'news', weight: 5 },
  { id: 'schneier', name: 'Schneier on Security', url: 'https://www.schneier.com/feed/atom/', kind: 'news', weight: 5 },
  { id: 'malwarebytes', name: 'Malwarebytes Labs', url: 'https://www.malwarebytes.com/blog/feed/index.xml', kind: 'news', weight: 5 },
  { id: 'heise', name: 'heise Security', url: 'https://www.heise.de/security/rss/news-atom.xml', kind: 'news', weight: 7, lang: 'de' },
  { id: 'hackread', name: 'Hackread', url: 'https://hackread.com/feed/', kind: 'news', weight: 4 },
  { id: 'troyhunt', name: 'Troy Hunt', url: 'https://www.troyhunt.com/rss/', kind: 'news', weight: 6 },
  { id: 'borncity-de', name: 'Borns IT- und Windows-Blog', url: 'https://borncity.com/blog/feed/', kind: 'news', weight: 5, lang: 'de' },
  { id: 'borncity-en', name: "Born's Tech and Windows World", url: 'https://borncity.com/win/feed/', kind: 'news', weight: 5 },
  { id: 'tarnkappe', name: 'Tarnkappe.info', url: 'https://tarnkappe.info/feed', kind: 'news', weight: 4, lang: 'de' },
  { id: 'dr-datenschutz', name: 'Dr. Datenschutz', url: 'https://www.dr-datenschutz.de/feed/', kind: 'news', weight: 4, lang: 'de' },
  { id: 'golem', name: 'Golem.de – Security', url: 'https://rss.golem.de/rss.php?tp=sec&feed=ATOM1.0', kind: 'news', weight: 5, lang: 'de' },

  // ── Research ────────────────────────────────────────────────────────────
  { id: 'sans-isc', name: 'SANS Internet Storm Center', url: 'https://isc.sans.edu/rssfeed_full.xml', kind: 'research', weight: 7 },
  { id: 'talos', name: 'Cisco Talos', url: 'https://blog.talosintelligence.com/rss/', kind: 'research', weight: 7 },
  { id: 'unit42', name: 'Palo Alto Unit 42', url: 'https://unit42.paloaltonetworks.com/feed/', kind: 'research', weight: 7 },
  { id: 'securelist', name: 'Kaspersky Securelist', url: 'https://securelist.com/feed/', kind: 'research', weight: 6 },
  { id: 'google-ti', name: 'Google Threat Intelligence', url: 'https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v', kind: 'research', weight: 8 },
  { id: 'project-zero', name: 'Google Project Zero', url: 'https://projectzero.google/feed.xml', kind: 'research', weight: 7 },
  { id: 'msft-security', name: 'Microsoft Security Blog', url: 'https://www.microsoft.com/en-us/security/blog/feed/', kind: 'research', weight: 7 },
  { id: 'socket', name: 'Socket', url: 'https://socket.dev/api/blog/feed.atom', kind: 'research', weight: 8 },
  { id: 'stepsecurity', name: 'StepSecurity', url: 'https://www.stepsecurity.io/blog/rss.xml', kind: 'research', weight: 7 },
  { id: 'wiz', name: 'Wiz Research', url: 'https://www.wiz.io/feed/rss.xml', kind: 'research', weight: 7 },
  { id: 'aikido', name: 'Aikido Security', url: 'https://www.aikido.dev/blog/rss.xml', kind: 'research', weight: 6 },
  { id: 'watchtowr', name: 'watchTowr Labs', url: 'https://labs.watchtowr.com/rss/', kind: 'research', weight: 8 },
  { id: 'rapid7', name: 'Rapid7', url: 'https://www.rapid7.com/blog/rss/', kind: 'research', weight: 6 },
  { id: 'greynoise', name: 'GreyNoise', url: 'https://www.greynoise.io/blog/rss.xml', kind: 'research', weight: 7 },
  { id: 'huntress', name: 'Huntress', url: 'https://www.huntress.com/blog/rss.xml', kind: 'research', weight: 7 },
  { id: 'checkpoint', name: 'Check Point Research', url: 'https://research.checkpoint.com/feed/', kind: 'research', weight: 6 },
  { id: 'sentinellabs', name: 'SentinelLabs', url: 'https://www.sentinelone.com/labs/feed/', kind: 'research', weight: 6 },
  { id: 'welivesecurity', name: 'ESET WeLiveSecurity', url: 'https://www.welivesecurity.com/en/rss/feed/', kind: 'research', weight: 6 },
  { id: 'qualys', name: 'Qualys', url: 'https://blog.qualys.com/feed', kind: 'research', weight: 5 },
  { id: 'tenable', name: 'Tenable', url: 'https://www.tenable.com/blog/feed', kind: 'research', weight: 5 },
  { id: 'snyk', name: 'Snyk', url: 'https://snyk.io/blog/feed/', kind: 'research', weight: 5 },
  { id: 'sonatype', name: 'Sonatype', url: 'https://www.sonatype.com/blog/rss.xml', kind: 'research', weight: 5 },
  { id: 'reversinglabs', name: 'ReversingLabs', url: 'https://www.reversinglabs.com/blog/rss.xml', kind: 'research', weight: 6 },
  { id: 'cloudflare', name: 'Cloudflare – Security', url: 'https://blog.cloudflare.com/tag/security/rss/', kind: 'research', weight: 6 },
  { id: 'wordfence', name: 'Wordfence', url: 'https://www.wordfence.com/feed/', kind: 'research', weight: 5 },
  { id: 'zdi-blog', name: 'Zero Day Initiative – Blog', url: 'https://www.zerodayinitiative.com/blog?format=rss', kind: 'research', weight: 6 },
  { id: 'github-security', name: 'GitHub Security Blog', url: 'https://github.blog/tag/security/feed/', kind: 'research', weight: 6 },

  // ── CERTs and government ────────────────────────────────────────────────
  { id: 'cisa-advisories', name: 'CISA Cybersecurity Advisories', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml', kind: 'cert', weight: 10, region: 'US' },
  { id: 'cisa-news', name: 'CISA News', url: 'https://www.cisa.gov/news.xml', kind: 'cert', weight: 6, region: 'US' },
  { id: 'ic3', name: 'FBI IC3 Public Service Announcements', url: 'https://www.ic3.gov/PSA/RSS', kind: 'cert', weight: 8, region: 'US' },
  { id: 'cert-bund', name: 'BSI CERT-Bund (WID)', url: 'https://wid.cert-bund.de/content/public/securityAdvisory/rss', kind: 'cert', weight: 8, region: 'DE', lang: 'de' },
  { id: 'bsi', name: 'BSI Press Releases', url: 'https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_Presse_Veranstaltungen.xml', kind: 'cert', weight: 6, region: 'DE', lang: 'de' },
  { id: 'cert-eu', name: 'CERT-EU Security Advisories', url: 'https://cert.europa.eu/publications/security-advisories-rss', kind: 'cert', weight: 9, region: 'EU' },
  { id: 'ncsc-uk-reports', name: 'NCSC UK – Reports & Advisories', url: 'https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml', kind: 'cert', weight: 9, region: 'UK' },
  { id: 'ncsc-uk-news', name: 'NCSC UK – News', url: 'https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml', kind: 'cert', weight: 7, region: 'UK' },
  { id: 'cert-fr-alerts', name: 'CERT-FR Alertes', url: 'https://cert.cyber.gouv.fr/alerte/feed/', kind: 'cert', weight: 9, region: 'FR', lang: 'fr' },
  { id: 'cert-fr-avis', name: 'CERT-FR Avis', url: 'https://cert.cyber.gouv.fr/avis/feed/', kind: 'cert', weight: 6, region: 'FR', lang: 'fr' },
  { id: 'acsc', name: 'Australian Cyber Security Centre – Alerts', url: 'https://www.cyber.gov.au/rss/alerts', kind: 'cert', weight: 8, region: 'AU' },
  { id: 'cccs', name: 'Canadian Centre for Cyber Security', url: 'https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en', kind: 'cert', weight: 8, region: 'CA' },
  { id: 'jpcert', name: 'JPCERT/CC', url: 'https://www.jpcert.or.jp/english/rss/jpcert-en.rdf', kind: 'cert', weight: 7, region: 'JP' },
  { id: 'ncsc-nl', name: 'NCSC-NL Advisories', url: 'https://advisories.ncsc.nl/rss/advisories', kind: 'cert', weight: 7, region: 'NL', lang: 'nl' },

  // ── Vendor PSIRTs and project advisories ────────────────────────────────
  { id: 'msrc', name: 'Microsoft Security Update Guide', url: 'https://api.msrc.microsoft.com/update-guide/rss', kind: 'vendor', weight: 9 },
  { id: 'cisco-psirt', name: 'Cisco Security Advisories', url: 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml', kind: 'vendor', weight: 8 },
  { id: 'fortinet-psirt', name: 'Fortinet PSIRT', url: 'https://filestore.fortinet.com/fortiguard/rss/ir.xml', kind: 'vendor', weight: 8 },
  { id: 'paloalto-psirt', name: 'Palo Alto Networks Security Advisories', url: 'https://security.paloaltonetworks.com/rss.xml', kind: 'vendor', weight: 8 },
  { id: 'chrome-releases', name: 'Chrome Releases', url: 'https://feeds.feedburner.com/GoogleChromeReleases', kind: 'vendor', weight: 7 },
  { id: 'ubuntu-usn', name: 'Ubuntu Security Notices', url: 'https://ubuntu.com/security/notices/rss.xml', kind: 'vendor', weight: 6 },
  { id: 'debian-dsa', name: 'Debian Security Advisories', url: 'https://www.debian.org/security/dsa', kind: 'vendor', weight: 6 },
  { id: 'gitlab-security', name: 'GitLab Patch Releases', url: 'https://docs.gitlab.com/releases/patch-releases.xml', kind: 'vendor', weight: 7 },
  { id: 'jenkins', name: 'Jenkins Security Advisories', url: 'https://www.jenkins.io/security/advisories/rss.xml', kind: 'vendor', weight: 6 },
  { id: 'drupal', name: 'Drupal Security Advisories', url: 'https://www.drupal.org/security/rss.xml', kind: 'vendor', weight: 6 },
  { id: 'nodejs', name: 'Node.js Security Releases', url: 'https://nodejs.org/en/feed/vulnerability.xml', kind: 'vendor', weight: 6 },
  { id: 'zdi', name: 'Zero Day Initiative – Published Advisories', url: 'https://www.zerodayinitiative.com/rss/published/', kind: 'vendor', weight: 6 },

  // ── Community ───────────────────────────────────────────────────────────
  { id: 'oss-security', name: 'oss-security mailing list', url: 'https://seclists.org/rss/oss-sec.rss', kind: 'community', weight: 6 },
  { id: 'fulldisclosure', name: 'Full Disclosure mailing list', url: 'https://seclists.org/rss/fulldisclosure.rss', kind: 'community', weight: 4 },
  { id: 'reddit-netsec', name: 'Reddit r/netsec', url: 'https://www.reddit.com/r/netsec/.rss', kind: 'community', weight: 4 },
  { id: 'reddit-cybersecurity', name: 'Reddit r/cybersecurity (top of day)', url: 'https://www.reddit.com/r/cybersecurity/top/.rss?t=day', kind: 'community', weight: 3 },
];

export const OFFICIAL_KINDS = new Set(['cert', 'vendor']);
