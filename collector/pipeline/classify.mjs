/**
 * Keyword classifier for security reporting. Every rule set is matched
 * against the headline (strong signal) and the summary (weak signal); the
 * best-scoring type wins. English, German and French terms are covered
 * because the feed registry includes sources in those languages.
 */
const RULES = [
  {
    type: 'supply-chain',
    boost: 1.4,
    patterns: [
      /supply[- ]chain/,
      /\b(npm|pypi|rubygems|nuget|crates\.io|maven|packagist|docker hub|vs ?code marketplace|open vsx|chrome web store)\b[^.]{0,80}\b(malicious|compromis|backdoor|hijack|trojan|worm|typosquat|poison)/,
      /malicious (npm|pypi|python|ruby|go|rust|nuget|package|packages|extension|extensions|plugin|plugins|vs ?code|chrome extension|browser extension|github action|docker image)/,
      /typosquat/,
      /dependency confusion/,
      /slopsquat/,
      /\b(compromised|hijacked|backdoored|trojani[sz]ed|poisoned|tampered) (npm |pypi )?(package|packages|library|libraries|repo|repository|github action|extension|plugin|update|installer|maintainer|release)/,
      /github actions? (compromise|breach|attack|hijack)/,
      /self[- ](propagating|replicating) worm/,
      /signing key(s)? (stolen|compromised|leaked)/,
      /lieferkette/,
    ],
  },
  {
    type: 'law-enforcement',
    boost: 1.3,
    patterns: [
      /\barrest(ed|s)?\b/,
      /\bsentenced\b/,
      /\bindict(ed|ment|s)\b/,
      /charged with/,
      /pleads? guilty|pleaded guilty/,
      /extradit/,
      /\b(seize[ds]?|seizure)\b/,
      /\btakedown\b|taken down by|law enforcement (operation|action)/,
      /dismantl/,
      /\b(europol|interpol)\b/,
      /\bsanction(s|ed)\b/,
      /festgenommen|verhaftet|anklage/,
    ],
  },
  {
    type: 'ransomware',
    boost: 1.15,
    patterns: [
      /ransomware/,
      /\bextortion\b/,
      /\bransom\b/,
      /\b(lockbit|akira|qilin|black ?basta|clop|cl0p|ransomhub|rhysida|dragonforce|safepay|inc ransom|hunters international|medusa ransom|play ransom|scattered spider|shinyhunters|lapsus\$?)\b/,
      /double[- ]extortion/,
      /leak site/,
      /erpress|verschlüsselungstrojaner/,
    ],
  },
  {
    type: 'breach',
    boost: 1.1,
    patterns: [
      /data breach/,
      /\bbreach(ed|es)?\b/,
      /data (leak|theft|exposure|compromise)/,
      /\bleak(ed|s|ing)?\b/,
      /(stolen|stole|steals?) (data|records|credentials|source code|files|customer)/,
      /(customer|patient|employee|user|personal|sensitive|client|student|member) (data|records|information|details)[^.]{0,40}(exposed|stolen|leaked|compromised|accessed|at risk)/,
      /exposed (database|bucket|records|data|server)/,
      /unauthori[sz]ed access/,
      /\bhacked\b|\bhack of\b|\bgot hacked\b/,
      /cyber ?attack/,
      /(cyber ?)?security incident|cyber incident/,
      /(hackers?|attackers?|intruders?|threat actors?) (accessed|stole|took|exfiltrated|obtained|breached)/,
      /\bintrusion\b/,
      /(million|thousand|\d+[km]) (customers|users|patients|people|accounts|records)[^.]{0,30}(affected|impacted|exposed|notified)/,
      /notif(ies|ying|ied) [^.]{0,40}(customers|patients|users|individuals|employees)/,
      /cyberangriff|datenleck|datenpanne|gehackt|hackerangriff|datenabfluss/,
      /fuite de données|cyberattaque/,
    ],
  },
  {
    type: 'exploitation',
    boost: 1.25,
    patterns: [
      /actively exploited|active exploitation/,
      /exploited in the wild|in[- ]the[- ]wild/,
      /under (active )?(attack|exploitation)/,
      /zero[- ]day/,
      /\b0[- ]day\b/,
      /mass[- ]exploit/,
      /exploitation (attempts|activity|campaign|spike|detected|observed)/,
      /known exploited|\bkev\b/,
      /(hackers|attackers|threat actors|criminals) (are |now |actively )?(exploit|target|abus)/,
      /being exploited|exploited (as|since|to)/,
      /exploit(ing|ed|s) [^.]{0,60}(flaw|vulnerabilit|bug|zero)/,
      /aktiv ausgenutzt|wird ausgenutzt|werden ausgenutzt|angriffe auf|attacken auf|laufende angriffe/,
      /activement exploitée/,
    ],
  },
  {
    type: 'espionage',
    boost: 1.1,
    patterns: [
      /\bapt[- ]?\d+\b/,
      /state[- ](sponsored|backed|linked|aligned)/,
      /nation[- ]state/,
      /espionage/,
      /\b(china|chinese|russia|russian|north korea|north korean|iran|iranian|dprk)[- ](linked|backed|nexus|aligned|based|sponsored)/,
      /\b(chinese|russian|north korean|iranian) (hackers|spies|threat|apt|cyber)/,
      /\b(lazarus|salt typhoon|volt typhoon|silk typhoon|sandworm|fancy bear|cozy bear|kimsuky|turla|mustang panda|midnight blizzard|charming kitten|muddywater)\b/,
      /cyberspionage|staatliche hacker|staatlich gesteuert/,
    ],
  },
  {
    type: 'malware',
    boost: 1,
    patterns: [
      /malware/,
      /botnet/,
      /trojan/,
      /info[- ]?stealer|\bstealer\b/,
      /backdoor/,
      /\brat\b|remote access trojan/,
      /\bloader\b/,
      /spyware|stalkerware/,
      /rootkit|bootkit/,
      /\bwiper\b/,
      /crypto ?(miner|jacking)/,
      /\bworm\b/,
      /clickfix|malvertising/,
      /schadsoftware|schadcode|trojaner/,
    ],
  },
  {
    type: 'fraud',
    boost: 1,
    patterns: [
      /phishing/,
      /\bscam(s|mers?)?\b/,
      /\bfraud\b/,
      /business email compromise|\bbec\b/,
      /smishing|vishing|deepfake/,
      /crypto(currency)? (heist|theft|stolen|hack)/,
      /\$\s?[\d.,]+ ?(m|million|billion|bn|b)\b[^.]{0,30}(stolen|heist|hack|theft|drained|exploit)/,
      /\bdrained\b/,
      /betrug|betrüger/,
    ],
  },
  {
    type: 'disruption',
    boost: 1,
    patterns: [
      /\bddos\b/,
      /denial[- ]of[- ]service attack/,
      /\boutage\b/,
      /knocked offline|taken offline|forced offline/,
      /(systems|services|operations|network|website) (down|offline|disrupted|halted|suspended)/,
      /shut ?down (its )?(systems|network|operations|it)/,
      /disrupt(s|ed|ion) [^.]{0,40}(operations|services|production|flights|hospital)/,
      /ausfall|lahmgelegt|störung nach/,
    ],
  },
  {
    type: 'vulnerability',
    boost: 0.9,
    patterns: [
      /vulnerabilit/,
      /\bflaws?\b/,
      /\bbugs?\b/,
      /\bpatch(es|ed)?\b/,
      /security (update|fix|release|bulletin|advisory)/,
      /\bcve-\d{4}-\d+/,
      /\brce\b|remote code execution/,
      /privilege escalation|\blpe\b/,
      /auth(entication)? bypass/,
      /sql injection|command injection|path traversal|deserialization|\bxss\b|\bssrf\b/,
      /patch tuesday/,
      /proof[- ]of[- ]concept|\bpoc\b/,
      /sicherheitslücke|schwachstelle|\blücke|sicherheitsupdate|patchday|sicherheitslecks?/,
      /vulnérabilité/,
    ],
  },
  {
    type: 'policy',
    boost: 0.8,
    patterns: [
      /regulat(ion|or|ory)/,
      /\bfine[ds]?\b/,
      /lawsuit|class action|settle(s|ment)/,
      /legislation|executive order/,
      /\b(gdpr|nis2|dora)\b|cyber resilience act/,
      /bußgeld|gesetz|verordnung/,
    ],
  },
];

export const TYPES = [...RULES.map((r) => r.type), 'other'];

/** Types that describe something happening to someone, as opposed to commentary. */
export const INCIDENT_TYPES = new Set(['supply-chain', 'ransomware', 'breach', 'exploitation', 'espionage', 'malware', 'fraud', 'disruption']);

export function classify(title, summary = '') {
  const t = ` ${String(title).toLowerCase()} `;
  const s = ` ${String(summary).toLowerCase()} `;
  const scores = [];
  for (const rule of RULES) {
    let score = 0;
    let inTitle = false;
    for (const re of rule.patterns) {
      if (re.test(t)) {
        score += 3;
        inTitle = true;
      } else if (re.test(s)) score += 1;
    }
    if (score > 0) scores.push({ type: rule.type, score: score * rule.boost, inTitle });
  }
  if (!scores.length) return { type: 'other', types: [], strong: false };
  scores.sort((a, b) => b.score - a.score);
  let primary = scores[0].type;
  // A patch story that also reports attacks is an exploitation story.
  if (primary === 'vulnerability') {
    const ex = scores.find((x) => x.type === 'exploitation');
    if (ex && ex.score >= 3) primary = 'exploitation';
  }
  return {
    type: primary,
    // True when the headline itself, not just the teaser text, matched the type.
    strong: scores.find((x) => x.type === primary).inTitle,
    types: scores.filter((x) => x.type !== primary && x.score >= 2.5).map((x) => x.type).slice(0, 3),
  };
}
