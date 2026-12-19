// Turns a CVSS vector into plain-language statements about reach and impact.

export function parseVector(vector) {
  if (!vector) return null;
  const metrics = {};
  let version = null;
  for (const part of String(vector).split('/')) {
    const [k, v] = part.split(':');
    if (k === 'CVSS') version = v;
    else if (k && v !== undefined) metrics[k] = v;
  }
  if (!version && 'Au' in metrics) version = '2.0';
  return { version, metrics };
}

const AV = {
  N: ['Network', 'Reachable over the network, including the internet if the service is exposed.'],
  A: ['Adjacent network', 'The attacker must be on the same local network or broadcast domain.'],
  L: ['Local', 'The attacker needs local access or must get the victim to run something locally.'],
  P: ['Physical', 'The attacker needs physical access to the device.'],
};
const PR = {
  N: ['None', 'No account or prior access is needed.'],
  L: ['Low', 'The attacker needs an ordinary user account.'],
  H: ['High', 'The attacker needs administrative privileges first.'],
};
const UI3 = {
  N: ['None', 'No action by a user is required.'],
  R: ['Required', 'A user must do something, such as open a file or click a link.'],
};
const UI4 = {
  N: UI3.N,
  P: ['Passive', 'A user must perform a routine action, such as visiting a page.'],
  A: ['Active', 'A user must take a deliberate action, such as importing a file or approving a prompt.'],
};
const AC = {
  L: ['Low', 'The attack works reliably without special conditions.'],
  H: ['High', 'Success depends on conditions the attacker cannot fully control.'],
};
const LEVEL = { H: 'High', L: 'Low', N: 'None', P: 'Partial', C: 'Complete' };

/**
 * @returns {null | {version: string, rows: [string, string, string][], impact: string[], headline: string}}
 */
export function explain(vector) {
  const parsed = parseVector(vector);
  if (!parsed?.version) return null;
  const m = parsed.metrics;
  const v4 = parsed.version.startsWith('4');
  const v2 = parsed.version.startsWith('2');
  const rows = [];
  const impact = [];

  if (v2) {
    const av = { N: AV.N, A: AV.A, L: AV.L }[m.AV];
    if (av) rows.push(['Attack vector', av[0], av[1]]);
    const au = { N: ['None', 'No authentication is needed.'], S: ['Single', 'The attacker must authenticate once.'], M: ['Multiple', 'The attacker must authenticate several times.'] }[m.Au];
    if (au) rows.push(['Authentication', au[0], au[1]]);
  } else {
    if (AV[m.AV]) rows.push(['Attack vector', ...AV[m.AV]]);
    if (PR[m.PR]) rows.push(['Privileges required', ...PR[m.PR]]);
    const ui = (v4 ? UI4 : UI3)[m.UI];
    if (ui) rows.push(['User interaction', ...ui]);
    if (AC[m.AC]) rows.push(['Attack complexity', ...AC[m.AC]]);
    if (v4 && m.AT === 'P') rows.push(['Attack requirements', 'Present', 'The target must be in a specific state or configuration.']);
  }

  const c = v4 ? m.VC : m.C;
  const i = v4 ? m.VI : m.I;
  const a = v4 ? m.VA : m.A;
  const high = (x) => x === 'H' || x === 'C';
  const some = (x) => x === 'L' || x === 'P';
  if (high(c)) impact.push('Read all data the affected component can access.');
  else if (some(c)) impact.push('Read some restricted data.');
  if (high(i)) impact.push('Modify or destroy data, or change how the system behaves.');
  else if (some(i)) impact.push('Tamper with some data.');
  if (high(a)) impact.push('Take the service down or make it unusable.');
  else if (some(a)) impact.push('Degrade performance or interrupt the service.');
  const spills = v4 ? [m.SC, m.SI, m.SA].some((x) => x === 'H' || x === 'L') : m.S === 'C';
  if (spills) impact.push('The damage can extend beyond the vulnerable component to other systems.');

  const remote = m.AV === 'N';
  const unauth = v2 ? m.Au === 'N' : m.PR === 'N';
  const noUi = v2 ? true : m.UI === 'N';
  const total = high(c) && high(i) && high(a);
  let headline;
  if (remote && unauth && noUi && total) headline = 'An attacker on the network can fully compromise the system without credentials and without anyone clicking anything.';
  else if (remote && unauth && noUi) headline = 'Exploitable remotely without credentials or user interaction.';
  else if (remote && unauth) headline = 'Exploitable remotely without credentials, but a user has to take an action.';
  else if (remote) headline = 'Exploitable remotely by an attacker who already has an account.';
  else if (m.AV === 'L') headline = total ? 'An attacker with local access can take full control, typically used to escalate privileges after an initial foothold.' : 'Requires local access to the system.';
  else if (m.AV === 'A') headline = 'Exploitable from the same local network.';
  else if (m.AV === 'P') headline = 'Requires physical access to the device.';
  else headline = '';

  return {
    version: parsed.version,
    rows,
    impact,
    headline,
    cia: [
      ['Confidentiality', LEVEL[c] || '–'],
      ['Integrity', LEVEL[i] || '–'],
      ['Availability', LEVEL[a] || '–'],
    ],
  };
}
