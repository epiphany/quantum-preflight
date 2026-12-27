// Asks OSV.dev which of a project's dependencies have known flaws. OSV collects the advisories of GitHub, PyPI, Go, Rust and others.
// Package names and versions are sent there. No code, file names or project name are.
import { finding } from '../docs/core.js';
import { isKnownLibrary } from '../docs/libraries.js';

const API = 'https://api.osv.dev/v1';
export const SOURCE = 'osv.dev';
const BATCH = 1000;
const AT_ONCE = 10;
const ECOSYSTEM = { npm: 'npm', pypi: 'PyPI', golang: 'Go', cargo: 'crates.io', maven: 'Maven', gem: 'RubyGems', composer: 'Packagist', nuget: 'NuGet' };
// Weaknesses in how cryptography, certificates, signatures or random numbers are handled.
const CRYPTO_CWE = new Set([203, 208, 295, 296, 297, 299, 310, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 354, 385, 757, 780, 916, 1240, 1241].map((n) => `CWE-${n}`));

const key = (p) => `${p.type}:${p.name}@${p.version}`;

function query({ type, name, version }) {
  return {
    package: { ecosystem: ECOSYSTEM[type], name: type === 'maven' ? name.replace('/', ':') : name },
    version: type === 'golang' ? version.replace(/^v/, '').replace(/\+incompatible$/, '') : type === 'composer' ? version.replace(/^v/, '') : version,
  };
}

async function ask(path, body) {
  let problem;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt) await new Promise((done) => { setTimeout(done, 500 * attempt); });
    try {
      const response = await fetch(`${API}${path}`, { signal: AbortSignal.timeout(20_000), redirect: 'error', ...(body ? { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json' } } : {}) });
      if (response.ok) return await response.json();
      problem = `it answered ${response.status}`;
      if (response.status < 500 && response.status !== 429) break;
    } catch (error) { problem = error.cause?.code ?? error.message; }
  }
  throw new Error(`known flaws could not be looked up at ${SOURCE}: ${problem}`);
}

async function inParallel(items, work) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(AT_ONCE, queue.length) }, async () => { while (queue.length) await work(queue.shift()); }));
}

// Compares release numbers piece by piece. Good enough to pick which fixed version to suggest.
function older(a, b) {
  const parts = (v) => v.replace(/^v/, '').split(/[.+-]/).map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  return false;
}

// The base score of a CVSS 3 vector, for advisories that give no plain severity.
export function cvss3(vector) {
  const v = Object.fromEntries(vector.split('/').map((p) => p.split(':')));
  const wide = v.S === 'C';
  const n = { AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v.AV], AC: { L: 0.77, H: 0.44 }[v.AC], PR: { N: 0.85, L: wide ? 0.68 : 0.62, H: wide ? 0.5 : 0.27 }[v.PR], UI: { N: 0.85, R: 0.62 }[v.UI] };
  const [c, i, a] = ['C', 'I', 'A'].map((k) => ({ H: 0.56, L: 0.22, N: 0 })[v[k]]);
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = wide ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const score = (impact + 8.22 * n.AV * n.AC * n.PR * n.UI) * (wide ? 1.08 : 1);
  if (Number.isNaN(score)) return null;
  return impact <= 0 ? 0 : Math.ceil(Math.min(score, 10) * 10 - 1e-6) / 10;
}

const RANK = ['low', 'moderate', 'high', 'critical'];
function severityOf(records) {
  const ranks = records.map((r) => RANK.indexOf(String(r.database_specific?.severity).toLowerCase()));
  if (Math.max(...ranks) < 0) {
    for (const r of records) for (const s of r.severity ?? []) {
      const score = s.type === 'CVSS_V3' ? cvss3(s.score) : null;
      if (score !== null) ranks.push(score >= 9 ? 3 : score >= 7 ? 2 : score >= 4 ? 1 : 0);
    }
  }
  return RANK[Math.max(...ranks)] ?? null;
}

function describe(dependency, records) {
  const q = query(dependency);
  const affected = records.flatMap((r) => r.affected ?? []).filter((a) => a.package?.name?.toLowerCase() === q.package.name.toLowerCase());
  const ids = [...new Set(records.flatMap((r) => [r.id, ...(r.aliases ?? [])]))].filter((id) => /^[\w:.-]{1,60}$/.test(id));
  const id = ids.find((i) => i.startsWith('MAL-')) ?? ids.find((i) => i.startsWith('GHSA-')) ?? ids[0];
  const malicious = id.startsWith('MAL-');
  const unmaintained = affected.length > 0 && affected.every((a) => a.database_specific?.informational);
  const severity = severityOf(records);
  const library = isKnownLibrary(dependency.type, dependency.name);
  const crypto = library || records.some((r) => (r.database_specific?.cwe_ids ?? []).some((c) => CRYPTO_CWE.has(c)));
  const fixes = affected.flatMap((a) => a.ranges ?? []).filter((r) => r.type !== 'GIT').flatMap((r) => r.events ?? []).map((e) => e.fixed)
    .filter((v) => typeof v === 'string' && older(q.version, v)).sort((a, b) => (older(a, b) ? -1 : 1));
  const name = `${dependency.name} ${dependency.version}`;
  const summary = String(records.map((r) => r.summary).find(Boolean) ?? records[0].details ?? '').replace(/\s+/g, ' ').slice(0, 200);
  const known = `${summary}${/[.!?]$/.test(summary) || !summary ? '' : '.'} ${malicious || unmaintained ? '' : `Severity: ${severity ?? 'not stated'}. `}https://osv.dev/${id}`;
  // A flaw in the cryptography itself undoes everything built on it, so it stops a release one step sooner.
  const stops = malicious || ['high', 'critical'].includes(severity) || (crypto && severity !== 'low');
  const advisory = { id, ids, severity, crypto, malicious, unmaintained, package: dependency.name, version: dependency.version, type: dependency.type, fixed: fixes[0] ?? null };
  if (malicious) return { ...finding('broken', `Malicious package: ${name}`, known, 'Remove it. Treat every secret on machines that installed it as stolen, and replace them.'), advisory };
  if (unmaintained) return { ...finding('warning', `No longer maintained: ${name}`, known, 'Move to a library that still gets fixes.'), advisory };
  return { ...finding(stops ? 'broken' : 'warning', `Known flaw in ${crypto ? 'cryptography' : 'a package'}: ${name}`, known,
    'No fixed version is listed. Replace the library.'), advisory };
}

// dependencies: [{ type, name, version, file, test }]. Throws when the answer is incomplete, so nothing passes unchecked.
export async function findFlaws(dependencies) {
  const unique = new Map();
  const names = new Map();
  for (const d of dependencies) {
    const name = `${d.type}:${d.name}`;
    names.set(name, names.get(name) || Boolean(d.version));
    if (!d.version) continue;
    const known = unique.get(key(d));
    // One finding for each package, placed where real code uses it if any does.
    if (!known || (known.test && !d.test)) unique.set(key(d), d);
  }
  const packages = [...unique.values()];
  const hits = new Map();
  let open = packages.map((d) => ({ d, q: query(d) }));
  while (open.length) {
    const batch = open.splice(0, BATCH);
    const { results } = await ask('/querybatch', { queries: batch.map((b) => b.q) });
    if (!Array.isArray(results) || results.length !== batch.length) throw new Error(`known flaws could not be looked up at ${SOURCE}: its answer was incomplete`);
    results.forEach((r, i) => {
      const { d, q } = batch[i];
      for (const v of r?.vulns ?? []) hits.set(key(d), (hits.get(key(d)) ?? new Set()).add(v.id));
      if (r?.next_page_token) open.push({ d, q: { ...q, page_token: r.next_page_token } });
    });
  }
  const records = new Map();
  await inParallel(new Set([...hits.values()].flatMap((ids) => [...ids])), async (id) => { records.set(id, await ask(`/vulns/${encodeURIComponent(id)}`)); });

  const findings = [];
  for (const [name, ids] of hits) {
    const d = unique.get(name);
    // The same flaw is often listed by several databases. Aliases tie them together.
    const groups = [];
    for (const r of [...ids].map((id) => records.get(id)).filter((x) => !x.withdrawn)) {
      const all = new Set([r.id, ...(r.aliases ?? [])]);
      const same = groups.filter((g) => [...all].some((id) => g.ids.has(id)));
      const merged = { ids: new Set([...all, ...same.flatMap((g) => [...g.ids])]), records: [r, ...same.flatMap((g) => g.records)] };
      groups.splice(0, groups.length, ...groups.filter((g) => !same.includes(g)), merged);
    }
    const found = groups.map((g) => ({ file: d.file, test: d.test, confidence: 'high', ...describe(d, g.records), area: 'advisory' }));
    // One update should settle everything it can, so each finding names the newest version any of them needs.
    const target = found.map((f) => f.advisory.fixed).filter(Boolean).sort((a, b) => (older(a, b) ? 1 : -1))[0];
    for (const f of found) if (f.advisory.fixed && !f.advisory.malicious && !f.advisory.unmaintained) f.fix = `Update it to ${target} or later.`;
    findings.push(...found);
  }
  const order = (f) => `${f.status === 'broken' ? 0 : 1}${f.advisory.malicious ? 0 : 1}${f.advisory.crypto ? 0 : 1}${f.advisory.package}${f.advisory.id}`;
  findings.sort((a, b) => (order(a) < order(b) ? -1 : 1));
  return { findings, packages: packages.length, unversioned: [...names].filter(([, exact]) => !exact).map(([name]) => name.slice(name.indexOf(':') + 1)) };
}
