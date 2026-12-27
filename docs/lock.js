// crypto.lock: a committed record of the cryptography a project uses, with a date on everything that has to go.
// It covers quantum risk only. It never excuses a secret or something that is broken today.
import { counts } from './report.js';

export const LOCK_FILE = 'crypto.lock';
// An exception is a plan with a date. A year is long enough to make one and short enough to be asked again.
const MAX_EXCEPTION_DAYS = 366;
const DAY = 86_400_000;
// Dates by which each kind has to be gone. Sources are in KNOWLEDGE.md. Anyone can write earlier ones in the lock.
export const POLICIES = {
  nist: { exchangeBy: '2035-12-31', signatureBy: '2035-12-31' },
  'us-federal': { exchangeBy: '2030-12-31', signatureBy: '2031-12-31' },
};

const day = (date) => date.toISOString().slice(0, 10);
const isDay = (text) => typeof text === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(text) && !Number.isNaN(Date.parse(text)) && day(new Date(text)) === text;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// "Certificate 2 key. RSA 2048-bit: a large quantum computer could break this" becomes "Certificate 2 key. RSA 2048-bit".
export const useName = (title) => title.replace(/: (?:a large quantum computer could break this|post-quantum)$/, '');
const kindOf = (f) => (f.status === 'safe' ? 'post-quantum' : /key exchange|\bECDH\b|X25519|X448|Diffie|ElGamal/i.test(f.title) ? 'exchange' : 'signature');

// The uses a lock records: confirmed, outside test code.
export function usesOf(findings) {
  const uses = new Map();
  for (const f of findings) {
    if (!f.file || f.test || f.confidence === 'low' || f.area !== 'crypto' || !['vulnerable', 'safe'].includes(f.status)) continue;
    const use = useName(f.title);
    const key = `${f.file}\n${use}`;
    const entry = uses.get(key) ?? { file: f.file, use, kind: kindOf(f), count: 0 };
    entry.count += f.lines?.length ?? 1;
    uses.set(key, entry);
  }
  return [...uses.values()].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.use < b.use ? -1 : 1));
}

// Cryptography libraries by name, wherever they are listed.
export const librariesOf = (findings) => [...new Set(findings.filter((f) => f.library && !f.test).map((f) => f.library.id))].sort();

export function parseLock(text) {
  const bad = (why) => { throw new Error(`${LOCK_FILE} cannot be used: ${why}`); };
  let lock;
  try { lock = JSON.parse(text); } catch { bad('it is not valid JSON. If two branches changed it, merge them and run: quantum-preflight lock'); }
  if (lock?.lockVersion !== 1) bad('its lockVersion is not 1.');
  const { policy, uses, silenced, libraries, accepted } = lock;
  if (!policy || !isDay(policy.exchangeBy) || !isDay(policy.signatureBy)) bad('policy needs exchangeBy and signatureBy dates, written YYYY-MM-DD.');
  if (policy.secretForYears !== null && !(Number.isFinite(policy.secretForYears) && policy.secretForYears >= 0 && policy.secretForYears <= 100)) bad('policy.secretForYears must be null or a number from 0 to 100.');
  if (!Array.isArray(uses) || uses.some((u) => typeof u?.file !== 'string' || typeof u.use !== 'string' || !Number.isInteger(u.count) || u.count < 1 || !['exchange', 'signature', 'post-quantum'].includes(u.kind))) bad('an entry in uses is incomplete.');
  if (!Number.isInteger(silenced?.marks) || !Array.isArray(silenced.patterns)) bad('silenced needs marks and patterns.');
  if (libraries !== undefined && !(Array.isArray(libraries) && libraries.every((l) => typeof l === 'string'))) bad('libraries must be a list of names.');
  if (accepted !== undefined && !(Array.isArray(accepted) && accepted.every((a) => typeof a?.id === 'string' && a.id))) bad('accepted must be a list of advisories, each with an id, a reason and an until date.');
  return lock;
}

// The last day a use is acceptable. Traffic recorded that day must still be secret when its time is up,
// so a key exchange has to go earlier than the algorithm does, by as long as the data matters.
export function deadline(kind, policy) {
  if (kind === 'signature') return policy.signatureBy;
  const date = new Date(policy.exchangeBy);
  const years = policy.secretForYears ?? 0;
  date.setUTCMonth(date.getUTCMonth() - Math.round(years * 12), 1);
  const last = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0)).getUTCDate();
  date.setUTCDate(Math.min(last, new Date(policy.exchangeBy).getUTCDate()));
  return day(date);
}

// Pairs what was recorded with what is there. A use that only moved to another file is not new.
function match(recorded, current) {
  const key = (u) => `${u.file}\n${u.use}`;
  const before = new Map(recorded.map((u) => [key(u), u]));
  const now = new Map(current.map((u) => [key(u), u]));
  const spare = new Map();
  for (const u of recorded) {
    const left = u.count - (now.get(key(u))?.count ?? 0);
    if (left > 0) spare.set(u.use, [...(spare.get(u.use) ?? []), { from: u, left }]);
  }
  const grown = [];
  const moved = new Map();
  for (const u of current) {
    let extra = u.count - (before.get(key(u))?.count ?? 0);
    for (const s of extra > 0 ? spare.get(u.use) ?? [] : []) {
      const n = Math.min(extra, s.left);
      if (!n) continue;
      s.left -= n;
      extra -= n;
      moved.set(key(u), s.from);
    }
    if (extra > 0) grown.push({ ...u, extra, known: before.get(key(u)) });
  }
  const gone = [...spare.values()].flat().filter((s) => s.left > 0).map((s) => ({ ...s.from, left: s.left }));
  return { before, moved, grown, gone, key };
}

// Compares a scan with the lock. "problems" stop a release; "notes" do not.
export function checkLock(lock, report, { now = new Date(), silences = true } = {}) {
  const today = day(now);
  const current = usesOf(report.findings);
  const { before, moved, grown, gone, key } = match(lock.uses, current);
  const problems = [];
  const stop = (file, title, detail, fix) => problems.push({ status: 'broken', confidence: 'high', area: 'lock', file, title, detail, fix });
  const relock = 'Use a post-quantum option instead. If it has to stay, run "quantum-preflight lock" and write the reason in crypto.lock.';

  for (const u of grown) {
    if (u.kind === 'post-quantum') continue;
    stop(u.file, `New quantum-vulnerable cryptography: ${u.use}`, u.known ? `The lock records ${u.known.count} here. There are now ${u.count}.` : 'It is not in crypto.lock.', relock);
  }
  for (const u of gone) {
    if (u.kind === 'post-quantum') stop(u.file, `Post-quantum protection was removed: ${u.use}`, `The lock records ${u.count} here. ${u.left} ${u.left === 1 ? 'is' : 'are'} gone.`, 'Put it back. If the removal is right, run "quantum-preflight lock" so the change is reviewed.');
  }

  const libraries = new Map(report.findings.filter((f) => f.library && !f.test).map((f) => [f.library.id, f]));
  for (const [id, f] of lock.libraries ? libraries : []) {
    if (lock.libraries.includes(id) || f.library.quantum === 'safe') continue;
    stop(f.file, `New cryptography library: ${f.library.name}`, 'It is not in crypto.lock. It may have come in with another package.', 'Find out what needs it. If it should be here, run "quantum-preflight lock".');
  }

  // Known flaws a person has decided to live with for now. A malicious package is never one of them.
  const isAccepted = (f) => f.advisory && !f.advisory.malicious && (lock.accepted ?? []).some((a) => f.advisory.ids.includes(a.id) && a.reason?.trim?.() && isDay(a.until) && a.until >= today && Date.parse(a.until) - Date.parse(today) <= MAX_EXCEPTION_DAYS * DAY);
  const accepted = report.findings.filter(isAccepted);

  let next = null;
  for (const u of current) {
    if (u.kind === 'post-quantum') continue;
    const entry = before.get(key(u)) ?? moved.get(key(u));
    if (!entry) continue;
    if (typeof entry.reason !== 'string' || !entry.reason.trim()) stop(u.file, `No reason given for ${u.use}`, 'It is in crypto.lock with an empty reason.', 'Write why it has to stay, in the reason field.');
    let due = deadline(u.kind, lock.policy);
    if (entry.until !== undefined) {
      if (!isDay(entry.until)) { stop(u.file, `Unreadable date for ${u.use}`, 'Its until field is not a date.', 'Write it as YYYY-MM-DD.'); continue; }
      if (entry.until > due && Date.parse(entry.until) - Date.parse(today) > MAX_EXCEPTION_DAYS * DAY) {
        stop(u.file, `Exception too long for ${u.use}`, `It runs to ${entry.until}. An exception can last one year at most.`, 'Choose an earlier date.');
        continue;
      }
      if (entry.until > due) due = entry.until;
    }
    if (due < today) {
      const why = u.kind === 'exchange' && lock.policy.secretForYears
        ? `Your data has to stay secret for ${plural(lock.policy.secretForYears, 'year')}, and this key exchange is retired on ${lock.policy.exchangeBy}. Anything sent after ${due} can outlive its protection.`
        : `It was due to be gone by ${due}.`;
      stop(u.file, `Past its date: ${u.use}`, why, 'Replace it. To buy time, set until in crypto.lock, up to one year ahead, and say why.');
    } else if (!next || due < next) next = due;
  }

  if (silences) {
    const marks = report.silencedLines - lock.silenced.marks;
    if (marks > 0) stop(LOCK_FILE, `${plural(marks, 'new silence mark')}`, `The lock records ${lock.silenced.marks}. There are now ${report.silencedLines}.`, 'Check what is being hidden. If it is right, run "quantum-preflight lock".');
    const patterns = report.ignorePatterns.filter((p) => !lock.silenced.patterns.includes(p));
    if (patterns.length) stop(LOCK_FILE, `${plural(patterns.length, 'new ignore pattern')}`, `Files matching ${patterns.slice(0, 5).join(', ')} are no longer checked.`, 'Check what is being hidden. If it is right, run "quantum-preflight lock".');
  }

  const left = current.filter((u) => u.kind !== 'post-quantum').reduce((n, u) => n + u.count, 0);
  const notes = [];
  const fewer = gone.filter((u) => u.kind !== 'post-quantum').reduce((n, u) => n + u.left, 0);
  if (fewer) notes.push(`${plural(fewer, 'recorded use')} gone since the lock was written. Run "quantum-preflight lock" to keep it that way.`);
  if (!lock.libraries && libraries.size) notes.push(`This lock was written before libraries were recorded. Run "quantum-preflight lock" to add the ${libraries.size} found.`);
  if (left && lock.policy.secretForYears === null) notes.push('The lock does not say how long your data must stay secret. Set it with: quantum-preflight lock --secret-for 10');
  if (accepted.length) notes.push(`${plural(accepted.length, 'known flaw')} accepted in crypto.lock for now: ${accepted.map((f) => f.advisory.id).join(', ')}`);
  return { problems, notes, left, next, accepted };
}

// Writes a new lock, or brings one up to date. Anything added after the first time needs a person to give the reason.
export function makeLock(report, { old = null, secretForYears, dates, now = new Date() } = {}) {
  const current = usesOf(report.findings);
  const { before, moved, grown, key } = match(old?.uses ?? [], current);
  const isGrown = new Set(grown.map(key));
  const uses = current.map(({ file, use, kind, count }) => {
    if (kind === 'post-quantum') return { file, use, kind, count };
    const from = before.get(key({ file, use })) ?? moved.get(key({ file, use }));
    const reason = !old ? `In place when this lock was created, ${day(now)}` : isGrown.has(key({ file, use })) ? '' : from.reason;
    return { file, use, kind, count, reason, ...(from?.until !== undefined && !isGrown.has(key({ file, use })) ? { until: from.until } : {}) };
  });
  const policy = { secretForYears: null, ...POLICIES.nist, ...old?.policy, ...POLICIES[dates] };
  if (secretForYears !== undefined) policy.secretForYears = secretForYears;
  return { lockVersion: 1, policy, uses, libraries: librariesOf(report.findings), ...(old?.accepted ? { accepted: old.accepted } : {}), silenced: { marks: report.silencedLines, patterns: report.ignorePatterns } };
}

export const formatLock = (lock) => `${JSON.stringify(lock, null, 2)}\n`;

// ---------- CycloneDX ----------

const LEVELS = [[/ML-?(?:KEM-?1024|DSA-?87)/i, 5], [/ML-?(?:KEM-?768|DSA-?65)/i, 3], [/ML-?DSA-?44/i, 2], [/ML-?KEM-?512/i, 1]];

function cryptoProperties(name, f) {
  if (/^Private key|private key stored/i.test(name)) return { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'private-key' } };
  if (/SSL\/TLS version/.test(name)) return { assetType: 'protocol', protocolProperties: { type: 'tls' } };
  const primitive = /outdated/i.test(name) ? 'unknown' : f.status === 'safe' ? (/key exchange|KEM/i.test(name) ? 'kem' : /signature|DSA/i.test(name) ? 'signature' : 'unknown')
    : kindOf(f) === 'exchange' ? 'key-agree' : /RSA/.test(name) ? 'unknown' : 'signature';
  const level = f.status === 'vulnerable' ? 0 : LEVELS.find(([pattern]) => pattern.test(name))?.[1];
  return { assetType: 'algorithm', algorithmProperties: { primitive, ...(level === undefined ? {} : { nistQuantumSecurityLevel: level }) } };
}

// A cryptography bill of materials in CycloneDX 1.6, the format inventory tools read.
export function toCbom(report, { name, version, now = new Date(), id = crypto.randomUUID() }) {
  const assets = new Map();
  for (const f of report.findings) {
    const key = f.secret && /private key/i.test(f.title);
    if (!f.file || !(key || f.locked || (f.area === 'crypto' && ['broken', 'vulnerable', 'safe'].includes(f.status) && f.confidence !== 'low' && !f.test))) continue;
    if (!key && !f.locked && !counts(f) && f.status !== 'safe') continue;
    const label = useName(f.title).replace(/^(?:Certificate \d+|\d+ trusted certificates?)(?: key)?\.? /, '');
    // Remarks about a certificate, such as its expiry date, are not algorithms.
    if (/expired|Chrome deadline/.test(label)) continue;
    const asset = assets.get(label) ?? { type: 'cryptographic-asset', 'bom-ref': `crypto-${assets.size + 1}`, name: label, cryptoProperties: cryptoProperties(label, f), evidence: { occurrences: [] } };
    for (const line of f.lines ?? [null]) asset.evidence.occurrences.push({ location: f.file, ...(line ? { line } : {}) });
    assets.set(label, asset);
  }
  const listed = report.findings.filter((f) => f.library && !f.test);
  // A list without versions adds nothing when another one has them.
  const exact = new Set(listed.filter((f) => f.library.versions.length).map((f) => f.library.id));
  const libraries = new Map();
  for (const f of listed) {
    const { id, type, name, versions } = f.library;
    if (!versions.length && exact.has(id)) continue;
    for (const version of versions.length ? versions : ['']) {
      const slash = name.lastIndexOf('/');
      const purl = `pkg:${type}/${name.split('/').map(encodeURIComponent).join('/')}${version ? `@${encodeURIComponent(version)}` : ''}`;
      const library = libraries.get(purl) ?? { type: 'library', 'bom-ref': purl, ...(slash > 0 ? { group: name.slice(0, slash) } : {}), name: name.slice(slash + 1), ...(version ? { version } : {}), purl, evidence: { occurrences: [] } };
      library.evidence.occurrences.push({ location: f.file });
      libraries.set(purl, library);
    }
  }
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: `urn:uuid:${id}`, version: 1,
    metadata: {
      timestamp: now.toISOString(),
      tools: { components: [{ type: 'application', name: 'quantum-preflight', version }] },
      component: { type: 'application', 'bom-ref': 'project', name },
    },
    components: [...assets.values(), ...libraries.values()],
  };
}
