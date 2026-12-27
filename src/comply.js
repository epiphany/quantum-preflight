// Compares a scan with a rulebook and works out what is left to do, how, by when, and what would prove it.
// It never says "compliant": a scan sees code, and the rules also cover servers, suppliers and people.
import { counts } from '../docs/report.js';
import { deadline, useName, usesOf } from '../docs/lock.js';
import { RULEBOOKS, accepts } from '../docs/rules.js';

const day = (date) => date.toISOString().slice(0, 10);

// How to change it, by the kind of file it is in. The first match wins.
const GUIDES = [
  { files: /(?:^|\/)sshd?_config/i, name: 'OpenSSH',
    exchange: () => 'Run OpenSSH 10.0 or newer on both ends and remove your own KexAlgorithms line, or put mlkem768x25519-sha256 first in it.',
    strong: 'We know of no ML-KEM-1024 key exchange in standard OpenSSH. Ask your supplier for one.',
    signature: () => 'Keep Ed25519 keys for now and replace RSA keys first. Post-quantum SSH keys are only just arriving, so check the release notes of your version.' },
  { files: /apache|httpd|(?:^|\/)ssl\.conf$|\.htaccess$/i, name: 'Apache',
    exchange: (group) => `Run Apache on OpenSSL 3.5 or newer. Remove any SSLOpenSSLConfCmd line that lists groups or curves, or put ${group} first in it.` },
  { files: /nginx|\.conf$/i, name: 'nginx',
    exchange: (group) => `Run nginx on OpenSSL 3.5 or newer, then set: ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve ${group}${group.startsWith('X') ? ':X25519' : ':secp384r1'}; On RHEL 9 and Amazon Linux 2023, the system crypto policy also has to allow it.` },
  { files: /\.go$/i, name: 'Go',
    exchange: () => 'For TLS, build with Go 1.24 or newer and leave tls.Config.CurvePreferences unset. For your own protocol, use crypto/mlkem together with X25519.',
    strong: 'For ML-KEM-1024, use mlkem.GenerateKey1024.' },
  { files: /\.[cm]?[jt]sx?$/i, name: 'Node.js',
    exchange: () => 'For TLS, run Node 24.5 or newer and leave ecdhCurve unset. For your own protocol, use crypto.encapsulate with an ML-KEM key (Node 24.7 or newer) together with X25519.',
    signature: (dsa) => `Sign with an ML-DSA key: generateKeyPairSync('${dsa.toLowerCase()}'), Node 24.6 or newer.` },
  { files: /\.(?:java|kt|kts|scala)$/i, name: 'Java',
    exchange: () => 'For TLS, run Java 27 or newer. For your own protocol, use javax.crypto.KEM with ML-KEM (Java 24 or newer).',
    signature: (dsa) => `Use KeyPairGenerator.getInstance("${dsa}") and Signature.getInstance("ML-DSA"), Java 24 or newer.` },
  { files: /\.(?:cs|vb|fs)$/i, name: '.NET',
    exchange: () => 'Use the MLKem class in .NET 10 or newer. TLS follows the operating system, so update that too.', signature: () => 'Use the MLDsa class in .NET 10 or newer.' },
  { files: /\.py$/i, name: 'Python',
    exchange: () => 'For TLS, use a Python build linked to OpenSSL 3.5 or newer (check ssl.OPENSSL_VERSION) and do not set a curve.' },
  { files: /\.rs$/i, name: 'Rust', exchange: (group) => `For TLS, use a current rustls with the aws-lc-rs provider and check that it offers ${group}.` },
];
const LIBRARY = 'Use a maintained library or a system update that offers it. Never write the algorithm yourself.';
const TOKENS = 'If these are login tokens (JWT): ML-DSA is standardised for them in RFC 9964, but the signature alone is about 4,400 characters, so test header and cookie limits. Until then keep tokens short-lived and set the algorithm in one place.';

export function guidance(kind, files, rule) {
  const strong = rule.level > 3;
  const group = strong ? 'SecP384r1MLKEM1024' : 'X25519MLKEM768';
  const dsa = strong ? 'ML-DSA-87' : 'ML-DSA-65';
  const found = new Set();
  let unknown = false;
  for (const file of files) {
    const guide = GUIDES.find((g) => g.files.test(file));
    if (guide?.[kind]) found.add(guide);
    else unknown = true;
  }
  const steps = [...found].map((g) => `${g.name}: ${g[kind](kind === 'exchange' ? group : dsa)}${strong && kind === 'exchange' && g.strong ? ` ${g.strong}` : ''}`);
  if (unknown || !steps.length) steps.push(kind === 'exchange' ? `Elsewhere: offer ${group} first. ${LIBRARY}` : `Elsewhere: move to ${dsa}. ${LIBRARY}`);
  if (kind === 'signature' && files.some((f) => /\.(?:[cm]?[jt]sx?|py|go|java|kt|rb|php|cs|rs)$/i.test(f))) steps.push(TOKENS);
  return steps;
}

// What a scan of the code cannot see. Each needs a person, and each names the proof that settles it.
const BEYOND = (rule) => [
  { id: 'SERVERS', title: 'Check every connection, not only the front door', how: ['Run "quantum-preflight site" and "quantum-preflight ssh" on each server you run. A CDN with post-quantum encryption covers visitor to CDN only. The link from there to your server is separate.'], proof: 'The key exchange actually used on each link, and the share of connections that fall back to a classical one.' },
  { id: 'CERTIFICATES', title: 'List your certificates and who issued them', how: ['Replace public chains with a P-256 authority before February 23, 2027, when Windows drops P-256 roots. Browsers follow on March 15, 2027, and new public certificates then last 100 days at most, so automate renewal. Include certificates inside your company and in apps that pin them.'], proof: 'The chain a real client builds, with the key type of every certificate in it.' },
  { id: 'KEYSTORES', title: 'List the keys in cloud key services and hardware modules', how: ['Export the key types, and ask when each service supports ML-KEM and ML-DSA.'], proof: 'An export of key types, with an owner for each key.' },
  { id: 'ARCHIVES', title: 'Find data that is already stored or copied', how: ['Backups and archives whose keys are wrapped with RSA or elliptic curves need new wrapping. Changing the live system does not protect old copies.'], proof: 'How each archive key is protected, and how long the data must stay secret.' },
  { id: 'SUPPLIERS', title: 'Ask your suppliers', how: ['Ask each one: Which quantum-vulnerable algorithms protect our data? On what date will you support ML-KEM and ML-DSA, and at which level? Is it on by default? Can you send a cryptography inventory (CBOM)? What happens to our data if you miss the date? Put the answers in the contract.'], proof: 'A dated, written answer, and a contract clause for each new purchase.' },
  { id: 'DEVICES', title: 'Find devices whose update key is built in', how: ['A device that only trusts an RSA or elliptic-curve signature cannot be fixed after that signature can be forged. Send it a new trusted key first, or plan its replacement.'], proof: 'A test device accepting an update signed with the new key.' },
  { id: 'STRENGTH', title: rule.strong ? 'Use AES-256 and SHA-384 or SHA-512' : 'Check your ciphers and hashes', how: [rule.strong ? 'This rulebook asks for AES-256, and SHA-384 or stronger. The scan finds broken ones, such as RC4, MD5 and SHA-1. It does not look for AES-128 or SHA-256.' : 'AES-128 and SHA-256 are not broken by quantum computers. Prefer AES-256 for new systems.'], proof: 'The cipher settings of each system.' },
  ...(rule.fips ? [{ id: 'VALIDATED', title: 'Use validated modules where your contract asks for them', how: ['Look for a FIPS 140-3 certificate that covers the post-quantum algorithm itself. "In process" is not validated.'], proof: 'The certificate number, and the setting that turns approved mode on.' }] : []),
  { id: 'FALLBACK', title: 'Test, then remove the old way', how: ['Turn it on for a small share of traffic first. Watch failed connections and larger handshakes. Keep a way back, and give the classical fallback an end date.'], proof: 'Test results, and a connection that offers only classical algorithms being refused.' },
];

export function assess(report, { rule: id = 'nist', high = true, lock = null, secretForYears, gate = false, now = new Date() } = {}) {
  const rule = RULEBOOKS[id];
  const today = day(now);
  const years = secretForYears ?? lock?.policy.secretForYears ?? null;
  const policy = { ...(high ? rule.high : rule.rest), secretForYears: years };
  const uses = usesOf(report.findings);
  const actions = [];
  const add = (action) => actions.push({ where: [], how: [], proof: '', due: '', ...action });
  const places = (list) => [...new Set(list.map((u) => `${u.file}: ${useName(u.use ?? u.title)}`))];

  const broken = report.findings.filter((f) => f.status === 'broken' && counts(f) && (f.area === 'crypto' || f.secret));
  if (broken.length) add({ id: 'BROKEN', state: 'overdue', due: today, title: 'Fix what is unsafe today', where: places(broken), how: [...new Set(broken.map((f) => f.fix).filter(Boolean))], proof: '"quantum-preflight check" passes.' });

  for (const [kind, title] of [['exchange', 'Replace classical key exchange'], ['signature', 'Replace classical signatures and keys']]) {
    const found = uses.filter((u) => u.kind === kind);
    const due = deadline(kind, policy);
    if (!found.length) { add({ id: kind.toUpperCase(), state: 'clear', title: `${title}: none found in the code` }); continue; }
    add({ id: kind.toUpperCase(), state: due < today ? 'overdue' : 'todo', due, title, where: places(found), how: guidance(kind, [...new Set(found.map((u) => u.file))], rule),
      proof: kind === 'exchange' ? 'A live connection that uses the new exchange, and this scan finding none of the old.' : 'The new signature verified by every client you support, and this scan finding none of the old.',
      why: kind === 'exchange' && years ? `Your data must stay secret for ${years} ${years === 1 ? 'year' : 'years'}, so this comes that much earlier than ${policy.exchangeBy}.` : '' });
  }

  // Post-quantum already, but is it on this rulebook's list?
  const judged = { no: [], unclear: [], ok: [] };
  for (const f of report.findings) {
    if (f.status !== 'safe' || !f.file || f.test || f.confidence === 'low' || f.area !== 'crypto') continue;
    for (const name of f.names ?? [useName(f.title)]) judged[accepts(rule, name)].push({ file: f.file, use: name });
  }
  if (judged.no.length) {
    const due = policy.exchangeBy;
    add({ id: 'LEVEL', state: due < today ? 'overdue' : 'todo', due, title: `Post-quantum, but not on the ${rule.name} list`, where: places(judged.no),
      how: [rule.level > 3 ? 'Use ML-KEM-1024 and ML-DSA-87.' : 'Use ML-KEM, ML-DSA or SLH-DSA, the finished NIST standards. It still protects better than a classical algorithm, so replace it, do not switch it off.'], proof: 'This scan finding only listed algorithms.' });
  }
  if (judged.unclear.length) add({ id: 'LEVEL-UNCLEAR', state: 'confirm', title: 'Confirm the post-quantum level', where: places(judged.unclear), how: [`The code does not say enough to tell. ${rule.name} asks for ML-KEM-1024 and ML-DSA-87.`], proof: 'The setting or line that fixes the level.' });

  add(lock ? { id: 'RECORD', state: 'clear', title: 'A record of what is left: crypto.lock' } : { id: 'RECORD', state: 'todo', title: 'Keep a record of what is left', how: ['Run "quantum-preflight lock --secret-for 10", with the years your data must stay secret, and commit crypto.lock.'], proof: 'crypto.lock in the repository, with a reason for each entry.' });
  if (years === null) add({ id: 'LIFETIME', state: 'todo', title: 'Decide how long your data must stay secret', how: ['It moves the key-exchange date more than anything else. Set it with --secret-for.'], proof: 'The number of years, and who decided it.' });
  add(gate ? { id: 'GATE', state: 'clear', title: 'New classical cryptography is stopped in the pipeline' } : { id: 'GATE', state: 'todo', title: 'Stop new classical cryptography from arriving', how: ['Run "quantum-preflight check" in your pipeline and make it a required check.'], proof: 'The pipeline file, and a test change being refused.' });
  for (const item of BEYOND(rule)) add({ state: 'confirm', ...item });

  const milestones = rule.milestones.map(([date, text]) => ({ date, text, past: date < today }));
  return { rule: id, name: rule.name, who: rule.who, note: rule.note ?? '', high, policy, milestones, actions };
}
