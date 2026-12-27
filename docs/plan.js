// Shared by the command line and the web page. Compares a scan with a rulebook and works out what is left to do, how, by when, and what would prove it.
// It never says "compliant": a scan sees code, and the rules also cover servers, suppliers and people.
import { counts } from './report.js';
import { deadline, librariesOf, useName, usesOf } from './lock.js';
import { RULEBOOKS, accepts } from './rules.js';

const day = (date) => date.toISOString().slice(0, 10);

// How to change it, by the kind of file it is in. The first match wins.
// "code" holds examples: the setting or call that replaces the old one. "prove" is a command that shows it worked.
const CONNECT = (group) => `openssl s_client -connect example.com:443 -tls1_3 -groups ${group} </dev/null`;
const GUIDES = [
  { files: /\.(?:pem|crt|cer|der|p12|pfx|jks|keystore)$/i, name: 'Certificates and key files',
    signature: (dsa) => `Browsers do not accept post-quantum certificates yet. For a public website, renew with a key and an authority on P-384 or RSA 3072 or stronger, and automate renewal so the next change is easy. Inside your own network, try ${dsa} certificates once every client can read them.` },
  { files: /(?:^|\/)(?:sshd?_config|authorized_keys|known_hosts|id_\w+\.pub)/i, name: 'OpenSSH',
    code: { exchange: (group) => (group.startsWith('X') ? '# sshd_config, OpenSSH 10.0 or newer. The first one both ends know is used.\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512' : '') },
    prove: () => 'ssh -v you@example.com exit 2>&1 | grep "kex: algorithm"',
    exchange: () => 'Run OpenSSH 10.0 or newer on both ends and remove your own KexAlgorithms line, or put mlkem768x25519-sha256 first in it.',
    strong: 'We know of no ML-KEM-1024 key exchange in standard OpenSSH. Ask your supplier for one.',
    signature: () => 'Keep Ed25519 keys for now and replace RSA keys first. Post-quantum SSH keys are only just arriving, so check the release notes of your version.' },
  { files: /apache|httpd|(?:^|\/)ssl\.conf$|\.htaccess$/i, name: 'Apache',
    code: { exchange: (group) => `SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups ${group}:${classical(group)}` },
    prove: CONNECT,
    exchange: (group) => `Run Apache on OpenSSL 3.5 or newer. Remove any SSLOpenSSLConfCmd line that lists groups or curves, or put ${group} first in it.` },
  { files: /nginx|\.conf$/i, name: 'nginx',
    code: { exchange: (group) => `ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve ${group}:${classical(group)};` },
    prove: CONNECT,
    exchange: (group) => `Run nginx on OpenSSL 3.5 or newer, then set ssl_ecdh_curve to ${group}:${classical(group)}. On RHEL 9 and Amazon Linux 2023, the system crypto policy also has to allow it.` },
  { files: /\.go$/i, name: 'Go',
    exchange: () => 'For TLS, build with Go 1.24 or newer and leave tls.Config.CurvePreferences unset. For your own protocol, use crypto/mlkem together with X25519.',
    strong: 'For ML-KEM-1024, use mlkem.GenerateKey1024.',
    signature: (dsa) => `Sign with ${dsa} from crypto/mldsa, Go 1.27 or newer.`,
    code: {
      exchange: (group) => (group.startsWith('X') ? 'config := &tls.Config{\n\tMinVersion: tls.VersionTLS13,\n\t// CurvePreferences is left out, so Go offers X25519MLKEM768 first.\n}'
        : 'config := &tls.Config{ // Go 1.26 or newer\n\tMinVersion:       tls.VersionTLS13,\n\tCurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},\n}'),
      signature: (dsa) => `key, err := mldsa.GenerateKey(mldsa.${dsa.replaceAll('-', '')}())\nif err != nil {\n\treturn err\n}\nsignature, err := key.Sign(rand.Reader, message, &mldsa.Options{})\nif err != nil {\n\treturn err\n}\nerr = mldsa.Verify(key.PublicKey(), message, signature, &mldsa.Options{})`,
    }, prove: CONNECT },
  { files: /\.[cm]?[jt]sx?$/i, name: 'Node.js',
    exchange: () => 'For TLS, run Node 24.5 or newer and leave ecdhCurve unset. For your own protocol, use crypto.encapsulate with an ML-KEM key (Node 24.7 or newer) together with X25519.',
    signature: (dsa) => `Sign with an ML-DSA key: generateKeyPairSync('${dsa.toLowerCase()}'), Node 24.6 or newer.`,
    code: {
      exchange: (group) => (group.startsWith('X') ? "const server = tls.createServer({ key, cert, minVersion: 'TLSv1.3' }); // no ecdhCurve"
        : `const server = tls.createServer({ key, cert, minVersion: 'TLSv1.3', ecdhCurve: '${group}' });`),
      signature: (dsa) => `import { generateKeyPairSync, sign, verify } from 'node:crypto';\n\nconst { publicKey, privateKey } = generateKeyPairSync('${dsa.toLowerCase()}');\nconst signature = sign(null, message, privateKey);\nconst valid = verify(null, message, publicKey, signature);`,
    }, prove: CONNECT },
  { files: /\.(?:java|kt|kts|scala)$/i, name: 'Java',
    exchange: () => 'For TLS, run Java 27 or newer. For your own protocol, use javax.crypto.KEM with ML-KEM (Java 24 or newer).',
    signature: (dsa) => `Use KeyPairGenerator.getInstance("${dsa}") and Signature.getInstance("ML-DSA"), Java 24 or newer.`,
    code: { signature: (dsa) => `KeyPair pair = KeyPairGenerator.getInstance("${dsa}").generateKeyPair();\nSignature signer = Signature.getInstance("ML-DSA");\nsigner.initSign(pair.getPrivate());\nsigner.update(message);\nbyte[] signature = signer.sign();` }, prove: CONNECT },
  { files: /\.(?:cs|vb|fs)$/i, name: '.NET',
    exchange: () => 'Use the MLKem class in .NET 10 or newer. TLS follows the operating system, so update that too.', signature: () => 'Use the MLDsa class in .NET 10 or newer.' },
  { files: /\.py$/i, name: 'Python',
    exchange: () => 'For TLS, use a Python build linked to OpenSSL 3.5 or newer (check ssl.OPENSSL_VERSION) and do not set a curve.',
    signature: (dsa) => `Sign with ${dsa} from the cryptography package, version 48 or newer.`,
    code: {
      exchange: (group) => (group.startsWith('X') ? 'context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)\ncontext.minimum_version = ssl.TLSVersion.TLSv1_3\n# No set_ecdh_curve, so OpenSSL 3.5 offers X25519MLKEM768 first.' : ''),
      signature: (dsa) => { const kind = dsa.replaceAll('-', ''); return `from cryptography.hazmat.primitives.asymmetric.mldsa import ${kind}PrivateKey\n\nkey = ${kind}PrivateKey.generate()\nsignature = key.sign(message)\nkey.public_key().verify(signature, message)  # raises an error if it is wrong`; },
    }, prove: CONNECT },
  { files: /\.rs$/i, name: 'Rust', exchange: (group) => `For TLS, use a current rustls with the aws-lc-rs provider and check that it offers ${group}.`, prove: CONNECT },
];
const LIBRARY = 'Use a maintained library or a system update that offers it. Never write the algorithm yourself.';
const TOKENS = 'If these are login tokens (JWT): ML-DSA is standardised for them in RFC 9964, but the signature alone is about 4,400 characters, so test header and cookie limits. Until then keep tokens short-lived and set the algorithm in one place.';

// The classical curve that goes with a hybrid, for clients that are not ready yet.
const classical = (group) => (group.startsWith('X') ? 'X25519' : 'secp384r1');
const targets = (rule) => (rule.level > 3 ? { exchange: 'SecP384r1MLKEM1024', signature: 'ML-DSA-87' } : { exchange: 'X25519MLKEM768', signature: 'ML-DSA-65' });
const guidesFor = (files) => new Set(files.map((file) => GUIDES.find((g) => g.files.test(file))).filter(Boolean));

// Code to copy, and a command that proves the change, for the software these files belong to.
export function examples(kind, files, rule) {
  const target = targets(rule)[kind];
  return [...guidesFor(files)].map((g) => ({ name: g.name, code: g.code?.[kind]?.(target) })).filter((e) => e.code);
}
export function proofs(kind, files, rule) {
  if (kind !== 'exchange') return [];
  return [...new Set([...guidesFor(files)].map((g) => g.prove?.(targets(rule).exchange)).filter(Boolean))];
}

// What to test before relying on the change, and when to go back. Adapted, shortened and reworded from the
// PQC Test and Validation Plan by Anshu Gupta (CC BY 4.0). The limits are starting values from that plan, not a standard.
export const CREDIT = { text: 'Tests and limits adapted from the PQC Test and Validation Plan by Anshu Gupta, CC BY 4.0. The limits are starting values, not a standard.', url: 'https://github.com/anshug/pqc-migration-kit' };
export function checks(kind, files, rule) {
  const names = new Set([...guidesFor(files)].map((g) => g.name));
  const has = (name) => names.has(name);
  const { exchange: group, signature: dsa } = targets(rule);
  const tests = [];
  if (kind === 'exchange') {
    const ssh = has('OpenSSH');
    if (names.size > Number(ssh) || !names.size) tests.push(
      `A client that offers only ${group} connects.`,
      `Clients on their normal settings choose ${group} by themselves. A server can support it and still pick the old one.`,
      `A client that offers only ${classical(group)} gets what you decided beforehand, a refusal or a counted fallback. Test it with: openssl s_client -connect example.com:443 -tls1_3 -groups ${classical(group)} </dev/null`,
      'A resumed connection uses the new exchange too.',
      'It works through every firewall, load balancer and proxy on the way. The first message is larger, and some devices drop it.',
      'Your logs show which exchange each connection used. Without that, a quiet fallback looks like success.');
    if (ssh) tests.push('SSH: backups, file transfers and scripts still finish. They often use older SSH libraries than people do.', 'SSH: emergency access still works from outside the usual network. Keep one session open while you change the settings.');
    return { tests, rollback: ['Go back if an important group of clients cannot connect for 5 minutes, or failed connections rise by half a percentage point.', 'Do not go back only because some clients still use the old exchange. That takes protection from everyone. Find those clients instead.', 'Go back for the smallest group you can, and remember that what is sent meanwhile can be recorded.'] };
  }
  const certificates = has('Certificates and key files');
  if (certificates) tests.push('Every client you support accepts the new chain, including older phones and devices.', 'Issue, renew and revoke all work without a person.', 'Every app and partner that pins a certificate or key has the new one installed, not only published.');
  if (names.size > Number(certificates) || !names.size) tests.push(
    'Everything that checks the signature accepts it: each service, tool, partner and device.',
    'A changed file, an unsigned one and one signed with an unknown key are all refused.',
    `The signature fits wherever it is stored or sent. ${dsa} needs ${rule.level > 3 ? '4,627' : '3,309'} bytes, so check headers, cookies, database columns and device memory.`,
    'The oldest device you support accepts it, before the old key is retired.',
    'After the switch, a signature made only with the old key is refused.');
  return { tests, rollback: ['Stop if anything important refuses the new signature. Find out why before you send another.', 'Keep the old key and certificate valid until the last client has moved.'] };
}

// Weak choices worth raising now, for systems that cannot go post-quantum at once.
function hardening(findings, rule) {
  const how = new Set();
  const where = [];
  for (const f of findings) {
    if (!f.file || f.test || f.confidence === 'low') continue;
    const bits = Number(/\bRSA (\d{4})-bit/.exec(f.title)?.[1]);
    const rsa = f.harden === 'rsa' || (bits >= 2048 && bits < 3072);
    const curve = /curve P-256\b/.test(f.title);
    if (!rsa && !curve && !(f.harden === 'aes' && rule.strong)) continue;
    where.push({ file: f.file, use: useName(f.title) });
    if (rsa) how.add('RSA under 3072 bits: use RSA 3072 or P-384 for new keys. NIST still accepts 2048 bits, so this is a precaution.');
    if (curve) how.add('P-256: use P-384 at the next renewal. NIST still accepts P-256, so this is a precaution. If a public certificate depends on a P-256 authority, that has a deadline: browsers stop trusting it on March 15, 2027, and Windows on February 23, 2027.');
    if (f.harden === 'aes') how.add('AES-128: this rulebook asks for AES-256.');
  }
  return { where, how: [...how] };
}

export function guidance(kind, files, rule) {
  const strong = rule.level > 3;
  const { exchange: group, signature: dsa } = targets(rule);
  const found = [...guidesFor(files)].filter((g) => g[kind]);
  const unknown = files.some((file) => !GUIDES.find((g) => g.files.test(file))?.[kind]);
  const steps = found.map((g) => `${g.name}: ${g[kind](kind === 'exchange' ? group : dsa)}${strong && kind === 'exchange' && g.strong ? ` ${g.strong}` : ''}`);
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

// True for a pipeline file that already runs this check.
export const isGate = (file, text) => /^(?:\.github\/workflows\/[^/]+|\.gitlab-ci\.yml|\.circleci\/config\.yml|azure-pipelines\.yml|bitbucket-pipelines\.yml|Jenkinsfile)$/.test(file) && /quantum-preflight/.test(text);

// "all" also counts problems that have nothing to do with cryptography, such as a setting that is unsafe today.
export function assess(report, { rule: id = 'nist', high = true, lock = null, secretForYears, gate = false, all = false, now = new Date() } = {}) {
  const rule = RULEBOOKS[id];
  const today = day(now);
  const years = secretForYears ?? lock?.policy.secretForYears ?? null;
  const policy = { ...(high ? rule.high : rule.rest), secretForYears: years };
  const uses = usesOf(report.findings);
  const actions = [];
  const add = (action) => actions.push({ where: [], how: [], examples: [], commands: [], tests: [], rollback: [], proof: '', due: '', ...action });
  const places = (list) => [...new Set(list.map((u) => `${u.file}: ${useName(u.use ?? u.title)}`))];

  const broken = report.findings.filter((f) => f.status === 'broken' && counts(f) && (all || f.area === 'crypto' || f.secret));
  if (broken.length) add({ id: 'BROKEN', state: 'overdue', due: today, title: 'Fix what is unsafe today', where: places(broken), how: [...new Set(broken.map((f) => f.fix).filter(Boolean))], proof: '"quantum-preflight check" passes.' });

  const weak = hardening(report.findings, rule);
  if (weak.how.length) add({ id: 'HARDEN', state: 'todo', title: 'Strengthen what has to stay for now', where: places(weak.where), how: [...weak.how, 'None of this is quantum-safe. If you can go straight to a post-quantum algorithm, do that and skip this step.'], proof: 'New keys show the larger size, and nothing still makes the old one.' });

  for (const [kind, title] of [['exchange', 'Replace classical key exchange'], ['signature', 'Replace classical signatures and keys']]) {
    const found = uses.filter((u) => u.kind === kind);
    const due = deadline(kind, policy);
    if (!found.length) { add({ id: kind.toUpperCase(), state: 'clear', title: `${title}: none found in the code` }); continue; }
    add({ id: kind.toUpperCase(), state: due < today ? 'overdue' : 'todo', due, title, where: places(found), how: guidance(kind, [...new Set(found.map((u) => u.file))], rule),
      examples: examples(kind, found.map((u) => u.file), rule), commands: proofs(kind, found.map((u) => u.file), rule), ...checks(kind, found.map((u) => u.file), rule),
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
  const libraries = librariesOf(report.findings);
  for (const item of BEYOND(rule)) {
    const how = item.id === 'SUPPLIERS' && libraries.length ? [...item.how, `Your project also lists ${libraries.length === 1 ? 'this cryptography library' : 'these cryptography libraries'}: ${libraries.slice(0, 12).join(', ')}${libraries.length > 12 ? ` and ${libraries.length - 12} more` : ''}. For each, find the first version with ML-KEM and ML-DSA, whether it is on by default, and who maintains it.`] : item.how;
    add({ state: 'confirm', ...item, how });
  }

  const milestones = rule.milestones.map(([date, text]) => ({ date, text, past: date < today }));
  return { rule: id, name: rule.name, who: rule.who, note: rule.note ?? '', high, policy, milestones, actions };
}
