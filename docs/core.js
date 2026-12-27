// Quantum Preflight analysis core. Runs unchanged in the browser and in Node. No dependencies.

import { IGNORE_MARK, pieces } from './security.js';

export const PQ_GROUPS = { 0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768', 0x11ed: 'SecP384r1MLKEM1024', 0x0201: 'MLKEM768', 0x0202: 'MLKEM1024' };

const RANK = { private: 5, broken: 4, warning: 3, vulnerable: 2, safe: 1, info: 0 };

const finding = (status, title, detail, fix = '') => ({ status, title, detail, fix });

const FIX_SIGN = 'Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) as your software and providers add support.';
const FIX_KEX = 'Turn on hybrid post-quantum key exchange (X25519MLKEM768). Update the software or ask your host.';

const vulnerable = (what, extra = '') =>
  finding('vulnerable', `${what}: a large quantum computer could break this`,
    `It is normal today, but it has to be replaced.${extra ? ' ' + extra : ''}`, FIX_SIGN);

// ---------- DER ----------

function read(buf, at) {
  if (at + 2 > buf.length) throw new Error('truncated');
  const tag = buf[at];
  let len = buf[at + 1];
  let start = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || start + n > buf.length) throw new Error('bad length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start++];
  }
  if (start + len > buf.length) throw new Error('truncated');
  return { tag, body: buf.subarray(start, start + len), end: start + len };
}

function children(buf) {
  const out = [];
  for (let at = 0; at < buf.length;) {
    const node = read(buf, at);
    out.push(node);
    at = node.end;
  }
  return out;
}

function oid(body) {
  const parts = [];
  let value = 0;
  for (const byte of body) {
    value = value * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) {
      if (parts.length === 0) {
        const first = Math.min(2, Math.floor(value / 40));
        parts.push(first, value - first * 40);
      } else parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

function bitLength(bytes) {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + bytes[i].toString(2).length;
}

// ---------- proof of damage ----------

// A key or certificate is only called damaged when its own length fields cannot be satisfied.
// Any other reading failure is reported as "not checked", which may be this tool's limit.
const RISK = 'Why it matters: software that loads it will fail. That can cause an outage, and if the program carries on without checking certificates or without encryption, someone on the network could read or change the data.';
const FIX_DAMAGED = 'Replace it with a fresh copy from its source, and make sure the program stops when loading fails. An intentionally broken test file can stay.';

const damaged = (what, proof, where) => ({
  ...finding('warning', `Damaged ${what}`, `${where}Confirmed: ${proof} ${RISK}`, FIX_DAMAGED), confidence: 'high', area: 'security',
});
const unchecked = (what, where) => finding('info', `Not checked: ${what}`,
  `${where}This tool could not read it. That does not show it is damaged: it may be a placeholder or a format the tool does not support.`);

// Returns why the DER cannot be complete, or null when that cannot be proved.
function derProof(buf) {
  if (buf[0] !== 0x30) return null;
  const spans = [[0, buf.length, true]];
  while (spans.length) {
    let [at, end, top] = spans.pop();
    while (at < end) {
      if (at + 2 > end) return 'a field is cut off before its length.';
      const tag = buf[at];
      let len = buf[at + 1];
      let start = at + 2;
      // Encodings this walk does not handle prove nothing either way.
      if ((tag & 0x1f) === 0x1f || len === 0x80) return null;
      if (len & 0x80) {
        const n = len & 0x7f;
        if (n > 4) return null;
        if (start + n > end) return 'a length field is cut off.';
        len = 0;
        for (let i = 0; i < n; i++) len = len * 256 + buf[start++];
      }
      if (start + len > end) return `a field says it holds ${len} bytes but only ${end - start} are there.`;
      if (tag & 0x20) spans.push([start, start + len, false]);
      if (top) break;
      at = start + len;
    }
  }
  return null;
}

// Fields in each SSH public key type: the type name plus its values.
const SSH_FIELDS = { 'ssh-rsa': 3, 'ssh-dss': 5, 'ssh-ed25519': 2 };

function sshProof(type, blob) {
  const fields = [];
  for (let at = 0; at < blob.length;) {
    const len = at + 4 <= blob.length ? ((blob[at] << 24) | (blob[at + 1] << 16) | (blob[at + 2] << 8) | blob[at + 3]) >>> 0 : Infinity;
    if (at + 4 + len > blob.length) return { proof: 'the key data ends in the middle of a field.', fields };
    fields.push(blob.subarray(at + 4, at + 4 + len));
    at += 4 + len;
  }
  const needed = SSH_FIELDS[type] ?? 3;
  return { proof: fields.length < needed ? `it has ${fields.length} of the ${needed} parts this key type needs.` : null, fields };
}

// ---------- keys and certificates ----------

const CURVES = {
  '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1',
};
const SIMPLE_KEYS = {
  '1.3.101.110': 'X25519', '1.3.101.111': 'X448', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '1.2.840.10040.4.1': 'DSA', '1.2.840.10046.2.1': 'Diffie-Hellman', '1.2.840.113549.1.3.1': 'Diffie-Hellman',
};

function pqName(id) {
  const m = /^2\.16\.840\.1\.101\.3\.4\.(3|4)\.(\d+)$/.exec(id);
  if (!m) return null;
  const n = Number(m[2]);
  if (m[1] === '4') return { 1: 'ML-KEM-512', 2: 'ML-KEM-768', 3: 'ML-KEM-1024' }[n] ?? null;
  if (n >= 17 && n <= 19) return { 17: 'ML-DSA-44', 18: 'ML-DSA-65', 19: 'ML-DSA-87' }[n];
  return n >= 20 && n <= 31 ? 'SLH-DSA' : null;
}

export function rsaFinding(bits) {
  if (bits < 2048) {
    return finding('broken', `RSA ${bits}-bit: too weak even today`,
      'This key is below the 2048-bit minimum, with or without quantum computers.',
      'Replace it now with at least RSA 3072 or an elliptic-curve key, then plan the post-quantum move.');
  }
  return vulnerable(`RSA ${bits}-bit`, 'A longer RSA key does not solve the quantum problem.');
}

// spki is the body of a SubjectPublicKeyInfo SEQUENCE.
function describeKey(spki) {
  const [alg, bits] = children(spki);
  const [id, params] = children(alg.body);
  const name = oid(id.body);
  if (name === '1.2.840.113549.1.1.1' || name === '1.2.840.113549.1.1.10') {
    const rsa = children(read(bits.body.subarray(1), 0).body);
    const size = bitLength(rsa[0].body);
    return { label: `RSA ${size}`, finding: rsaFinding(size) };
  }
  if (name === '1.2.840.10045.2.1') {
    const curve = params && params.tag === 0x06 ? CURVES[oid(params.body)] ?? 'unrecognised curve' : 'unrecognised curve';
    return { label: `ECC ${curve}`, curve, finding: vulnerable(`Elliptic curve ${curve}`) };
  }
  if (SIMPLE_KEYS[name]) return { label: SIMPLE_KEYS[name], finding: vulnerable(SIMPLE_KEYS[name]) };
  const pq = pqName(name);
  if (pq) return { label: pq, finding: finding('safe', `${pq}: post-quantum`, 'This is a NIST post-quantum algorithm.') };
  return { label: name, finding: finding('info', 'Unrecognised key type', `Algorithm identifier ${name}.`) };
}

const WEAK_SIGNATURES = { '1.2.840.113549.1.1.4': 'MD5', '1.2.840.113549.1.1.5': 'SHA-1', '1.2.840.10045.4.1': 'SHA-1' };

export function analyzeCertificate(der, { label = 'Certificate', now = new Date() } = {}) {
  const cert = children(read(der, 0).body);
  const tbs = children(cert[0].body);
  const first = tbs[0].tag === 0xa0 ? 1 : 0;
  const [, , issuer, validity, subject, spki] = tbs.slice(first);
  const key = describeKey(spki.body);
  const out = [{ ...key.finding, title: `${label} key. ${key.finding.title}` }];

  const extensions = tbs.find((n) => n.tag === 0xa3);
  let isCA = false;
  if (extensions) {
    for (const ext of children(read(extensions.body, 0).body)) {
      const parts = children(ext.body);
      if (oid(parts[0].body) === '2.5.29.19') {
        const inner = children(read(parts.at(-1).body, 0).body);
        isCA = inner.some((n) => n.tag === 0x01 && n.body[0] !== 0);
      }
    }
  }

  const selfSigned = issuer.body.length === subject.body.length && issuer.body.every((b, i) => b === subject.body[i]);
  const signature = oid(children(cert[1].body)[0].body);
  if (WEAK_SIGNATURES[signature] && !selfSigned) {
    out.push(finding('broken', `${label} signed with ${WEAK_SIGNATURES[signature]}`,
      'This signature method is already considered unsafe.', 'Ask your certificate provider for a new certificate.'));
  }

  const [, notAfter] = children(validity.body);
  const t = String.fromCharCode(...notAfter.body);
  const full = notAfter.tag === 0x17 ? (Number(t.slice(0, 2)) < 50 ? '20' : '19') + t : t;
  const [y, mo, d, h, mi] = [[0, 4], [4, 6], [6, 8], [8, 10], [10, 12]].map(([a, b]) => full.slice(a, b));
  const expires = new Date(`${y}-${mo}-${d}T${h}:${mi}:00Z`);
  if (expires < now) {
    out.push(finding('broken', `${label} has expired`, `It expired on ${expires.toISOString().slice(0, 10)}.`, 'Renew it.'));
  }

  if (isCA && key.curve === 'P-256') {
    out.push(finding('broken', `${label} is a P-256 certificate authority: Chrome deadline`,
      'Chrome says that from March 15, 2027 it will show a warning page for publicly trusted chains that use a P-256 CA key. Private company CAs are not affected.',
      'Ask your certificate provider or host for a chain without a P-256 CA.'));
  }
  if (!isCA && !selfSigned && signature === '1.2.840.10045.4.3.2') {
    out.push(finding('info', `${label}: check who issued it`,
      'Its signature suggests the issuing authority may use a P-256 key. Chrome plans to stop trusting public P-256 authorities on March 15, 2027.',
      'Check the whole chain, for example with the command-line tool: quantum-preflight site yourdomain.'));
  }
  return out;
}

// ---------- SSH public keys ----------

function fromBase64(text) {
  const bin = atob(text.replace(/\s+/g, ''));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function sshRsaBits(blob) {
  let at = 0;
  const next = () => {
    const len = ((blob[at] << 24) | (blob[at + 1] << 16) | (blob[at + 2] << 8) | blob[at + 3]) >>> 0;
    const value = blob.subarray(at + 4, at + 4 + len);
    at += 4 + len;
    return value;
  };
  next(); // type
  next(); // exponent
  return bitLength(next());
}

const SSH_KEY = /^\s*(?:\S+\s+)??(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[A-Za-z0-9+/=]+)/;

function sshFinding(type, data) {
  if (type === 'ssh-rsa') return rsaFinding(sshRsaBits(fromBase64(data)));
  if (type === 'ssh-dss') return finding('broken', 'SSH DSA key: obsolete', 'Current SSH software has dropped DSA.', 'Create a new Ed25519 key, then plan the post-quantum move.');
  return vulnerable(type);
}

// ---------- config files and code ----------

const HASH_STYLE = new Set(['py', 'rb', 'sh', 'bash', 'zsh', 'yml', 'yaml', 'toml', 'conf', 'cfg', 'ini', 'pl', 'r', 'tf', 'env', 'properties', 'dockerfile']);
const C_STYLE = new Set(['js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'java', 'kt', 'kts', 'scala', 'go', 'rs', 'c', 'h', 'cc', 'cpp', 'hpp', 'cs', 'swift', 'm', 'dart', 'php']);

// A regular expression would rescan the file for every unclosed marker; this reads it once.
function blankBetween(text, open, close) {
  let out = '';
  let from = 0;
  for (let at = text.indexOf(open); at >= 0; at = text.indexOf(open, from)) {
    const end = text.indexOf(close, at + open.length);
    if (end < 0) break;
    out += text.slice(from, at) + text.slice(at, end + close.length).replace(/[^\n]/g, ' ');
    from = end + close.length;
  }
  return out + text.slice(from);
}

// Blanks out comments, keeping strings (algorithm names live there) and line numbers.
export function stripComments(text, filename = '') {
  const base = filename.split('/').pop().toLowerCase();
  const ext = base.includes('.') ? base.split('.').pop() : base;
  const slash = C_STYLE.has(ext);
  const hash = HASH_STYLE.has(ext) || ext === 'php' || /(^|_)config$/.test(base) || base === 'nginx';
  if (ext === 'html' || ext === 'xml') return blankBetween(text, '<!--', '-->');
  if (!slash && !hash) return text.replace(/^[ \t]*(?:#|\/\/).*$/gm, '');
  if (ext === 'py') text = text.replace(/^([ \t]*)[rRbBuU]?("""|''')[\s\S]*?\2/gm, (c) => c.replace(/[^\n]/g, ' '));

  // In these languages a single quote is not always the start of a string.
  const quotes = ['rs', 'swift'].includes(ext) ? '"' : '"\'`';
  let out = '';
  let quote = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      out += c;
      if (c === '\\') out += text[++i] ?? '';
      else if (c === quote || (c === '\n' && quote !== '`')) quote = '';
    } else if (c === '\\') {
      out += c + (text[++i] ?? '');
    } else if (quotes.includes(c)) {
      quote = c;
      out += c;
    } else if ((slash && c === '/' && text[i + 1] === '/') || (hash && c === '#' && (i === 0 || /\s/.test(text[i - 1])))) {
      while (i + 1 < text.length && text[i + 1] !== '\n') i++;
    } else if (slash && c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end < 0 ? text.length : end + 2;
      out += text.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop - 1;
    } else out += c;
  }
  return out;
}

const SAFE_RULES = [
  [/X25519MLKEM768|SecP256r1MLKEM768|mlkem768x25519(?:-sha256)?|mlkem768nistp256(?:-sha256)?|sntrup761x25519(?:-sha512)?(?:@openssh\.com)?/gi, 'Hybrid post-quantum key exchange'],
  [/SecP384r1MLKEM1024|mlkem1024nistp384(?:-sha384)?/gi, 'Hybrid post-quantum key exchange, highest level'],
  [/\b(?:ssh-)?ml-?dsa-?(?:44|65|87)[-_](?:with[-_])?(?:ed25519|ed448|ecdsa[-_\w]{0,20}|rsa[-_\w]{0,20})(?:@openssh\.com)?/gi, 'Hybrid post-quantum signature'],
  [/\bML[-_]?KEM[-_]?512\b|\bML[-_]?DSA[-_]?44\b/gi, 'Post-quantum algorithm at its lowest security level'],
  [/\b(?:ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA)(?:[-_]?[A-Za-z0-9]{1,8}){0,4}\b|\b(?:HQC-(?:128|192|256)|FN-DSA(?:-\d+)?|XMSS)\b/gi, 'NIST post-quantum algorithm'],
];

const FIX_OLD_TLS = 'Allow TLS 1.2 and 1.3 only.';
const FIX_OLD_ALG = 'Use SHA-256 or better, and AES-GCM or ChaCha20. A checksum that protects nothing can stay.';

// "usage" matches code or settings that really use the algorithm. "mention" only matches the name.
const RULES = [
  { status: 'broken', title: 'Old SSL/TLS version', fix: FIX_OLD_TLS,
    usage: /(?:ssl_protocols|SSLProtocol|MinProtocol|minVersion|ssl_version|min_version)\b.*(?:SSLv[23]|TLSv1(?:\.[01])?(?![.\d])|TLS1_[01]?(?:_VERSION)?\b)|\bPROTOCOL_TLSv1(?:_1)?\b|\bVersionTLS1[01]\b|\bTLSVersion\.TLSv1(?:_1)?\b/i,
    mention: /\bSSLv[23]\b|\bTLSv1(?:\.[01])?(?![.\d])/ },
  { status: 'broken', title: 'Outdated algorithm', fix: FIX_OLD_ALG,
    usage: /createHash\(\s*['"](?:md5|sha-?1)['"]|hashlib\.(?:md5|sha1)\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\b(?:md5|sha1)\.(?:New|Sum)\(|\b(?:MD5|SHA1)\.Create\(|createCipher(?:iv)?\(\s*['"](?:des|rc4)|Cipher\.getInstance\(\s*"(?:DES|DESede|RC4)\b|ssl_ciphers\b.*(?:RC4|3DES|DES-CBC3|MD5)/i,
    mention: /\b(?:MD5|SHA-?1|RC4|3DES|DES-CBC3)(?![A-Za-z0-9])/i },
  { status: 'vulnerable', title: 'RSA', fix: FIX_SIGN,
    usage: /generateKeyPair(?:Sync)?\(\s*['"]rsa(?:-pss)?['"]|\brsa\.generate_private_key\(|\bRSA\.generate\(|\brsa\.GenerateKey\(|getInstance\(\s*"RSA|\bRSA\.Create\(|RSACryptoServiceProvider|RsaPrivateKey::new|RSA_generate_key|\bgenrsa\b|-newkey\s+rsa\b|ssh-keygen\b.*-t\s+rsa\b|['"](?:RS|PS)(?:256|384|512)['"]|['"]RSA(?:-OAEP|-PSS|SSA-PKCS1-v1_5)['"]|^\s*(?:PubkeyAcceptedAlgorithms|HostKeyAlgorithms)\b.*ssh-rsa/,
    mention: /\bRSA\b|\bssh-rsa\b|\b(?:RS|PS)(?:256|384|512)\b/i },
  { status: 'vulnerable', title: 'Elliptic-curve signatures or keys', fix: FIX_SIGN, signing: true,
    usage: /generateKeyPair(?:Sync)?\(\s*['"](?:ec|ed25519|ed448)['"]|\bec\.generate_private_key\(|Ed(?:25519|448)PrivateKey\.generate\(|\b(?:ecdsa|ed25519)\.GenerateKey\(|KeyPairGenerator\.getInstance\(\s*"(?:EC|Ed25519|EdDSA)"|\bECDsa\.Create\(|['"](?:ES(?:256K?|384|512)|EdDSA|ECDSA)['"]|ssh-keygen\b.*-t\s+(?:ed25519|ecdsa)\b/,
    mention: /\bECDSA\b|\bES(?:256K?|384|512)\b|\bEd(?:25519|448|DSA)\b|\bsecp(?:256|384|521)[rk]1\b|\bprime256v1\b/i },
  { status: 'vulnerable', title: 'Classical key exchange', fix: FIX_KEX,
    usage: /\bcreateECDH\(|\bcreateDiffieHellman(?:Group)?\(|X(?:25519|448)PrivateKey\.generate\(|\becdh\.(?:X25519|P256|P384|P521)\(\)|KeyAgreement\.getInstance\(\s*"(?:ECDH|DH|X25519|XDH)"|['"](?:ECDH|ECDH-ES[^'"]*|X25519)['"]|ssl_ecdh_curve\b|^\s*KexAlgorithms\b.*(?:curve25519|ecdh-|diffie-hellman)|ssl_ciphers\b.*(?:ECDHE|DHE)/,
    mention: /\bECDHE?\b|\bX25519\b|\bX448\b|\bcurve25519(?:-sha256)?\b|\bDHE\b|\bDiffie[- ]?Hellman\b/i },
];

export { IGNORE_MARK };

function scanText(text, filename) {
  const hits = new Map();
  const add = (status, title, fix, confidence, line) => {
    const key = `${title}|${confidence}`;
    const hit = hits.get(key) ?? { status, title, fix, confidence, lines: new Set() };
    hit.lines.add(line);
    hits.set(key, hit);
  };
  const original = text.split('\n');
  stripComments(text, filename).split('\n').forEach((whole, i) => {
    if (original[i].includes(IGNORE_MARK)) return;
    for (const raw of pieces(whole)) scanLine(raw, i);
  });
  function scanLine(raw, i) {
    let line = raw;
    for (const [pattern, title] of SAFE_RULES) {
      line = line.replace(pattern, () => { add('safe', title, '', 'high', i + 1); return ' '; });
    }
    // "!TLSv1" and "-RC4" switch things off, so they are not findings.
    line = line.replace(/(^|[\s:,])[!-][A-Za-z0-9.+_-]+/g, (all, before) => (/^\s*-(?:newkey|t)$/.test(all) ? all : `${before} `));
    // Curves named on a key-exchange setting are not signing keys.
    const keyExchangeLine = /ssl_ecdh_curve|KexAlgorithms|ecdhCurve|SSLOpenSSLConfCmd\s+Curves/i.test(line);
    for (const rule of RULES) {
      if (keyExchangeLine && rule.signing) continue;
      if (rule.title === 'Outdated algorithm') {
        // The WebSocket handshake requires SHA-1, and Python can declare a hash as not for security.
        if (/258EAFA5-E914|usedforsecurity\s*=\s*False/.test(line)) continue;
        // A shortened digest is almost always an ID or cache key.
        if (/digest\([^)]*\)(?:\.slice\(|\.substring\(|\[:)/.test(line)) { add(rule.status, rule.title, rule.fix, 'low', i + 1); continue; }
      }
      // Command-line flags such as "-newkey rsa:2048" must be matched before they are removed.
      if (rule.usage.test(line) || (/-newkey|ssh-keygen/.test(raw) && rule.usage.test(raw))) add(rule.status, rule.title, rule.fix, 'high', i + 1);
      else if (rule.mention.test(line)) add(rule.status, rule.title, rule.fix, 'low', i + 1);
    }
  }
  return [...hits.values()].map(({ status, title, fix, confidence, lines }) => {
    const list = [...lines];
    const where = `Line${list.length > 1 ? 's' : ''} ${list.slice(0, 10).join(', ')}${list.length > 10 ? ' and more' : ''}.`;
    const note = confidence === 'low' ? ' Only the name appears here, so check whether it is really used.' : '';
    return { ...finding(status, title, where + note, fix), confidence, lines: list };
  });
}

// ---------- entry point ----------

export function analyze(input, options = {}) {
  let text = String(input ?? '');
  const findings = [];

  // Private keys are never parsed. They are reported and removed before anything else reads the text.
  const privateKey = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*-----|$)/g;
  if (privateKey.test(text)) {
    findings.push(finding('private', 'That is a private key. Never paste it into a website',
      'It was not examined. This page sends nothing anywhere, but make it a habit to check only the public key or certificate. If you have pasted this key into other sites, replace it.'));
    text = text.replace(privateKey, (block) => block.replace(/[^\n]/g, ''));
  }

  let certificates = 0;
  const lineOf = (source, at) => `Line ${source.slice(0, at).split('\n').length}. `;
  text = text.replace(/-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+\/=\s]*)-----END \1-----/g, (block, type, body, offset, source) => {
    let der;
    try {
      der = fromBase64(body);
      if (type === 'CERTIFICATE') {
        findings.push(...analyzeCertificate(der, { ...options, label: `Certificate ${++certificates}` }));
      } else if (type === 'PUBLIC KEY') {
        findings.push(describeKey(read(der, 0).body).finding);
      } else if (type === 'RSA PUBLIC KEY') {
        findings.push(rsaFinding(bitLength(children(read(der, 0).body)[0].body)));
      } else {
        findings.push(finding('info', `Not supported yet: ${type}`, 'Try a certificate or a public key.'));
      }
    } catch {
      const what = `${type} block`;
      const proof = der && ['CERTIFICATE', 'PUBLIC KEY', 'RSA PUBLIC KEY'].includes(type) ? derProof(der) : null;
      findings.push(proof ? damaged(what, proof, lineOf(source, offset)) : unchecked(what, lineOf(source, offset)));
    }
    return block.replace(/[^\n]/g, '');
  });

  text = text.split('\n').map((line, i) => {
    const m = SSH_KEY.exec(line);
    if (!m) return line;
    const where = `Line ${i + 1}. `;
    // "AAAAB3Nza..." is a shortened example, not a key.
    if (/^(?:\.\.|…)/.test(line.slice(m.index + m[0].length))) return '';
    try {
      const { proof, fields } = sshProof(m[1], fromBase64(m[2]));
      const named = fields.length && String.fromCharCode(...fields[0]) === m[1];
      if (!named) findings.push(unchecked('SSH key', where));
      else if (proof) findings.push(damaged('SSH key', proof, where));
      else findings.push(sshFinding(m[1], m[2]));
    } catch {
      findings.push(unchecked('SSH key', where));
    }
    return '';
  }).join('\n');

  findings.push(...scanText(text, options.filename));
  findings.sort((a, b) => RANK[b.status] - RANK[a.status]);
  return { verdict: verdict(findings), findings };
}

export function verdict(findings) {
  const has = (status) => findings.some((f) => f.status === status);
  if (has('private')) return 'Stop: that was a private key';
  if (has('broken')) return 'Needs attention now';
  if (has('vulnerable')) return 'Not quantum-safe yet';
  if (has('warning')) return 'Security warnings to review';
  if (has('safe')) return 'Post-quantum protection found';
  return 'Nothing recognised. That does not prove it is safe';
}
