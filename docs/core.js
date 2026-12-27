// Quantum Preflight analysis core. Runs unchanged in the browser and in Node. No dependencies.

import { IGNORE_MARK, pieces } from './security.js';

export const PQ_GROUPS = { 0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768', 0x11ed: 'SecP384r1MLKEM1024', 0x0201: 'MLKEM768', 0x0202: 'MLKEM1024' };

const RANK = { private: 5, broken: 4, warning: 3, vulnerable: 2, safe: 1, info: 0 };

export const finding = (status, title, detail, fix = '') => ({ status, title, detail, fix });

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

export function children(buf) {
  const out = [];
  for (let at = 0; at < buf.length;) {
    const node = read(buf, at);
    out.push(node);
    at = node.end;
  }
  return out;
}

export function oid(body) {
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

export function bitLength(bytes) {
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

export const damaged = (what, proof, where) => ({
  ...finding('warning', `Damaged ${what}`, `${where}Confirmed: ${proof} ${RISK}`, FIX_DAMAGED), confidence: 'high', area: 'security',
});
const unchecked = (what, where) => finding('info', `Not checked: ${what}`,
  `${where}This tool could not read it. That does not show it is damaged: it may be a placeholder or a format the tool does not support.`);

// Returns why the DER cannot be complete, or null when that cannot be proved.
export function derProof(buf) {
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

// ---------- any DER structure ----------

// Finds keys and algorithm names anywhere inside: requests, chains, revocation lists, parameters.
// Each element is visited once, including inside indefinite-length encodings.
function readStructure(der) {
  const keys = [];
  const ids = new Set();
  const spans = [[0, der.length]];
  let visited = 0;
  while (spans.length && visited < 20000) {
    let [at, end] = spans.pop();
    while (at + 2 <= end && visited++ < 20000) {
      const tag = der[at];
      let len = der[at + 1];
      let start = at + 2;
      if (len === 0x80) { at = start; continue; }
      if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n && i < 4; i++) len = len * 256 + der[start++];
      }
      const stop = Math.min(end, start + len);
      const body = der.subarray(start, stop);
      if (tag === 0x06) ids.add(oid(body));
      if (tag === 0x30 && body[0] === 0x30) {
        try {
          const [alg, bits, extra] = children(body);
          if (!extra && bits?.tag === 0x03 && children(alg.body)[0]?.tag === 0x06) keys.push(describeKey(body).finding);
        } catch { /* not a public key */ }
      }
      if (tag & 0x20) spans.push([start, stop]);
      at = start + len;
    }
  }
  return { keys, ids };
}

function algorithmFinding(id) {
  if (WEAK_SIGNATURES[id]) return finding('broken', `Signed with ${WEAK_SIGNATURES[id]}`, 'This signature method is already considered unsafe.', 'Sign it again with SHA-256 or better.');
  if (/^1\.2\.840\.113549\.1\.1\./.test(id)) return vulnerable('RSA');
  if (/^1\.2\.840\.10045\./.test(id) || CURVES[id]) return vulnerable('Elliptic-curve cryptography');
  if (SIMPLE_KEYS[id]) return vulnerable(SIMPLE_KEYS[id]);
  const pq = pqName(id);
  return pq ? finding('safe', `${pq}: post-quantum`, 'This is a NIST post-quantum algorithm.') : null;
}

export function structureFindings(type, der) {
  const { keys, ids } = readStructure(der);
  const found = keys.length ? keys : [...ids].map(algorithmFinding).filter(Boolean);
  if (keys.length) found.push(...[...ids].filter((id) => WEAK_SIGNATURES[id]).map(algorithmFinding));
  if (/^DH |^X9\.42 DH /.test(type)) found.push(vulnerable('Diffie-Hellman parameters'));
  if (/^DSA /.test(type) && !found.length) found.push(vulnerable('DSA'));
  const seen = new Map(found.map((f) => [f.title, f]));
  if (!seen.size) return [finding('info', `${type}: read, no algorithm to replace`, 'It contains no public key or signature algorithm.')];
  return [...seen.values()].map((f) => ({ ...f, title: `${type}. ${f.title}` }));
}

// ---------- OpenPGP ----------

const PGP_ALGORITHMS = {
  1: 'RSA', 2: 'RSA', 3: 'RSA', 16: 'ElGamal', 17: 'DSA', 18: 'ECDH', 19: 'ECDSA', 22: 'EdDSA', 25: 'X25519', 26: 'X448', 27: 'Ed25519', 28: 'Ed448',
  30: 'ML-DSA-65 with Ed25519', 31: 'ML-DSA-87 with Ed448', 32: 'SLH-DSA', 33: 'SLH-DSA', 34: 'SLH-DSA', 35: 'ML-KEM-768 with X25519', 36: 'ML-KEM-1024 with X448',
};

// Walks the packets of a key, signature or message and names each public-key algorithm.
function readPgp(data) {
  const found = new Map();
  let at = 0;
  while (at < data.length) {
    const head = data[at++];
    if (!(head & 0x80)) return { proof: 'a packet does not start where the previous one ends.', found };
    let tag;
    let len = 0;
    const take = (n) => { for (let i = 0; i < n; i++) len = len * 256 + data[at++]; };
    if (head & 0x40) {
      tag = head & 0x3f;
      const first = data[at++];
      if (first < 192) len = first;
      else if (first < 224) len = (first - 192) * 256 + data[at++] + 192;
      else if (first === 255) take(4);
      else return { proof: null, found }; // streamed data: the algorithms come before it
    } else {
      tag = (head >> 2) & 0x0f;
      if ((head & 3) === 3) return { proof: null, found };
      take(1 << (head & 3));
    }
    if (at + len > data.length) return { proof: `a packet says it holds ${len} bytes but only ${data.length - at} are there.`, found };
    const body = data.subarray(at, at + len);
    at += len;
    let id;
    if (tag === 6 || tag === 14) id = body[body[0] >= 4 ? 5 : 7];
    else if (tag === 2) id = body[body[0] >= 4 ? 2 : 15];
    else if (tag === 1 && body[0] === 3) id = body[9];
    const name = PGP_ALGORITHMS[id];
    if (!name) continue;
    const rsaBits = name === 'RSA' && (tag === 6 || tag === 14) ? body[body[0] >= 6 ? 10 : 6] * 256 + body[body[0] >= 6 ? 11 : 7] : 0;
    const f = /^(?:ML|SLH)/.test(name) ? finding('safe', `${name}: post-quantum`, 'This is a post-quantum algorithm.') : rsaBits ? rsaFinding(rsaBits) : vulnerable(name);
    found.set(f.title, f);
  }
  return { proof: null, found };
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
export function describeKey(spki) {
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
      'Chrome says that from March 15, 2027 it will show a warning page for publicly trusted chains that use a P-256 CA key. Windows drops P-256 root certificates earlier, on February 23, 2027. Private company CAs are not affected.',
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

// Windows tools often save text as UTF-16, which would otherwise look like a binary file and be skipped.
export function decodeText(bytes) {
  const type = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : 'utf-8';
  return new TextDecoder(type).decode(bytes);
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

const SSH_KEY = /^\s*(?:\S+\s+)??((?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\.com)?|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-mldsa[\w@.-]{0,40})\s+(AAAA[A-Za-z0-9+/=]+)/;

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

// Settings that make an algorithm weaker than it has to be. Only real use counts, never a name on its own.
const newRsa = (bits) => new RegExp(`(?:\\bmodulusLength\\s*:\\s*|\\brsa\\.GenerateKey\\([^)]*,\\s*|\\brsa\\.generate_private_key\\((?:[^)]*[,=]\\s*)?|\\bRSA\\.(?:generate|Create)\\(\\s*|\\bRsaPrivateKey::new\\([^)]*,\\s*|-newkey\\s+rsa:|\\bgenrsa\\b.*\\s)(?:${bits})\\b`);
const STRENGTH = [
  { status: 'broken', title: 'New RSA keys under 2048 bits', usage: newRsa('512|768|1024|1536'), fix: 'Use RSA 3072 or P-384 at least, and plan the move to ML-DSA (FIPS 204).' },
  { status: 'warning', title: 'RSA encryption with the old PKCS #1 v1.5 padding', fix: 'Use OAEP padding, or a hybrid with ML-KEM. Servers that decrypt this padding have leaked messages again and again.',
    usage: /\brsa\.(?:En|De)cryptPKCS1v15|\bCipher\.getInstance\(\s*"RSA\/(?:ECB|None)\/PKCS1Padding"|\bRSAEncryptionPadding\.Pkcs1\b|\bfrom\s+Crypto(?:dome)?\.Cipher\s+import\s+[^#]*\bPKCS1_v1_5\b|\b(?:en|de)crypt\([^#]*\bPKCS1v15\(\)/ },
  { status: 'warning', title: 'Encryption in ECB mode', fix: 'Use AES-256 in GCM mode. ECB gives equal blocks equal output, so patterns in the data stay visible.',
    usage: /['"]aes-?(?:128|192|256)-ecb['"]|\bCipher\.getInstance\(\s*"AES(?:\/ECB\/\w+)?"|\bAES\.MODE_ECB\b|\bmodes\.ECB\(|\bCipherMode\.ECB\b/i },
  { status: 'info', harden: 'rsa', title: 'New RSA keys under 3072 bits', usage: newRsa('2048'), fix: 'Accepted today, but it is the weakest size that still is. Until you can use ML-DSA, make new keys RSA 3072 or P-384.' },
  { status: 'info', harden: 'aes', title: 'AES with a 128-bit key', usage: /['"]aes-?128-(?:gcm|ccm|ctr|cbc)['"]|\bmodes?\.AES_?128/i, fix: 'Not broken by quantum computers. Use AES-256 in new systems, and wherever CNSA 2.0 applies.' },
];

export { IGNORE_MARK };

function scanText(text, filename) {
  const hits = new Map();
  const add = (status, title, fix, confidence, line, name, harden) => {
    const key = `${title}|${confidence}`;
    const hit = hits.get(key) ?? { status, title, fix, confidence, harden, lines: new Set(), names: new Set() };
    hit.lines.add(line);
    if (name) hit.names.add(name);
    hits.set(key, hit);
  };
  const original = text.split('\n');
  stripComments(text, filename).split('\n').forEach((whole, i) => {
    if (original[i].includes(IGNORE_MARK)) return;
    for (const raw of pieces(whole)) scanLine(raw, i);
  });
  function scanLine(raw, i) {
    let line = raw;
    for (const rule of STRENGTH) if (rule.usage.test(raw)) add(rule.status, rule.title, rule.fix, 'high', i + 1, undefined, rule.harden);
    for (const [pattern, title] of SAFE_RULES) {
      line = line.replace(pattern, (name) => { add('safe', title, '', 'high', i + 1, name); return ' '; });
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
  return [...hits.values()].map(({ status, title, fix, confidence, harden, lines, names }) => {
    const list = [...lines];
    const where = `Line${list.length > 1 ? 's' : ''} ${list.slice(0, 10).join(', ')}${list.length > 10 ? ' and more' : ''}.`;
    const note = confidence === 'low' ? ' Only the name appears here, so check whether it is really used.' : '';
    return { ...finding(status, title, where + note, fix), confidence, lines: list, ...(harden ? { harden } : {}), ...(names.size ? { names: [...names].slice(0, 20) } : {}) };
  });
}

// ---------- PEM blocks and SSH keys ----------

const MARKER = /-----(BEGIN|END) ([A-Z0-9 .]{1,40})-----/g;
// Shortened examples and templates hold no key to read.
const PLACEHOLDER = /\.\.\.|…|\$\{|\{\{|<[^>\n]{0,80}>|%[sv]\b/;
const RISK_NOTE = 'This is not a usable key or certificate.';

// Takes quotes, commas and joining signs off the end of a line. A plus sign touching the data is part of it.
function trimCode(line) {
  let end = line.length;
  while (end && '"\'`,;+.\\ \t'.includes(line[end - 1])) end--;
  while (line[end] === '+') end++;
  return line.slice(0, end);
}

// Removes what surrounds the data when a block sits in a string, YAML or an armored file.
function unwrap(body) {
  return body
    .replace(/\\[rn]/g, '\n')
    .replace(/["'`][ \t]*[+,.]?[ \t]*\\?\r?\n[ \t]*[+.]?[ \t]*["'`]/g, '\n')
    .split('\n')
    .map((l) => trimCode(l.trim().replace(/^["'`]/, '')).trim())
    .filter((l) => l && !/^[A-Za-z][A-Za-z-]{1,30}:/.test(l) && !/^=[A-Za-z0-9+/]{4}$/.test(l))
    .join('')
    .replace(/\s+/g, '');
}

function decode(data) {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(data) || data.replace(/=+$/, '').length % 4 === 1) return null;
  return fromBase64(data.replace(/=+$/, ''));
}

function readBlock(type, data, where, findings, options, counter) {
  const bytes = decode(data);
  const what = `${type} block`;
  const pgp = type.startsWith('PGP ');
  // Real certificates and keys begin with a DER sequence, so anything else holds none.
  const looksReal = pgp ? data.length >= 64 : /^M[A-Za-z]/.test(data) && data.length >= 64;
  if (!bytes) {
    findings.push(looksReal
      ? damaged(what, 'it contains characters or a length that base64 data cannot have.', where)
      : finding('info', `Placeholder ${what}`, `${where}${RISK_NOTE} It holds sample text instead.`));
    return;
  }
  if (pgp) {
    const { proof, found } = readPgp(bytes);
    if (proof && !found.size && !looksReal) findings.push(finding('info', `Placeholder ${what}`, `${where}${RISK_NOTE}`));
    else if (proof) findings.push(damaged(what, proof, where));
    else if (found.size) findings.push(...[...found.values()].filter((f) => !(f.title.startsWith('RSA:') && [...found.keys()].some((k) => /^RSA \d/.test(k)))).map((f) => ({ ...f, title: `${type}. ${f.title}` })));
    else findings.push(finding('info', `${what}: read, no algorithm to replace`, `${where}It names no public-key algorithm.`));
    return;
  }
  const isDer = bytes[0] === 0x30 || (/PARAMETERS$/.test(type) && bytes[0] === 0x06);
  if (!isDer) {
    findings.push(bytes.length >= 48 && /CERTIFICATE|PUBLIC KEY/.test(type)
      ? damaged(what, 'its data does not begin the way every certificate and public key must.', where)
      : finding('info', `Placeholder ${what}`, `${where}${RISK_NOTE}`));
    return;
  }
  const proof = derProof(bytes);
  if (proof) { findings.push(damaged(what, proof, where)); return; }
  try {
    if (/^(?:X509 |TRUSTED )?CERTIFICATE$/.test(type)) findings.push(...analyzeCertificate(bytes, { ...options, label: `Certificate ${++counter.certificates}` }));
    else if (type === 'PUBLIC KEY') findings.push(describeKey(read(bytes, 0).body).finding);
    else if (type === 'RSA PUBLIC KEY') findings.push(rsaFinding(bitLength(children(read(bytes, 0).body)[0].body)));
    else findings.push(...structureFindings(type, bytes));
  } catch {
    // An unusual layout: fall back to reading every element.
    findings.push(...structureFindings(type, bytes));
  }
}

// One pass over the markers, so unclosed blocks cannot make this slow.
function readPemBlocks(text, findings, options) {
  const markers = [...text.matchAll(MARKER)];
  const counter = { certificates: 0 };
  let line = 1;
  let counted = 0;
  let out = '';
  let kept = 0;
  for (let i = 0; i < markers.length; i++) {
    const [begin, side, type] = markers[i];
    if (side !== 'BEGIN' || /PRIVATE KEY/.test(type)) continue;
    const start = markers[i].index + begin.length;
    for (; counted < start; counted++) if (text[counted] === '\n') line++;
    const where = `Line ${line}. `;
    const next = markers[i + 1];
    if (next && next[1] === 'END' && next[2] === type) {
      const body = text.slice(start, next.index);
      const data = PLACEHOLDER.test(body) ? '' : unwrap(body);
      if (data) readBlock(type, data, where, findings, options, counter);
      const end = next.index + next[0].length;
      out += text.slice(kept, markers[i].index) + text.slice(markers[i].index, end).replace(/[^\n]/g, '');
      kept = end;
      i++;
    } else {
      // No closing line. Only report it when real key data follows the opening line.
      const after = text.slice(start, next ? next.index : start + 20000);
      if (/^(?:\r?\n|\\n)[ \t]*M[A-Za-z][A-Za-z0-9+/]{58}/.test(after)) findings.push(damaged(`${type} block`, 'the closing END line is missing.', where));
    }
  }
  return out + text.slice(kept);
}

const SSH2_BLOCK = /---- BEGIN SSH2 PUBLIC KEY ----([\s\S]{0,20000}?)---- END SSH2 PUBLIC KEY ----/g;

function readSshKeys(text, findings) {
  const check = (type, data, where) => {
    let bytes = null;
    try { bytes = decode(data); } catch { /* handled below */ }
    const real = data.length >= 64;
    if (!bytes) {
      findings.push(real ? damaged('SSH key', 'its length is not possible for base64 data.', where) : finding('info', 'Placeholder SSH key', `${where}${RISK_NOTE}`));
      return;
    }
    const { proof, fields } = sshProof(type, bytes);
    const name = fields.length ? String.fromCharCode(...fields[0].subarray(0, 60)) : '';
    if (type && name !== type) {
      findings.push(real ? damaged('SSH key', 'the data inside does not match the key type written before it.', where) : finding('info', 'Placeholder SSH key', `${where}${RISK_NOTE}`));
    } else if (/-cert-v01@/.test(name)) findings.push(vulnerable(`SSH certificate (${name.split('-cert-')[0]})`));
    else if (proof) findings.push(damaged('SSH key', proof, where));
    else if (/^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-|sk-)/.test(name)) findings.push(sshFinding(name, data));
    else if (/ml-?dsa/i.test(name)) findings.push(finding('safe', `${name}: post-quantum`, 'This is a post-quantum SSH key.'));
    else findings.push(finding('info', 'SSH key: read, unfamiliar type', `${where}Its type is ${name.replace(/[^\w.@-]/g, '')}.`));
  };

  text = text.replace(SSH2_BLOCK, (block, body) => {
    const data = body.replace(/^[ \t]*[\w-]+:(?:.*\\\r?\n)*.*$/gm, '').replace(/\s+/g, '');
    if (data) check('', data, '');
    return block.replace(/[^\n]/g, '');
  });

  return text.split('\n').map((line, i) => {
    const m = SSH_KEY.exec(line);
    if (!m) return line;
    if (!PLACEHOLDER.test(line.slice(m.index + m[0].length, m.index + m[0].length + 3))) check(m[1], m[2], `Line ${i + 1}. `);
    return '';
  }).join('\n');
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

  text = readPemBlocks(text, findings, options);
  text = readSshKeys(text, findings);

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
