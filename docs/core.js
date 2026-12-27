// Quantum Preflight analysis core. Runs unchanged in the browser and in Node. No dependencies.

export const PQ_GROUPS = { 0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768', 0x11ed: 'SecP384r1MLKEM1024' };

const RANK = { private: 4, broken: 3, vulnerable: 2, safe: 1, info: 0 };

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
  const expires = new Date(`${full.slice(0, 4)}-${full.slice(4, 6)}-${full.slice(6, 8)}T00:00:00Z`);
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

const SAFE_RULES = [
  [/X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519(?:-sha256)?|mlkem\d+nistp\d+(?:-sha\d+)?|sntrup761x25519(?:-sha512)?(?:@openssh\.com)?/gi, 'Hybrid post-quantum key exchange'],
  [/\b(?:ML-?KEM|ML-?DSA|SLH-?DSA)(?:-[A-Za-z0-9-]+)?\b/gi, 'NIST post-quantum algorithm'],
];

const RULES = [
  [/\bSSLv[23]\b|\bTLSv1(?:\.[01])?(?![.\d])/g, 'broken', 'Old SSL/TLS version', 'Allow TLS 1.2 and 1.3 only.'],
  [/\b(?:MD5|SHA-?1|RC4|3DES|DES-CBC3)(?![A-Za-z0-9])/gi, 'broken', 'Outdated algorithm', 'Replace with SHA-256 or better, and AES or ChaCha20.'],
  [/\bRSA\b|\bssh-rsa\b|\bRS(?:256|384|512)\b|\bPS(?:256|384|512)\b/gi, 'vulnerable', 'RSA', FIX_SIGN],
  [/\bECDSA\b|\bES(?:256K?|384|512)\b|\bEd(?:25519|448|DSA)\b|\bsecp(?:256|384|521)[rk]1\b|\bprime256v1\b/gi, 'vulnerable', 'Elliptic-curve signatures or keys', FIX_SIGN],
  [/\bECDHE?\b|\bX25519\b|\bX448\b|\bcurve25519(?:-sha256)?\b|\bDHE\b|\bDiffie[- ]?Hellman\b|\bssl_ecdh_curve\b/gi, 'vulnerable', 'Classical key exchange', FIX_KEX],
];

function scanText(text) {
  const hits = new Map();
  const add = (status, title, fix, line) => {
    const hit = hits.get(title) ?? { status, title, fix, lines: new Set() };
    hit.lines.add(line);
    hits.set(title, hit);
  };
  text.split('\n').forEach((raw, i) => {
    let line = raw;
    for (const [pattern, title] of SAFE_RULES) {
      line = line.replace(pattern, () => { add('safe', title, '', i + 1); return ' '; });
    }
    // "!TLSv1" and "-RC4" switch things off, so they are not findings.
    line = line.replace(/(^|[\s:,])[!-][A-Za-z0-9.+_-]+/g, '$1 ');
    // Curves named on a key-exchange setting are not signing keys.
    const keyExchangeLine = /ssl_ecdh_curve|KexAlgorithms|ecdhCurve|SSLOpenSSLConfCmd\s+Curves/i.test(line);
    for (const [pattern, status, title, fix] of RULES) {
      if (keyExchangeLine && title.startsWith('Elliptic-curve')) continue;
      pattern.lastIndex = 0;
      if (pattern.test(line)) add(status, title, fix, i + 1);
    }
  });
  return [...hits.values()].map(({ status, title, fix, lines }) => {
    const list = [...lines];
    const where = `Line${list.length > 1 ? 's' : ''} ${list.slice(0, 10).join(', ')}${list.length > 10 ? ' and more' : ''}.`;
    return finding(status, title, where, fix);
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
  text = text.replace(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g, (block, type, body) => {
    try {
      const der = fromBase64(body);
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
      findings.push(finding('info', `Could not read a ${type} block`, 'It looks damaged or incomplete.'));
    }
    return block.replace(/[^\n]/g, '');
  });

  text = text.split('\n').map((line) => {
    const m = SSH_KEY.exec(line);
    if (!m) return line;
    try {
      findings.push(sshFinding(m[1], m[2]));
    } catch {
      findings.push(finding('info', 'Could not read an SSH key', 'It looks damaged or incomplete.'));
    }
    return '';
  }).join('\n');

  findings.push(...scanText(text));
  findings.sort((a, b) => RANK[b.status] - RANK[a.status]);
  return { verdict: verdict(findings), findings };
}

export function verdict(findings) {
  const has = (status) => findings.some((f) => f.status === status);
  if (has('private')) return 'Stop: that was a private key';
  if (has('broken')) return 'Needs attention now';
  if (has('vulnerable')) return 'Not quantum-safe yet';
  if (has('safe')) return 'Post-quantum protection found';
  return 'Nothing recognised. That does not prove it is safe';
}
