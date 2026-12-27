// Reads binary key files: DER certificates and keys, PKCS#12 (.p12, .pfx) and Java keystores (.jks).
// Shared by the web page and the command line. Files are recognised by content, not by name.
import { analyzeCertificate, bitLength, children, damaged, decodeText, derProof, describeKey, finding, oid, rsaFinding, structureFindings } from './core.js';

// Files by these names are always accounted for, even when they cannot be read.
export const KEY_FILE = /\.(?:der|cer|crt|p12|pfx|jks|jceks|bks|keystore|truststore|p8|pk8|p7b|p7c)$/i;
// These are never plain text, so text inside means the real file is somewhere else.
const BINARY_ONLY = /\.(?:der|p12|pfx|jks|jceks|bks)$/i;

export const notOpened = (reason) => ({ ...finding('info', 'Key file not opened', `${reason} Nothing in it was checked.`), unopened: true });

const privateKey = (why = '') => finding('private', 'That file holds a private key. Never share it',
  `${why}The key was not examined. Anyone with a copy of this file can use it.`, 'If the file has been shared or uploaded anywhere, replace the key.');

const lockedKey = (rest = '') => ({ ...finding('info', 'Password-protected private key',
  `This file holds a private key that needs a password. Anyone with a copy can keep guessing it.${rest}`,
  'Keep the file private and use a long, random password.'), locked: true, unopened: true });

// ---------- BER ----------

// Windows and some Java tools write PKCS#12 with open-ended lengths, which the strict reader in core.js refuses.
function element(buf, at, depth = 0) {
  if (at + 2 > buf.length || depth > 32) throw new Error('unreadable');
  const tag = buf[at];
  let len = buf[at + 1];
  let start = at + 2;
  if (len === 0x80) {
    if (!(tag & 0x20)) throw new Error('unreadable');
    let end = start;
    while (buf[end] !== 0 || buf[end + 1] !== 0) end = element(buf, end, depth + 1).end;
    return { tag, body: buf.subarray(start, end), end: end + 2 };
  }
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n > 4 || start + n > buf.length) throw new Error('unreadable');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start++];
  }
  if (start + len > buf.length) throw new Error('unreadable');
  return { tag, body: buf.subarray(start, start + len), end: start + len };
}

function parts(buf) {
  const out = [];
  for (let at = 0; at < buf.length;) {
    const node = element(buf, at);
    out.push(node);
    at = node.end;
  }
  return out;
}

function join(chunks) {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

const octets = (node) => (node.tag === 0x24 ? join(parts(node.body).map(octets)) : node.body);
const number = (node) => node.body.reduce((n, byte) => n * 256 + byte, 0);

// ---------- certificates inside a keystore ----------

function certificates(list, options) {
  return list.flatMap((der, i) => {
    const label = `Certificate ${i + 1}`;
    try {
      return analyzeCertificate(der, { ...options, label });
    } catch {
      return [finding('info', `Not checked: ${label.toLowerCase()}`, 'This tool could not read it. That does not show it is damaged.')];
    }
  });
}

// A store with no key of its own lists the authorities a program trusts. Rules about certificates
// that a server presents, such as Chrome's deadline, do not apply, and there can be hundreds.
function trustStore(list, options) {
  const groups = new Map();
  const out = [];
  for (const f of certificates(list, options)) {
    const key = /^Certificate \d+ key\. (.*)$/.exec(f.title);
    if (key) {
      const group = groups.get(key[1]) ?? { ...f, count: 0 };
      group.count++;
      groups.set(key[1], group);
    } else if (/has expired$/.test(f.title)) {
      out.push({ ...f, status: 'warning', title: f.title.replace('Certificate', 'Trusted certificate'), fix: 'Remove it, or replace it with the current one from the same authority.' });
    } else if (!/Chrome deadline$|check who issued it$/.test(f.title)) out.push(f);
  }
  for (const [title, { count, ...f }] of groups) out.push({ ...f, title: `${count} trusted ${count === 1 ? 'certificate' : 'certificates'}. ${title}` });
  return out;
}

// ---------- PKCS#12 ----------

const DATA = '1.2.840.113549.1.7.1';
const BAG = '1.2.840.113549.1.12.10.1.';
const HASHES = {
  '1.3.14.3.2.26': ['SHA-1', 64], // quantum-preflight-ignore: old .p12 files use it
  '2.16.840.1.101.3.4.2.1': ['SHA-256', 64], '2.16.840.1.101.3.4.2.2': ['SHA-384', 128], '2.16.840.1.101.3.4.2.3': ['SHA-512', 128],
};
// Real files use a few thousand rounds. A hostile one could ask for billions.
const MAX_ROUNDS = 20000;

// What to hash to learn whether an empty password opens the file (RFC 7292, appendix B). No other password is tried.
function emptyPasswordTest(mac, content) {
  const [info, salt, rounds] = parts(mac.body);
  const [algorithm, digest] = parts(info.body);
  const [hash, block] = HASHES[oid(parts(algorithm.body)[0].body)] ?? [];
  const count = rounds ? number(rounds) : 1;
  if (!hash || count < 1 || count > MAX_ROUNDS || !salt.body.length || salt.body.length > 1024) return null;
  const fill = (bytes) => Uint8Array.from({ length: Math.ceil(bytes.length / block) * block }, (_, i) => bytes[i % bytes.length]);
  const base = join([new Uint8Array(block).fill(3), fill(salt.body)]);
  // Programs disagree on whether "empty" means nothing at all or just the end-of-text mark, which is two zero bytes.
  return { hash, rounds: count, content, digest: digest.body, starts: [join([base, new Uint8Array(block)]), base] };
}

function readPkcs12(top, options) {
  const [, safe, mac] = top;
  const [type, wrapped] = parts(safe.body);
  if (oid(type.body) !== DATA) return { read: false, findings: [notOpened('Its contents are encrypted to a certificate.')] };
  const content = octets(parts(wrapped.body)[0]);

  const seen = { open: 0, locked: 0, encrypted: 0 };
  const certs = [];
  const bags = (buf, depth) => {
    for (const bag of parts(element(buf, 0).body)) {
      const [id, value] = parts(bag.body);
      const kind = oid(id.body);
      if (kind === `${BAG}1`) seen.open++;
      else if (kind === `${BAG}2`) seen.locked++;
      else if (kind === `${BAG}3`) {
        const [certType, cert] = parts(element(value.body, 0).body);
        if (oid(certType.body) === '1.2.840.113549.1.9.22.1') certs.push(octets(element(cert.body, 0)));
      } else if (kind === `${BAG}6` && depth < 8) bags(value.body, depth + 1);
    }
  };
  for (const info of parts(element(content, 0).body)) {
    const [id, value] = parts(info.body);
    if (oid(id.body) === DATA) bags(octets(element(value.body, 0)), 0);
    else seen.encrypted++;
  }

  const lock = mac && (seen.locked || seen.encrypted) ? emptyPasswordTest(mac, content) : null;
  const readable = (seen.open || seen.locked || seen.encrypted ? certificates : trustStore)(certs, options);
  const rest = `${seen.encrypted ? ' The encrypted part was not read.' : ''}${lock ? '' : ' Whether that password is empty could not be tested.'}`;
  const findings = [...readable];
  if (seen.open) findings.push(privateKey('The key has no password. '));
  if (seen.locked) findings.push(lockedKey(rest));
  else if (seen.encrypted) findings.push(notOpenedPart(certs.length || seen.open));
  if (!findings.length) findings.push(finding('info', 'Key file: read, no keys or certificates', 'It is a PKCS#12 file with nothing in it to check.'));

  const whenEmpty = [...readable];
  if (seen.locked || seen.open) whenEmpty.push(privateKey('Its password is empty, so it protects nothing. '));
  else {
    whenEmpty.push({ ...finding('warning', 'Key file with an empty password',
      'Anyone can open this file. It may hold a private key: its encrypted part was not read.', 'Open it to see what it holds. If there is a private key inside, replace that key.'),
    confidence: 'high', area: 'security', unopened: true });
  }
  return { read: true, findings, lock, whenEmpty };
}

const notOpenedPart = (some) => ({ ...finding('info', some ? 'Part of the key file not opened' : 'Key file not opened',
  `${some ? 'Part of it is' : 'It is'} encrypted and may hold a private key. That part was not checked.`), unopened: true });

// ---------- Java keystores ----------

function readJava(buf, options) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let at = 4;
  let proof = null;
  const need = (n) => {
    if (at + n <= buf.length) return;
    proof = `a field says it holds ${n} bytes but only ${buf.length - at} are there.`;
    throw new Error('cut off');
  };
  const take = (n) => { need(n); at += n; return buf.subarray(at - n, at); };
  const u32 = () => { need(4); at += 4; return view.getUint32(at - 4); };
  const text = () => { need(2); at += 2; return take(view.getUint16(at - 2)); };

  const certs = [];
  let keys = 0;
  let stopped = false;
  try {
    const version = u32();
    if (version !== 1 && version !== 2) return { read: false, findings: [notOpened('It is a Java keystore of an unfamiliar version.')] };
    const certificate = () => {
      const type = version === 2 ? String.fromCharCode(...text().subarray(0, 20)) : 'X.509';
      const der = take(u32());
      if (/^X\.?509$/.test(type)) certs.push(der);
    };
    for (let left = u32(); left > 0; left--) {
      const kind = u32();
      text(); // alias
      take(8); // date
      if (kind === 1) {
        take(u32());
        keys++;
        for (let chain = u32(); chain > 0; chain--) certificate();
      } else if (kind === 2) certificate();
      else { stopped = true; break; } // a secret key: its length is not stored
    }
    if (!stopped) take(20); // checksum
  } catch { /* proof says why */ }

  const findings = (keys ? certificates : trustStore)(certs, options);
  if (keys) findings.push(lockedKey());
  if (proof) findings.push(damaged('Java keystore', proof, ''));
  if (stopped) findings.push(notOpenedPart(true));
  if (!findings.length) findings.push(finding('info', 'Key file: read, no keys or certificates', 'It is a Java keystore with nothing in it to check.'));
  return { read: true, findings };
}

// ---------- single DER files ----------

const PASSWORD_BASED = /^1\.2\.840\.113549\.1\.(?:5|12\.1)\.\d+$/;

// Names what the outer layers prove this is, or returns null.
function readDer(buf, options) {
  const top = parts(element(buf, 0).body);
  const tags = top.map((n) => n.tag);
  const shape = tags.map((t) => t.toString(16).padStart(2, '0')).join(' ');
  const version = tags[0] === 0x02 && top[0].body.length === 1 ? top[0].body[0] : -1;
  const algorithm = (node) => { const [id] = parts(node.body); return id?.tag === 0x06 ? oid(id.body) : null; };
  const done = (...findings) => ({ read: true, findings });

  if (version === 3 && /^02 30( 30)?$/.test(shape) && algorithm(top[1])) return readPkcs12(top, options);
  if (version >= 0 && version <= 1) {
    if (/^02 30 04/.test(shape) && algorithm(top[1])) return done(privateKey()); // PKCS#8
    if (version === 0 && /^02( 02){8}$|^02( 02){5}$/.test(shape)) return done(privateKey()); // RSA, DSA
    if (version === 1 && /^02 04 a[01]/.test(shape)) return done(privateKey()); // elliptic curve
  }
  if (shape === '30 04' && PASSWORD_BASED.test(algorithm(top[0]) ?? '')) return done(lockedKey());
  if (shape === '30 03' && algorithm(top[0])) return done(describeKey(element(buf, 0).body).finding);
  if (shape === '02 02' && bitLength(top[0].body) >= 512 && bitLength(top[1].body) <= 64) return done(rsaFinding(bitLength(top[0].body)));
  if (shape === '06 a0' && oid(top[0].body) === '1.2.840.113549.1.7.2') return done(...structureFindings('PKCS7', buf));
  if (shape === '30 30 03' && algorithm(top[1])) {
    const inner = children(top[0].body).map((n) => n.tag.toString(16).padStart(2, '0')).join(' ');
    if (/^(?:a0 )?02 30 30 30 30 30/.test(inner)) return done(...analyzeCertificate(buf, { ...options, label: 'Certificate 1' }));
    if (/^02 30 30 a0/.test(inner)) return done(...structureFindings('CERTIFICATE REQUEST', buf));
    if (/^(?:02 )?30 30 1[78]/.test(inner)) return done(...structureFindings('X509 CRL', buf));
  }
  return null;
}

// ---------- entry points ----------

// Returns null when the file should be read as text instead. "lock" is a test the caller still has to run.
export function readKeyFile(bytes, { filename = '', now } = {}) {
  const options = now ? { now } : {};
  const magic = bytes.length >= 12 ? ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0 : 0;
  if (magic === 0xfeedfeed || magic === 0xcececece) return readJava(bytes, options);
  const named = KEY_FILE.test(filename);
  if (bytes[0] === 0x30) {
    try {
      const result = readDer(bytes, options);
      if (result) return result;
    } catch { /* not a layout this tool knows */ }
    // A long-form length cannot follow "0" in a text file, so this is DER, and the name says it is a key file.
    const proof = named && bytes[1] > 0x80 && bytes[1] < 0x85 && derProof(bytes);
    if (proof) return { read: true, findings: [damaged('key file', proof, '')] };
  }
  if (!named) return null;
  const text = decodeText(bytes);
  if (text.includes('\0')) return { read: false, findings: [notOpened('Its format is not one this tool knows.')] };
  if (BINARY_ONLY.test(filename) && !text.includes('-----BEGIN ')) {
    return { read: false, findings: [notOpened('It holds something other than a key file, such as a Git LFS pointer.')] };
  }
  return null;
}

export const settle = ({ read, findings, whenEmpty }, opensEmpty) => ({ read, findings: opensEmpty ? whenEmpty : findings });

async function opensEmpty({ hash, starts, rounds, content, digest }) {
  for (const start of starts) {
    let key = start;
    for (let i = 0; i < rounds; i++) key = await crypto.subtle.digest(hash, key);
    const hmac = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['verify']);
    if (await crypto.subtle.verify('HMAC', hmac, digest, content)) return true;
  }
  return false;
}

// For the browser. The command line has its own version in src/keyfile.js.
export async function openKeyFile(bytes, options) {
  const result = readKeyFile(bytes, options);
  // Browsers offer hashing on secure pages only.
  return result && settle(result, Boolean(result.lock && globalThis.crypto?.subtle) && await opensEmpty(result.lock));
}
