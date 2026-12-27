// A seal says: this exact code passed. It holds a fingerprint of every file, so any later edit breaks it.
// The fingerprint alone does not say who made it. A signature does.
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, readdirSync, readlinkSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { lockSigner, signLock } from './signature.js';

export const SEAL_FILE = 'preflight.seal';
const OWN = new Set([SEAL_FILE, `${SEAL_FILE}.sig`]);
const HASH = 'sha384';
const PREFIX = 'quantum-preflight seal v1\n';

function walk(root, dir = root, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) walk(root, path, out);
    else out.push(relative(root, path).split(sep).join('/'));
  }
  return out;
}

// Everything in the folder except what git is told to ignore. Without git, everything except node_modules.
function listFiles(root) {
  let files;
  if (existsSync(join(root, '.git'))) {
    // fsmonitor could run a program named in the repository's settings.
    const listed = execFileSync('git', ['-c', 'core.fsmonitor=false', 'ls-files', '-z', '-co', '--exclude-standard'], { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28 });
    files = [...new Set(listed.split('\0').filter(Boolean))].flatMap((file) => {
      const stat = lstatSync(join(root, file), { throwIfNoEntry: false });
      // Deleted files are not part of the code. Folders are other repositories inside this one.
      return !stat ? [] : stat.isDirectory() ? walk(root, join(root, file)) : [file];
    });
  } else files = walk(root);
  return files.filter((f) => !OWN.has(f)).sort();
}

function fingerprint(root, file) {
  const path = join(root, file);
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (!stat) return null;
  if (stat.isSymbolicLink()) return `link:${createHash(HASH).update(readlinkSync(path)).digest('hex')}`;
  if (!stat.isFile()) return 'not a file';
  return createHash(HASH).update(readFileSync(path)).digest('hex');
}

export const fingerprints = (root) => new Map(listFiles(root).map((file) => [file, fingerprint(root, file)]));

// One hash for the whole project, over every file's name and hash.
export const digestOf = (files) => `${HASH}:${createHash(HASH).update(JSON.stringify([...files].sort(([a], [b]) => (a < b ? -1 : 1)))).digest('hex')}`;

export function makeSeal(files, { tool, failOn, advisories, now = new Date() }) {
  return { sealVersion: 1, digest: digestOf(files), sealedAt: now.toISOString(), tool: `quantum-preflight ${tool}`, passed: { failOn, advisories }, files: Object.fromEntries(files) };
}

export function parseSeal(text) {
  const bad = (why) => { throw new Error(`${SEAL_FILE} cannot be used: ${why}`); };
  let seal;
  try { seal = JSON.parse(text); } catch { bad('it is not valid JSON.'); }
  if (seal?.sealVersion !== 1) bad('its sealVersion is not 1.');
  const files = seal.files && typeof seal.files === 'object' ? Object.entries(seal.files) : bad('it lists no files.');
  if (typeof seal.digest !== 'string' || typeof seal.sealedAt !== 'string' || Number.isNaN(Date.parse(seal.sealedAt)) || !seal.passed) bad('a field is missing.');
  // Names come from the seal, so they must not lead outside the folder.
  if (files.some(([name, hash]) => typeof hash !== 'string' || /^(?:[/\\]|[A-Za-z]:)|(?:^|[/\\])\.\.(?:[/\\]|$)|\0/.test(name))) bad('it holds a file name or hash that is not allowed.');
  return { ...seal, files: new Map(files) };
}

// What differs between the folder and its seal.
export function compareSeal(root, seal) {
  const changed = [];
  const missing = [];
  for (const [file, hash] of seal.files) {
    const now = fingerprint(root, file);
    if (now === null) missing.push(file);
    else if (now !== hash) changed.push(file);
  }
  return { changed, missing, added: listFiles(root).filter((f) => !seal.files.has(f)), intact: digestOf(seal.files) === seal.digest };
}

// ---------- signatures ----------

const NEEDS_NODE = 'ML-DSA keys need Node.js 24.6 or newer';
// Every ML-DSA key carries this identifier (2.16.840.1.101.3.4.3.17 to .19).
const isMlDsa = (pem) => {
  const body = /-----BEGIN (?:PRIVATE|PUBLIC) KEY-----([A-Za-z0-9+/=\s]+)-----END/.exec(pem)?.[1];
  return Boolean(body) && /608648016503040(?:311|312|313)/.test(Buffer.from(body, 'base64').subarray(0, 64).toString('hex'));
};
const load = (read, pem) => { try { return read(pem); } catch { throw new Error(`the ML-DSA key could not be read. ${NEEDS_NODE}`); } };

export function makeKey(path) {
  let pair;
  try { pair = generateKeyPairSync('ml-dsa-65'); } catch { throw new Error(NEEDS_NODE); }
  // "wx" never overwrites a key.
  writeFileSync(path, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { flag: 'wx', mode: 0o600 });
  writeFileSync(`${path}.pub`, pair.publicKey.export({ type: 'spki', format: 'pem' }), { flag: 'wx' });
}

export function signSeal(text, keyFile) {
  const pem = readFileSync(keyFile, 'latin1');
  if (!isMlDsa(pem)) return signLock(text, keyFile);
  const key = load(createPrivateKey, pem);
  return `${key.asymmetricKeyType} ${sign(null, Buffer.from(PREFIX + text), key).toString('base64')}\n`;
}

// Returns who signed, or null. The trusted key or list has to come from the person checking, not from the project.
export function sealSigner(text, signature, { publicKey, signers }) {
  if (signers) return /^-----BEGIN SSH SIGNATURE-----/.test(signature) ? lockSigner(text, signature, signers) : null;
  const pem = readFileSync(publicKey, 'latin1');
  if (!isMlDsa(pem)) throw new Error('--public-key needs an ML-DSA public key. For SSH keys use --signers');
  const key = load(createPublicKey, pem);
  const m = /^(ml-dsa-\d\d) ([A-Za-z0-9+/=]+)\s*$/.exec(signature);
  if (m?.[1] !== key.asymmetricKeyType) return null;
  return verify(null, Buffer.from(PREFIX + text), key, Buffer.from(m[2], 'base64')) ? `${m[1]} key ${createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16)}` : null;
}
