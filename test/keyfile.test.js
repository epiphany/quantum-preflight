import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanGitHub } from '../docs/github.js';
import { openKeyFile as openInBrowser } from '../docs/keyfile.js';
import { openKeyFile } from '../src/keyfile.js';
import { scanRepository } from '../src/repo.js';

const dir = mkdtempSync(join(tmpdir(), 'qp-keys-'));
after(() => rmSync(dir, { recursive: true, force: true }));
const at = (name) => join(dir, name);
const openssl = (...args) => execFileSync('openssl', args, { stdio: 'pipe' });
openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', '/CN=x', '-keyout', at('k.pem'), '-out', at('c.pem'));
openssl('x509', '-in', at('c.pem'), '-outform', 'der', '-out', at('c.der'));
const p12 = (name, ...args) => {
  openssl('pkcs12', '-export', '-inkey', at('k.pem'), '-in', at('c.pem'), '-out', at(name), ...args);
  return readFileSync(at(name));
};
const cert = readFileSync(at('c.der'));
const files = {
  empty: p12('empty.p12', '-passout', 'pass:'),
  locked: p12('locked.p12', '-passout', 'pass:correct horse'),
  bare: p12('bare.p12', '-passout', 'pass:x', '-keypbe', 'NONE', '-certpbe', 'NONE'),
  sealed: p12('sealed.p12', '-passout', 'pass:x', '-nokeys'),
};

const u16 = (n) => Buffer.from([n >> 8, n & 255]);
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const text = (s) => Buffer.concat([u16(s.length), Buffer.from(s)]);
const jksCert = Buffer.concat([text('X.509'), u32(cert.length), cert]);
const jks = (...entries) => Buffer.concat([u32(0xfeedfeed), u32(2), u32(entries.length), ...entries, Buffer.alloc(20)]);
const trusted = Buffer.concat([u32(2), text('ca'), Buffer.alloc(8), jksCert]);
const keyEntry = Buffer.concat([u32(1), text('me'), Buffer.alloc(8), u32(40), Buffer.alloc(40, 1), u32(1), jksCert]);

const titles = (bytes, filename = 'a.p12') => openKeyFile(bytes, { filename })?.findings.map((f) => f.title).join(' | ');
const statuses = (bytes, filename = 'a.p12') => openKeyFile(bytes, { filename })?.findings.map((f) => f.status);

test('binary certificates and public keys are read, whatever they are called', () => {
  assert.match(titles(cert, 'c.der'), /Certificate 1 key\. RSA 2048-bit/);
  assert.match(titles(cert, 'noname'), /RSA 2048-bit/);
  const spki = (type, options) => generateKeyPairSync(type, options).publicKey.export({ type: 'spki', format: 'der' });
  assert.match(titles(spki('ec', { namedCurve: 'P-384' }), 'k.der'), /P-384/);
  assert.match(titles(spki('ed25519'), 'k.der'), /Ed25519/);
  const pkcs1 = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'pkcs1', format: 'der' });
  assert.match(titles(pkcs1, 'k.der'), /RSA 1024-bit: too weak/);
  openssl('req', '-new', '-key', at('k.pem'), '-subj', '/CN=x', '-outform', 'der', '-out', at('r.der'));
  assert.match(titles(readFileSync(at('r.der')), 'r.der'), /CERTIFICATE REQUEST.*RSA 2048/);
  openssl('crl2pkcs7', '-nocrl', '-certfile', at('c.pem'), '-outform', 'der', '-out', at('c.p7b'));
  assert.match(titles(readFileSync(at('c.p7b')), 'c.p7b'), /PKCS7.*RSA 2048/);
});

test('every kind of unprotected private key is recognised', () => {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  for (const [key, type] of [[rsa, 'pkcs8'], [rsa, 'pkcs1'], [ec, 'pkcs8'], [ec, 'sec1'], [generateKeyPairSync('ed25519').privateKey, 'pkcs8']]) {
    assert.deepEqual(statuses(key.export({ type, format: 'der' }), 'k.bin'), ['private'], type);
  }
  const locked = rsa.export({ type: 'pkcs8', format: 'der', cipher: 'aes-256-cbc', passphrase: 'x' });
  assert.equal(titles(locked, 'k.der'), 'Password-protected private key');
});

test('PKCS#12: open, empty-password and locked files are told apart, the same way in the browser', async () => {
  assert.ok(statuses(files.bare).includes('private'));
  assert.match(titles(files.bare), /RSA 2048-bit/);
  assert.ok(statuses(files.empty).includes('private'));
  assert.equal(titles(files.locked), 'Password-protected private key');
  assert.equal(titles(files.sealed), 'Key file not opened');
  for (const bytes of Object.values(files)) {
    const options = { filename: 'a.p12' };
    assert.deepEqual(await openInBrowser(new Uint8Array(bytes), options), openKeyFile(bytes, options));
  }
});

test('Java keystores: certificates are read without the password', () => {
  assert.match(titles(jks(trusted), 'a.jks'), /^1 trusted certificate\. RSA 2048-bit[^|]*$/);
  assert.match(titles(jks(keyEntry, trusted), 'a.jks'), /Certificate 2 key.*Password-protected private key/);
  assert.match(titles(jks(), 'a.jks'), /no keys or certificates/);
});

test('trust stores do not raise alarms meant for certificates a server presents', () => {
  openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/CN=ca', '-keyout', at('ca.key'), '-outform', 'der', '-out', at('ca.der'));
  const ca = readFileSync(at('ca.der'));
  assert.match(titles(ca, 'ca.der'), /Chrome deadline/);
  const entry = Buffer.concat([u32(2), text('ca'), Buffer.alloc(8), text('X.509'), u32(ca.length), ca]);
  assert.match(titles(jks(entry, entry, trusted), 'a.jks'), /^2 trusted certificates\. Elliptic curve P-256[^|]*\| 1 trusted certificate\. RSA[^|]*$/);
  const expired = openKeyFile(jks(trusted), { filename: 'a.jks', now: new Date('2090-01-01') }).findings.find((f) => /expired/.test(f.title));
  assert.equal(expired.status, 'warning');
});

test('damage is only claimed for key files when the bytes prove it', () => {
  assert.match(titles(cert.subarray(0, 200), 'c.der'), /^Damaged key file/);
  assert.match(titles(jks(trusted).subarray(0, 300), 'a.jks'), /Damaged Java keystore/);
  assert.equal(titles(randomBytes(300).fill(0, 0, 2), 'a.p12'), 'Key file not opened');
  assert.equal(titles(Buffer.from('version https://git-lfs.github.com/spec/v1\n'), 'a.jks'), 'Key file not opened');
  // Text goes to the text reader.
  assert.equal(titles(readFileSync(at('c.pem')), 'c.der'), undefined);
  assert.equal(titles(Buffer.from('0123456789 numbers in a text file'), 'a.cer'), undefined);
});

function folder(name, contents) {
  mkdirSync(at(name));
  for (const [file, data] of Object.entries(contents)) {
    if (file.includes('/')) mkdirSync(join(at(name), file.split('/')[0]), { recursive: true });
    writeFileSync(join(at(name), file), data);
  }
  return at(name);
}

const bin = join(import.meta.dirname, '../bin/quantum-preflight.js');
const run = (...args) => spawnSync('node', [bin, ...args], { encoding: 'utf8' });

test('the deploy gate stops on binary private keys and names what it could not open', () => {
  const open = run('check', folder('open', { 'a.js': 'let x;', 'k.p12': files.empty }));
  assert.equal(open.status, 1);
  assert.match(open.stdout, /k\.p12: Private key stored in the repository/);

  const locked = run('check', folder('locked', { 'a.js': 'let x;', 'k.p12': files.locked, 'odd.pfx': Buffer.alloc(50) }));
  assert.equal(locked.status, 0);
  assert.match(locked.stdout, /Not opened: k\.p12/);
  assert.match(locked.stdout, /Not opened: odd\.pfx/);
  assert.match(locked.stdout, /2 key files not opened/);
  assert.equal(run('check', at('locked'), '--fail-on', 'warning').status, 1);

  const nothing = run('check', folder('nothing', { 'odd.pfx': Buffer.alloc(50) }));
  assert.equal(nothing.status, 2);
  assert.match(nothing.stderr, /Not opened: odd\.pfx/);

  const big = run('check', folder('big', { 'a.js': 'let x;', 'big.jks': Buffer.alloc(1_000_001) }));
  assert.match(big.stdout, /Not opened: big\.jks: It is larger than 1 MB/);

  assert.match(run('file', at('c.der')).stdout, /RSA 2048-bit/);
  assert.match(run('file', at('empty.p12')).stdout, /private key/);
});

test('ignore files hide key files, but never an open private key', () => {
  const report = scanRepository(folder('ignored', { '.quantumpreflightignore': '*.p12\n*.der\n', 'a.p12': files.empty, 'b.p12': files.locked, 'c.der': cert }));
  assert.deepEqual(report.findings.map((f) => f.file), ['a.p12']);
  const tests = scanRepository(folder('testing', { 'test/a.p12': files.empty }));
  assert.equal(tests.grade, 'B');
});

test('the web repository scan reads binary key files', async () => {
  const repo = { 'a.js': Buffer.from('let x;'), 'img.png': Buffer.alloc(9), 'k.p12': files.empty, 'c.der': cert, 'locked.jks': jks(keyEntry) };
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (url.endsWith('/repos/o/n')) return Response.json({ default_branch: 'main' });
    if (url.includes('/git/trees/')) {
      const tree = Object.entries(repo).map(([path, data]) => ({ type: 'blob', mode: '100644', path, size: data.length }));
      return Response.json({ tree: [...tree, { type: 'blob', mode: '100644', path: 'big.pfx', size: 400_000 }] });
    }
    return new Response(repo[url.split('/').pop()]);
  };
  try {
    const report = await scanGitHub('o/n');
    const found = report.findings.map((f) => `${f.file}: ${f.title}`).join('\n');
    assert.equal(report.scanned, 4);
    assert.equal(report.grade, 'F');
    assert.match(found, /k\.p12: Private key stored/);
    assert.match(found, /c\.der: Certificate 1 key/);
    assert.match(found, /locked\.jks: Password-protected private key stored/);
    assert.match(found, /big\.pfx: Key file not opened/);
  } finally {
    globalThis.fetch = original;
  }
});

test('hostile key files cannot stall or crash the reader', () => {
  const start = performance.now();
  const time = (bytes, name) => {
    const from = performance.now();
    openKeyFile(bytes, { filename: name });
    assert.ok(performance.now() - from < 2000, name);
  };
  const MB = 1_000_000;
  time(Buffer.alloc(MB).fill(Buffer.from([0x30, 0x80])), 'nested.p12');
  time(Buffer.concat([Buffer.from([0x30, 0x80]), Buffer.alloc(MB, 0x05).fill(Buffer.from([5, 0]))]), 'wide.p12');
  time(Buffer.concat([u32(0xfeedfeed), u32(2), u32(0xffffffff), Buffer.alloc(MB)]), 'count.jks');
  time(Buffer.concat([u32(0xfeedfeed), u32(1), u32(1), u32(1), Buffer.alloc(14), u32(0xffffffff), Buffer.alloc(MB)]), 'chain.jks');
  for (const source of [...Object.values(files), cert, jks(keyEntry, trusted)]) {
    for (let i = 0; i < 300; i++) {
      const bytes = Buffer.from(source);
      for (let n = 0; n < 4; n++) bytes[Math.floor(Math.random() * Math.min(bytes.length, i % 2 ? 80 : bytes.length))] = Math.floor(Math.random() * 256);
      openKeyFile(bytes.subarray(0, i % 3 ? undefined : Math.floor(Math.random() * bytes.length)), { filename: 'fuzz.p12' });
    }
  }
  assert.ok(performance.now() - start < 40000);
});
