import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { checkLock, deadline, formatLock, makeLock, parseLock, toCbom, usesOf } from '../docs/lock.js';
import { scanRepository } from '../src/repo.js';

const root = mkdtempSync(join(tmpdir(), 'qp-lock-'));
after(() => rmSync(root, { recursive: true, force: true }));
let made = 0;
function project(files) {
  const dir = join(root, `p${++made}`);
  mkdirSync(dir);
  for (const [name, text] of Object.entries(files)) put(dir, name, text);
  return dir;
}
const put = (dir, name, text) => { mkdirSync(dirname(join(dir, name)), { recursive: true }); writeFileSync(join(dir, name), text); };
const bin = join(import.meta.dirname, '../bin/quantum-preflight.js');
const run = (dir, ...args) => spawnSync('node', [bin, ...args], { cwd: dir, encoding: 'utf8' });
const now = new Date('2027-01-01T00:00:00Z');
const RSA = "generateKeyPairSync('rsa');";
const KEX = "createECDH('x');";
const PQ = 'const group = "X25519MLKEM768";';
const stops = (lock, dir, options = {}) => checkLock(lock, scanRepository(dir), { now, ...options }).problems.map((p) => `${p.file}: ${p.title}`);

test('a fresh lock passes, and new or extra quantum-vulnerable cryptography does not', () => {
  const dir = project({ 'a.js': RSA });
  const lock = makeLock(scanRepository(dir), { now });
  assert.deepEqual(stops(lock, dir), []);
  put(dir, 'a.js', `${RSA}\n${RSA}`);
  assert.deepEqual(stops(lock, dir), ['a.js: New quantum-vulnerable cryptography: RSA']);
  put(dir, 'a.js', RSA);
  put(dir, 'b.js', KEX);
  assert.deepEqual(stops(lock, dir), ['b.js: New quantum-vulnerable cryptography: Classical key exchange']);
  put(dir, 'b.js', PQ);
  assert.deepEqual(stops(lock, dir), [], 'adding post-quantum protection is always allowed');
});

test('moving code is not new cryptography, and its reason moves with it', () => {
  const dir = project({ 'old.js': RSA });
  const lock = makeLock(scanRepository(dir), { now });
  lock.uses[0].reason = 'Partner API needs it';
  rmSync(join(dir, 'old.js'));
  put(dir, 'new.js', RSA);
  assert.deepEqual(stops(lock, dir), []);
  assert.equal(makeLock(scanRepository(dir), { old: lock, now }).uses[0].reason, 'Partner API needs it');
  put(dir, 'copy.js', RSA);
  assert.equal(stops(lock, dir).length, 1, 'a second copy is new');
});

test('updating the lock does not approve anything by itself', () => {
  const dir = project({ 'a.js': RSA });
  const old = makeLock(scanRepository(dir), { now });
  put(dir, 'b.js', KEX);
  const lock = makeLock(scanRepository(dir), { old, now });
  assert.deepEqual(stops(lock, dir), ['b.js: No reason given for Classical key exchange']);
  lock.uses.find((u) => u.file === 'b.js').reason = 'Hardware token, replaced in March';
  assert.deepEqual(stops(lock, dir), []);
  put(dir, 'b.js', `${KEX}\n${KEX}`);
  assert.equal(makeLock(scanRepository(dir), { old: lock, now }).uses.find((u) => u.file === 'b.js').reason, '', 'growth needs a new reason');
});

test('removing post-quantum protection stops the build', () => {
  const dir = project({ 'a.js': PQ });
  const lock = makeLock(scanRepository(dir), { now });
  put(dir, 'a.js', 'let x;');
  assert.deepEqual(stops(lock, dir), ['a.js: Post-quantum protection was removed: Hybrid post-quantum key exchange']);
});

test('hiding findings stops the build', () => {
  const dir = project({ 'a.js': 'let x;' });
  const lock = makeLock(scanRepository(dir), { now });
  put(dir, 'b.js', `${RSA} // quantum-preflight-ignore`);
  put(dir, '.quantumpreflightignore', 'lib/\n');
  assert.deepEqual(stops(lock, dir), ['crypto.lock: 1 new silence mark', 'crypto.lock: 1 new ignore pattern']);
  assert.deepEqual(checkLock(lock, scanRepository(dir, { useIgnores: false }), { now, silences: false }).problems.map((p) => p.file), ['b.js']);
});

test('the date a key exchange has to go depends on how long the data matters', () => {
  const policy = { secretForYears: null, exchangeBy: '2035-12-31', signatureBy: '2035-12-31' };
  assert.equal(deadline('exchange', policy), '2035-12-31');
  assert.equal(deadline('exchange', { ...policy, secretForYears: 7 }), '2028-12-31');
  assert.equal(deadline('exchange', { ...policy, secretForYears: 0.5 }), '2035-06-30');
  assert.equal(deadline('exchange', { ...policy, exchangeBy: '2032-02-29', secretForYears: 1 }), '2031-02-28');
  assert.equal(deadline('signature', { ...policy, secretForYears: 7 }), '2035-12-31');

  const dir = project({ 'a.js': `${KEX}\n${RSA}` });
  assert.equal(makeLock(scanRepository(dir), { dates: 'us-federal' }).policy.exchangeBy, '2030-12-31');
  const lock = makeLock(scanRepository(dir), { now, secretForYears: 10 });
  assert.deepEqual(stops(lock, dir), ['a.js: Past its date: Classical key exchange']);
  const entry = lock.uses.find((u) => u.kind === 'exchange');
  entry.until = '2027-06-30';
  assert.deepEqual(stops(lock, dir), []);
  assert.deepEqual(stops(lock, dir, { now: new Date('2027-07-01') }), ['a.js: Past its date: Classical key exchange'], 'the same code fails once the date passes');
  entry.until = '2030-01-01';
  assert.deepEqual(stops(lock, dir), ['a.js: Exception too long for Classical key exchange']);
  entry.until = '2027-02-31';
  assert.deepEqual(stops(lock, dir), ['a.js: Unreadable date for Classical key exchange']);
});

test('a lock that cannot be trusted is refused', () => {
  const good = makeLock(scanRepository(project({ 'a.js': RSA })), { now });
  assert.deepEqual(parseLock(formatLock(good)), good);
  const broken = [
    '<<<<<<< HEAD', '{}', 'null', '[]', '{"lockVersion":1}',
    formatLock({ ...good, policy: { ...good.policy, exchangeBy: 'later' } }),
    formatLock({ ...good, policy: { ...good.policy, secretForYears: -1 } }),
    formatLock({ ...good, uses: [{ file: 'a.js' }] }),
    formatLock({ ...good, silenced: {} }),
  ];
  for (const text of broken) assert.throws(() => parseLock(text), /crypto\.lock cannot be used/, text);
});

test('test code and mere mentions stay out of the lock', () => {
  const dir = project({ 'test/a.js': RSA, 'b.js': 'let rsa;', 'notes.md': 'RSA' });
  assert.deepEqual(usesOf(scanRepository(dir).findings), []);
});

test('command line: lock, check, edit, sign', () => {
  const dir = project({ 'a.js': RSA });
  assert.equal(run(dir, 'lock', '--secret-for', 'x').status, 2);
  assert.equal(run(dir, 'lock', '--dates', 'never').status, 2);
  assert.equal(run(dir, 'lock').status, 0);
  const first = run(dir, 'check');
  assert.equal(first.status, 0);
  assert.match(first.stdout, /crypto\.lock: 1 quantum-vulnerable use left, next date 2035-12-31/);
  const before = readFileSync(join(dir, 'crypto.lock'), 'utf8');
  assert.equal(run(dir, 'lock').status, 0);
  assert.equal(readFileSync(join(dir, 'crypto.lock'), 'utf8'), before, 'an unchanged project gives an identical lock');

  const key = (name) => { execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', join(root, name)]); return readFileSync(join(root, `${name}.pub`), 'utf8'); };
  const alice = key('alice');
  key('mallory');
  put(root, 'signers', `alice@example.com ${alice}`);
  const check = () => run(dir, 'check', '--signers', join(root, 'signers'));
  assert.match(check().stdout, /not signed by an allowed person/);
  assert.equal(run(dir, 'sign', '--key', join(root, 'mallory')).status, 0);
  assert.equal(check().status, 1, 'a stranger signed it');
  assert.equal(run(dir, 'sign', '--key', join(root, 'alice')).status, 0);
  const signed = check();
  assert.equal(signed.status, 0);
  assert.match(signed.stdout, /signed by alice@example\.com/);
  put(dir, 'crypto.lock', before.replaceAll('\n', '\r\n'));
  assert.equal(check().status, 0, 'changed line endings do not break a signature');
  put(dir, 'crypto.lock', before.replace('2035', '2099'));
  assert.equal(check().status, 1, 'an edit after signing does');
  rmSync(join(dir, 'crypto.lock'));
  assert.match(check().stdout, /crypto\.lock is missing/);
  assert.equal(run(dir, 'check', '--signers', join(root, 'nobody')).status, 2);
  put(dir, 'crypto.lock', '{');
  assert.equal(run(dir, 'check').status, 2);
});

test('the inventory lists each algorithm once, with every place it is used', () => {
  const dir = project({ 'a.js': `${RSA}\n${RSA}`, 'b.js': `${RSA}\n${PQ}\ncreateHash('md5')`, 'test/c.js': KEX });
  const bom = toCbom(scanRepository(dir), { name: 'demo', version: '1' });
  const rsa = bom.components.find((c) => c.name === 'RSA');
  assert.equal(rsa.evidence.occurrences.length, 3);
  assert.equal(rsa.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0);
  assert.equal(bom.components.length, 3);
});

test('text saved as UTF-16 cannot hide a private key', () => {
  const key = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
  const dir = project({ 'le.txt': Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(key, 'utf16le')]), 'be.txt': Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(key, 'utf16le').swap16()]) });
  assert.equal(scanRepository(dir).findings.filter((f) => f.secret).length, 2);
});

test('every published command installs this version', () => {
  const read = (name) => readFileSync(join(import.meta.dirname, '..', name), 'utf8');
  const { version } = JSON.parse(read('package.json'));
  assert.ok(read('CHANGELOG.md').includes(`\n## ${version}\n`), 'the release workflow takes its notes from here');
  assert.ok(read('docs/app.js').includes(`const VERSION = '${version}'`));
  assert.ok(read('docs/index.html').includes(`Quantum Preflight ${version}.`));
  for (const name of ['README.md', 'docs/index.html', 'src/gate.js']) {
    const text = read(name);
    assert.doesNotMatch(text, /github:epiphany\/quantum-preflight(?!#v)/, name);
    for (const [, found] of text.matchAll(/quantum-preflight[#@]v([\d.]+\d)/g)) assert.equal(found, version, name);
  }
});
