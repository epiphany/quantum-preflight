import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digestOf, parseSeal } from '../src/seal.js';

const root = mkdtempSync(join(tmpdir(), 'qp-seal-'));
after(() => rmSync(root, { recursive: true, force: true }));
const run = (args, env = {}) => spawnSync(process.execPath, ['--import', new URL('./osv-stub.js', import.meta.url).href, new URL('../bin/quantum-preflight.js', import.meta.url).pathname, ...args], { encoding: 'utf8', env: { ...process.env, ...env } });
const project = (name, git = true) => {
  const dir = join(root, name);
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src/app.js'), 'export const a = 1;\n');
  writeFileSync(join(dir, 'readme.md'), 'hello\n');
  if (git) { execFileSync('git', ['init', '-q', dir]); writeFileSync(join(dir, '.gitignore'), 'out/\n'); }
  return dir;
};
const seal = (dir, ...more) => { const r = run(['seal', dir, ...more]); assert.equal(r.status, 0, r.stdout + r.stderr); return r; };
let pq = true;
try { generateKeyPairSync('ml-dsa-65'); } catch { pq = false; }

test('any edit, addition or removal breaks the seal, and undoing it mends it', () => {
  const dir = project('edit');
  assert.match(seal(dir).stdout, /Sealed 3 files[\s\S]*sha384:[0-9a-f]{96}/);
  const ok = () => run(['verify', dir]).status === 0;
  assert.ok(ok());
  const app = join(dir, 'src/app.js');
  writeFileSync(app, 'export const a = 2;\n');
  assert.match(run(['verify', dir]).stdout, /Changed: src\/app\.js[\s\S]*NOT VALID/);
  writeFileSync(app, 'export const a = 1;\n');
  assert.ok(ok());
  writeFileSync(join(dir, 'new.js'), '');
  assert.match(run(['verify', dir]).stdout, /Added: new\.js/);
  rmSync(join(dir, 'new.js'));
  renameSync(app, join(dir, 'src/b.js'));
  assert.match(run(['verify', dir]).stdout, /Missing: src\/app\.js[\s\S]*Added: src\/b\.js/);
  renameSync(join(dir, 'src/b.js'), app);
  rmSync(join(dir, 'readme.md'));
  symlinkSync('src/app.js', join(dir, 'readme.md'));
  assert.match(run(['verify', dir]).stdout, /Changed: readme\.md/);
  rmSync(join(dir, 'readme.md'));
  writeFileSync(join(dir, 'readme.md'), 'hello\n');
  mkdirSync(join(dir, 'out'));
  writeFileSync(join(dir, 'out/build.js'), 'x');
  assert.ok(ok(), 'files git ignores are not part of it');
  seal(dir);
  assert.ok(ok(), 'sealing again over an old seal works');
  assert.equal(run(['check', dir]).status, 0, 'the seal itself passes the scan');
});

test('a copy without its git folder still matches', () => {
  const dir = project('copy');
  seal(dir);
  const copy = join(root, 'copied');
  cpSync(dir, copy, { recursive: true, filter: (p) => !p.endsWith('.git') });
  assert.equal(run(['verify', copy]).status, 0);
  writeFileSync(join(copy, 'planted.js'), 'x');
  assert.equal(run(['verify', copy]).status, 1);
});

test('nothing is sealed unless it passes, known flaws included', () => {
  const dir = project('fails', false);
  writeFileSync(join(dir, 'package-lock.json'), '{"packages":{"node_modules/elliptic":{"version":"6.5.0"}}}');
  const no = run(['seal', dir]);
  assert.equal(no.status, 1);
  assert.match(no.stdout, /Not sealed/);
  assert.equal(run(['verify', dir]).status, 2, 'no seal was written');
  assert.equal(run(['seal', dir], { OSV_DOWN: '1' }).status, 2);
  assert.equal(run(['seal', dir, '--fail-on', 'secrets']).status, 2);
  seal(dir, '--offline');
  assert.match(run(['verify', dir]).stdout, /known flaws not checked/);
});

test('an edited seal is refused', () => {
  const dir = project('forged', false);
  seal(dir);
  const path = join(dir, 'preflight.seal');
  const good = JSON.parse(readFileSync(path, 'utf8'));
  const write = (s) => { writeFileSync(path, JSON.stringify(s)); return run(['verify', dir]); };
  assert.match(write({ ...good, files: { 'readme.md': good.files['readme.md'] } }).stdout, /does not|do not add up/);
  for (const name of ['../x', '/etc/passwd', 'a/../../x', 'C:\\x', '..\\x']) assert.equal(write({ ...good, files: { [name]: 'x' } }).status, 2, name);
  assert.equal(write({ ...good, sealVersion: 2 }).status, 2);
  const old = { ...good, sealedAt: '2026-01-01T00:00:00.000Z' };
  writeFileSync(path, JSON.stringify(old));
  assert.equal(run(['verify', dir]).status, 0);
  assert.equal(run(['verify', dir, '--max-age', '30']).status, 1);
  assert.throws(() => parseSeal('null'));
  assert.notEqual(digestOf(new Map([['a', 'b'], ['c', 'd']])), digestOf(new Map([['a', 'd'], ['c', 'b']])));
});

test('an SSH signature says who sealed it', (t) => {
  if (spawnSync('ssh-keygen', ['-?']).error) return t.skip('ssh-keygen is not installed');
  const dir = project('ssh');
  const key = join(root, 'id');
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', key]);
  const signers = join(root, 'signers');
  writeFileSync(signers, `ana@example.com ${readFileSync(`${key}.pub`, 'utf8')}`);
  seal(dir);
  assert.match(run(['verify', dir, '--signers', signers]).stdout, /not signed/);
  seal(dir, '--key', key);
  const ok = run(['verify', dir, '--signers', signers]);
  assert.equal(ok.status, 0, ok.stdout);
  assert.match(ok.stdout, /Signed by ana@example\.com/);
  const path = join(dir, 'preflight.seal');
  writeFileSync(path, readFileSync(path, 'utf8').replace('"broken"', '"quantum"'));
  assert.equal(run(['verify', dir, '--signers', signers]).status, 1);
});

test('a post-quantum signature says who sealed it', { skip: pq ? false : 'this Node.js has no ML-DSA' }, () => {
  const dir = project('pq');
  const key = join(root, 'pq-key');
  assert.equal(run(['keygen', key]).status, 0);
  assert.equal(run(['keygen', key]).status, 2, 'a key is never overwritten');
  assert.equal(run(['keygen', join(root, 'other')]).status, 0);
  seal(dir, '--key', key);
  assert.match(readFileSync(join(dir, 'preflight.seal.sig'), 'utf8'), /^ml-dsa-65 /);
  const ok = run(['verify', dir, '--public-key', `${key}.pub`]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /Signed by ml-dsa-65 key/);
  assert.equal(run(['verify', dir, '--public-key', join(root, 'other.pub')]).status, 1);
  writeFileSync(join(dir, 'src/app.js'), 'evil\n');
  seal(dir);
  assert.equal(run(['verify', dir]).status, 0);
  assert.equal(run(['verify', dir, '--public-key', `${key}.pub`]).status, 1, 'sealing again without the key is caught');
});
