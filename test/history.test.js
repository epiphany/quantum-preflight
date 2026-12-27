import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanHistory, scanHistoryOf } from '../src/history.js';

const root = mkdtempSync(join(tmpdir(), 'qp-history-'));
after(() => rmSync(root, { recursive: true, force: true }));
const dir = join(root, 'project');
mkdirSync(join(dir, 'test'), { recursive: true });
const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args], { cwd: dir, encoding: 'utf8', stdio: 'pipe' });
const commit = (message) => { git('add', '-A'); git('commit', '-q', '-m', message); return git('rev-parse', '--short', 'HEAD').trim(); };
const put = (name, data) => writeFileSync(join(dir, name), data);
const key = (format) => generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format });
const token = ['AKIA', 'Q7W3E9R2T5Y8U1I4'].join('');
const bin = join(import.meta.dirname, '../bin/quantum-preflight.js');
const run = () => spawnSync('node', [bin, 'history', '.'], { cwd: dir, encoding: 'utf8' });

test('secrets that were deleted, on other branches or in binary files are found with their commit', () => {
  git('init', '-q', '-b', 'main');
  put('clean.js', 'let x;');
  commit('start');
  assert.equal(scanHistory(dir).findings.length, 0);

  put('deploy key é.pem', key('pem'));
  const added = commit('oops');
  git('checkout', '-q', '-b', 'side');
  put('k.der', key('der'));
  commit('binary, on a branch');
  git('checkout', '-q', 'main');
  git('rm', '-q', 'deploy key é.pem');
  put('live.env', token);
  put('test/a.pem', key('pem'));
  put('big.txt', 'x'.repeat(1_000_001));
  commit('removed one, added others');

  const report = scanHistory(dir);
  const found = Object.fromEntries(report.findings.map((f) => [f.file, f]));
  assert.deepEqual(Object.keys(found).sort(), ['deploy key é.pem', 'k.der', 'live.env', 'test/a.pem']);
  assert.equal(found['deploy key é.pem'].commit, added);
  assert.equal(found['deploy key é.pem'].current, false);
  assert.equal(found['live.env'].current, true);
  assert.equal(found['test/a.pem'].confidence, 'low');
  assert.equal(report.tooLarge, 1);
});

test('revoked secrets are accepted by ID, with a note', () => {
  const stopped = run();
  assert.equal(stopped.status, 1);
  assert.match(stopped.stdout, /secrets in 3 file versions/);
  assert.ok(!stopped.stdout.includes(token));
  const ids = scanHistory(dir).findings.filter((f) => !f.test).map((f) => f.id);
  put('crypto.revoked', `# replaced\n${ids.map((id) => `${id} Replaced on 2027-01-04`).join('\n')}\n`);
  const passed = run();
  assert.equal(passed.status, 0);
  assert.match(passed.stdout, /3 marked as revoked/);
  put('crypto.revoked', ids[0]);
  assert.equal(run().status, 2, 'an ID without a note is refused');
  rmSync(join(dir, 'crypto.revoked'));
});

test('a partial clone is refused, not half checked', () => {
  execFileSync('git', ['clone', '-q', '--depth', '1', `file://${dir}`, join(root, 'shallow')], { stdio: 'pipe' });
  assert.throws(() => scanHistory(join(root, 'shallow')), /only part of the history/);
  assert.throws(() => scanHistoryOf(root), /not a git repository/);
  assert.throws(() => scanHistoryOf('--upload-pack=x'), /not a folder/);
  assert.throws(() => scanHistoryOf('https://example.com/a/b'), /not a folder/);
});
