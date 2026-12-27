import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gateScripts, gateWorkflow, setup } from '../src/setup.js';
import { scanDirectory } from '../src/repo.js';

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'qp-setup-'));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), content);
  }
  return { dir, read: (name) => readFileSync(join(dir, name), 'utf8') };
}
const commit = 'a'.repeat(40);
const run = (dir, version = '1.2.3', more = {}) => setup(dir, { version, resolveCommit: () => commit, ...more });
const cli = (...args) => spawnSync(process.execPath, [join(import.meta.dirname, '../bin/quantum-preflight.js'), ...args], { encoding: 'utf8' });
const SHIP = 'on: push\njobs:\n  test:\n    runs-on: x\n  # ship it\n  deploy:\n    needs: test\n    runs-on: x\n    steps:\n      - run: npx wrangler deploy\n  notify:\n    runs-on: x\nenv:\n  A: 1\n';

test('the check goes in front of the deploy script and the rest of package.json stays as written', () => {
  const text = '{\n\t"files": ["a", "b"],\n\t"build": "not this",\n\t"scripts": { "x": "say \\"build\\": \\"no\\"", "build": "a && \\"b\\"" }\n}\n';
  const out = gateScripts(text, 'build', 'CHECK');
  assert.ok(out.includes('"files": ["a", "b"]') && out.includes('"build": "not this"'));
  assert.deepEqual(JSON.parse(out).scripts, { preflight: 'CHECK', x: 'say "build": "no"', build: 'npm run preflight && a && "b"' });
  const both = project({ 'package.json': '{"scripts":{"build":"b","deploy":"d"}}' });
  run(both.dir);
  const { scripts } = JSON.parse(both.read('package.json'));
  assert.deepEqual([scripts.build, scripts.deploy], ['b', 'npm run preflight && d']);
});

test('a failing check really stops the deployment', () => {
  const { dir, read } = project({ 'package.json': '{"scripts":{"deploy":"echo DEPLOYED"}}' });
  run(dir);
  for (const [code, out] of [[0, true], [1, false]]) {
    writeFileSync(join(dir, 'package.json'), read('package.json').replace(/"preflight": ?"[^"]+"/, `"preflight":"exit ${code}"`));
    const result = spawnSync('npm', ['run', 'deploy'], { cwd: dir, encoding: 'utf8', shell: process.platform === 'win32' });
    assert.equal(/^DEPLOYED/m.test(result.stdout), out);
    assert.equal(result.status === 0, out);
  }
});

test('every job of a deploy workflow waits, and unusual files are left alone', () => {
  const out = gateWorkflow(SHIP);
  assert.equal(out.match(/needs: preflight/g).length, 2);
  assert.match(out, /  test:\n    needs: preflight\n/);
  assert.match(out, /  deploy:\n    needs: test\n/);
  assert.match(out, /  preflight:\n    permissions:\n      contents: read\n    uses: \.\/\.github\/workflows\/quantum-preflight\.yml\n/);
  assert.equal(gateWorkflow(SHIP.replaceAll('\n', '\r\n')), out.replaceAll('\n', '\r\n'));
  for (const odd of ['jobs: { a: { runs-on: x } }', 'on: push', 'jobs:\n  a: { runs-on: x }\n', 'jobs:\n  preflight:\n    runs-on: x\n', 'jobs:\n', 'jobs:\n  a: &x\n    runs-on: x\n']) assert.equal(gateWorkflow(odd), null, odd);
});

test('GitHub, GitLab and others are found, and running it twice changes nothing more', () => {
  const { dir, read } = project({ '.github/workflows/ship.yml': SHIP, '.github/workflows/lint.yml': 'on: push\njobs:\n  lint:\n    runs-on: x\n', '.gitlab-ci.yml': 'deploy:\n  script: ./deploy\n', Dockerfile: 'FROM x\n', 'package.json': '{"scripts":{"build":"b"}}' });
  const first = run(dir);
  assert.deepEqual(first.files.sort(), ['.github/workflows/quantum-preflight.yml', '.github/workflows/ship.yml', '.gitlab-ci.yml', '.gitlab/quantum-preflight.yml', 'package.json']);
  assert.deepEqual(first.todo.map((t) => t.name), ['Dockerfile (Docker)']);
  assert.match(read('.github/workflows/quantum-preflight.yml'), new RegExp(`quantum-preflight@${commit} # v1\\.2\\.3`));
  assert.equal(scanDirectory(dir).findings.length, 0, 'what it writes passes the check');
  assert.deepEqual(run(dir).files, []);
  // A newer version updates its own files and pins, and nothing else.
  assert.deepEqual(run(dir, '1.3.0').files.sort(), ['.github/workflows/quantum-preflight.yml', '.gitlab/quantum-preflight.yml', 'package.json']);
  assert.match(read('package.json'), /v1\.3\.0\.tar\.gz/);
});

test('nothing is overwritten, and --print writes nothing', () => {
  const mine = project({ '.github/workflows/quantum-preflight.yml': 'name: mine\n', '.gitlab-ci.yml': 'include:\n  - local: a.yml\n', 'package.json': '{"scripts":{"preflight":"mine","build":"b"}}' });
  const result = run(mine.dir);
  assert.equal(mine.read('.github/workflows/quantum-preflight.yml'), 'name: mine\n');
  assert.equal(mine.read('package.json'), '{"scripts":{"preflight":"mine","build":"b"}}');
  assert.deepEqual(result.todo.map((t) => t.name), ['package.json', '.gitlab-ci.yml']);
  const dry = project({ 'package.json': '{"scripts":{"build":"b"}}', 'a.js': 'let x;' });
  assert.equal(cli('setup', dry.dir, '--print').status, 0);
  assert.equal(dry.read('package.json'), '{"scripts":{"build":"b"}}');
  assert.equal(cli('setup', dry.dir, '--fail-on', 'x; rm -rf .').status, 2);
  assert.throws(() => run(project({ 'package.json': '{' }).dir), /nothing was changed/);
  assert.match(run(project({ 'a.py': '' }).dir).todo[0].lines[0], /&& your-deploy-command/);
});

test('a lowest grade can be required', () => {
  const { dir } = project({ 'a.js': "generateKeyPairSync('rsa');" });
  assert.match(cli('check', dir).stdout, /PASSED \(grade C/);
  assert.equal(cli('check', dir, '--min-grade', 'C').status, 0);
  const low = cli('check', dir, '--min-grade', 'B');
  assert.equal(low.status, 1);
  assert.match(low.stdout, /Grade C, and B is needed/);
  assert.equal(cli('check', dir, '--min-grade', 'Z').status, 2);
  assert.equal(cli('check', project({ 'a.js': 'let x;' }).dir, '--min-grade', 'A').status, 0);
});

test('this project keeps a passing grade', () => {
  const report = scanDirectory(join(import.meta.dirname, '..'));
  assert.ok(['A', 'B'].includes(report.grade), `grade ${report.grade}: ${report.fixFirst.join(', ')}`);
});
