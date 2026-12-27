import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { RULEBOOKS, accepts } from '../docs/rules.js';
import { assess, examples } from '../docs/plan.js';
import { parseCsv, toCsv } from '../src/kit.js';
import { counts, scanFile } from '../docs/report.js';
import { scanDirectory } from '../src/repo.js';

const now = new Date('2026-12-27');
const cli = (...args) => spawnSync(process.execPath, [join(import.meta.dirname, '..', 'bin', 'quantum-preflight.js'), 'comply', ...args], { encoding: 'utf8' });
function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'qp-comply-'));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), content);
  }
  return dir;
}
const state = (result, id) => result.actions.find((a) => a.id === id)?.state;

test('every rulebook is complete and its dates are in order', () => {
  for (const [id, r] of Object.entries(RULEBOOKS)) {
    for (const d of [r.high.exchangeBy, r.high.signatureBy, r.rest.exchangeBy, r.rest.signatureBy, ...r.milestones.map((m) => m[0])]) assert.ok(new Date(d).toISOString().startsWith(d), `${id} ${d}`);
    assert.ok(r.high.exchangeBy <= r.rest.exchangeBy && r.high.signatureBy <= r.rest.signatureBy, id);
    assert.deepEqual(r.milestones.map((m) => m[0]), r.milestones.map((m) => m[0]).sort(), id);
  }
});

test('each rulebook judges algorithms by its own list', () => {
  const judge = (id, ...names) => names.map((n) => accepts(RULEBOOKS[id], n)).join(' ');
  assert.equal(judge('cnsa-2.0', 'X25519MLKEM768', 'ML-KEM-1024', 'SecP384r1MLKEM1024', 'mlDsa65', 'ML_DSA_87', 'SLH-DSA-SHA2-128s', 'XMSS', 'ML-KEM'), 'no ok ok no ok no ok unclear');
  assert.equal(judge('nist', 'X25519MLKEM768', 'ML-DSA-44', 'SLH-DSA', 'ML-KEM', 'HQC-128', 'sntrup761x25519-sha512'), 'ok ok ok ok no no');
  assert.equal(judge('australia', 'ML-KEM-768', 'SLH-DSA', 'ML-DSA-87'), 'no unclear ok');
});

test('the same code gets different answers from different rulebooks', () => {
  const report = scanDirectory(project({ 'n.conf': 'ssl_ecdh_curve X25519;', 'a.js': "generateKeyPairSync('rsa'); const k = 'X25519MLKEM768';" }));
  const run = (options) => assess(report, { now, ...options });
  const nist = run({ rule: 'nist', secretForYears: 0 });
  assert.deepEqual(['EXCHANGE', 'SIGNATURE', 'LEVEL'].map((id) => state(nist, id)), ['todo', 'todo', undefined]);
  const nsa = run({ rule: 'cnsa-2.0', secretForYears: 10 });
  assert.deepEqual(['EXCHANGE', 'SIGNATURE', 'LEVEL'].map((id) => state(nsa, id)), ['overdue', 'todo', 'todo']);
  assert.match(nsa.actions.find((a) => a.id === 'EXCHANGE').how.join(), /nginx.*SecP384r1MLKEM1024/);
  assert.match(nist.actions.find((a) => a.id === 'EXCHANGE').how.join(), /X25519MLKEM768/);
  assert.equal(run({ rule: 'uk', high: false }).policy.exchangeBy, '2035-12-31');
  assert.equal(state(run({ rule: 'uk' }), 'LIFETIME'), 'todo');
  assert.ok(nist.actions.filter((a) => a.state === 'confirm').length >= 8, 'what a scan cannot see is always listed');
});

test('examples match the software and the rulebook, and the Node.js one runs', async (t) => {
  const code = (kind, file, rule) => examples(kind, [file], RULEBOOKS[rule]).map((e) => e.code).join();
  assert.match(code('exchange', 'nginx.conf', 'nist'), /ssl_ecdh_curve X25519MLKEM768:X25519;/);
  assert.match(code('exchange', 'nginx.conf', 'cnsa-2.0'), /ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;/);
  assert.match(code('signature', 'a.go', 'cnsa-2.0'), /MLDSA87/);
  assert.equal(code('signature', 'a.unknown', 'nist'), '');
  // What is recommended must itself pass the check, whichever rulebook it is for.
  for (const file of ['nginx.conf', 'httpd.conf', 'sshd_config', 'a.go', 'a.js', 'a.py', 'A.java']) {
    for (const id of Object.keys(RULEBOOKS)) for (const kind of ['exchange', 'signature']) {
      const bad = scanFile(file, code(kind, file, id)).filter((f) => counts(f) && f.status === 'broken');
      assert.deepEqual(bad, [], `${file} ${id} ${kind}`);
    }
  }
  try { generateKeyPairSync('ml-dsa-65'); } catch { return t.skip('needs a Node.js with ML-DSA'); }
  for (const id of ['nist', 'cnsa-2.0']) {
    const body = code('signature', 'a.js', id).replace(/^import .*$/m, '');
    const run = new Function('generateKeyPairSync', 'sign', 'verify', 'message', `${body}\nreturn valid;`);
    assert.equal(run(generateKeyPairSync, sign, verify, Buffer.from('x')), true);
  }
});

test('advice for certificates does not send a public website to ML-DSA', () => {
  const report = { findings: [{ file: 'tls/site.pem', area: 'crypto', status: 'vulnerable', confidence: 'high', title: 'Certificate 1 key. RSA 2048-bit: a large quantum computer could break this' }] };
  assert.match(assess(report, { now }).actions.find((a) => a.id === 'SIGNATURE').how.join(), /Browsers do not accept/);
});

test('the plan is written, and keeps what people add', () => {
  const dir = project({ 'src/[x](http://evil)<b>.js': "generateKeyPairSync('rsa')", '=cmd.js': "generateKeyPairSync('ec')", '.github/workflows/ci.yml': 'uses: epiphany/quantum-preflight@v1' });
  const out = join(dir, 'pqc-plan');
  assert.equal(cli(dir, '--for', 'uk', '--out', out).status, 0);
  const read = (name) => readFileSync(join(out, name), 'utf8');
  assert.doesNotMatch(read('README.md'), /\]\(http|<b>/);
  const actions = parseCsv(read('actions.csv'));
  assert.equal(actions.find((a) => a.ID === 'GATE').State, 'Clear');
  const edited = actions.map((a) => (a.ID === 'SUPPLIERS' ? { ...a, Owner: 'Zoë', Evidence: 'letter; signed' } : a));
  // Saved by a spreadsheet that uses semicolons.
  const cell = (v) => `"${v.replaceAll('"', '""')}"`;
  const columns = Object.keys(actions[0]);
  writeFileSync(join(out, 'actions.csv'), [columns, ...edited.map((r) => columns.map((c) => r[c]))].map((r) => r.map(cell).join(';')).join('\r\n'));
  assert.equal(cli(dir, '--for', 'cnsa-2.0', '--out', out).status, 0);
  const kept = parseCsv(read('actions.csv')).find((a) => a.ID === 'SUPPLIERS');
  assert.deepEqual([kept.Owner, kept.Evidence], ['Zoë', 'letter; signed']);
  assert.ok(parseCsv(read('inventory.csv')).some((r) => r.Where === "'=cmd.js"));
  assert.equal(scanDirectory(dir).findings.filter((f) => f.file.startsWith('pqc-plan/')).length, 0, 'the plan itself is not a finding');
});

test('nothing is overwritten that this tool did not write or cannot read', () => {
  const dir = project({ 'a.js': 'let x;', 'mine/README.md': '# Mine', 'bad/actions.csv': 'Name,Owner\nx,y\n' });
  for (const [folder, file] of [['mine', 'README.md'], ['bad', 'actions.csv']]) {
    const before = readFileSync(join(dir, folder, file), 'utf8');
    const run = cli(dir, '--out', join(dir, folder));
    assert.equal(run.status, 2, run.stdout);
    assert.equal(readFileSync(join(dir, folder, file), 'utf8'), before);
  }
  assert.equal(cli(dir, '--for', 'constructor').status, 2);
  const strict = cli(dir, '--strict');
  assert.equal(strict.status, 1);
  assert.doesNotMatch(strict.stdout, /by $/m);
  assert.equal(toCsv(['ID'], []), 'ID\n');
});
