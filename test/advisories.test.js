import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { asked } from './osv-stub.js';
import { cvss3, findFlaws } from '../src/advisories.js';

const root = mkdtempSync(join(tmpdir(), 'qp-osv-'));
after(() => rmSync(root, { recursive: true, force: true }));
const dep = (type, name, version, more = {}) => ({ type, name, version, file: 'lock', test: false, ...more });
const run = (args, env = {}) => spawnSync(process.execPath, ['--import', new URL('./osv-stub.js', import.meta.url).href, new URL('../bin/quantum-preflight.js', import.meta.url).pathname, ...args], { encoding: 'utf8', env: { ...process.env, ...env } });
const npm = (packages) => JSON.stringify({ packages: Object.fromEntries(Object.entries(packages).map(([n, version]) => [`node_modules/${n}`, { version }])) });

test('flaws are graded, merged and given one version to update to', async () => {
  const { findings, packages, unversioned } = await findFlaws([
    dep('npm', 'elliptic', '6.5.0'), dep('npm', 'elliptic', '6.5.0'), dep('npm', 'lodash', '4.17.20'), dep('npm', 'left-pad', '1.3.0'), dep('npm', 'jsonwebtoken', '8.0.0'), dep('npm', 'loose', null), dep('npm', 'lodash', null),
  ]);
  assert.equal(packages, 4);
  assert.deepEqual(unversioned, ['loose']);
  const of = (id) => findings.find((f) => f.advisory.id === id);
  assert.equal(findings.length, 4, 'a withdrawn advisory is left out');
  assert.equal(of('GHSA-vjh7-7g9h-fjfh').status, 'broken');
  assert.equal(of('GHSA-r9p9-mrjm-926w').status, 'broken', 'a moderate flaw in cryptography stops');
  assert.match(of('GHSA-r9p9-mrjm-926w').title, /^Known flaw in cryptography: elliptic 6\.5\.0$/);
  assert.equal(of('GHSA-r9p9-mrjm-926w').fix, 'Update it to 6.6.1 or later.');
  assert.equal(of('GHSA-848j-6mx2-7j84').status, 'warning', 'a low one warns');
  assert.match(of('GHSA-848j-6mx2-7j84').fix, /No fixed version/);
  assert.equal(of('GHSA-29mw-wpgm-hmr9').status, 'warning', 'a moderate flaw elsewhere warns');
  assert.match(of('GHSA-29mw-wpgm-hmr9').title, /in a package/);
});

test('a post-quantum library with a flaw is not treated as safe', async () => {
  const { findings } = await findFlaws([dep('cargo', 'pqc_kyber', '0.7.1')]);
  assert.deepEqual(findings.map((f) => [f.advisory.id, f.status]), [['GHSA-x5j2-g63m-f8g4', 'broken'], ['RUSTSEC-2026-0290', 'broken'], ['RUSTSEC-2026-0289', 'warning']]);
  assert.match(findings[0].detail, /KyberSlash/);
  assert.match(findings[2].title, /^No longer maintained/);
});

test('names and versions are sent the way osv.dev writes them, and nothing else is', async () => {
  asked.length = 0;
  await findFlaws([dep('maven', 'org.bouncycastle/bcprov-jdk18on', '1.79'), dep('golang', 'github.com/golang-jwt/jwt/v5', 'v5.2.1', { file: 'secret-project/go.mod' }), dep('composer', 'firebase/php-jwt', 'v6.0.0')]);
  assert.deepEqual(asked, [
    { package: { ecosystem: 'Maven', name: 'org.bouncycastle:bcprov-jdk18on' }, version: '1.79' },
    { package: { ecosystem: 'Go', name: 'github.com/golang-jwt/jwt/v5' }, version: '5.2.1' },
    { package: { ecosystem: 'Packagist', name: 'firebase/php-jwt' }, version: '6.0.0' },
  ]);
  asked.length = 0;
  await findFlaws(Array.from({ length: 2300 }, (_, i) => dep('npm', `p${i}`, '1.0.0')));
  assert.equal(asked.length, 2300);
});

test('CVSS 3 scores match the published ones', () => {
  for (const [vector, score] of [['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8], ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10], ['CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
    ['CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', 5.9], ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8], ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0], ['nonsense', null]]) assert.equal(cvss3(vector), score, vector);
});

test('check --advisories stops, accepts dated exceptions, and fails closed', () => {
  const list = (packages) => writeFileSync(join(root, 'package-lock.json'), npm(packages));
  list({ 'pqc': '1.0.0', elliptic: '6.5.0' });
  assert.equal(run(['check', root]).status, 0, 'nothing is looked up unless asked');
  const stopped = run(['check', root, '--advisories']);
  assert.equal(stopped.status, 1, stopped.stderr);
  assert.match(stopped.stdout, /Known flaw in cryptography: elliptic 6\.5\.0[\s\S]*Fix: Update it to 6\.6\.1/);
  assert.equal(run(['audit', root]).status, 1);

  const down = run(['check', root, '--advisories'], { OSV_DOWN: '1' });
  assert.equal(down.status, 2);
  assert.match(down.stderr, /could not be looked up at osv\.dev: it answered 403/);

  run(['lock', root]);
  const lockFile = join(root, 'crypto.lock');
  const lock = JSON.parse(readFileSync(lockFile, 'utf8'));
  const soon = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
  const accept = (more) => { writeFileSync(lockFile, JSON.stringify({ ...lock, accepted: ['GHSA-vjh7-7g9h-fjfh', 'GHSA-r9p9-mrjm-926w'].map((id) => ({ id, reason: 'only verifies', until: soon, ...more })) })); return run(['check', root, '--advisories']); };
  const accepted = accept({});
  assert.equal(accepted.status, 0, accepted.stdout);
  assert.match(accepted.stdout, /2 known flaws accepted/);
  run(['lock', root]);
  assert.equal(run(['check', root, '--advisories']).status, 0, 'lock keeps what was accepted');
  assert.equal(accept({ reason: ' ' }).status, 1);
  assert.equal(accept({ until: '2020-01-01' }).status, 1);
  assert.equal(accept({ until: '2099-01-01' }).status, 1);

  list({ 'cxp-jquery': '1.0.0' });
  writeFileSync(lockFile, JSON.stringify({ ...lock, accepted: [{ id: 'MAL-2021-1', reason: 'fine', until: soon }] }));
  const malicious = run(['check', root, '--advisories']);
  assert.equal(malicious.status, 1);
  assert.match(malicious.stdout, /Malicious package: cxp-jquery/);

  writeFileSync(join(root, 'package-lock.json'), '{');
  assert.equal(run(['check', root, '--advisories']).status, 2, 'an unreadable list cannot pass');
});
