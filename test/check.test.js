import { test } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyze } from '../docs/core.js';
import { checkSite } from '../src/site.js';
import { scanRepository } from '../src/repo.js';
import { probeGroup } from '../src/tls.js';

const publicPem = (type, options) => generateKeyPairSync(type, options).publicKey.export({ type: 'spki', format: 'pem' });

function selfSigned(newkey, extra = []) {
  const dir = mkdtempSync(join(tmpdir(), 'bq-'));
  try {
    execFileSync('openssl', ['req', '-x509', ...newkey, '-nodes', '-days', '30', '-subj', '/CN=localhost',
      '-keyout', join(dir, 'k'), '-out', join(dir, 'c'), ...extra], { stdio: 'pipe' });
    return { key: readFileSync(join(dir, 'k'), 'utf8'), cert: readFileSync(join(dir, 'c'), 'utf8') };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const titles = (report) => report.findings.map((f) => f.title).join(' | ');

test('RSA size is read correctly and short keys are broken', () => {
  const ok = analyze(publicPem('rsa', { modulusLength: 3072 }));
  assert.match(titles(ok), /RSA 3072-bit/);
  assert.equal(ok.findings[0].status, 'vulnerable');
  assert.equal(analyze(publicPem('rsa', { modulusLength: 1024 })).findings[0].status, 'broken');
});

test('elliptic-curve public keys are named', () => {
  assert.match(titles(analyze(publicPem('ec', { namedCurve: 'P-384' }))), /P-384/);
  assert.match(titles(analyze(publicPem('ed25519'))), /Ed25519/);
});

test('private keys are refused and not analysed', () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const report = analyze(privateKey.export({ type: 'pkcs8', format: 'pem' }));
  assert.deepEqual(report.findings.map((f) => f.status), ['private']);
});

test('a P-256 certificate authority gets the Chrome deadline', () => {
  const { cert } = selfSigned(['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256']);
  assert.match(titles(analyze(cert)), /Chrome deadline/);
});

test('SSH public keys', () => {
  const blob = Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.from([0, 0, 0, 32]), Buffer.alloc(32, 1)]);
  assert.equal(analyze(`ssh-ed25519 ${blob.toString('base64')} me@laptop`).findings[0].status, 'vulnerable');
});

test('config scan: hybrid groups are good, disabled items are ignored', () => {
  assert.deepEqual(analyze('ssl_conf_command Groups X25519MLKEM768;').findings.map((f) => f.status), ['safe']);
  assert.deepEqual(analyze('KexAlgorithms mlkem768x25519-sha256').findings.map((f) => f.status), ['safe']);
  assert.equal(analyze('SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1').findings.length, 0);
  assert.equal(analyze('ssl_protocols TLSv1.2 TLSv1.3;').findings.length, 0);
  assert.equal(analyze('ssl_protocols TLSv1 TLSv1.2;').findings[0].status, 'broken');
});

test('damaged input does not crash', () => {
  const report = analyze('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----');
  assert.equal(report.findings[0].status, 'info');
});

async function withServer(server, run) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try { return await run(server.address().port); } finally { server.close(); }
}

const credentials = () => selfSigned(['-newkey', 'rsa:2048']);
// Needs OpenSSL 3.5 or newer inside Node to act as a post-quantum server.
const hasPq = /^(3\.([5-9]|\d\d)|[4-9])\./.test(process.versions.openssl);

test('detects a server that offers post-quantum key exchange', { skip: !hasPq }, async () => {
  const server = tls.createServer({ ...credentials(), ecdhCurve: 'X25519MLKEM768:X25519' });
  server.on('tlsClientError', () => {});
  await withServer(server, async (port) => {
    const report = await checkSite('127.0.0.1', port);
    assert.match(titles(report), /Post-quantum key exchange is available/);
    assert.match(titles(report), /RSA 2048/);
  });
});

test('detects a server without it', async () => {
  const server = tls.createServer({ ...credentials(), ecdhCurve: 'X25519' });
  server.on('tlsClientError', () => {});
  await withServer(server, async (port) => {
    assert.match(titles(await checkSite('127.0.0.1', port)), /No post-quantum key exchange/);
  });
});

test('a server that is not speaking TLS counts as unsupported', async () => {
  const server = net.createServer((socket) => socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'));
  await withServer(server, async (port) => assert.equal(await probeGroup('127.0.0.1', port, 0x11ec), false));
});

test('repository scan: finds problems with the right line, skips what it should', () => {
  const dir = mkdtempSync(join(tmpdir(), 'bq-repo-'));
  try {
    mkdirSync(join(dir, 'src'));
    mkdirSync(join(dir, 'node_modules'));
    const key = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
    writeFileSync(join(dir, 'deploy.key'), key);
    writeFileSync(join(dir, 'src', 'a.js'), `const k = \`\n${key}\`;\nconst alg = 'RS256';\n`);
    writeFileSync(join(dir, 'node_modules', 'x.js'), 'RSA');
    writeFileSync(join(dir, 'README.md'), 'We talk about RSA here.');
    symlinkSync('/etc/hostname', join(dir, 'link'));
    const report = scanRepository(dir);
    assert.equal(report.scanned, 3);
    assert.equal(report.skippedFolders, 1);
    assert.equal(report.skippedFiles, 1);
    assert.equal(report.findings.filter((f) => f.title === 'Private key stored in the repository').length, 2);
    const rsa = report.findings.find((f) => f.title === 'RSA');
    assert.equal(rsa.file, 'src/a.js');
    const line = readFileSync(join(dir, 'src', 'a.js'), 'utf8').split('\n').findIndex((l) => l.includes('RS256')) + 1;
    assert.equal(rsa.detail, `Line ${line}.`);
    assert.ok(!report.findings.some((f) => f.file === 'README.md'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('repository scan rejects addresses that are not GitHub', () => {
  assert.throws(() => scanRepository('https://example.com/a/b'), /not a folder/);
  assert.throws(() => scanRepository('--upload-pack=x'), /not a folder/);
});
