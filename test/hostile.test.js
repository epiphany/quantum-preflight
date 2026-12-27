import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFile } from '../docs/report.js';

const MB = 1_000_000;
const fill = (unit) => unit.repeat(Math.ceil(MB / unit.length)).slice(0, MB);

test('hostile files cannot stall the scanner', () => {
  const cases = {
    'a.js': ['/*', '-----BEGIN A-----', 'ssl_protocols ', 'ssl_ciphers ', 'curl ', 'a', ' ', 'token= ', 'ML-KEM-', 'exec(`', '"', 'db.query(`select ', 'postgres://a:', '--dangerously-'],
    'a.py': ['"""\n', "'''\n", 'yaml.load(', 'torch.load(', '\\', '.execute("select ', '.execute(f"select '],
    'a.html': ['<!--'],
    'a.sh': ['curl -', 'curl -a ', 'curl x ', 'wget | '],
    '.github/workflows/a.yml': ['uses: a/', '${{ github.event.issue.'],
    'a.pub': ['ssh-rsa ', 'x '],
    'k.txt': ['-----BEGIN PRIVATE KEY-----', '-----BEGIN A PRIVATE KEY'],
    'b.pem': ['-----BEGIN A-----', '-----BEGIN CERTIFICATE-----\nMIIB', '-----BEGIN B-----\n"\n-----END B-----\n', '---- BEGIN SSH2 PUBLIC KEY ----', '-----BEGIN PGP PUBLIC KEY BLOCK-----\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n'],
    'c.conf': ['-----BEGIN CERTIFICATE-----\n', 'SSLProtocol '],
  };
  for (const [file, units] of Object.entries(cases)) {
    for (const unit of units) {
      const start = performance.now();
      scanFile(file, fill(unit));
      const ms = performance.now() - start;
      assert.ok(ms < 4000, `${file} ${JSON.stringify(unit)} took ${Math.round(ms)} ms`);
    }
  }
});

test('random and deeply nested data is read without errors or stalls', async () => {
  const { randomBytes } = await import('node:crypto');
  const { analyze } = await import('../docs/core.js');
  const start = performance.now();
  for (let i = 0; i < 1500; i++) {
    const body = Buffer.concat([Buffer.from(i % 2 ? [0x30, 0x80] : [0x30, 0x82, 0, 200]), randomBytes(200)]).toString('base64');
    for (const type of ['CERTIFICATE', 'CERTIFICATE REQUEST', 'PGP PUBLIC KEY BLOCK', 'PKCS7']) analyze(`-----BEGIN ${type}-----\n${body}\n-----END ${type}-----`);
  }
  const deep = Buffer.alloc(60000).fill(Buffer.from([0x30, 0x80])).toString('base64');
  analyze(`-----BEGIN PKCS7-----\n${deep}\n-----END PKCS7-----`);
  assert.ok(performance.now() - start < 20000);
});
