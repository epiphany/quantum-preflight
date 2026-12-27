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
