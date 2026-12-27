#!/usr/bin/env node
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { analyze } from '../docs/core.js';
import { counts, summarise } from '../docs/report.js';
import { checkSsh } from '../src/ssh.js';
import { toSarif } from '../src/sarif.js';
import { checkSite } from '../src/site.js';
import { scanRepository } from '../src/repo.js';

const USAGE = `Quantum Preflight: is your encryption ready for quantum computers?

  quantum-preflight repo owner/name        (a GitHub repository, or a folder: quantum-preflight repo .)
  quantum-preflight site example.com [more.example.org:8443]
  quantum-preflight ssh host.example.com[:22]
  quantum-preflight file server.crt id_ed25519.pub nginx.conf

  --json     machine-readable output
  --strict   exit 1 on confirmed problems outside test code (for CI)
  --no-ignore  with repo: disregard ignore files and marks (for code you do not trust)
  --sarif F  with repo: also write results for GitHub's Security tab

Only check servers you run or are allowed to test.`;

// Certificates and error messages come from strangers: keep control codes off the terminal.
const clean = (text) => String(text).replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { json: { type: 'boolean' }, strict: { type: 'boolean' }, sarif: { type: 'string' }, 'no-ignore': { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
  });
  const [command, ...targets] = positionals;
  if (values.help || !['repo', 'site', 'ssh', 'file'].includes(command) || targets.length === 0) {
    console.log(USAGE);
    return values.help ? 0 : 2;
  }

  const reports = [];
  let failed = false;
  for (const target of targets) {
    try {
      if (command === 'repo') {
        reports.push(scanRepository(target, { useIgnores: !values['no-ignore'] }));
      } else if (command === 'ssh') {
        const url = new URL(`ssh://${target.replace(/^ssh:\/\//, '')}`);
        reports.push(await checkSsh(url.hostname.replace(/^\[|\]$/g, ''), Number(url.port || 22)));
      } else if (command === 'site') {
        const url = new URL(target.includes('://') ? target : `https://${target}`);
        reports.push(await checkSite(url.hostname.replace(/^\[|\]$/g, ''), Number(url.port || 443)));
      } else {
        if (statSync(target).size > 2_000_000) throw new Error('file is larger than 2 MB');
        reports.push({ target, ...summarise(analyze(readFileSync(target, 'utf8'), { filename: target }).findings) });
      }
    } catch (error) {
      failed = true;
      console.error(`${clean(target)}: ${clean(error.message || error.code)}`);
    }
  }

  if (values.sarif) {
    const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    writeFileSync(values.sarif, JSON.stringify(toSarif(reports, version), null, 2));
  }

  if (values.json) console.log(JSON.stringify(reports, null, 2));
  else {
    for (const report of reports) {
      console.log(`\n${clean(report.target)}: ${report.grade ? `grade ${report.grade}, ` : ''}${report.verdict}`);
      if (command === 'repo') {
        console.log(`  ${report.scanned} files read, ${report.skippedFiles} files and ${report.skippedFolders} folders skipped, ${report.ignoredFiles} ignored, ${report.silencedLines} silence marks`);
      }
      if (report.fixFirst.length) console.log(`  Fix first: ${report.fixFirst.map(clean).join(' | ')}`);
      for (const f of report.findings) {
        console.log(`  [${f.status.toUpperCase()}${f.confidence === 'low' ? ', possible' : ''}${f.test ? ', test code' : ''}] ${f.file ? `${clean(f.file)}: ` : ''}${clean(f.title)}`);
        console.log(`      ${clean(f.detail)}`);
        if (f.fix) console.log(`      Fix: ${clean(f.fix)}`);
      }
    }
  }
  if (failed) return 2;
  const bad = reports.some((r) => r.findings.some(counts));
  return values.strict && bad ? 1 : 0;
}

process.exitCode = await main().catch((error) => { console.error(clean(error.message)); return 2; });
