#!/usr/bin/env node
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { analyze } from '../docs/core.js';
import { counts, summarise } from '../docs/report.js';
import { openKeyFile } from '../src/keyfile.js';
import { checkSsh } from '../src/ssh.js';
import { toSarif } from '../src/sarif.js';
import { checkSite } from '../src/site.js';
import { scanDirectory, scanRepository } from '../src/repo.js';
import { blockers, installHook } from '../src/gate.js';

const USAGE = `Quantum Preflight: is your encryption ready for quantum computers?

  Before you deploy:
  quantum-preflight check [folder]         (exit 1 stops the release)
  quantum-preflight install-hook           (run that check before every git push)

  quantum-preflight repo owner/name        (a GitHub repository, or a folder: quantum-preflight repo .)
  quantum-preflight site example.com [more.example.org:8443]
  quantum-preflight ssh host.example.com[:22]
  quantum-preflight file server.crt keystore.p12 id_ed25519.pub nginx.conf

  --fail-on L  with check: secrets, broken (default), warning or quantum
  --json     machine-readable output
  --strict   exit 1 on confirmed problems outside test code (for CI)
  --no-ignore  with repo: disregard ignore files and marks (for code you do not trust)
  --sarif F  with repo: also write results for GitHub's Security tab

Only check servers you run or are allowed to test.`;

// Certificates and error messages come from strangers: keep control codes off the terminal.
const clean = (text) => String(text).replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');

// Fails closed: anything that stops the scan from happening also stops the release.
function check(folder, values) {
  const level = values['fail-on'] ?? 'broken';
  const report = { target: folder, ...scanDirectory(folder, { useIgnores: !values['no-ignore'] }) };
  const closed = report.findings.filter((f) => f.unopened);
  if (!report.scanned) {
    const names = closed.map((f) => `\n  Not opened: ${clean(f.file)}: ${clean(f.detail)}`).join('');
    throw new Error(`no readable files in ${folder}, so nothing was checked${names}`);
  }
  const stop = blockers(report.findings, level);
  if (values.sarif) writeSarif(values.sarif, [report]);
  if (values.json) console.log(JSON.stringify({ passed: !stop.length, failOn: level, ...report }, null, 2));
  else {
    for (const f of stop) {
      console.log(`  ${clean(f.file)}: ${clean(f.title)}\n      ${clean(f.detail)}${f.fix ? `\n      Fix: ${clean(f.fix)}` : ''}`);
    }
    for (const f of closed.filter((c) => !stop.includes(c))) console.log(`  Not opened: ${clean(f.file)}: ${clean(f.detail)}`);
    const others = report.findings.filter((f) => counts(f) && !stop.includes(f)).length;
    console.log(`\nQuantum Preflight: ${stop.length ? `STOPPED, ${stop.length} to fix before release` : 'PASSED'} (${report.scanned} files, fail-on ${level}${closed.length ? `, ${closed.length} key ${closed.length === 1 ? 'file' : 'files'} not opened` : ''})`);
    if (others) console.log(`${others} lower-priority findings. See them with: quantum-preflight repo ${clean(folder)}`);
  }
  return stop.length ? 1 : 0;
}

function writeSarif(path, reports) {
  const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  writeFileSync(path, JSON.stringify(toSarif(reports, version), null, 2));
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { json: { type: 'boolean' }, strict: { type: 'boolean' }, sarif: { type: 'string' }, 'no-ignore': { type: 'boolean' }, 'fail-on': { type: 'string' }, help: { type: 'boolean', short: 'h' } },
  });
  const [command, ...targets] = positionals;
  if (!values.help && command === 'install-hook') {
    console.log(`Installed ${installHook()}\nEvery git push is now checked first.`);
    return 0;
  }
  if (!values.help && command === 'check') return check(targets[0] ?? '.', values);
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
        const data = readFileSync(target);
        const { findings } = openKeyFile(data, { filename: target }) ?? analyze(data.toString('utf8'), { filename: target });
        reports.push({ target, ...summarise(findings) });
      }
    } catch (error) {
      failed = true;
      console.error(`${clean(target)}: ${clean(error.message || error.code)}`);
    }
  }

  if (values.sarif) writeSarif(values.sarif, reports);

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

process.exitCode = await main().catch((error) => { console.error(error.message.split('\n').map(clean).join('\n')); return 2; });
