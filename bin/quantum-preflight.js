#!/usr/bin/env node
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { analyze, decodeText } from '../docs/core.js';
import { LOCK_FILE, POLICIES, checkLock, formatLock, makeLock, parseLock, toCbom } from '../docs/lock.js';
import { counts, summarise } from '../docs/report.js';
import { REVOKED_FILE, scanHistoryOf } from '../src/history.js';
import { openKeyFile } from '../src/keyfile.js';
import { lockSigner, signLock } from '../src/signature.js';
import { checkSsh } from '../src/ssh.js';
import { toSarif } from '../src/sarif.js';
import { checkSite } from '../src/site.js';
import { scanDirectory, scanRepository } from '../src/repo.js';
import { blockers, installHook } from '../src/gate.js';

const USAGE = `Quantum Preflight: is your encryption ready for quantum computers?

  Before you deploy:
  quantum-preflight check [folder]         (exit 1 stops the release)
  quantum-preflight install-hook           (run that check before every git push)

  Keep a record that stops the build when it changes:
  quantum-preflight lock [folder] [--secret-for 10]   (write or update crypto.lock; 10 is how many years your data must stay secret)
  quantum-preflight sign [folder] --key ~/.ssh/id_ed25519   (approve it as a person)
  quantum-preflight cbom owner/name        (CycloneDX cryptography inventory, or a folder: quantum-preflight cbom .)

  quantum-preflight history owner/name     (secrets in every past version, or a folder: quantum-preflight history .)
  quantum-preflight repo owner/name        (a GitHub repository, or a folder: quantum-preflight repo .)
  quantum-preflight site example.com [more.example.org:8443]
  quantum-preflight ssh host.example.com[:22]
  quantum-preflight file server.crt keystore.p12 id_ed25519.pub nginx.conf

  --fail-on L  with check: secrets, broken (default), warning or quantum
  --dates D    with lock: nist (default, 2035) or us-federal (2030 and 2031)
  --signers F  with check: who may sign crypto.lock (default: crypto.signers in the folder)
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
  const lock = lockState(folder, report, values);
  const stop = [...blockers(report.findings, level), ...lock.problems];
  if (values.sarif) writeSarif(values.sarif, [report]);
  if (values.json) console.log(JSON.stringify({ passed: !stop.length, failOn: level, ...report, lock }, null, 2));
  else {
    for (const f of stop) {
      console.log(`  ${clean(f.file)}: ${clean(f.title)}\n      ${clean(f.detail)}${f.fix ? `\n      Fix: ${clean(f.fix)}` : ''}`);
    }
    for (const f of closed.filter((c) => !stop.includes(c))) console.log(`  Not opened: ${clean(f.file)}: ${clean(f.detail)}`);
    const others = report.findings.filter((f) => counts(f) && !stop.includes(f)).length;
    console.log(`\nQuantum Preflight: ${stop.length ? `STOPPED, ${stop.length} to fix before release` : 'PASSED'} (${report.scanned} files, fail-on ${level}${closed.length ? `, ${closed.length} key ${closed.length === 1 ? 'file' : 'files'} not opened` : ''})`);
    if (lock.summary) console.log(clean(lock.summary));
    for (const note of lock.notes) console.log(clean(note));
    if (others) console.log(`${others} lower-priority findings. See them with: quantum-preflight repo ${clean(folder)}`);
  }
  return stop.length ? 1 : 0;
}

// What crypto.lock says about this scan. Without a lock or a list of signers there is nothing to enforce.
function lockState(folder, report, values) {
  const path = join(folder, LOCK_FILE);
  const signers = values.signers ?? join(folder, 'crypto.signers');
  const mustSign = values.signers !== undefined || existsSync(signers);
  if (mustSign && !existsSync(signers)) throw new Error(`the list of signers was not found: ${signers}`);
  const problem = (title, detail, fix) => ({ status: 'broken', confidence: 'high', area: 'lock', file: LOCK_FILE, title, detail, fix });
  if (!existsSync(path)) {
    return { problems: mustSign ? [problem('crypto.lock is missing', 'This project has a list of signers but no lock for them to sign.', 'Restore it, or run "quantum-preflight lock" and have it signed.')] : [], notes: [] };
  }
  const text = readFileSync(path, 'utf8');
  const result = checkLock(parseLock(text), report, { silences: !values['no-ignore'] });
  let signer = null;
  if (mustSign) {
    const signature = `${path}.sig`;
    signer = existsSync(signature) ? lockSigner(text, readFileSync(signature), signers) : null;
    if (!signer) {
      result.problems.push(problem('crypto.lock is not signed by an allowed person', 'It changed after it was signed, was signed by someone not on the list, or was never signed.',
        'Someone on the list should read the change, then run: quantum-preflight sign --key their-key'));
    }
  }
  const summary = `crypto.lock: ${result.left} quantum-vulnerable ${result.left === 1 ? 'use' : 'uses'} left${result.next ? `, next date ${result.next}` : ''}${signer ? `, signed by ${signer}` : ''}`;
  return { ...result, signer, summary };
}

function history(target, values) {
  const report = scanHistoryOf(target);
  const solid = report.findings.filter(counts);
  if (values.json) {
    console.log(JSON.stringify({ passed: !solid.length, ...report }, null, 2));
    return solid.length ? 1 : 0;
  }
  for (const f of report.findings) {
    const where = f.current ? 'still in the latest version' : 'deleted, but still in the history';
    console.log(`  ${clean(f.file)}: ${clean(f.title)}${counts(f) ? '' : ' (test code)'}`);
    console.log(`      ${where}${f.commit ? `, added ${f.date} in ${f.commit}` : ''}\n      ID ${f.id}`);
  }
  if (solid.length) {
    console.log(`\nReplace each secret first. Removing it from the history does not help anyone who already has a copy.\nOnce it is useless, add its ID and a note to ${REVOKED_FILE}.`);
  }
  const places = new Set(solid.map((f) => f.id)).size;
  console.log(`\nHistory: ${solid.length ? `STOPPED, secrets in ${places} file ${places === 1 ? 'version' : 'versions'}` : 'PASSED'} (${report.versions} file versions read, ${report.tooLarge} over 1 MB skipped, ${report.accepted} marked as revoked)`);
  return solid.length ? 1 : 0;
}

function writeLock(folder, values) {
  const path = join(folder, LOCK_FILE);
  const old = existsSync(path) ? parseLock(readFileSync(path, 'utf8')) : null;
  const years = values['secret-for'] === undefined ? undefined : Number(values['secret-for']);
  if (years !== undefined && !(values['secret-for'].trim() && years >= 0 && years <= 100)) throw new Error('--secret-for needs a number of years from 0 to 100');
  if (values.dates !== undefined && !Object.hasOwn(POLICIES, values.dates)) throw new Error(`--dates must be one of: ${Object.keys(POLICIES).join(', ')}`);
  const report = scanDirectory(folder);
  if (!report.scanned) throw new Error(`no readable files in ${folder}, so there is nothing to record`);
  const lock = makeLock(report, { old, secretForYears: years, dates: values.dates });
  writeFileSync(path, formatLock(lock));
  const vulnerable = lock.uses.filter((u) => u.kind !== 'post-quantum');
  const blank = vulnerable.filter((u) => !u.reason?.trim());
  console.log(`${old ? 'Updated' : 'Created'} ${clean(path)}: ${vulnerable.length} quantum-vulnerable and ${lock.uses.length - vulnerable.length} post-quantum entries.`);
  for (const u of blank) console.log(`  Needs a reason: ${clean(u.file)}: ${clean(u.use)}`);
  const broken = report.findings.filter((f) => counts(f) && f.status === 'broken').length;
  if (broken) console.log(`${broken} ${broken === 1 ? 'finding is' : 'findings are'} broken today. The lock does not excuse them, so check will still stop.`);
  if (existsSync(join(folder, 'crypto.signers'))) console.log('Someone on the signers list now has to approve it: quantum-preflight sign --key their-key');
  return 0;
}

const version = () => JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

function writeSarif(path, reports) {
  writeFileSync(path, JSON.stringify(toSarif(reports, version()), null, 2));
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { json: { type: 'boolean' }, strict: { type: 'boolean' }, sarif: { type: 'string' }, 'no-ignore': { type: 'boolean' }, 'fail-on': { type: 'string' }, 'secret-for': { type: 'string' }, signers: { type: 'string' }, key: { type: 'string' }, dates: { type: 'string' }, help: { type: 'boolean', short: 'h' } },
  });
  const [command, ...targets] = positionals;
  if (!values.help && command === 'install-hook') {
    console.log(`Installed ${installHook()}\nEvery git push is now checked first.`);
    return 0;
  }
  if (!values.help && command === 'check') return check(targets[0] ?? '.', values);
  if (!values.help && command === 'lock') return writeLock(targets[0] ?? '.', values);
  if (!values.help && command === 'sign') {
    if (!values.key) throw new Error('say which SSH key to sign with: --key ~/.ssh/id_ed25519');
    const path = join(targets[0] ?? '.', LOCK_FILE);
    const text = readFileSync(path, 'utf8');
    parseLock(text);
    writeFileSync(`${path}.sig`, signLock(text, values.key));
    console.log(`Signed. Commit ${clean(path)} and ${clean(path)}.sig together.`);
    return 0;
  }
  if (!values.help && command === 'history') return history(targets[0] ?? '.', values);
  if (!values.help && command === 'cbom') {
    const report = scanRepository(targets[0] ?? '.', { useIgnores: !values['no-ignore'] });
    console.log(JSON.stringify(toCbom(report, { name: basename(resolve(targets[0] ?? '.')), version: version() }), null, 2));
    return 0;
  }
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
        const { findings } = openKeyFile(data, { filename: target }) ?? analyze(decodeText(data), { filename: target });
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
