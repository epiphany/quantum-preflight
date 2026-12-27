#!/usr/bin/env node
import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { analyze, decodeText } from '../docs/core.js';
import { LOCK_FILE, POLICIES, checkLock, formatLock, makeLock, parseLock, toCbom } from '../docs/lock.js';
import { counts, summarise } from '../docs/report.js';
import { REVOKED_FILE, scanHistoryOf } from '../src/history.js';
import { openKeyFile } from '../src/keyfile.js';
import { lockSigner, signLock } from '../src/signature.js';
import { SEAL_FILE, compareSeal, digestOf, fingerprints, makeKey, makeSeal, parseSeal, sealSigner, signSeal } from '../src/seal.js';
import { SOURCE, findFlaws } from '../src/advisories.js';
import { checkSsh } from '../src/ssh.js';
import { toSarif } from '../src/sarif.js';
import { checkSite } from '../src/site.js';
import { scanDirectory, scanRepository } from '../src/repo.js';
import { blockers, gradeProblem, installHook } from '../src/gate.js';
import { setup } from '../src/setup.js';
import { assess } from '../src/comply.js';
import { writePlan } from '../src/kit.js';
import { RULEBOOKS } from '../docs/rules.js';

const USAGE = `Quantum Preflight: is your encryption ready for quantum computers?

  Before you deploy:
  quantum-preflight check [folder]         (exit 1 stops the release)
  quantum-preflight setup [folder]         (add that check to your pipeline and deploy scripts; --print only shows it)
  quantum-preflight install-hook           (run it before every git push)

  What is left to do for a post-quantum rulebook, how, and by when:
  quantum-preflight comply [folder] --for cnsa-2.0 [--out pqc-plan]    (or owner/name)
  rulebooks: ${Object.keys(RULEBOOKS).join(', ')}

  Known flaws and malicious packages, looked up at osv.dev (sends package names and versions there):
  quantum-preflight check [folder] --advisories
  quantum-preflight audit owner/name       (only the packages, or a folder: quantum-preflight audit .)

  Tie the result to the exact code:
  quantum-preflight seal [folder] [--key K]     (check with --advisories, then write preflight.seal if it passes)
  quantum-preflight verify [folder]        (exit 1 if anything changed since it was sealed)
  quantum-preflight keygen seal-key        (a post-quantum key pair for signing seals)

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
  --min-grade G  with check: also stop below this grade, A to D
  --dates D    with lock: whose dates to use, from the rulebooks above (default: nist, 2035)
  --secret-for N  with lock or comply: how many years your data must stay secret
  --priority P    with comply: high (default) or rest, where a rulebook lets less important systems wait
  --out DIR       with comply: write the plan and two spreadsheets there. What you fill in is kept
  --signers F  with check: who may sign crypto.lock (default: crypto.signers in the folder)
  --offline  with seal: leave out the osv.dev lookup, and say so in the seal
  --public-key F, --signers F  with verify: who must have signed the seal
  --max-age D  with verify: refuse a seal older than D days
  --json     machine-readable output
  --strict   exit 1 on confirmed problems outside test code (for CI)
  --no-ignore  with repo: disregard ignore files and marks (for code you do not trust)
  --sarif F  with repo: also write results for GitHub's Security tab

Only check servers you run or are allowed to test.`;

// Certificates and error messages come from strangers: keep control codes off the terminal.
const clean = (text) => String(text).replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');

// Fails closed: anything that stops the scan from happening also stops the release.
async function inspect(folder, values) {
  const level = values['fail-on'] ?? 'broken';
  const dependencies = values.advisories ? [] : null;
  const report = { target: folder, ...scanDirectory(folder, { useIgnores: !values['no-ignore'], dependencies }) };
  const closed = report.findings.filter((f) => f.unopened);
  if (!report.scanned) {
    const names = closed.map((f) => `\n  Not opened: ${clean(f.file)}: ${clean(f.detail)}`).join('');
    throw new Error(`no readable files in ${folder}, so nothing was checked${names}`);
  }
  let advisories = null;
  if (dependencies) {
    const { findings, ...rest } = await findFlaws(dependencies);
    report.findings.push(...findings);
    advisories = { source: SOURCE, checkedAt: new Date().toISOString(), ...rest };
  }
  const { accepted = [], ...lock } = lockState(folder, report, values);
  const open = report.findings.filter((f) => !accepted.includes(f));
  // Known flaws arrive after the scan, so the grade is worked out again. Accepted ones do not lower it.
  const { grade } = summarise([...open]);
  report.grade = grade;
  const stop = [...blockers(open, level), ...lock.problems, ...(values['min-grade'] === undefined ? [] : gradeProblem(grade, values['min-grade']))];
  return { level, report, closed, lock, stop, advisories };
}

const packageNote = ({ packages, unversioned }) => `Known flaws: ${packages} ${packages === 1 ? 'package' : 'packages'} looked up at ${SOURCE}${unversioned.length ? `. Not looked up, because no exact version is recorded: ${unversioned.slice(0, 5).join(', ')}${unversioned.length > 5 ? ` and ${unversioned.length - 5} more` : ''}. Commit your lockfile` : ''}`;

const check = async (folder, values) => show(folder, values, await inspect(folder, values));

function show(folder, values, { level, report, closed, lock, stop, advisories }) {
  if (values.sarif) writeSarif(values.sarif, [report]);
  if (values.json) console.log(JSON.stringify({ passed: !stop.length, failOn: level, ...report, lock, ...(advisories ? { advisories } : {}) }, null, 2));
  else {
    for (const f of stop) {
      console.log(`  ${clean(f.file)}: ${clean(f.title)}\n      ${clean(f.detail)}${f.fix ? `\n      Fix: ${clean(f.fix)}` : ''}`);
    }
    for (const f of closed.filter((c) => !stop.includes(c))) console.log(`  Not opened: ${clean(f.file)}: ${clean(f.detail)}`);
    const others = report.findings.filter((f) => counts(f) && !stop.includes(f)).length;
    console.log(`\nQuantum Preflight: ${stop.length ? `STOPPED, ${stop.length} to fix before release` : 'PASSED'} (${report.grade ? `grade ${report.grade}, ` : ''}${report.scanned} files, fail-on ${level}${closed.length ? `, ${closed.length} key ${closed.length === 1 ? 'file' : 'files'} not opened` : ''})`);
    if (advisories) console.log(clean(packageNote(advisories)));
    if (lock.summary) console.log(clean(lock.summary));
    for (const note of lock.notes) console.log(clean(note));
    if (others) console.log(`${others} lower-priority findings. See them with: quantum-preflight repo ${clean(folder)}`);
  }
  return stop.length ? 1 : 0;
}

async function audit(target, values) {
  const dependencies = [];
  scanRepository(target, { useIgnores: !values['no-ignore'], dependencies });
  if (!dependencies.length) throw new Error(`no list of packages was found in ${target}, so nothing was checked`);
  const { findings, ...rest } = await findFlaws(dependencies);
  const solid = findings.filter((f) => counts(f) && f.status === 'broken');
  if (values.json) console.log(JSON.stringify({ passed: !solid.length, ...rest, findings }, null, 2));
  else {
    for (const f of findings) console.log(`  [${f.status.toUpperCase()}${f.test ? ', test code' : ''}] ${clean(f.file)}: ${clean(f.title)}\n      ${clean(f.detail)}\n      Fix: ${clean(f.fix)}`);
    console.log(`\nAudit: ${solid.length ? `STOPPED, ${solid.length} to fix` : 'PASSED'} (${findings.length} known ${findings.length === 1 ? 'flaw' : 'flaws'}, ${findings.filter((f) => f.advisory.crypto).length} in cryptography)\n${clean(packageNote(rest))}`);
  }
  return solid.length ? 1 : 0;
}

async function seal(folder, values) {
  if (values['fail-on'] === 'secrets') throw new Error('a seal needs --fail-on broken or stricter');
  const before = fingerprints(folder);
  const result = await inspect(folder, { ...values, advisories: !values.offline });
  if (show(folder, { ...values, json: false }, result)) {
    console.log('Not sealed.');
    return 1;
  }
  const files = fingerprints(folder);
  if (digestOf(before) !== digestOf(files)) throw new Error('a file changed while it was being checked, so nothing was sealed');
  const { advisories } = result;
  const text = `${JSON.stringify(makeSeal(files, { tool: version(), failOn: result.level, advisories: advisories && { source: advisories.source, checkedAt: advisories.checkedAt, packages: advisories.packages, unversioned: advisories.unversioned.length } }), null, 2)}\n`;
  const path = join(folder, SEAL_FILE);
  const signature = values.key ? signSeal(text, values.key) : null;
  writeFileSync(path, text);
  // A signature left over from an earlier seal would only confuse.
  if (signature) writeFileSync(`${path}.sig`, signature);
  else rmSync(`${path}.sig`, { force: true });
  console.log(`\nSealed ${files.size} files${signature ? ' and signed the seal' : ''}: ${clean(path)}\n${digestOf(files)}`);
  if (!signature) console.log('It is not signed. It shows whether the code changed, not who sealed it. To sign it, add --key.');
  return 0;
}

function verifySeal(folder, values) {
  const path = join(folder, SEAL_FILE);
  if (!existsSync(path)) throw new Error(`there is no ${SEAL_FILE} in ${folder}`);
  if (values.signers && values['public-key']) throw new Error('use --signers or --public-key, not both');
  const text = readFileSync(path, 'utf8');
  const sealed = parseSeal(text);
  const { changed, missing, added, intact } = compareSeal(folder, sealed);
  const problems = [...changed.map((f) => `Changed: ${f}`), ...missing.map((f) => `Missing: ${f}`), ...added.map((f) => `Added: ${f}`)];
  if (!intact) problems.push('The seal itself was edited: its files do not add up to its digest');
  const signed = existsSync(`${path}.sig`);
  const trust = { signers: values.signers, publicKey: values['public-key'] };
  let signer = null;
  if (trust.signers || trust.publicKey) {
    signer = signed ? sealSigner(text, readFileSync(`${path}.sig`, 'utf8'), trust) : null;
    if (!signer) problems.push(signed ? 'The signature is not from anyone you trust, or the seal changed after it was signed' : 'The seal is not signed');
  }
  if (values['max-age'] !== undefined) {
    const days = Number(values['max-age']);
    if (!(values['max-age'].trim() && days >= 0)) throw new Error('--max-age needs a number of days');
    if (Date.now() - Date.parse(sealed.sealedAt) > days * 86_400_000) problems.push(`Sealed on ${sealed.sealedAt.slice(0, 10)}, more than ${days} days ago. New flaws may be known since`);
  }
  if (values.json) console.log(JSON.stringify({ valid: !problems.length, digest: sealed.digest, sealedAt: sealed.sealedAt, passed: sealed.passed, signer, changed, missing, added, problems }, null, 2));
  else {
    for (const p of problems.slice(0, 50)) console.log(`  ${clean(p)}`);
    if (problems.length > 50) console.log(`  and ${problems.length - 50} more`);
    const flaws = sealed.passed.advisories;
    console.log(`\nSeal: ${problems.length ? 'NOT VALID' : 'VALID'} (${sealed.files.size} files, sealed ${clean(sealed.sealedAt.slice(0, 10))}, fail-on ${clean(sealed.passed.failOn)}, ${flaws ? `known flaws checked ${clean(String(flaws.checkedAt).slice(0, 10))}` : 'known flaws not checked'})\n${clean(sealed.digest)}`);
    if (signer) console.log(`Signed by ${clean(signer)}`);
    else if (!trust.signers && !trust.publicKey) console.log(`${signed ? 'It is signed, but you did not say whose signature to accept' : 'It is not signed'}. Anyone who can edit the code could have sealed it again.`);
  }
  return problems.length ? 1 : 0;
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

async function setUp(folder, values) {
  blockers([], values['fail-on']);
  if (values['min-grade'] !== undefined) gradeProblem(null, values['min-grade']);
  if (!statSync(folder).isDirectory()) throw new Error(`${folder} is not a folder`);
  const { done, todo, notes, files } = setup(folder, { version: version(), write: !values.print, options: { 'fail-on': values['fail-on'], 'min-grade': values['min-grade'], advisories: values.advisories } });
  if (done.length) console.log(`${values.print ? 'Would change' : 'Done'}:`);
  for (const line of done) console.log(`  ${clean(line)}`);
  for (const item of todo) console.log(`\nYou add this to ${clean(item.name)}: ${clean(item.where)}\n${item.lines.map((l) => `    ${l}`).join('\n')}`);
  if (notes.length) console.log(`\n${notes.map(clean).join('\n')}`);
  if (files.length && !values.print) console.log('\nLook over the changes with "git diff", then commit them.');
  console.log('\nHow this project does today:');
  if (await check(folder, { ...values, json: false, sarif: undefined })) console.log('Its deployments will stop until this is fixed.');
  return 0;
}

function yearsFrom(values) {
  if (values['secret-for'] === undefined) return undefined;
  const years = Number(values['secret-for']);
  if (!(values['secret-for'].trim() && years >= 0 && years <= 100)) throw new Error('--secret-for needs a number of years from 0 to 100');
  return years;
}

const HEADINGS = { overdue: 'DO NOW', todo: 'TO DO', confirm: 'CONFIRM', clear: 'CLEAR' };
function comply(target, values) {
  const rule = values.for ?? 'nist';
  if (!Object.hasOwn(RULEBOOKS, rule)) throw new Error(`--for must be one of: ${Object.keys(RULEBOOKS).join(', ')}`);
  if (![undefined, 'high', 'rest'].includes(values.priority)) throw new Error('--priority must be high or rest');
  const secretForYears = yearsFrom(values);
  let lock = null;
  let gate = false;
  const report = scanRepository(target, { useIgnores: !values['no-ignore'], onFile: (file, text) => {
    if (file === LOCK_FILE) lock = parseLock(text);
    if (/^(?:\.github\/workflows\/[^/]+|\.gitlab-ci\.yml|\.circleci\/config\.yml|azure-pipelines\.yml|bitbucket-pipelines\.yml|Jenkinsfile)$/.test(file) && /quantum-preflight/.test(text)) gate = true;
  } });
  if (!report.scanned) throw new Error(`no readable files in ${target}, so nothing was checked`);
  const result = assess(report, { rule, high: values.priority !== 'rest', lock, secretForYears, gate });
  const open = result.actions.filter((a) => ['overdue', 'todo'].includes(a.state));
  const confirm = result.actions.filter((a) => a.state === 'confirm');
  const name = existsSync(target) ? basename(resolve(target)) : report.target;
  const written = values.out ? writePlan(values.out, result, report, { lock, target: name }) : null;
  if (values.json) console.log(JSON.stringify({ target: name, open: open.length, toConfirm: confirm.length, ...result }, null, 2));
  else {
    console.log(`\n${result.name}\n${result.who}.${result.note ? ` ${result.note}` : ''}\n`);
    for (const m of result.milestones) console.log(`  ${m.date}${m.past ? ' (passed)' : ''}: ${m.text}`);
    console.log('');
    for (const a of result.actions.filter((x) => x.state !== 'confirm')) {
      console.log(`  [${HEADINGS[a.state]}] ${clean(a.title)}${a.state === 'todo' && a.due ? `, by ${a.due}` : ''}`);
      if (a.why) console.log(`      ${clean(a.why)}`);
      for (const w of a.where.slice(0, 5)) console.log(`      ${clean(w)}`);
      if (a.where.length > 5) console.log(`      and ${a.where.length - 5} more`);
      for (const h of a.how) console.log(`      Fix: ${clean(h)}`);
    }
    console.log(`\n${open.length ? `${open.length} to do in the code and its pipeline` : 'Nothing left to do in the code'}, and ${confirm.length} to confirm yourself, because a scan cannot see them:`);
    for (const a of confirm) console.log(`  ${clean(a.title)}`);
    console.log(written ? `\nWrote the plan to ${clean(values.out)}: README.md, actions.csv and inventory.csv` : '\nWrite it all down, with steps and proof for each: add --out pqc-plan');
  }
  return values.strict && open.length ? 1 : 0;
}

function writeLock(folder, values) {
  const path = join(folder, LOCK_FILE);
  const old = existsSync(path) ? parseLock(readFileSync(path, 'utf8')) : null;
  const years = yearsFrom(values);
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
    options: { json: { type: 'boolean' }, strict: { type: 'boolean' }, sarif: { type: 'string' }, 'no-ignore': { type: 'boolean' }, 'fail-on': { type: 'string' }, 'secret-for': { type: 'string' }, signers: { type: 'string' }, key: { type: 'string' }, dates: { type: 'string' }, advisories: { type: 'boolean' }, offline: { type: 'boolean' }, 'public-key': { type: 'string' }, 'max-age': { type: 'string' }, for: { type: 'string' }, priority: { type: 'string' }, out: { type: 'string' }, 'min-grade': { type: 'string' }, print: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
  });
  const [command, ...targets] = positionals;
  if (!values.help && command === 'install-hook') {
    console.log(`Installed ${installHook()}\nEvery git push is now checked first.`);
    return 0;
  }
  if (!values.help && command === 'check') return check(targets[0] ?? '.', values);
  if (!values.help && command === 'setup') return setUp(targets[0] ?? '.', values);
  if (!values.help && command === 'comply') return comply(targets[0] ?? '.', values);
  if (!values.help && command === 'audit') return audit(targets[0] ?? '.', values);
  if (!values.help && command === 'seal') return seal(targets[0] ?? '.', values);
  if (!values.help && command === 'verify') return verifySeal(targets[0] ?? '.', values);
  if (!values.help && command === 'keygen' && targets[0]) {
    makeKey(targets[0]);
    console.log(`Wrote ${clean(targets[0])}, which is secret, and ${clean(targets[0])}.pub, which is not.\nKeep the first one out of the repository. Give the second one to whoever checks your seals.`);
    return 0;
  }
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
