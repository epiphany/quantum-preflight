import { analyze, decodeText } from './core.js';
import { POLICIES, deadline, formatLock, makeLock, toCbom } from './lock.js';
import { openKeyFile } from './keyfile.js';
import { summarise } from './report.js';
import { scanGitHub } from './github.js';

const input = document.getElementById('input');
const result = document.getElementById('result');
const repoResult = document.getElementById('repo-result');
const VERSION = '0.10.0';
const LABELS = { private: 'Stop', broken: 'Fix now', vulnerable: 'Replace', warning: 'Check', safe: 'Good', info: 'Note' };
const SHOWN = 100;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function show(target, report, note = '') {
  target.replaceChildren();
  const stopped = report.findings.some((f) => f.status === 'private');
  const heading = stopped ? 'Stop: that was a private key' : report.verdict;
  const top = element('p', '', 'grade');
  if (report.grade && !stopped) top.append(element('span', report.grade, `letter ${report.grade.toLowerCase()}`), element('span', `Grade ${report.grade}: ${report.verdict}`));
  else top.textContent = heading;
  target.append(top);
  if (note) target.append(element('p', note, 'small'));
  for (const f of report.findings.slice(0, SHOWN)) {
    const card = element('article', '', `finding ${f.status}`);
    const tags = [LABELS[f.status], f.confidence === 'low' && 'possible', f.test && 'test code'].filter(Boolean);
    const line = element('header');
    line.append(element('h4', f.file ? `${f.file}: ${f.title}` : f.title), element('span', tags.join(', '), 'tag'));
    card.append(line, element('p', f.detail));
    if (f.fix) card.append(element('p', f.fix, 'fix'));
    target.append(card);
  }
  if (report.findings.length > SHOWN) target.append(element('p', `${report.findings.length - SHOWN} more findings not shown.`));
}

// Offers the results as files made on this device.
function downloads(target, report) {
  const save = (label, name, text) => {
    const button = element('button', label, 'button plain');
    button.type = 'button';
    button.addEventListener('click', () => {
      const link = element('a');
      link.href = URL.createObjectURL(new Blob([text()], { type: 'application/json' }));
      link.download = name;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 10000);
    });
    return button;
  };
  const row = element('div', '', 'row');
  // A lock made from part of a repository would leave the rest unrecorded.
  if (!report.partial) row.append(save('Download crypto.lock', 'crypto.lock', () => formatLock(makeLock(report))));
  row.append(save('Download inventory (CycloneDX)', 'cbom.json', () => JSON.stringify(toCbom(report, { name: report.name, version: VERSION }), null, 2)));
  target.querySelector('.grade').after(row);
}

function run() {
  if (!input.value.trim()) return result.replaceChildren(element('p', 'Paste something first.'));
  const report = summarise(analyze(input.value).findings);
  if (report.findings.some((f) => f.status === 'private')) input.value = '';
  show(result, report);
}

const tabs = [...document.querySelectorAll('[role=tab]')];
function select(tab) {
  for (const other of tabs) {
    const on = other === tab;
    other.setAttribute('aria-selected', String(on));
    other.tabIndex = on ? 0 : -1;
    document.getElementById(other.getAttribute('aria-controls')).hidden = !on;
  }
}
for (const [i, tab] of tabs.entries()) {
  tab.addEventListener('click', () => select(tab));
  tab.addEventListener('keydown', (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const next = tabs[(i + step + tabs.length) % tabs.length];
    select(next);
    next.focus();
  });
}

document.getElementById('run').addEventListener('click', run);
document.getElementById('example').addEventListener('click', () => {
  input.value = [
    '# A typical web server configuration',
    'ssl_protocols TLSv1 TLSv1.2 TLSv1.3;',
    'ssl_ecdh_curve X25519:prime256v1;',
    'ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;',
  ].join('\n');
  run();
});
document.getElementById('file').addEventListener('change', async (event) => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  if (file.size > 2_000_000) return result.replaceChildren(element('p', 'That file is larger than 2 MB.'));
  const bytes = new Uint8Array(await file.arrayBuffer());
  const keys = await openKeyFile(bytes, { filename: file.name });
  if (keys) {
    input.value = '';
    return show(result, summarise(keys.findings), file.name);
  }
  input.value = decodeText(bytes);
  run();
});

document.getElementById('repo-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = event.target.querySelector('button');
  button.disabled = true;
  const status = element('p', 'Looking up the repository…');
  repoResult.replaceChildren(status);
  try {
    const report = await scanGitHub(document.getElementById('repo').value, (text) => { status.textContent = text; });
    const n = (count) => count.toLocaleString('en');
    const note = `${n(report.scanned)} ${report.scanned === 1 ? 'file' : 'files'} read, ${n(report.notRead)} not read (images, other binary files, dependency folders and files over 1 MB), ${n(report.ignoredFiles)} ignored.${report.partial ? ` This scan is incomplete: ${report.failed ? `${n(report.failed)} files could not be downloaded` : 'GitHub did not list every file'}. Try again later, or use the command-line tool.` : ' The whole repository was scanned.'}`;
    show(repoResult, report, note);
    downloads(repoResult, report);
  } catch (error) {
    repoResult.replaceChildren(element('p', error instanceof TypeError ? 'Could not reach GitHub.' : error.message));
  } finally {
    button.disabled = false;
  }
});

const menu = document.querySelector('.menu');
menu.hidden = false;
const open = (on) => menu.setAttribute('aria-expanded', String(on));
menu.addEventListener('click', () => open(menu.getAttribute('aria-expanded') !== 'true'));
document.getElementById('nav').addEventListener('click', (event) => { if (event.target.closest('a')) open(false); });

// ---------- the date calculator ----------

const years = document.getElementById('years');
const policy = document.getElementById('policy-dates');
function showDate() {
  const secretForYears = Number(years.value);
  const span = `${secretForYears} ${secretForYears === 1 ? 'year' : 'years'}`;
  document.getElementById('years-out').textContent = secretForYears ? span : 'no time at all';
  const due = deadline('exchange', { ...POLICIES[policy.value], secretForYears });
  const late = due < new Date().toISOString().slice(0, 10);
  const written = new Date(due).toLocaleDateString('en', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });
  const big = document.getElementById('due');
  big.textContent = written;
  big.classList.toggle('late', late);
  const end = POLICIES[policy.value].exchangeBy.slice(0, 4);
  document.getElementById('due-text').textContent = late
    ? `That was the last safe day to use a classical key exchange. Anything sent since has to stay secret past ${end}, and what protects it is not meant to last that long.`
    : secretForYears
      ? `The last safe day to use a classical key exchange. Whatever you send after it has to stay secret past ${end}.`
      : `With nothing to keep secret afterwards, you have until the algorithms themselves are retired at the end of ${end}.`;
}
years.addEventListener('input', showDate);
policy.addEventListener('change', showDate);
showDate();

// ---------- copy buttons ----------

for (const pre of navigator.clipboard ? document.querySelectorAll('.commands pre') : []) {
  const box = element('div', '', 'code');
  const button = element('button', 'Copy', 'button');
  button.type = 'button';
  button.addEventListener('click', async () => {
    await navigator.clipboard.writeText(pre.textContent);
    button.textContent = 'Copied';
    setTimeout(() => { button.textContent = 'Copy'; }, 2000);
  });
  pre.replaceWith(box);
  box.append(pre, button);
}
