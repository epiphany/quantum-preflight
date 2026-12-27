import { analyze, decodeText } from './core.js';
import { POLICIES, deadline, formatLock, makeLock, toCbom } from './lock.js';
import { openKeyFile } from './keyfile.js';
import { CREDIT, assess } from './plan.js';
import { summarise } from './report.js';
import { RULEBOOKS } from './rules.js';
import { scanGitHub } from './github.js';

const input = document.getElementById('input');
const result = document.getElementById('result');
const repoResult = document.getElementById('repo-result');
const VERSION = '0.12.0';
const LABELS = { private: 'Stop', broken: 'Fix now', vulnerable: 'Replace', warning: 'Check', safe: 'Good', info: 'Note' };
const SHOWN = 100;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const written = (date) => new Date(date).toLocaleDateString('en', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });
const plainList = (items) => {
  const list = element('ul');
  list.append(...items.map((text) => element('li', text)));
  return list;
};
const PLACES = 5;

function stepBody(action) {
  const out = [];
  if (action.where.length) out.push(element('h5', 'Where'), plainList([...action.where.slice(0, PLACES), ...(action.where.length > PLACES ? [`and ${action.where.length - PLACES} more, listed below`] : [])]));
  if (action.how.length) out.push(element('h5', 'What to change'), plainList(action.how));
  for (const { name, code } of action.examples) out.push(element('h5', `Example for ${name}`), codeBox(code));
  if (action.tests.length) out.push(element('h5', 'Test before you rely on it'), plainList(action.tests));
  if (action.rollback.length) out.push(element('h5', 'When to go back'), plainList(action.rollback));
  if (action.proof) out.push(element('h5', 'How to prove it worked'), element('p', action.proof));
  if (action.commands.length) out.push(codeBox(action.commands.join('\n')));
  return out;
}

// The way out, in order: the same plan the comply command writes. "file" names what was pasted or opened; without it, this is a repository.
function steps(report, file) {
  const box = element('section', '', 'steps');
  const known = file ? { ...report, findings: report.findings.map((f) => ({ area: 'crypto', confidence: 'high', ...f, file })) } : report;
  const draw = (rule) => {
    const { actions } = assess(known, { rule, lock: report.lock ?? null, gate: report.gate, all: true });
    const todo = actions.filter((a) => ['overdue', 'todo'].includes(a.state) && (!file || a.where.length));
    if (!todo.some((a) => a.where.length)) return box.replaceChildren();
    const label = element('label', 'Rules to follow');
    const choice = element('select');
    for (const [id, book] of Object.entries(RULEBOOKS)) choice.append(new Option(book.name, id, false, id === rule));
    choice.addEventListener('change', () => { draw(choice.value); box.querySelector('select')?.focus(); });
    label.append(choice);
    const list = element('ol');
    for (const [i, action] of todo.entries()) {
      const step = element('details');
      step.open = i === 0;
      const line = element('summary');
      line.append(element('span', action.title), element('span', action.state === 'overdue' ? 'Do now' : action.due ? `By ${new Date(action.due).toLocaleDateString('en', { year: 'numeric', month: 'short', timeZone: 'UTC' })}` : 'To do', `tag${action.state === 'overdue' ? ' late' : ''}`));
      step.append(line, ...stepBody(file ? { ...action, where: [] } : action));
      const item = element('li');
      item.append(step);
      list.append(item);
    }
    const unseen = element('details');
    unseen.append(element('summary', 'What this scan cannot see'), ...actions.filter((a) => a.state === 'confirm').flatMap((a) => [element('h5', a.title), ...a.how.map((h) => element('p', h))]));
    const dates = element('p', 'Dates assume nothing has to stay secret for years. If yours does, key exchange has to change sooner. ', 'small');
    const link = element('a', 'Work out your date');
    link.href = '#dates';
    dates.append(link);
    const credit = element('p', `${CREDIT.text} `, 'small');
    const source = element('a', 'PQC Migration Kit');
    source.href = CREDIT.url;
    credit.append(source);
    box.replaceChildren(element('h3', 'What to do, in order'), label, list, unseen, dates, ...(todo.some((a) => a.tests.length) ? [credit] : []));
  };
  draw('nist');
  return box;
}

// Pasted text has no file name, so the settings in it say which software it belongs to.
const SOFTWARE = [
  [/ssl_(?:protocols|ciphers|ecdh_curve)/, 'nginx.conf'], [/SSL(?:Protocol|CipherSuite|OpenSSLConfCmd)/, 'httpd.conf'],
  [/^\s*(?:KexAlgorithms|HostKeyAlgorithms)\b/m, 'sshd_config'], [/^(?:ssh|ecdsa)-/, 'authorized_keys'], [/-----BEGIN (?:CERTIFICATE|PUBLIC KEY)/, 'key.pem'],
];
const guessFile = (text) => SOFTWARE.find(([pattern]) => pattern.test(text))?.[1] ?? 'pasted text';

function show(target, report, note = '', file = '') {
  target.replaceChildren();
  const stopped = report.findings.some((f) => f.status === 'private');
  const heading = stopped ? 'Stop: that was a private key' : report.verdict;
  const top = element('p', '', 'grade');
  if (report.grade && !stopped) top.append(element('span', report.grade, `letter ${report.grade.toLowerCase()}`), element('span', `Grade ${report.grade}: ${report.verdict}`));
  else top.textContent = heading;
  target.append(top);
  if (note) target.append(element('p', note, 'small'));
  if (!stopped) {
    const plan = steps(report, file);
    if (plan.childElementCount) target.append(plan, element('h3', 'Everything found'));
  }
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

function run(name = '') {
  if (!input.value.trim()) return result.replaceChildren(element('p', 'Paste something first.'));
  const report = summarise(analyze(input.value).findings);
  if (report.findings.some((f) => f.status === 'private')) input.value = '';
  show(result, report, '', name || guessFile(input.value));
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

document.getElementById('run').addEventListener('click', () => run());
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
    return show(result, summarise(keys.findings), file.name, file.name);
  }
  input.value = decodeText(bytes);
  run(file.name);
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
  const big = document.getElementById('due');
  big.textContent = written(due);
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

function withCopy(pre) {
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
  return box;
}
function codeBox(text) {
  const pre = element('pre', '', 'terminal');
  pre.tabIndex = 0;
  pre.append(element('code', text));
  return navigator.clipboard ? withCopy(pre) : pre;
}
if (navigator.clipboard) document.querySelectorAll('.commands pre').forEach(withCopy);
