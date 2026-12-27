import { analyze } from './core.js';
import { openKeyFile } from './keyfile.js';
import { summarise } from './report.js';
import { scanGitHub } from './github.js';

const input = document.getElementById('input');
const result = document.getElementById('result');
const repoResult = document.getElementById('repo-result');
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
  if (report.grade && !stopped) top.append(element('span', report.grade, 'letter'), element('span', `Grade ${report.grade}: ${report.verdict}`));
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
  input.value = new TextDecoder().decode(bytes);
  run();
});

document.getElementById('repo-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = event.target.querySelector('button');
  button.disabled = true;
  const status = element('p', 'Looking up the repository…');
  repoResult.replaceChildren(status);
  try {
    const report = await scanGitHub(document.getElementById('repo').value, (done, total) => { status.textContent = `Reading files: ${done} of ${total}`; });
    const note = `${report.scanned} ${report.scanned === 1 ? 'file' : 'files'} read, ${report.notRead} not read, ${report.ignoredFiles} ignored.${report.partial ? ' This is a partial scan of a large repository. Use the command-line tool for all of it.' : ''}`;
    show(repoResult, report, note);
  } catch (error) {
    repoResult.replaceChildren(element('p', error instanceof TypeError ? 'Could not reach GitHub.' : error.message));
  } finally {
    button.disabled = false;
  }
});
