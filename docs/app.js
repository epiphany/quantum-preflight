import { analyze } from './core.js';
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
  const heading = stopped ? 'Stop: that was a private key' : `${report.grade ? `Grade ${report.grade}: ` : ''}${report.verdict}`;
  target.append(element('p', heading, 'grade'));
  if (note) target.append(element('p', note, 'small'));
  for (const f of report.findings.slice(0, SHOWN)) {
    const card = element('article', '', `finding ${f.status}`);
    const tags = [LABELS[f.status], f.confidence === 'low' && 'possible', f.test && 'test code'].filter(Boolean);
    card.append(element('span', tags.join(' · '), 'tag'), element('h4', f.file ? `${f.file}: ${f.title}` : f.title), element('p', f.detail));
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
  input.value = await file.text();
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
    const note = `${report.scanned} files read, ${report.notRead} not read, ${report.ignoredFiles} ignored.${report.partial ? ' This is a partial scan of a large repository. Use the command-line tool for all of it.' : ''}`;
    show(repoResult, report, note);
  } catch (error) {
    repoResult.replaceChildren(element('p', error instanceof TypeError ? 'Could not reach GitHub.' : error.message));
  } finally {
    button.disabled = false;
  }
});
