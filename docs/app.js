import { analyze } from './core.js';

const input = document.getElementById('input');
const result = document.getElementById('result');
const LABELS = { private: 'Stop', broken: 'Fix now', vulnerable: 'Replace', safe: 'Good', info: 'Note' };

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function run() {
  result.replaceChildren();
  if (!input.value.trim()) return result.append(element('p', 'Paste something first.'));
  const report = analyze(input.value);
  if (report.findings.some((f) => f.status === 'private')) input.value = '';
  result.append(element('h3', report.verdict));
  for (const f of report.findings) {
    const card = element('article', '', `finding ${f.status}`);
    card.append(element('span', LABELS[f.status], 'tag'), element('h4', f.title), element('p', f.detail));
    if (f.fix) card.append(element('p', f.fix, 'fix'));
    result.append(card);
  }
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
