// Writes a migration plan already filled in from a scan: what is there, what moves first and by when.
// Columns that people fill in are kept when it runs again.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { counts } from '../docs/report.js';
import { deadline, useName, usesOf } from '../docs/lock.js';
import { RULEBOOKS, accepts } from '../docs/rules.js';
import { CREDIT, guidance } from '../docs/plan.js';

const YEAR = 365.25 * 86_400_000;
const day = (date) => date.toISOString().slice(0, 10);

// ---------- CSV ----------

// Names come from the scanned code. A spreadsheet runs a cell that starts with one of these as a formula.
const cell = (value) => {
  const text = String(value ?? '').replace(/\r\n?/g, '\n');
  const safe = /^\s*[=+\-@\t]/.test(text) ? `'${text}` : text;
  return /[",\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
};
export const toCsv = (columns, rows) => `${[columns, ...rows.map((r) => columns.map((c) => r[c]))].map((r) => r.map(cell).join(',')).join('\n')}\n`;

export function parseCsv(text) {
  const rows = [[]];
  let value = '';
  let quoted = false;
  const input = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  // Spreadsheets save with semicolons or tabs in some countries.
  const separator = [',', ';', '\t'].find((c) => input.split('\n', 1)[0].includes(c)) ?? ',';
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (quoted) {
      if (c !== '"') value += c;
      else if (input[i + 1] === '"') { value += '"'; i++; } else quoted = false;
    } else if (c === '"' && !value) quoted = true;
    else if (c === separator || c === '\n') {
      rows.at(-1).push(value);
      value = '';
      if (c === '\n') rows.push([]);
    } else value += c;
  }
  if (quoted) throw new Error('a quoted cell is never closed');
  if (value || rows.at(-1).length) rows.at(-1).push(value);
  const [columns = [], ...rest] = rows.filter((r) => r.length && r.some(Boolean));
  return rest.map((r) => Object.fromEntries(columns.map((c, i) => [c, r[i] ?? ''])));
}

// Brings a table up to date: fresh facts, with everything people wrote kept. A row that no longer applies stays, marked as gone.
export function mergeRows(fresh, old, { people, today }) {
  const before = new Map(old.map((r) => [r.ID, r]));
  const rows = fresh.map((row) => ({ ...row, State: row.State ?? 'Present', ...Object.fromEntries(people.map((c) => [c, before.get(row.ID)?.[c] || row[c] || ''])) }));
  const now = new Set(fresh.map((r) => r.ID));
  for (const row of old) if (row.ID && !now.has(row.ID)) rows.push({ ...row, State: /^Gone/.test(row.State) ? row.State : `Gone since ${today}` });
  return rows;
}

// ---------- inventory ----------

const idOf = (...parts) => `C-${createHash('sha256').update(parts.join('\n')).digest('hex').slice(0, 8)}`;

// Mosca's test: a key exchange is late when the years the data stays secret, plus the years a move takes,
// run past the date the algorithm goes. A signature only has to be replaced in time.
export function wave(kind, policy, { now = new Date(), yearsToMove = 1 } = {}) {
  if (kind === 'post-quantum') return { due: '', wave: 'Done' };
  if (kind === 'broken') return { due: day(now), wave: '0: fix now' };
  const due = deadline(kind, policy);
  const left = (Date.parse(due) - now) / YEAR - yearsToMove;
  return { due, wave: left < 0 ? '1: start now' : left < 2 ? '2: plan this year' : '3: scheduled' };
}

export const INVENTORY = {
  columns: ['ID', 'State', 'Wave', 'Where', 'Lines', 'What', 'Kind', 'Uses', 'Gone by', 'Replace with', 'Why it stays', 'Exception until', 'System', 'Owner', 'Data it protects', 'Notes'],
  people: ['System', 'Owner', 'Data it protects', 'Notes'],
};
const KINDS = { exchange: 'Key exchange', signature: 'Signature or key', 'post-quantum': 'Post-quantum', broken: 'Broken today' };

export function inventoryRows(report, { policy, rule = RULEBOOKS.nist, lock = null, now = new Date(), yearsToMove } = {}) {
  const details = new Map();
  for (const f of report.findings) {
    const key = `${f.file}\n${useName(f.title)}`;
    const seen = details.get(key) ?? { lines: new Set(), fix: f.fix, names: new Set() };
    for (const line of f.lines ?? []) seen.lines.add(line);
    for (const name of f.names ?? [f.title]) seen.names.add(name);
    details.set(key, seen);
  }
  const reasons = new Map((lock?.uses ?? []).map((u) => [`${u.file}\n${u.use}`, u]));
  const broken = new Map();
  for (const f of report.findings) {
    if (f.file && f.status === 'broken' && f.area === 'crypto' && counts(f)) broken.set(`${f.file}\n${f.title}`, { file: f.file, use: f.title, kind: 'broken', count: f.lines?.length ?? 1 });
  }
  const rows = [...broken.values(), ...usesOf(report.findings)].map((u) => {
    const key = `${u.file}\n${u.use}`;
    const { lines, fix, names } = details.get(key);
    const entry = reasons.get(key);
    // Post-quantum, but weaker than this rulebook accepts: it still has to move, without the hurry of a classical exchange.
    const unlisted = u.kind === 'post-quantum' && [...names].some((n) => accepts(rule, n) === 'no');
    const when = wave(unlisted ? 'signature' : u.kind, policy, { now, yearsToMove });
    const replace = u.kind === 'broken' ? fix : unlisted ? (rule.level > 3 ? 'ML-KEM-1024 or ML-DSA-87' : 'ML-KEM, ML-DSA or SLH-DSA') : u.kind === 'post-quantum' ? '' : guidance(u.kind, [u.file], rule)[0];
    const until = entry?.until && entry.until > when.due ? entry.until : '';
    return { ID: idOf(u.file, u.use), Wave: when.wave, Where: u.file, Lines: [...lines].sort((a, b) => a - b).join(' '), What: u.use, Kind: unlisted ? 'Post-quantum, not on this list' : KINDS[u.kind], Uses: u.count,
      'Gone by': when.due, 'Replace with': replace ?? '', 'Why it stays': entry?.reason ?? '', 'Exception until': until };
  });
  return rows.sort((a, b) => (a.Wave < b.Wave ? -1 : a.Wave > b.Wave ? 1 : a['Gone by'] < b['Gone by'] ? -1 : a['Gone by'] > b['Gone by'] ? 1 : a.Where < b.Where ? -1 : 1));
}

// ---------- the plan ----------

export const ACTIONS = {
  columns: ['ID', 'State', 'Action', 'Due', 'How', 'Tests', 'Go back when', 'Proof', 'Where', 'Owner', 'Progress', 'Evidence', 'Notes'],
  people: ['Owner', 'Progress', 'Evidence', 'Notes'],
};
const STATES = { overdue: 'Do now', todo: 'To do', confirm: 'Confirm', clear: 'Clear' };
export const actionRows = (result) => result.actions.map((a) => ({ ID: a.id, State: STATES[a.state], Action: a.title, Due: a.due, How: a.how?.join('\n'), Tests: a.tests?.join('\n'), 'Go back when': a.rollback?.join('\n'), Proof: a.proof, Where: a.where?.join('\n') }));

const MARK = '<!-- Written by quantum-preflight comply. Changes to this file are lost the next time it runs. -->';
// File names come from the scanned code, so nothing in them may turn into formatting or a link.
const plain = (text) => String(text).replace(/[\x00-\x1f\x7f]/g, ' ').replace(/[\\`*_{}[\]<>()#|!&~]/g, '\\$&');
const SHOWN = 10;

export function toMarkdown(result, rows, { target, today }) {
  const { actions } = result;
  const block = (a) => [`### ${plain(a.title)}`, '', ...(a.due ? [`**${a.state === 'overdue' ? 'Do now' : 'By'}${a.state === 'overdue' && a.due < today ? `: this was due ${a.due}` : a.state === 'overdue' ? '' : ` ${a.due}`}.** ${plain(a.why ?? '')}`.trim(), ''] : []),
    ...(a.how ?? []).map((h) => `- ${plain(h)}`),
    ...(a.examples ?? []).flatMap((e) => ['', `${plain(e.name)}:`, '', ...e.code.split('\n').map((l) => `    ${l}`)]), ...(a.tests?.length ? ['', 'Test before you rely on it:', '', ...a.tests.map((t) => `- [ ] ${plain(t)}`)] : []),
    ...(a.rollback?.length ? ['', 'When to go back:', '', ...a.rollback.map((t) => `- ${plain(t)}`)] : []), ...(a.proof ? ['', `Proof: ${plain(a.proof)}`] : []), ...(a.commands?.length ? ['', ...a.commands.map((c) => `    ${c}`)] : []),
    ...(a.where?.length ? ['', 'Where:', '', ...a.where.slice(0, SHOWN).map((w) => `- ${plain(w)}`), ...(a.where.length > SHOWN ? [`- and ${a.where.length - SHOWN} more in inventory.csv`] : [])] : []), ''];
  const group = (title, states, intro) => {
    const list = actions.filter((a) => states.includes(a.state));
    return list.length ? [`## ${title}`, '', ...(intro ? [intro, ''] : []), ...list.flatMap(block)] : [];
  };
  const clear = actions.filter((a) => a.state === 'clear');
  const waves = [...new Set(rows.filter((r) => r.Wave).map((r) => r.Wave))].sort();
  return `${[MARK, `# Post-quantum plan for ${plain(target)}`, '', `Measured against **${plain(result.name)}** on ${today}. ${plain(result.who)}.${result.note ? ` ${plain(result.note)}` : ''}`, '',
    '| Date | What the rulebook asks |', '|---|---|', ...result.milestones.map((m) => `| ${m.date}${m.past ? ' (passed)' : ''} | ${plain(m.text)} |`), '',
    ...(waves.length ? ['| Order | Uses found |', '|---|---|', ...waves.map((w) => `| ${plain(w)} | ${rows.filter((r) => r.Wave === w && !/^Gone/.test(r.State)).reduce((n, r) => n + Number(r.Uses), 0)} |`), ''] : []),
    ...group('Do now', ['overdue']), ...group('To do', ['todo']),
    ...group('Confirm yourself', ['confirm'], 'A scan of the code cannot see these. The plan is not finished until each one has its proof.'),
    ...(clear.length ? ['## Already clear', '', ...clear.map((a) => `- ${plain(a.title)}`), ''] : []),
    '## Files', '', '- `actions.csv`: these actions, with room for an owner, progress and evidence.', '- `inventory.csv`: every use found, in the order to move them.', '',
    'Fill in the last columns in any spreadsheet program and save as CSV. They are kept when you run the command again.', '',
    `${plain(CREDIT.text)} ${CREDIT.url}`, '',
    'This is a planning aid, not legal advice or a certificate.'].join('\n')}\n`;
}

// Reads what people wrote before anything is replaced. A table that cannot be understood stops the run.
function readTable(path) {
  if (!existsSync(path)) return [];
  let rows;
  try { rows = parseCsv(readFileSync(path, 'utf8')); } catch (error) { throw new Error(`${path} cannot be read (${error.message}), so nothing was changed`); }
  if (rows.length && !('ID' in rows[0])) throw new Error(`${path} has no ID column, so nothing was changed. Save it as CSV with its first row intact`);
  return rows;
}

export function writePlan(folder, result, report, { lock, target, now = new Date() }) {
  const today = day(now);
  const path = (name) => join(folder, name);
  if (existsSync(path('README.md')) && !readFileSync(path('README.md'), 'utf8').startsWith(MARK.slice(0, 40))) throw new Error(`${path('README.md')} was not written by this tool. Choose another folder with --out`);
  const inventory = mergeRows(inventoryRows(report, { policy: result.policy, rule: RULEBOOKS[result.rule], lock, now }), readTable(path('inventory.csv')), { people: INVENTORY.people, today });
  const actions = mergeRows(actionRows(result), readTable(path('actions.csv')), { people: ACTIONS.people, today });
  mkdirSync(folder, { recursive: true });
  // The mark at the start tells spreadsheet programs that the file is UTF-8.
  writeFileSync(path('inventory.csv'), `\uFEFF${toCsv(INVENTORY.columns, inventory)}`);
  writeFileSync(path('actions.csv'), `\uFEFF${toCsv(ACTIONS.columns, actions)}`);
  writeFileSync(path('README.md'), toMarkdown(result, inventory, { target, today }));
  return { inventory: inventory.length, actions: actions.length };
}
