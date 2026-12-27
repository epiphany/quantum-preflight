// Looks for secrets and private keys in every version of every file git still holds.
// Deleting a key from the latest version does not remove it: anyone with a clone can go back for it.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeText } from '../docs/core.js';
import { SKIP_DIRS, counts, scanKeyFile, storedSecrets } from '../docs/report.js';
import { openKeyFile } from './keyfile.js';
import { cloneAddress } from './repo.js';

export const REVOKED_FILE = 'crypto.revoked';
const MAX_BYTES = 1_000_000;
const BATCH_BYTES = 32_000_000;

const git = (cwd, args, input = '') => execFileSync('git', ['--no-replace-objects', ...args], {
  cwd, input, maxBuffer: 2 ** 31 - 1, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_NO_LAZY_FETCH: '1' },
});

// Every file version up to 1 MB, once each, with one path it was stored under.
function listFiles(cwd) {
  const paths = new Map();
  for (const line of git(cwd, ['rev-list', '--objects', '--all', 'HEAD']).toString().split('\n')) {
    const space = line.indexOf(' ');
    if (space > 0 && space < line.length - 1) paths.set(line.slice(0, space), line.slice(space + 1));
  }
  const files = [];
  let tooLarge = 0;
  const sizes = git(cwd, ['cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)'], [...paths.keys()].join('\n')).toString();
  for (const line of sizes.split('\n')) {
    const [id, type, size] = line.split(' ');
    if (type !== 'blob') continue;
    const file = paths.get(id);
    if (file.split('/').slice(0, -1).some((part) => SKIP_DIRS.has(part))) continue;
    if (Number(size) > MAX_BYTES) tooLarge++;
    else files.push({ id, file, size: Number(size) });
  }
  return { files, tooLarge };
}

function* readFiles(cwd, files) {
  for (let from = 0; from < files.length;) {
    let to = from;
    for (let total = 0; to < files.length && (to === from || total + files[to].size <= BATCH_BYTES); to++) total += files[to].size;
    const batch = files.slice(from, to);
    const out = git(cwd, ['cat-file', '--batch'], batch.map((f) => f.id).join('\n'));
    let at = 0;
    for (const f of batch) {
      const start = out.indexOf(10, at) + 1; // the line before each file names it
      yield { ...f, bytes: out.subarray(start, start + f.size) };
      at = start + f.size + 1;
    }
    from = to;
  }
}

function secretsIn(file, bytes) {
  const keys = openKeyFile(bytes, { filename: file });
  if (keys) return scanKeyFile(file, keys.findings).filter((f) => f.secret);
  const text = decodeText(bytes);
  return text.includes('\0') ? [] : storedSecrets(file, text);
}

// Each line: the version's ID, then who replaced the secret or why it was never live.
function readRevoked(path) {
  const revoked = new Map();
  if (!existsSync(path)) return revoked;
  for (const [i, line] of readFileSync(path, 'utf8').split('\n').entries()) {
    if (!line.trim() || line.startsWith('#')) continue;
    const match = /^([0-9a-f]{40}|[0-9a-f]{64})\s+(\S.*)$/.exec(line.trim());
    if (!match) throw new Error(`${REVOKED_FILE} line ${i + 1} needs a full ID and a note saying how the secret was made useless`);
    revoked.set(match[1], match[2]);
  }
  return revoked;
}

export function scanHistory(cwd) {
  try { git(cwd, ['rev-parse', '--verify', 'HEAD']); } catch { throw new Error(`${cwd} is not a git repository with commits`); }
  if (git(cwd, ['rev-parse', '--is-shallow-repository']).toString().trim() === 'true') {
    throw new Error('this clone holds only part of the history. Run "git fetch --unshallow" first, or set fetch-depth: 0 in GitHub Actions');
  }
  const revoked = readRevoked(join(cwd, REVOKED_FILE));
  const current = new Set(git(cwd, ['ls-tree', '-r', '-z', '--full-tree', 'HEAD']).toString().split('\0').map((l) => l.split(/[ \t]/)[2]));
  const { files, tooLarge } = listFiles(cwd);
  const findings = [];
  let accepted = 0;
  for (const { id, file, bytes } of readFiles(cwd, files)) {
    for (const f of secretsIn(file, bytes)) {
      if (revoked.has(id)) { accepted++; continue; }
      findings.push({ ...f, id, current: current.has(id) });
    }
  }
  // Which commit brought it in. Asked only for findings, because it is slow.
  const origin = new Map();
  for (const f of findings) {
    if (!origin.has(f.id)) {
      const log = origin.size < 200 ? git(cwd, ['log', '--all', 'HEAD', '-m', '--format=%h %as', `--find-object=${f.id}`]).toString().split('\n').filter((l) => /^[0-9a-f]+ \d/.test(l)) : [];
      origin.set(f.id, log.at(-1)?.split(' ') ?? []);
    }
    [f.commit, f.date] = origin.get(f.id);
  }
  findings.sort((a, b) => counts(b) - counts(a) || b.current - a.current || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  return { versions: files.length, tooLarge, accepted, findings };
}

export function scanHistoryOf(target) {
  try {
    if (statSync(target).isDirectory()) return { target, ...scanHistory(target) };
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const url = cloneAddress(target);
  const dir = mkdtempSync(join(tmpdir(), 'quantum-preflight-'));
  try {
    try { git(dir, ['clone', '--bare', '--quiet', '--', url, '.']); } catch (error) { throw new Error(`could not download it: ${String(error.stderr).trim()}`); }
    return { target, ...scanHistory(dir) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
