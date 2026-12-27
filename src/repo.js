// Scans a folder, or a GitHub repository, for weak and quantum-vulnerable cryptography.
// Files are only read. Nothing from the repository is ever run, and symbolic links are not followed.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, relative, sep } from 'node:path';
import { analyze, verdict } from '../docs/core.js';

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', 'target', '.venv', 'venv', '__pycache__']);
// Prose and lock files mention algorithms without using them. Private keys are still reported there.
const PROSE = new Set(['.md', '.markdown', '.rst', '.adoc', '.lock']);
const PROSE_NAMES = new Set(['package-lock.json', 'pnpm-lock.yaml', 'go.sum', 'LICENSE']);
const MAX_BYTES = 1_000_000;
const GITHUB = /^(?:https:\/\/github\.com\/|github:)?([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;

export function scanDirectory(root) {
  const findings = [];
  const stats = { scanned: 0, skippedFiles: 0, skippedFolders: 0 };

  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) stats.skippedFolders++;
        else walk(path);
      } else if (entry.isFile()) scanFile(path, entry.name);
      else stats.skippedFiles++;
    }
  };

  const scanFile = (path, name) => {
    let data;
    try {
      data = statSync(path).size <= MAX_BYTES ? readFileSync(path) : null;
    } catch {
      data = null;
    }
    if (!data || data.includes(0)) return void stats.skippedFiles++;
    stats.scanned++;
    const file = relative(root, path).split(sep).join('/');
    const prose = PROSE.has(extname(name).toLowerCase()) || PROSE_NAMES.has(name);
    for (const f of analyze(data.toString('utf8')).findings) {
      if (f.status === 'private') {
        findings.push({ file, status: 'broken', title: 'Private key stored in the repository',
          detail: 'Anyone who can read the repository, or its history, can copy it.',
          fix: 'Replace the key, then remove it from the repository and its history. A key used only in tests can be left if it protects nothing.' });
      } else if (!prose) findings.push({ file, ...f });
    }
  };

  walk(root);
  const order = { broken: 0, vulnerable: 1, safe: 2, info: 3 };
  findings.sort((a, b) => order[a.status] - order[b.status] || a.file.localeCompare(b.file));
  return { verdict: verdict(findings), ...stats, findings };
}

export function scanRepository(target) {
  try {
    if (statSync(target).isDirectory()) return { target, ...scanDirectory(target) };
  } catch {
    // Not a local folder: treat it as a GitHub address below.
  }
  const match = GITHUB.exec(target);
  if (!match || match[2] === '.' || match[2] === '..') throw new Error('not a folder or a GitHub repository (owner/name)');
  const dir = mkdtempSync(join(tmpdir(), 'quantum-preflight-'));
  try {
    execFileSync('git', ['-c', 'core.symlinks=false', 'clone', '--depth', '1', '--quiet', '--',
      `https://github.com/${match[1]}/${match[2]}.git`, dir],
    { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
    return { target: `github.com/${match[1]}/${match[2]}`, ...scanDirectory(dir) };
  } catch (error) {
    if (error.stderr) throw new Error(`could not download it: ${String(error.stderr).trim()}`);
    throw error;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
