// Scans a folder, or a GitHub repository, for weak and quantum-vulnerable cryptography.
// Files are only read. Nothing from the repository is ever run, and symbolic links are not followed.
import { execFileSync } from 'node:child_process';
import { lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { IGNORE_MARK } from '../docs/security.js';
import { SKIP_DIRS, IGNORE_FILE, ignoreMatcher, scanFile, summarise } from '../docs/report.js';

const MAX_BYTES = 1_000_000;
const GITHUB = /^(?:https:\/\/github\.com\/|github:)?([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;

export function scanDirectory(root, { useIgnores = true } = {}) {
  const findings = [];
  const stats = { scanned: 0, skippedFiles: 0, skippedFolders: 0, ignoredFiles: 0, silencedLines: 0 };
  let ignored = () => false;
  try {
    const path = join(root, IGNORE_FILE);
    if (useIgnores && lstatSync(path).isFile()) ignored = ignoreMatcher(readFileSync(path, 'utf8'));
  } catch {
    // No ignore file.
  }

  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) stats.skippedFolders++;
        else walk(path);
      } else if (entry.isFile()) read(path);
      else stats.skippedFiles++;
    }
  };

  const read = (path) => {
    let data = null;
    try {
      if (statSync(path).size <= MAX_BYTES) data = readFileSync(path);
    } catch {
      // Unreadable files are counted as skipped.
    }
    if (!data || data.includes(0)) return void stats.skippedFiles++;
    stats.scanned++;
    const file = relative(root, path).split(sep).join('/');
    const skip = ignored(file);
    if (skip) stats.ignoredFiles++;
    let text = data.toString('utf8');
    if (useIgnores) stats.silencedLines += text.split(IGNORE_MARK).length - 1;
    else text = text.replaceAll(IGNORE_MARK, '');
    findings.push(...scanFile(file, text, skip));
  };

  walk(root);
  return { ...stats, ...summarise(findings) };
}

export function scanRepository(target, options) {
  try {
    if (statSync(target).isDirectory()) return { target, ...scanDirectory(target, options) };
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
    return { target: `github.com/${match[1]}/${match[2]}`, ...scanDirectory(dir, options) };
  } catch (error) {
    if (error.stderr) throw new Error(`could not download it: ${String(error.stderr).trim()}`);
    throw error;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
