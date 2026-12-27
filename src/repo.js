// Scans a folder, or a GitHub repository, for weak and quantum-vulnerable cryptography.
// Files are only read. Nothing from the repository is ever run, and symbolic links are not followed.
import { execFileSync } from 'node:child_process';
import { lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { dependenciesOf, isDependencyFile } from '../docs/libraries.js';
import { decodeText } from '../docs/core.js';
import { IGNORE_MARK } from '../docs/security.js';
import { KEY_FILE, notOpened } from '../docs/keyfile.js';
import { SKIP_DIRS, IGNORE_FILE, ignoreLines, ignoreMatcher, isTest, scanFile, scanKeyFile, scanLibraries, summarise } from '../docs/report.js';
import { openKeyFile } from './keyfile.js';

const MAX_BYTES = 1_000_000;
// Lists of dependencies grow large in big projects. Beyond the usual limit only their libraries are read.
const MAX_LIST_BYTES = 30_000_000;
const GITHUB = /^(?:https:\/\/github\.com\/|github:)?([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;

// Pass an empty list as "dependencies" to have it filled with every package the project lists. "onFile" sees every text file that is read.
export function scanDirectory(root, { useIgnores = true, dependencies = null, onFile = () => {} } = {}) {
  const findings = [];
  const stats = { scanned: 0, skippedFiles: 0, skippedFolders: 0, ignoredFiles: 0, silencedLines: 0, ignorePatterns: [] };
  let ignored = () => false;
  try {
    const path = join(root, IGNORE_FILE);
    if (useIgnores && lstatSync(path).isFile()) {
      const text = readFileSync(path, 'utf8');
      ignored = ignoreMatcher(text);
      stats.ignorePatterns = ignoreLines(text);
    }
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

  const collect = (file, text) => {
    if (!dependencies || !isDependencyFile(file)) return;
    try {
      for (const d of dependenciesOf(file, text)) dependencies.push({ ...d, file, test: isTest(file) });
    } catch {
      throw new Error(`${file} could not be read, so its packages were not checked for known flaws`);
    }
  };

  const read = (path) => {
    const file = relative(root, path).split(sep).join('/');
    const skip = ignored(file);
    let data = null;
    let list = null;
    let problem = 'It could not be read from the disk.';
    try {
      const { size } = statSync(path);
      if (size <= MAX_BYTES) data = readFileSync(path);
      else if (size <= MAX_LIST_BYTES && isDependencyFile(file)) {
        list = decodeText(readFileSync(path));
      } else problem = 'It is larger than 1 MB.';
    } catch {
      // Unreadable files are counted as skipped.
    }
    if (list !== null) {
      stats.scanned++;
      if (skip) return void stats.ignoredFiles++;
      findings.push(...scanLibraries(file, list));
      return collect(file, list);
    }
    const keys = data ? openKeyFile(data, { filename: file }) : KEY_FILE.test(file) ? { read: false, findings: [notOpened(problem)] } : null;
    if (keys) findings.push(...scanKeyFile(file, keys.findings, skip));
    let text = data && !keys ? decodeText(data) : '';
    if (keys ? !keys.read : !data || text.includes('\0')) return void stats.skippedFiles++;
    stats.scanned++;
    if (skip) stats.ignoredFiles++;
    if (keys) return;
    onFile(file, text);
    if (useIgnores) stats.silencedLines += text.split(IGNORE_MARK).length - 1;
    else text = text.replaceAll(IGNORE_MARK, '');
    findings.push(...scanFile(file, text, skip));
    if (!skip) collect(file, text);
  };

  walk(root);
  return { ...stats, ...summarise(findings) };
}

// Turns owner/name or a GitHub link into the address to clone. Nothing else is accepted.
export function cloneAddress(target) {
  const match = GITHUB.exec(target);
  if (!match || match[2] === '.' || match[2] === '..') throw new Error('not a folder or a GitHub repository (owner/name)');
  return `https://github.com/${match[1]}/${match[2]}.git`;
}

export function scanRepository(target, options) {
  try {
    if (statSync(target).isDirectory()) return { target, ...scanDirectory(target, options) };
  } catch {
    // Not a local folder: treat it as a GitHub address below.
  }
  const url = cloneAddress(target);
  const dir = mkdtempSync(join(tmpdir(), 'quantum-preflight-'));
  try {
    execFileSync('git', ['-c', 'core.symlinks=false', 'clone', '--depth', '1', '--quiet', '--', url, dir],
    { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
    return { target: url.slice(8, -4), ...scanDirectory(dir, options) };
  } catch (error) {
    if (error.stderr) throw new Error(`could not download it: ${String(error.stderr).trim()}`);
    throw error;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
