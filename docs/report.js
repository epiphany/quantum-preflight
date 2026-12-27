// Shared by the command line and the web page: which files to read, and how to sum up the results.
import { analyze, stripComments } from './core.js';
import { libraryFindings } from './libraries.js';
import { securityFindings } from './security.js';

export const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', 'target', '.venv', 'venv', '__pycache__']);
export const IGNORE_FILE = '.quantumpreflightignore';
// Prose and lock files mention algorithms without using them. Private keys are still reported there.
const PROSE = /\.(?:md|markdown|rst|adoc|lock|txt|csv)$|(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|go\.sum|LICENSE)$/i;
const TEST = /(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?|testdata|examples?)\/|[._-](?:test|spec)\.[a-z]+$/i;

export const ignoreLines = (text) => text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));

export function ignoreMatcher(text = '') {
  const patterns = ignoreLines(text)
    // Patterns come from the scanned repository, so keep them too simple to stall the scan.
    .filter((l) => l.length <= 200 && (l.match(/\*+/g) ?? []).length <= 4)
    .map((l) => {
      const body = l.replace(/^\//, '').replace(/[.+?^${}()|[\]\\]/g, '\\$&')
        .replace(/\*+/g, (stars) => (stars.length > 1 ? '.*' : '[^/]*'));
      return new RegExp(`^${body}${l.endsWith('/') ? '' : '(?:/|$)'}`);
    });
  return (file) => patterns.some((p) => p.test(file));
}

const storedKey = (file, test) => ({ file, test, status: 'broken', secret: true, confidence: test ? 'low' : 'high', lines: [1],
  title: 'Private key stored in the repository',
  detail: 'Anyone who can read the repository, or its history, can copy it.',
  fix: 'Replace the key, then remove it from the repository and its history. A key used only in tests can stay if it protects nothing.' });

export const isTest = (file) => TEST.test(file);

export const scanLibraries = (file, text) => libraryFindings(file, text).map((f) => ({ file, test: TEST.test(file), confidence: 'high', ...f }));

// Findings for one file of a repository.
export function scanFile(file, text, ignored = false) {
  const test = TEST.test(file);
  const out = [];
  for (const f of analyze(text, { filename: file }).findings) {
    if (f.status === 'private') {
      out.push(storedKey(file, test));
    } else if (!ignored && !PROSE.test(file)) out.push({ file, test, confidence: 'high', area: 'crypto', ...f });
  }
  if (!ignored) out.push(...scanLibraries(file, text));
  // An ignore file never hides secrets or hidden characters.
  const security = securityFindings(file, text, stripComments(text, file), { codeRules: !ignored && !PROSE.test(file) });
  for (const f of security) {
    if (ignored && !f.secret && f.area !== 'ai') continue;
    out.push({ file, test, ...f, confidence: test ? 'low' : f.confidence });
  }
  return out;
}

// Only what must never be stored: keys, tokens and passwords. Much faster than a full scan.
export function storedSecrets(file, text) {
  const test = TEST.test(file);
  const out = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/.test(text) ? [storedKey(file, test)] : [];
  for (const f of securityFindings(file, text, '', { codeRules: false })) {
    if (f.secret) out.push({ file, test, ...f, confidence: test ? 'low' : f.confidence });
  }
  return out;
}

// Findings for one key file of a repository, from readKeyFile.
export function scanKeyFile(file, found, ignored = false) {
  const test = TEST.test(file);
  const out = [];
  for (const f of found) {
    if (f.status === 'private') out.push(storedKey(file, test));
    else if (ignored) continue;
    else if (f.locked) {
      out.push({ ...f, file, test, area: 'security', status: 'warning', confidence: test ? 'low' : 'high', lines: [1],
        title: 'Password-protected private key stored in the repository',
        fix: 'Move it out of the repository. If its password was ever short, shared or stored nearby, replace the key.' });
    } else out.push({ file, test, confidence: 'high', area: 'crypto', ...f });
  }
  return out;
}

const ORDER = { broken: 0, warning: 1, vulnerable: 2, safe: 3, info: 4 };
const weight = (f) => (f.test ? 20 : 0) + (f.confidence === 'low' ? 10 : 0) + (f.secret ? -1 : ORDER[f.status] ?? 4);

// True when a finding is solid enough to count against the grade or fail a build.
const PROBLEM = new Set(['broken', 'warning', 'vulnerable']);
export const counts = (f) => (f.status === 'private' || (PROBLEM.has(f.status) && !f.test && f.confidence !== 'low'));

export function summarise(findings) {
  findings.sort((a, b) => weight(a) - weight(b) || (a.file ?? '').localeCompare(b.file ?? ''));
  const solid = findings.filter(counts);
  const problems = findings.filter((f) => PROBLEM.has(f.status));
  let grade = null;
  if (solid.some((f) => f.secret || f.status === 'private')) grade = 'F';
  else if (solid.some((f) => f.status === 'broken')) grade = 'D';
  else if (solid.length) grade = 'C';
  else if (problems.length) grade = 'B';
  else if (findings.some((f) => f.status === 'safe')) grade = 'A';
  const verdict = {
    F: 'A secret or private key is exposed', D: 'Needs attention now',
    C: solid.some((f) => f.status === 'vulnerable') ? 'Not quantum-safe yet' : 'Security warnings to review',
    B: 'Only possible or test-code issues found', A: 'Post-quantum protection found, no problems seen',
  }[grade] ?? (findings.some((f) => f.unopened) ? 'Not everything could be opened, so this is not a pass' : 'Nothing recognised. That does not prove it is safe');
  const fixFirst = solid.slice(0, 3).map((f) => `${f.file ? `${f.file}: ` : ''}${f.title}`);
  return { grade, verdict, fixFirst, findings };
}
