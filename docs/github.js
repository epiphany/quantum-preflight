// Scans a public GitHub repository from the browser.
import { decodeText } from './core.js';
import { KEY_FILE, notOpened, openKeyFile } from './keyfile.js';
import { isDependencyFile } from './libraries.js';
import { IGNORE_MARK } from './security.js';
import { SKIP_DIRS, IGNORE_FILE, ignoreLines, ignoreMatcher, scanFile, scanKeyFile, scanLibraries, summarise } from './report.js';

const MAX_FILES = 300;
const MAX_BYTES = 300_000;
const MAX_LIST_BYTES = 5_000_000;
const BINARY = /\.(?:png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|7z|jar|class|exe|dll|so|dylib|bin|woff2?|ttf|eot|mp[34]|mov|wasm)$/i;
const ADDRESS = /^(?:https:\/\/github\.com\/)?([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;

export async function scanGitHub(address, progress = () => {}) {
  const match = ADDRESS.exec(address.trim());
  if (!match || match[2] === '.' || match[2] === '..') throw new Error('Enter a repository as owner/name.');
  const [, owner, name] = match;

  const api = async (path) => {
    const response = await fetch(`https://api.github.com/repos/${owner}/${name}${path}`);
    if (response.status === 404) throw new Error('No public repository by that name.');
    if (response.status === 403 || response.status === 429) throw new Error('GitHub\'s hourly limit is reached. Try later, or use the command-line tool.');
    if (!response.ok) throw new Error(`GitHub answered with error ${response.status}.`);
    return response.json();
  };
  const { default_branch: branch } = await api('');
  const listing = await api(`/git/trees/${encodeURIComponent(branch)}?recursive=1`);
  const raw = async (path) => {
    const url = [owner, name, ...branch.split('/'), ...path.split('/')].map(encodeURIComponent).join('/');
    const response = await fetch(`https://raw.githubusercontent.com/${url}`);
    if (!response.ok) throw new Error('download failed');
    return new Uint8Array(await response.arrayBuffer());
  };

  const files = listing.tree.filter((e) => e.type === 'blob');
  const wanted = files.filter((e) => e.mode !== '120000' && !BINARY.test(e.path)
    && !e.path.split('/').slice(0, -1).some((part) => SKIP_DIRS.has(part)));
  // Key files and dependency lists go first, so a large repository cannot push them past the limit.
  const first = ({ path }) => KEY_FILE.test(path) || isDependencyFile(path);
  const readable = wanted.filter((e) => e.size <= (isDependencyFile(e.path) ? MAX_LIST_BYTES : MAX_BYTES)).sort((a, b) => first(b) - first(a));
  const chosen = readable.slice(0, MAX_FILES);
  let ignored = () => false;
  let ignorePatterns = [];
  if (readable.some((e) => e.path === IGNORE_FILE)) {
    const text = decodeText(await raw(IGNORE_FILE));
    ignored = ignoreMatcher(text);
    ignorePatterns = ignoreLines(text);
  }

  const findings = [];
  for (const { path } of wanted.filter((e) => e.size > MAX_BYTES && KEY_FILE.test(e.path))) {
    findings.push(...scanKeyFile(path, [notOpened('It is larger than 300 KB. The command-line tool reads files up to 1 MB.')], ignored(path)));
  }
  let scanned = 0;
  let ignoredFiles = 0;
  let silencedLines = 0;
  let failed = 0;
  for (let i = 0; i < chosen.length; i += 8) {
    await Promise.all(chosen.slice(i, i + 8).map(async ({ path }) => {
      const skip = ignored(path);
      let bytes;
      try { bytes = await raw(path); } catch {
        failed++;
        if (KEY_FILE.test(path)) findings.push(...scanKeyFile(path, [notOpened('It could not be downloaded.')], skip));
        return;
      }
      const keys = await openKeyFile(bytes, { filename: path });
      if (keys) findings.push(...scanKeyFile(path, keys.findings, skip));
      const text = keys ? '' : decodeText(bytes);
      if (keys ? !keys.read : text.includes('\0')) return;
      scanned++;
      if (skip) ignoredFiles++;
      if (keys) return;
      if (bytes.length > MAX_BYTES) return void (skip || findings.push(...scanLibraries(path, text)));
      silencedLines += text.split(IGNORE_MARK).length - 1;
      findings.push(...scanFile(path, text, skip));
    }));
    progress(Math.min(i + 8, chosen.length), chosen.length);
  }
  return {
    scanned, ignoredFiles, silencedLines, ignorePatterns, name: `${owner}/${name}`,
    notRead: files.length - scanned,
    partial: Boolean(listing.truncated) || readable.length > chosen.length || failed > 0,
    ...summarise(findings),
  };
}
