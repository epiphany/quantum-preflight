// Scans a public GitHub repository from the browser.
import { SKIP_DIRS, IGNORE_FILE, ignoreMatcher, scanFile, summarise } from './report.js';

const MAX_FILES = 300;
const MAX_BYTES = 300_000;
const BINARY = /\.(?:png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|7z|jar|class|exe|dll|so|dylib|bin|woff2?|ttf|eot|mp[34]|mov|wasm|p12|pfx|der)$/i;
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
    return response.text();
  };

  const files = listing.tree.filter((e) => e.type === 'blob');
  const readable = files.filter((e) => e.mode !== '120000' && e.size <= MAX_BYTES && !BINARY.test(e.path)
    && !e.path.split('/').slice(0, -1).some((part) => SKIP_DIRS.has(part)));
  const chosen = readable.slice(0, MAX_FILES);
  let ignored = () => false;
  if (chosen.some((e) => e.path === IGNORE_FILE)) ignored = ignoreMatcher(await raw(IGNORE_FILE));

  const findings = [];
  let scanned = 0;
  let ignoredFiles = 0;
  for (let i = 0; i < chosen.length; i += 8) {
    await Promise.all(chosen.slice(i, i + 8).map(async ({ path }) => {
      let text;
      try { text = await raw(path); } catch { return; }
      if (text.includes('\0')) return;
      scanned++;
      const skip = ignored(path);
      if (skip) ignoredFiles++;
      findings.push(...scanFile(path, text, skip));
    }));
    progress(Math.min(i + 8, chosen.length), chosen.length);
  }
  return {
    scanned, ignoredFiles,
    notRead: files.length - scanned,
    partial: Boolean(listing.truncated) || readable.length > chosen.length,
    ...summarise(findings),
  };
}
