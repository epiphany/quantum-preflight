// Scans a whole public GitHub repository from the browser.
// The site passes the archive through (worker/index.js). Served from somewhere that cannot, the page reads the files one by one.
import { decodeText } from './core.js';
import { KEY_FILE, notOpened, openKeyFile } from './keyfile.js';
import { isDependencyFile } from './libraries.js';
import { IGNORE_MARK } from './security.js';
import { SKIP_DIRS, IGNORE_FILE, ignoreLines, ignoreMatcher, scanFile, scanKeyFile, scanLibraries, summarise } from './report.js';
import { LOCK_FILE, parseLock } from './lock.js';
import { isGate } from './plan.js';
import { readTar } from './tar.js';

// The same limits as the command line.
const MAX_BYTES = 1_000_000;
const MAX_LIST_BYTES = 30_000_000;
const AT_ONCE = 8;
// Not worth a request each when files are read one by one.
const BINARY = /\.(?:png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|7z|jar|class|exe|dll|so|dylib|bin|woff2?|ttf|eot|mp[34]|mov|wasm)$/i;
const ADDRESS = /^(?:https:\/\/github\.com\/)?([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;

const inScope = (path) => !path.split('/').slice(0, -1).some((part) => SKIP_DIRS.has(part));
const wants = (path, size) => inScope(path) && size <= (isDependencyFile(path) ? MAX_LIST_BYTES : MAX_BYTES);

// Collects the findings of a repository, file by file.
function collector() {
  const findings = [];
  const stats = { scanned: 0, ignoredFiles: 0, silencedLines: 0, ignorePatterns: [], notRead: 0, failed: 0, gate: false, lock: null };
  let ignored = () => false;
  return {
    stats, findings,
    ignore(bytes) {
      const text = decodeText(bytes);
      ignored = ignoreMatcher(text);
      stats.ignorePatterns = ignoreLines(text);
    },
    // Bytes are null for a file that was not read. "why" explains it when it was a key file.
    async add(path, bytes, why = 'It is larger than 1 MB.') {
      const skip = ignored(path);
      if (!bytes) {
        stats.notRead++;
        if (KEY_FILE.test(path) && inScope(path)) findings.push(...scanKeyFile(path, [notOpened(why)], skip));
        return;
      }
      const keys = bytes.length <= MAX_BYTES ? await openKeyFile(bytes, { filename: path }) : null;
      if (keys) findings.push(...scanKeyFile(path, keys.findings, skip));
      const text = keys ? '' : decodeText(bytes);
      if (keys ? !keys.read : text.includes('\0')) return void stats.notRead++;
      stats.scanned++;
      if (skip) stats.ignoredFiles++;
      if (keys) return;
      if (bytes.length > MAX_BYTES) return void (skip || findings.push(...scanLibraries(path, text)));
      if (isGate(path, text)) stats.gate = true;
      if (path === LOCK_FILE) try { stats.lock = parseLock(text); } catch { /* Counts as not having one. */ }
      stats.silencedLines += text.split(IGNORE_MARK).length - 1;
      findings.push(...scanFile(path, text, skip));
    },
  };
}

const rest = () => new Promise((done) => { setTimeout(done); });

async function fromArchive(body, all, progress) {
  let megabytes = 0;
  const inside = (path) => path.slice(path.indexOf('/') + 1); // everything sits in one folder named after the repository
  // Files come in order of name. Those before the ignore file wait until it is known whether there is one.
  let waiting = [];
  const settle = async () => {
    for (const [path, bytes] of waiting ?? []) await all.add(path, bytes);
    waiting = null;
  };
  let paused = Date.now();
  const stream = body.pipeThrough(new DecompressionStream('gzip'));
  for await (const entry of readTar(stream, (path, size) => wants(inside(path), size), (total) => { megabytes = total / 1e6; })) {
    const path = inside(entry.path);
    if (entry.link) { all.stats.notRead++; continue; }
    if (waiting) {
      if (path === IGNORE_FILE && entry.bytes) {
        all.ignore(entry.bytes);
        await settle();
      } else if (path.split('/')[0] > IGNORE_FILE) await settle();
    }
    if (waiting) waiting.push([path, entry.bytes]);
    else await all.add(path, entry.bytes);
    // Lets the page redraw and answer clicks.
    if (Date.now() - paused > 50) {
      progress(`Reading the whole repository: ${all.stats.scanned.toLocaleString('en')} files, ${megabytes.toFixed(0)} MB so far`);
      await rest();
      paused = Date.now();
    }
  }
  await settle();
  return false;
}

async function oneByOne(owner, name, all, progress) {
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
  if (files.some((e) => e.path === IGNORE_FILE && e.mode !== '120000')) all.ignore(await raw(IGNORE_FILE));
  let done = 0;
  const next = files.values();
  await Promise.all(Array.from({ length: AT_ONCE }, async () => {
    for (const { path, size, mode } of next) {
      if (mode === '120000') all.stats.notRead++;
      else if (!wants(path, size) || BINARY.test(path)) await all.add(path, null);
      else {
        let bytes = null;
        try { bytes = await raw(path); } catch { all.stats.failed++; }
        await all.add(path, bytes, 'It could not be downloaded.');
      }
      progress(`Reading files: ${++done} of ${files.length}`);
    }
  }));
  return Boolean(listing.truncated) || all.stats.failed > 0;
}

export async function scanGitHub(address, progress = () => {}) {
  const match = ADDRESS.exec(address.trim());
  if (!match || match[2] === '.' || match[2] === '..') throw new Error('Enter a repository as owner/name.');
  const [, owner, name] = match;
  const all = collector();
  const response = await fetch(`/repository/${owner}/${name}`).catch(() => null);
  const answer = response?.headers.get('X-Repository');
  if (answer === 'missing') throw new Error('No public repository by that name.');
  const archive = response?.ok && answer === 'archive';
  if (!archive) await response?.body?.cancel();
  const partial = archive ? await fromArchive(response.body, all, progress) : await oneByOne(owner, name, all, progress);
  return { ...all.stats, partial, name: `${owner}/${name}`, ...summarise(all.findings) };
}
