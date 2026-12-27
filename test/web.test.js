import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { scanGitHub } from '../docs/github.js';
import { readTar } from '../docs/tar.js';
import { scanDirectory } from '../src/repo.js';
import worker from '../worker/index.js';

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'qp-web-'));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), content);
  }
  return dir;
}
// The same kind of archive GitHub sends.
function archive(dir) {
  const git = (...args) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { maxBuffer: 1e9 });
  git('init', '-q');
  git('add', '-A', '-f');
  git('commit', '-qm', 'x');
  return git('archive', '--format=tar', '--prefix=o-n-1/', 'HEAD');
}
const asWeb = async (respond, run) => {
  const original = globalThis.fetch;
  const asked = [];
  globalThis.fetch = async (url, options) => { asked.push(String(url)); return respond(String(url), options); };
  try { return { result: await run(), asked }; } finally { globalThis.fetch = original; }
};
const sent = (body) => new Response(body, { headers: { 'X-Repository': 'archive' } });

test('the web page scans a whole repository, and finds what the command line finds', async () => {
  const long = `src/${'deep-folder-name/'.repeat(14)}é.js`;
  const files = { '.github/workflows/a.yml': "const c = createECDH('x')", '.quantumpreflightignore': 'legacy\n.github\n', 'legacy/a.js': "createHash('md5')", [long]: "generateKeyPairSync('rsa')",
    'node_modules/x/a.js': "createHash('md5')", 'huge.js': 'x'.repeat(1_000_001), 'huge.pfx': Buffer.alloc(1_000_001), 'img.png': Buffer.alloc(700), 'empty.js': '',
    'package-lock.json': `{"packages":{"node_modules/elliptic":{"version":"6.5.4"}},"pad":"${'x'.repeat(1_100_000)}"}`, 'zz/last.conf': 'ssl_protocols TLSv1;\nssl_ecdh_curve X25519; # quantum-preflight-ignore\n' };
  for (let i = 0; i < 1500; i++) files[`many/${i}.js`] = i % 100 ? 'let x;' : "createHash('sha1')";
  const dir = project(files);
  symlinkSync('empty.js', join(dir, 'link.js'));
  const body = gzipSync(archive(dir));
  const { result, asked } = await asWeb(() => sent(body), () => scanGitHub('o/n'));
  const local = scanDirectory(dir);
  const list = (r) => r.findings.map((f) => `${f.file}|${f.title}|${f.lines}`).sort();
  assert.deepEqual(asked, ['/repository/o/n'], 'one download, nothing else');
  assert.deepEqual(list(result), list(local).filter((f) => !f.startsWith('.git/')));
  assert.ok(result.scanned > 1500);
  assert.equal(result.partial, false);
  assert.equal(result.ignoredFiles, 2);
  assert.equal(result.silencedLines, local.silencedLines);
  assert.ok(result.findings.some((f) => f.file === long) && result.findings.some((f) => f.file === 'huge.pfx' && f.unopened));
});

test('an archive that is cut short is an error, not a pass', async () => {
  const tar = archive(project({ 'a.js': 'let x;', 'b.js': "createHash('md5')" }));
  const read = async (data, step) => {
    const names = [];
    const stream = new ReadableStream({ start(c) { for (let i = 0; i < data.length; i += step) c.enqueue(new Uint8Array(data.subarray(i, i + step))); c.close(); } });
    for await (const f of readTar(stream, () => true)) names.push(`${f.path}:${f.bytes.length}`);
    return names;
  };
  for (const step of [7, 512, 100_000]) assert.deepEqual(await read(tar, step), ['o-n-1/a.js:6', 'o-n-1/b.js:17']);
  for (const cut of [0, 100, 2048, 2060]) await assert.rejects(read(tar.subarray(0, cut), 512), /cut short/, String(cut));
  const zipped = gzipSync(tar);
  await assert.rejects(asWeb(() => sent(zipped.subarray(0, zipped.length - 40)), () => scanGitHub('o/n')));
});

test('without the pass-through, every file is read one by one and gaps are reported', async () => {
  const tree = Array.from({ length: 900 }, (_, i) => ({ type: 'blob', mode: '100644', path: `f${i}.js`, size: 20 }));
  const answer = (broken) => (url) => {
    if (url.startsWith('/repository/')) return new Response('no', { status: 404 });
    if (url.endsWith('/repos/o/n')) return Response.json({ default_branch: 'main' });
    if (url.includes('/git/trees/')) return Response.json({ tree });
    return broken && url.endsWith('/f7.js') ? new Response('', { status: 500 }) : new Response("createHash('md5')");
  };
  const whole = (await asWeb(answer(false), () => scanGitHub('o/n'))).result;
  assert.deepEqual([whole.scanned, whole.partial, whole.findings.length], [900, false, 900]);
  const gap = (await asWeb(answer(true), () => scanGitHub('o/n'))).result;
  assert.deepEqual([gap.scanned, gap.partial, gap.failed], [899, true, 1]);
});

test('the pass-through serves public archives to its own page, and nothing else', async () => {
  const ask = (path, headers = { 'Sec-Fetch-Site': 'same-origin' }, method = 'GET') => worker.fetch(new Request(`https://quantumpreflight.com${path}`, { headers, method }));
  const good = await asWeb(() => new Response('data'), () => ask('/repository/o/n.js'));
  assert.deepEqual(good.asked, ['https://codeload.github.com/o/n.js/tar.gz/HEAD']);
  assert.equal(good.result.headers.get('X-Repository'), 'archive');
  for (const [path, headers, method] of [['/repository/o/..'], ['/repository/o/n/x'], ['/repository/o%2Fx/n'], ['/repository/o/n%0d'], ['/other'], ['/repository/o/n', {}], ['/repository/o/n', { 'Sec-Fetch-Site': 'cross-site' }], ['/repository/o/n', undefined, 'POST']]) {
    const { result, asked } = await asWeb(() => new Response('data'), () => ask(path, headers, method));
    assert.ok(result.status >= 400, path);
    assert.deepEqual(asked, []);
  }
  const missing = (await asWeb(() => new Response('', { status: 404 }), () => ask('/repository/o/n'))).result;
  assert.equal(missing.headers.get('X-Repository'), 'missing');
  await assert.rejects(asWeb(() => missing, () => scanGitHub('o/n')), /No public repository/);
});
