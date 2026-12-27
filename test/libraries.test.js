import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { libraryFindings } from '../docs/libraries.js';
import { checkLock, makeLock, toCbom } from '../docs/lock.js';
import { scanRepository } from '../src/repo.js';

const root = mkdtempSync(join(tmpdir(), 'qp-lib-'));
after(() => rmSync(root, { recursive: true, force: true }));
const found = (file, text) => libraryFindings(file, text).map((f) => `${f.library?.id ?? f.title}@${f.library?.versions.join(',')}`);
const put = (dir, name, text) => { mkdirSync(dirname(join(dir, name)), { recursive: true }); writeFileSync(join(dir, name), text); };

test('every supported dependency list is read, and unknown packages are left alone', () => {
  for (const [file, text, expected] of [
    ['package-lock.json', '{"packages":{"":{"name":"rsa"},"node_modules/a":{"version":"1"},"node_modules/a/node_modules/elliptic":{"version":"6.6.1"},"node_modules/mine":{"name":"@noble/curves","version":"2.0.0"}}}', ['npm:@noble/curves@2.0.0', 'npm:elliptic@6.6.1']],
    ['sub/package-lock.json', '{"dependencies":{"a":{"version":"1","dependencies":{"jws":{"version":"4.0.1"}}},"b":{"version":"npm:elliptic@6.5.0"}}}', ['npm:elliptic@6.5.0', 'npm:jws@4.0.1']],
    ['package.json', '{"name":"elliptic","dependencies":{"jose":"^6"},"devDependencies":{"x":"npm:node-rsa@1"}}', ['npm:jose@', 'npm:node-rsa@']],
    ['yarn.lock', '# yarn\n"@noble/curves@^2.0.0", "@noble/curves@2.5.2":\n  version "2.5.2"\n\nx@1:\n  version "1"\n  dependencies:\n    elliptic "6"\n', ['npm:@noble/curves@2.5.2']],
    ['yarn.lock', '"elliptic@npm:^6.0.0":\n  version: 6.6.1\n', ['npm:elliptic@6.6.1']],
    ['pnpm-lock.yaml', "packages:\n\n  '@noble/curves@2.5.2':\n    a: 1\n  elliptic@6.6.1(x@1):\n  /jws/3.2.2:\n", ['npm:@noble/curves@2.5.2', 'npm:elliptic@6.6.1', 'npm:jws@3.2.2']],
    ['bun.lock', '    "elliptic": ["elliptic@6.6.1", "", {}],', ['npm:elliptic@6.6.1']],
    ['requirements-dev.txt', 'PyJWT[crypto]==2.9.0  # tokens\nrequests>=2\n# rsa\nParamiko\n-r x.txt', ['pypi:paramiko@', 'pypi:pyjwt@2.9.0']],
    ['poetry.lock', '[[package]]\nname = "cryptography"\nversion = "44.0.0"\n\n[package.extras]\nname = "rsa"\n'.replace('[package.extras]\nname = "rsa"\n', ''), ['pypi:cryptography@44.0.0']],
    ['Pipfile.lock', '{"default":{"ecdsa":{"version":"==0.19.0"}},"develop":{}}', ['pypi:ecdsa@0.19.0']],
    ['go.mod', 'module github.com/golang-jwt/jwt\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n\tgithub.com/x/y v1.0.0 // indirect\n)\nrequire golang.org/x/crypto v0.31.0', ['golang:github.com/golang-jwt/jwt@v5.2.1', 'golang:golang.org/x/crypto@v0.31.0']],
    ['Cargo.lock', '[[package]]\nname = "ring"\nversion = "0.17.8"\ndependencies = [\n "rsa",\n]\n[[package]]\nname = "ml-kem"\nversion = "0.2.1"\n', ['cargo:ml-kem@0.2.1', 'cargo:ring@0.17.8']],
    ['pom.xml', '<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.79</version></dependency>', ['maven:org.bouncycastle/bcprov-jdk18on@1.79']],
    ['build.gradle.kts', 'implementation("com.auth0:java-jwt:4.4.0")', ['maven:com.auth0/java-jwt@4.4.0']],
    ['Gemfile.lock', 'GEM\n  specs:\n    jwt (2.9.3)\n      base64\n', ['gem:jwt@2.9.3']],
    ['composer.lock', '{"packages":[{"name":"firebase/php-jwt","version":"v6.10.2"}],"packages-dev":[]}', ['composer:firebase/php-jwt@v6.10.2']],
    ['src/App.csproj', '<PackageReference Include="BouncyCastle.Cryptography" Version="2.5.0" />', ['nuget:bouncycastle.cryptography@2.5.0']],
    ['notes.json', '{"dependencies":{"elliptic":"6"}}', []],
    ['package.json', '{"dependencies":{"constructor":"1","__proto__":"1"},"name":null}', []],
  ]) assert.deepEqual(found(file, text), expected, `${file}: ${text.slice(0, 60)}`);
  for (const text of ['{', 'null', '[]', '{"packages":5}']) assert.doesNotThrow(() => libraryFindings('package-lock.json', text));
  assert.equal(libraryFindings('package-lock.json', '{')[0].title, 'Dependency list not read');
});

test('a cryptography library that arrives with another package stops the build', () => {
  const dir = join(root, 'a');
  const list = (...names) => JSON.stringify({ packages: Object.fromEntries(names.map((n) => [`node_modules/${n}`, { version: '1.0.0' }])) });
  put(dir, 'package-lock.json', list('jose'));
  const lock = makeLock(scanRepository(dir));
  assert.deepEqual(lock.libraries, ['npm:jose']);
  const stops = (l = lock) => checkLock(l, scanRepository(dir)).problems.map((p) => p.title);
  assert.deepEqual(stops(), []);
  put(dir, 'package-lock.json', list('jose', 'left-pad', '@noble/post-quantum'));
  assert.deepEqual(stops(), [], 'ordinary and post-quantum packages pass');
  put(dir, 'package-lock.json', list('jose', 'elliptic'));
  assert.deepEqual(stops(), ['New cryptography library: elliptic']);
  const { libraries, ...older } = lock;
  assert.deepEqual(stops(older), [], 'a lock from 0.6 keeps working');
  assert.match(checkLock(older, scanRepository(dir)).notes.join(), /before libraries were recorded/);
  put(dir, 'test/package-lock.json', list('node-rsa'));
  assert.deepEqual(stops(makeLock(scanRepository(dir))), []);
});

test('the inventory lists each library version once', () => {
  const dir = join(root, 'b');
  put(dir, 'package.json', '{"dependencies":{"elliptic":"6","jose":"6"}}');
  put(dir, 'package-lock.json', '{"packages":{"node_modules/elliptic":{"version":"6.6.1"},"node_modules/x/node_modules/elliptic":{"version":"6.5.0"},"node_modules/@noble/curves":{"version":"2.5.2"}}}');
  const purls = toCbom(scanRepository(dir), { name: 'b', version: '1' }).components.map((c) => c.purl).sort();
  assert.deepEqual(purls, ['pkg:npm/%40noble/curves@2.5.2', 'pkg:npm/elliptic@6.5.0', 'pkg:npm/elliptic@6.6.1', 'pkg:npm/jose']);
});

test('dependency lists over the usual size limit are still read', () => {
  const dir = join(root, 'c');
  const packages = { 'node_modules/elliptic': { version: '6.6.1' } };
  for (let i = 0; i < 20000; i++) packages[`node_modules/package-${i}`] = { version: '1.0.0', resolved: 'https://registry.example/package.tgz' };
  put(dir, 'package-lock.json', JSON.stringify({ packages }));
  const report = scanRepository(dir);
  assert.equal(report.skippedFiles, 0);
  assert.deepEqual(report.findings.map((f) => f.title), ['Cryptography library: elliptic']);
});

test('hostile dependency lists cannot stall the reader', () => {
  const fill = (unit) => unit.repeat(Math.ceil(1_000_000 / unit.length));
  const cases = {
    'yarn.lock': ['a@', '"a@npm:', 'a@npm:b@1, ', '  version '], 'pnpm-lock.yaml': ['  a@', "  '@a/"], 'requirements.txt': ['a[', 'a-', ' '],
    'go.mod': ['\ta.b/', 'require a.b/'], 'Cargo.lock': ['name = "', 'name '], 'pom.xml': ['<dependency><groupId>', '<dependency>', '<groupId> '],
    'build.gradle': ['"a:', 'a.a:'], 'Gemfile.lock': ['    a ('], 'a.csproj': ['<PackageReference ', '<PackageReference Include="a" '], 'bun.lock': [' "a": ["@'],
    'package-lock.json': ['{"dependencies":{"a":'],
  };
  for (const [file, units] of Object.entries(cases)) {
    for (const unit of units) {
      for (const text of [fill(unit), fill(`${unit}\n`), `${unit}${fill(' ')}`]) {
        const start = performance.now();
        libraryFindings(file, text);
        const ms = performance.now() - start;
        assert.ok(ms < 1500, `${file} ${JSON.stringify(unit)} took ${Math.round(ms)} ms`);
      }
    }
  }
});
