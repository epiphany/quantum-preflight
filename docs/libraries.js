// Finds known cryptography libraries in the files that list a project's dependencies, including the ones
// other packages bring in. Being listed says what a library can do, not how the project uses it.
import { finding } from './core.js';

const words = (text) => text.trim().split(/\s+/);

// Libraries whose main purpose includes RSA, elliptic-curve or Diffie-Hellman cryptography.
const CLASSICAL = {
  npm: words(`elliptic node-rsa jsencrypt jsrsasign jsonwebtoken jws jwa jose node-jose jwk-to-pem express-jwt jwks-rsa ecdsa-sig-formatter
    node-forge tweetnacl libsodium libsodium-wrappers sodium-native sodium-javascript secp256k1 tiny-secp256k1 eccrypto ecpair ssh2 sshpk http-signature openpgp
    crypto-browserify browserify-sign browserify-rsa create-ecdh diffie-hellman public-encrypt selfsigned pkijs @peculiar/x509 @peculiar/webcrypto
    @noble/curves @noble/ed25519 @noble/secp256k1 @stablelib/ed25519 @stablelib/x25519 acme-client node-opcua-crypto`),
  pypi: words(`cryptography pycryptodome pycryptodomex pycrypto rsa ecdsa ed25519 paramiko asyncssh pyjwt python-jose jwcrypto authlib josepy
    pynacl pyopenssl m2crypto coincurve fastecdsa starkbank-ecdsa pgpy oscrypto acme`),
  golang: words(`golang.org/x/crypto github.com/golang-jwt/jwt github.com/dgrijalva/jwt-go github.com/go-jose/go-jose gopkg.in/square/go-jose.v2 gopkg.in/go-jose/go-jose.v2
    github.com/lestrrat-go/jwx github.com/btcsuite/btcd/btcec github.com/decred/dcrd/dcrec/secp256k1 filippo.io/age filippo.io/edwards25519
    github.com/protonmail/go-crypto github.com/smallstep/crypto go.step.sm/crypto`),
  cargo: words(`rsa ring openssl rustls native-tls ed25519 ed25519-dalek x25519-dalek curve25519-dalek p256 p384 p521 k256 secp256k1 libsecp256k1 ecdsa elliptic-curve
    jsonwebtoken russh ssh2 snow sequoia-openpgp crypto_box sodiumoxide`),
  maven: words(`org.bouncycastle/bcprov-jdk18on org.bouncycastle/bcprov-jdk15on org.bouncycastle/bcprov-jdk15to18 org.bouncycastle/bcpkix-jdk18on org.bouncycastle/bcpkix-jdk15on
    org.bouncycastle/bc-fips io.jsonwebtoken/jjwt io.jsonwebtoken/jjwt-api com.auth0/java-jwt com.nimbusds/nimbus-jose-jwt org.bitbucket.b_c/jose4j
    com.jcraft/jsch com.github.mwiede/jsch org.apache.sshd/sshd-core com.google.crypto.tink/tink`),
  gem: words('jwt json-jwt net-ssh ed25519 x25519 rbnacl openssl ecdsa jose'),
  composer: words('firebase/php-jwt lcobucci/jwt phpseclib/phpseclib web-token/jwt-library web-token/jwt-framework namshi/jose simplito/elliptic-php paragonie/sodium_compat'),
  nuget: words('bouncycastle.cryptography portable.bouncycastle system.identitymodel.tokens.jwt microsoft.identitymodel.jsonwebtokens jose-jwt ssh.net nsec.cryptography'),
};
const POST_QUANTUM = {
  npm: words('@noble/post-quantum mlkem crystals-kyber-js @openpgp/crystals-kyber-js'),
  pypi: words('liboqs-python pqcrypto kyber-py dilithium-py'),
  golang: words('github.com/cloudflare/circl github.com/open-quantum-safe/liboqs-go filippo.io/mlkem768'),
  cargo: words('pqc_kyber ml-kem ml-dsa slh-dsa pqcrypto oqs libcrux-ml-kem'),

  maven: [], gem: [], composer: [], nuget: [],
};
const KNOWN = new Map();
for (const [table, quantum] of [[CLASSICAL, 'vulnerable'], [POST_QUANTUM, 'safe']]) {
  for (const [type, names] of Object.entries(table)) for (const name of names) KNOWN.set(`${type}:${name}`, quantum);
}

// ---------- readers: each calls add(name, version) for every dependency ----------

const json = (read) => (text, add) => { read(JSON.parse(text.replace(/^\uFEFF/, '')), add); };
const eachLine = (pattern) => (text, add) => {
  for (const line of text.split('\n')) {
    const m = line.length < 1000 && pattern.exec(line);
    if (m) add(m[1], m[2]);
  }
};
const entries = (value) => (value && typeof value === 'object' ? Object.entries(value) : []);

const npmLock = json((lock, add) => {
  for (const [path, info] of entries(lock.packages)) {
    const at = path.lastIndexOf('node_modules/');
    if (at >= 0) add(info?.name ?? path.slice(at + 13), info?.version); // "name" is set when a package is installed under an alias
  }
  const nested = [lock.packages ? null : lock.dependencies];
  while (nested.length) {
    for (const [name, info] of entries(nested.pop())) {
      const alias = /^npm:(@?[^@]+)@(.+)$/.exec(info?.version ?? '');
      add(alias?.[1] ?? name, alias?.[2] ?? info?.version);
      nested.push(info?.dependencies);
    }
  }
});

const packageJson = json((pkg, add) => {
  for (const group of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    for (const [name, range] of entries(pkg[group])) add(/^npm:(@?[^@]+)/.exec(range)?.[1] ?? name);
  }
});

// Cargo.lock, poetry.lock and uv.lock share this layout.
const tomlLock = (text, add) => {
  let name = null;
  for (const line of text.split('\n')) {
    if (line.startsWith('[')) name = null;
    const m = line.length < 1000 && /^(name|version)\s*=\s*"([^"]+)"/.exec(line);
    if (!m) continue;
    if (m[1] === 'name') { name = m[2]; add(name); } else if (name) add(name, m[2]);
  }
};

const yarnLock = (text, add) => {
  let names = [];
  for (const line of text.split('\n')) {
    if (/^\S.*:\s*$/.test(line) && !line.startsWith('#') && line.length < 5000) {
      names = [...line.matchAll(/(?:^|[\s",])(@?[^\s"@,:]+)@(?:npm:(@?[^\s"@,:]+)@)?/g)].map((m) => m[2] ?? m[1]);
      for (const name of names) add(name);
    } else {
      const m = /^ {2}version:? "?([^\s"]+)/.exec(line);
      if (m) for (const name of names) add(name, m[1]);
    }
  }
};

const pom = (text, add) => {
  for (const block of text.split(/<(?:dependency|plugin)>/).slice(1)) {
    const field = (name) => new RegExp(`<${name}>\\s{0,20}([\\w.\\-]{1,200})\\s{0,20}</${name}>`).exec(block.slice(0, 3000))?.[1];
    if (field('groupId') && field('artifactId')) add(`${field('groupId')}/${field('artifactId')}`, field('version'));
  }
};

const FILES = [
  [/^(?:package-lock|npm-shrinkwrap)\.json$/, 'npm', npmLock],
  [/^package\.json$/, 'npm', packageJson],
  [/^yarn\.lock$/, 'npm', yarnLock],
  [/^pnpm-lock\.yaml$/, 'npm', eachLine(/^ {2}['"]?\/?(@?[^\s@'"/]+(?:\/[^\s@'"/]+)?)[@/](\d[^\s('":_]*)/)],
  [/^bun\.lock$/, 'npm', eachLine(/^\s+"[^"]+": \["(@?[^@"]+)@([^"]+)"/)],
  [/^requirements[\w.-]*\.(?:txt|in)$/, 'pypi', eachLine(/^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.]+)|[<>=!~;#@,\s]|$)/)],
  [/^(?:poetry|uv|pdm)\.lock$/, 'pypi', tomlLock],
  [/^Pipfile\.lock$/, 'pypi', json((lock, add) => { for (const [name, info] of [...entries(lock.default), ...entries(lock.develop)]) add(name, info?.version?.replace(/^==/, '')); })],
  [/^go\.mod$/, 'golang', eachLine(/^(?:require\s+|\s+)([\w.-]+\.[a-z]+\/[^\s]+)\s+(v[^\s]+)/)],
  [/^Cargo\.lock$/, 'cargo', tomlLock],
  [/^pom\.xml$/, 'maven', pom],
  [/^build\.gradle(?:\.kts)?$/, 'maven', eachLine(/["']([\w.-]+:[\w.-]+):([\w.-]+)["']/)],
  [/^gradle\.lockfile$/, 'maven', eachLine(/^([\w.-]+:[\w.-]+):([\w.-]+)=/)],
  [/^Gemfile\.lock$/, 'gem', eachLine(/^ {4}([\w.-]+) \(([^)]+)\)/)],
  [/^composer\.lock$/, 'composer', json((lock, add) => { for (const p of [...(lock.packages ?? []), ...(lock['packages-dev'] ?? [])]) add(p.name, p.version); })],
  [/\.(?:cs|fs|vb)proj$|^Directory\.Packages\.props$/, 'nuget', eachLine(/<Package(?:Reference|Version)\s[^>]{0,200}?Include="([^"]+)"(?:[^>]{0,200}?Version="([^"]+)")?/)],
  [/^packages\.lock\.json$/, 'nuget', json((lock, add) => { for (const [, group] of entries(lock.dependencies)) for (const [name, info] of entries(group)) add(name, info?.resolved); })],
];

const reader = (file) => { const base = file.split('/').pop(); return FILES.find(([pattern]) => pattern.test(base)); };
export const isDependencyFile = (file) => Boolean(reader(file));

function normal(type, name) {
  if (type === 'pypi') return name.toLowerCase().replace(/[-_.]+/g, '-');
  if (type === 'maven') return name.replace(':', '/');
  // Go puts the major version at the end of the path.
  if (type === 'golang') return name.toLowerCase().replace(/\/v\d+$/, '');
  return ['nuget', 'composer'].includes(type) ? name.toLowerCase() : name;
}

export const isKnownLibrary = (type, name) => KNOWN.has(`${type}:${normal(type, name)}`);
const EXACT = /^(?=.*\d)[\w.+-]{1,60}$/;

// Every package a file lists, with its version when the file gives an exact one. Throws when the file cannot be read.
export function dependenciesOf(file, text) {
  const [, type, read] = reader(file) ?? [];
  const found = new Map();
  if (read) {
    read(text, (name, version) => {
      if (typeof name !== 'string' || !name || name.length > 300) return;
      const exact = typeof version === 'string' && EXACT.test(version) ? version : null;
      found.set(`${name}@${exact}`, { type, name: type === 'pypi' || type === 'maven' ? normal(type, name) : name, version: exact });
    });
  }
  return [...found.values()];
}

export function libraryFindings(file, text) {
  const [, type, read] = reader(file) ?? [];
  if (!read) return [];
  const found = new Map();
  const add = (raw, version) => {
    if (typeof raw !== 'string') return;
    const id = `${type}:${normal(type, raw)}`;
    if (!KNOWN.has(id)) return;
    const versions = found.get(id) ?? new Set();
    if (typeof version === 'string' && EXACT.test(version)) versions.add(version);
    found.set(id, versions);
  };
  try { read(text, add); } catch {
    return [{ ...finding('info', 'Dependency list not read', 'It is not laid out the way this tool expects, so its libraries were not checked.'), area: 'library' }];
  }
  return [...found].sort(([a], [b]) => (a < b ? -1 : 1)).map(([id, versions]) => {
    const name = id.slice(id.indexOf(':') + 1);
    const quantum = KNOWN.get(id);
    return {
      ...finding('info', `Cryptography library: ${name}`, quantum === 'safe'
        ? 'It offers post-quantum algorithms.'
        : 'It offers RSA, elliptic-curve or Diffie-Hellman cryptography. Check which of its algorithms the project relies on.'),
      area: 'library', library: { id, type, name, quantum, versions: [...versions].sort() },
    };
  });
}
