// The command-line side of docs/keyfile.js: the same reader, with Node's own hashing.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { readKeyFile, settle } from '../docs/keyfile.js';

const NAMES = { 'SHA-1': 'sha1', 'SHA-256': 'sha256', 'SHA-384': 'sha384', 'SHA-512': 'sha512' }; // quantum-preflight-ignore: old .p12 files use SHA-1

function opensEmpty({ hash, starts, rounds, content, digest }) {
  const name = NAMES[hash];
  return starts.some((start) => {
    let key = start;
    for (let i = 0; i < rounds; i++) key = createHash(name).update(key).digest();
    const mac = createHmac(name, key).update(content).digest();
    return mac.length === digest.length && timingSafeEqual(mac, digest);
  });
}

export function openKeyFile(bytes, options) {
  const result = readKeyFile(bytes, options);
  return result && settle(result, Boolean(result.lock) && opensEmpty(result.lock));
}
