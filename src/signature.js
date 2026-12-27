// Signs crypto.lock with a person's SSH key, and checks that signature. ssh-keygen does the cryptography.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const NAMESPACE = 'quantum-preflight';
// Git can change line endings on Windows. That must not break a signature.
const content = (text) => text.replaceAll('\r\n', '\n');

function sshKeygen(args, input, stdio = 'pipe') {
  try {
    return execFileSync('ssh-keygen', args, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', stdio] });
  } catch (error) {
    if (error.code === 'ENOENT') throw new Error('ssh-keygen is needed for signatures and was not found');
    return null;
  }
}

export function signLock(text, key) {
  // Prompts for a passphrase or a touch of a security key go to the person's terminal.
  const signature = sshKeygen(['-Y', 'sign', '-n', NAMESPACE, '-f', resolve(key)], content(text), 'inherit');
  if (!signature) throw new Error('the lock was not signed');
  return signature;
}

// Returns who signed, or null when no allowed signer did.
export function lockSigner(text, signature, signersFile) {
  const dir = mkdtempSync(join(tmpdir(), 'qp-sig-'));
  try {
    const path = join(dir, 'sig');
    writeFileSync(path, signature);
    const signers = resolve(signersFile);
    const who = sshKeygen(['-Y', 'find-principals', '-s', path, '-f', signers], '')?.split('\n')[0].trim();
    if (!who) return null;
    return sshKeygen(['-Y', 'verify', '-n', NAMESPACE, '-s', path, '-f', signers, '-I', who], content(text)) === null ? null : who;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
