// Reads the list of algorithms an SSH server offers. The list is sent unencrypted, before any login.
import net from 'node:net';
import { summarise } from '../docs/report.js';

const PQ = /^(?:mlkem\d+(?:x25519|nistp\d+)|sntrup761x25519)-/;

// Returns { kex, hostKeys } or null while more bytes are needed.
export function parseKexInit(data) {
  let start = 0;
  for (;;) { // servers may send other lines before the version line
    const end = data.indexOf(10, start);
    if (end < 0) return null;
    const isVersion = data.subarray(start, start + 4).toString() === 'SSH-';
    start = end + 1;
    if (isVersion) break;
  }
  if (data.length < start + 5) return null;
  const length = data.readUInt32BE(start);
  if (length < 22 || length > 65536) throw new Error('unexpected reply from SSH server');
  if (data.length < start + 4 + length) return null;
  const packet = data.subarray(start + 4, start + 4 + length);
  if (packet[1] !== 20) throw new Error('unexpected reply from SSH server');
  let at = 18;
  const list = () => {
    const size = packet.readUInt32BE(at);
    const value = packet.subarray(at + 4, at + 4 + size).toString('latin1');
    at += 4 + size;
    return value ? value.split(',') : [];
  };
  return { kex: list(), hostKeys: list() };
}

function readServer(host, port, timeout) {
  return new Promise((resolve, reject) => {
    let data = Buffer.alloc(0);
    const socket = net.connect({ host, port }, () => socket.write('SSH-2.0-QuantumPreflight_0.2\r\n'));
    const done = (error, value) => { clearTimeout(timer); socket.destroy(); error ? reject(error) : resolve(value); };
    const timer = setTimeout(() => done(new Error(`no SSH answer from ${host}:${port}`)), timeout);
    socket.on('error', (error) => done(error));
    socket.on('close', () => done(new Error(`${host}:${port} closed the connection early`)));
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      try {
        const lists = parseKexInit(data);
        if (lists) done(null, lists);
        else if (data.length > 131072) done(new Error('reply too large'));
      } catch (error) {
        done(error);
      }
    });
  });
}

export async function checkSsh(host, port = 22, timeout = 8000) {
  const { kex, hostKeys } = await readServer(host, port, timeout);
  const findings = [];
  const add = (status, title, detail, fix = '') => findings.push({ status, title, detail, fix });
  const pq = kex.filter((k) => PQ.test(k));
  if (pq.length) add('safe', 'Post-quantum key exchange is available', `The server offers ${pq.join(', ')}.`);
  else add('vulnerable', 'No post-quantum key exchange', 'Sessions recorded today could be decrypted by a future quantum computer.', 'Update OpenSSH (9.0 or newer) and allow mlkem768x25519-sha256 or sntrup761x25519-sha512.');
  const weakKex = kex.filter((k) => /sha1$|group1-/.test(k));
  if (weakKex.length) add('broken', 'Weak key exchange still allowed', weakKex.join(', '), 'Remove these from KexAlgorithms.');
  const weakKeys = hostKeys.filter((k) => /^ssh-(?:rsa|dss)/.test(k));
  if (weakKeys.length) add('broken', 'Old host key signature still allowed', weakKeys.join(', '), 'Remove these from HostKeyAlgorithms.');
  if (hostKeys.length) add('vulnerable', 'Server identity uses classical keys', hostKeys.join(', '), 'Nothing to do yet in most setups: wait for post-quantum host keys in your SSH software.');
  return { target: `${host}:${port}`, ...summarise(findings) };
}
