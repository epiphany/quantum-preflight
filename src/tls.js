// Asks a server whether it accepts a TLS 1.3 key-exchange group, without doing any cryptography.
// The ClientHello offers one group and sends no key share, so a server that supports the group
// must answer with a HelloRetryRequest naming it (RFC 8446, section 4.1.4).
import net from 'node:net';
import tls from 'node:tls';
import { randomBytes } from 'node:crypto';

const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);
const vec8 = (b) => Buffer.concat([Buffer.from([b.length]), b]);
const vec16 = (b) => Buffer.concat([u16(b.length), b]);
const extension = (type, body) => Buffer.concat([u16(type), vec16(body)]);

export function clientHello(host, group) {
  const extensions = [
    extension(43, vec8(u16(0x0304))),
    extension(10, vec16(u16(group))),
    extension(13, vec16(Buffer.concat([0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807].map(u16)))),
    extension(51, vec16(Buffer.alloc(0))),
  ];
  if (!net.isIP(host)) extensions.unshift(extension(0, vec16(Buffer.concat([Buffer.from([0]), vec16(Buffer.from(host))]))));
  const body = Buffer.concat([
    u16(0x0303), randomBytes(32), vec8(randomBytes(32)),
    vec16(Buffer.concat([0x1301, 0x1302, 0x1303].map(u16))),
    vec8(Buffer.from([0])), vec16(Buffer.concat(extensions)),
  ]);
  const handshake = Buffer.concat([Buffer.from([1, 0]), u16(body.length), body]);
  return Buffer.concat([Buffer.from([22, 3, 1]), vec16(handshake)]);
}

// Returns null until enough bytes have arrived.
export function parseReply(data) {
  let handshake = Buffer.alloc(0);
  for (let at = 0; at + 5 <= data.length;) {
    const type = data[at];
    const length = data.readUInt16BE(at + 3);
    if (at + 5 + length > data.length) return null;
    const body = data.subarray(at + 5, at + 5 + length);
    if (type === 21) return { kind: 'alert', code: body[1] };
    if (type !== 22) return { kind: 'other' };
    handshake = Buffer.concat([handshake, body]);
    at += 5 + length;
    if (handshake.length >= 4) {
      const size = handshake.readUIntBE(1, 3);
      if (handshake.length >= 4 + size) return parseServerHello(handshake.subarray(0, 4 + size));
    }
  }
  return null;
}

function parseServerHello(message) {
  if (message[0] !== 2) return { kind: 'other' };
  let at = 4 + 2 + 32;
  at += 1 + message[at]; // session id
  at += 3; // cipher suite and compression
  if (at + 2 > message.length) return { kind: 'other' };
  const end = at + 2 + message.readUInt16BE(at);
  for (at += 2; at + 4 <= end && end <= message.length;) {
    const type = message.readUInt16BE(at);
    const length = message.readUInt16BE(at + 2);
    if (type === 51 && length >= 2) return { kind: 'group', group: message.readUInt16BE(at + 4) };
    at += 4 + length;
  }
  return { kind: 'other' };
}

export function probeGroup(host, port, group, timeout = 8000) {
  return new Promise((resolve, reject) => {
    let data = Buffer.alloc(0);
    const socket = net.connect({ host, port }, () => socket.write(clientHello(host, group)));
    const done = (error, value) => { socket.destroy(); error ? reject(error) : resolve(value); };
    socket.setTimeout(timeout, () => done(new Error(`no answer from ${host}:${port}`)));
    socket.on('error', (error) => done(error));
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (data.length > 65536) return done(null, false);
      const reply = parseReply(data);
      if (reply) done(null, reply.kind === 'group' && reply.group === group);
    });
    socket.on('close', () => done(null, false));
  });
}

export function fetchChain(host, port, timeout = 8000) {
  return new Promise((resolve, reject) => {
    // Verification errors are reported, not ignored: the point is to inspect whatever is served.
    const socket = tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false }, () => { // quantum-preflight-ignore: inspecting, not trusting
      const chain = [];
      const seen = new Set();
      for (let c = socket.getPeerCertificate(true); c?.raw && !seen.has(c.fingerprint256); c = c.issuerCertificate) {
        seen.add(c.fingerprint256);
        chain.push(new Uint8Array(c.raw));
      }
      const result = { chain, trusted: socket.authorized, error: socket.authorizationError?.toString() };
      socket.destroy();
      resolve(result);
    });
    socket.setTimeout(timeout, () => { socket.destroy(); reject(new Error(`no answer from ${host}:${port}`)); });
    socket.on('error', reject);
  });
}
