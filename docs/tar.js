// Reads a tar archive as it arrives, one file at a time, so a large repository never has to fit in memory.
const text = new TextDecoder();
const field = (block, from, length) => {
  const part = block.subarray(from, from + length);
  const end = part.indexOf(0);
  return text.decode(end < 0 ? part : part.subarray(0, end));
};

function sizeOf(block) {
  // Sizes over 8 GB are written in binary. No file that large is ever read.
  if (block[124] & 0x80) throw new Error('The archive holds a file that is too large.');
  const size = parseInt(field(block, 124, 12).trim() || '0', 8);
  if (!Number.isSafeInteger(size)) throw new Error('The archive is damaged.');
  return size;
}

// "key=value" records, each starting with its own length.
function records(bytes) {
  const out = {};
  for (let at = 0; at < bytes.length;) {
    const space = bytes.indexOf(32, at);
    const length = Number(text.decode(bytes.subarray(at, space)));
    if (space < 0 || !(length > space - at)) break;
    const line = text.decode(bytes.subarray(space + 1, at + length - 1));
    const equals = line.indexOf('=');
    out[line.slice(0, equals)] = line.slice(equals + 1);
    at += length;
  }
  return out;
}

// Yields { path, size, bytes } for every file. "wants(path, size)" decides which contents to keep; the others have bytes null.
export async function* readTar(stream, wants, progress = () => {}) {
  const reader = stream.getReader();
  let buffer = new Uint8Array(0);
  let total = 0;
  // The next "length" bytes, kept or thrown away. Null at the very end of the data.
  async function take(length, keep = true) {
    const out = keep ? new Uint8Array(length) : null;
    let filled = 0;
    while (filled < length) {
      if (!buffer.length) {
        const { done, value } = await reader.read();
        if (done) {
          if (!filled) return null;
          throw new Error('The download was cut short. Try again.');
        }
        buffer = value;
        total += value.length;
        progress(total);
        continue;
      }
      const part = buffer.subarray(0, length - filled);
      out?.set(part, filled);
      filled += part.length;
      buffer = buffer.subarray(part.length);
    }
    return out ?? true;
  }
  const must = async (length, keep) => {
    if (!length) return new Uint8Array(0);
    const got = await take(length, keep);
    if (!got) throw new Error('The download was cut short. Try again.');
    return got;
  };

  try {
    let longName = null;
    for (;;) {
      const block = await take(512);
      // The end is marked with empty blocks. Without them, part of the archive is missing.
      if (!block) throw new Error('The download was cut short. Try again.');
      if (block.every((b) => b === 0)) return;
      const size = sizeOf(block);
      const padding = (512 - (size % 512)) % 512;
      const type = String.fromCharCode(block[156] || 48);
      if ('xgL'.includes(type)) {
        if (size > 1_000_000) throw new Error('The archive is damaged.');
        const extra = await must(size);
        await must(padding, false);
        if (type === 'x') longName = records(extra).path ?? longName;
        if (type === 'L') longName = field(extra, 0, extra.length);
        continue;
      }
      const prefix = field(block, 345, 155);
      const path = longName ?? `${prefix ? `${prefix}/` : ''}${field(block, 0, 100)}`;
      longName = null;
      const isFile = type === '0' || type === '7';
      const keep = isFile && wants(path, size);
      const bytes = await must(size, keep);
      await must(padding, false);
      if (isFile || type === '2') yield { path, size, bytes: keep ? bytes : null, link: type === '2' };
    }
  } finally {
    reader.cancel().catch(() => {});
  }
}
