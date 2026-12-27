/**
 * A zip that only stores: mail is mostly encrypted or base64, and a part stays below the 4 GiB
 * a zip without extensions can say. Blobs, so the browser may keep the bytes outside the page.
 */
export class ZipFile {
  private parts: Blob[] = [];
  private pending: Uint8Array<ArrayBuffer>[] = [];
  private pendingBytes = 0;
  private crc = 0xffffffff;
  size = 0;

  constructor(readonly name: string) {}

  add(bytes: Uint8Array<ArrayBuffer>) {
    this.crc = crc32(bytes, this.crc);
    this.pending.push(bytes);
    this.size += bytes.length;
    this.pendingBytes += bytes.length;
    if (this.pendingBytes > 4 << 20) this.flush();
  }

  private flush() {
    this.parts.push(new Blob(this.pending));
    this.pending = [];
    this.pendingBytes = 0;
  }

  contents(): { blob: Blob; crc: number } {
    this.flush();
    return { blob: new Blob(this.parts), crc: ~this.crc >>> 0 };
  }
}

export function zip(files: ZipFile[], at: Date): Blob {
  const out: Blob[] = [];
  const directory: Uint8Array<ArrayBuffer>[] = [];
  let offset = 0;
  const time = (at.getHours() << 11) | (at.getMinutes() << 5) | (at.getSeconds() >> 1);
  const date = ((at.getFullYear() - 1980) << 9) | ((at.getMonth() + 1) << 5) | at.getDate();
  for (const file of files) {
    const { blob, crc } = file.contents();
    const name = new TextEncoder().encode(file.name);
    // Version, UTF-8 name, stored, time, date, crc, size, size, name length, no extra field.
    const about: [2 | 4, number][] = [[2, 20], [2, 0x800], [2, 0], [2, time], [2, date], [4, crc], [4, blob.size], [4, blob.size], [2, name.length], [2, 0]];
    out.push(new Blob([record([[4, 0x04034b50], ...about], name), blob]));
    directory.push(record([[4, 0x02014b50], [2, 20], ...about, [2, 0], [2, 0], [2, 0], [4, 0], [4, offset]], name));
    offset += 30 + name.length + blob.size;
  }
  const size = directory.reduce((n, d) => n + d.length, 0);
  const end = record([[4, 0x06054b50], [2, 0], [2, 0], [2, files.length], [2, files.length], [4, size], [4, offset], [2, 0]]);
  return new Blob([...out, ...directory, end], { type: "application/zip" });
}

function record(numbers: [2 | 4, number][], name = new Uint8Array()): Uint8Array<ArrayBuffer> {
  const length = numbers.reduce((n, [size]) => n + size, 0);
  const out = new Uint8Array(length + name.length);
  const view = new DataView(out.buffer);
  let at = 0;
  for (const [size, value] of numbers) {
    if (size === 2) view.setUint16(at, value, true); else view.setUint32(at, value, true);
    at += size;
  }
  out.set(name, length);
  return out;
}

const TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
  return n >>> 0;
});

function crc32(bytes: Uint8Array, crc: number): number {
  for (let i = 0; i < bytes.length; i++) crc = TABLE[(crc ^ bytes[i]!) & 0xff]! ^ (crc >>> 8);
  return crc;
}
