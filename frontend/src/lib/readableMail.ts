import { contentTypeParam, decodePartBytes, mediaType, splitHeaders, splitParts } from "./mimeContent";

/** Why a message is in a readable copy as it was stored. */
export type Kept = "no-key" | "damaged" | "too-large" | "other";

/** Opens one armored message. Throws KeptError for a message this key can't open; anything else ends the export. */
export type OpenMessage = (armored: string) => Promise<Uint8Array>;

export class KeptError extends Error {
  constructor(readonly why: Kept) {
    super(why);
  }
}

const BEGIN = "-----BEGIN PGP MESSAGE-----";
const END = "-----END PGP MESSAGE-----";
// A message sealed on arrival can itself be one the sender encrypted.
const MAX_LAYERS = 4;

/** One character per byte, so nothing here can change a byte of mail in another character set. */
export function binaryString(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 0x8000) out += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return out;
}

function binaryBytes(text: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

/**
 * The message with its encrypted content opened: a complete message any mail app reads, with the
 * real subject, the attachments and every byte of a part the sender signed. One that can't be
 * opened comes back exactly as stored, and kept says why.
 *
 * What only the encryption proved is not in it: a signature inside the ciphertext covers the
 * whole decrypted text, not a part a mail app could check.
 */
export async function readableMessage(raw: Uint8Array, open: OpenMessage | null): Promise<{ bytes: Uint8Array; kept?: Kept }> {
  let text = binaryString(raw);
  let opened = false;
  try {
    for (let layer = 0; ; layer++) {
      const next = await openLayer(text, open);
      if (next === null) return { bytes: opened ? binaryBytes(text) : raw };
      if (layer === MAX_LAYERS) return { bytes: raw, kept: "other" };
      text = next;
      opened = true;
    }
  } catch (e) {
    if (!(e instanceof KeptError)) throw e;
    // An outer layer that opened stays open: what is left is what the sender encrypted.
    return { bytes: opened ? binaryBytes(text) : raw, kept: e.why };
  }
}

/** The message one layer further in, or null when nothing in it is encrypted. */
async function openLayer(text: string, open: OpenMessage | null): Promise<string | null> {
  const { headers, body } = splitHeaders(text);
  const type = headers.get("content-type") ?? "";
  const kind = mediaType(type);
  const mustOpen = async (armored: string) => {
    if (!open) throw new KeptError("no-key");
    return binaryString(await open(armored));
  };
  if (kind === "multipart/encrypted") {
    const armored = armoredBlock(body);
    if (!armored) throw new KeptError("other");
    return withContent(text, headers, await mustOpen(armored.block));
  }
  if (/^application\/(x-)?pkcs7-mime$/.test(kind) && contentTypeParam(type, "smime-type").toLowerCase() !== "signed-data") throw new KeptError("other");
  if (kind === "" || kind === "text/plain") {
    const encoding = headers.get("content-transfer-encoding")?.trim().toLowerCase() ?? "";
    const decoded = encoding === "base64" || encoding === "quoted-printable" ? decodePartBytes(body, encoding) : null;
    const plain = decoded ? binaryString(decoded) : body;
    const armored = armoredBlock(plain);
    // Armor in the middle of a text is a message about one, or a quote: only a text that starts with it is one.
    if (!armored || plain.slice(0, armored.at).trim()) return null;
    const inner = await mustOpen(armored.block);
    if (startsEntity(inner)) return withContent(text, headers, inner);
    return replaceContent(text, `Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${inner}${plain.slice(armored.at + armored.block.length)}`);
  }
  // Not opened: a part in a larger message. ponytail: open these too when somebody has such mail.
  if (kind.startsWith("multipart/") && /(^|\n)-----BEGIN PGP MESSAGE-----\r?\n/.test(body)) throw new KeptError("other");
  return null;
}

function armoredBlock(text: string): { block: string; at: number } | null {
  const at = text.indexOf(BEGIN);
  const end = at < 0 ? -1 : text.indexOf(END, at);
  return end < 0 ? null : { block: text.slice(at, end + END.length), at };
}

/** Whether decrypted text is a MIME entity: a header block that names its content type. */
function startsEntity(text: string): boolean {
  const { head } = splitAt(text);
  return /(^|\n)content-type:/i.test(head) && head.split(/\r?\n/).every(line => /^([!-9;-~]+[ \t]*:|[ \t])/.test(line));
}

function splitAt(text: string): { head: string; rest: string } {
  const gap = /\r?\n\r?\n/.exec(text);
  return gap ? { head: text.slice(0, gap.index), rest: text.slice(gap.index + gap[0].length) } : { head: text, rest: "" };
}

/** A message's header fields as written, continuation lines included. */
function fields(head: string): { name: string; field: string }[] {
  return head.split(/\r?\n(?![ \t])/).filter(Boolean).map(field => ({ name: field.slice(0, field.indexOf(":")).trim().toLowerCase(), field }));
}

/** The message around a decrypted MIME entity. */
function withContent(outer: string, outerHeaders: Map<string, string>, entity: string): string {
  if (!startsEntity(entity)) return replaceContent(outer, `Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${entity}`);
  const { headers, body } = splitHeaders(entity);
  // Mail this server encrypted when it arrived holds the message as it came. It is the better
  // copy: trace headers and the sender's own signatures are complete. Only where it names the
  // sender the outside names: anyone can put another message in one they encrypt.
  const type = headers.get("content-type") ?? "";
  const parts = mediaType(type) === "multipart/mixed" ? splitParts(body, contentTypeParam(type, "boundary")).map(p => p.replace(/^\r?\n/, "")) : [];
  if (parts.length === 2 && mediaType(splitHeaders(parts[0]!).headers.get("content-type") ?? "") === "text/rfc822-headers") parts.shift();
  for (const candidate of parts.length === 1 ? [entity, parts[0]!] : [entity]) {
    const inner = splitHeaders(candidate).headers;
    if (inner.has("from") && (inner.has("date") || inner.has("received") || inner.has("message-id")) && address(inner.get("from")!) === address(outerHeaders.get("from") ?? "")) return candidate;
  }
  const { head, rest } = splitAt(entity);
  const inside = fields(head);
  const content = inside.filter(f => f.name.startsWith("content-")).map(f => f.field).join("\r\n");
  return replaceContent(outer, `${content}\r\n\r\n${rest}`, inside.filter(f => f.name === "subject" || /^(to|cc|bcc)$/.test(f.name) && !outerHeaders.get(f.name)));
}

/** The outer headers with other content under them, and with the given fields in place of their own. */
function replaceContent(outer: string, content: string, instead: { name: string; field: string }[] = []): string {
  const kept = fields(splitAt(outer).head).filter(f => !f.name.startsWith("content-") && f.name !== "mime-version" && !instead.some(i => i.name === f.name));
  return [...kept, ...instead].map(f => f.field).join("\r\n") + `\r\nMIME-Version: 1.0\r\n${content}`;
}

/** The address in a From header. */
function address(from: string): string {
  return (/<([^<>]*)>[^<>]*$/.exec(from)?.[1] ?? from).trim().toLowerCase();
}

/**
 * One message in mboxrd form, the same as the server's own mbox export (backend mailbox.WriteMboxrd):
 * a "From " line with sender and date in UTC, and one ">" more on every line that looks like one.
 */
export function mboxEntry(raw: Uint8Array, sender: string, at: Date): Uint8Array<ArrayBuffer> {
  const from = !sender || sender.length > 320 || /[\s\p{Cc}]/u.test(sender) ? "MAILER-DAEMON" : sender;
  const [day, date, month, year, time] = (at.getTime() > 0 ? at : new Date(0)).toUTCString().replace(",", "").split(" ");
  const quoted = binaryString(raw).replace(/(^|\n)(>*From )/g, "$1>$2");
  const head = new TextEncoder().encode(`From ${from} ${day} ${month} ${String(Number(date)).padStart(2)} ${time} ${year}\n`);
  const body = binaryBytes(quoted + (quoted.endsWith("\n") ? "\n" : "\n\n"));
  const out = new Uint8Array(head.length + body.length);
  out.set(head);
  out.set(body, head.length);
  return out;
}
