import { listAddressesFromText } from "./addressText";
import { contentTypeParam, decodePartBytes, mediaType, splitHeaders, splitParts } from "./mimeContent";

/** Why a message is in a readable copy as it was stored. */
export type Kept = "no-key" | "address-key" | "damaged" | "too-large" | "other";

/** What the encryption said about who signed: "unknown" is a signature no confirmed key of the sender was there for. */
export type SignatureState = "valid" | "wrong" | "unknown" | "none";

/**
 * Opens one armored message and checks its signature for sender, a bare address. recipients, also
 * bare, are whom it came to: one may be a private address with a key of its own. Throws KeptError
 * for a message this key can't open; anything else ends the export.
 */
export type OpenMessage = (armored: string, sender: string, recipients: string[]) => Promise<{ bytes: Uint8Array; signature: SignatureState }>;

/**
 * The header line over every message whose sender isn't proven. There is none for a valid
 * signature, and one the message brought itself never stays: anybody can write it.
 */
const NOTE_HEADER = "X-KyPost-Signature";
export const NOTES: Record<Exclude<SignatureState, "valid"> | "part" | "beside" | "clear" | "closed", string> = {
  wrong: "wrong; the message or its signature was changed after signing",
  unknown: "not checked; no confirmed key of the sender was available",
  none: "missing; the encryption was not signed, so it does not prove the sender",
  beside: "not checked; the signature is still in this message, and a mail app can check it",
  clear: "missing; no signature over the whole message was found, so it does not prove the sender",
  part: "missing for a part of it; only the text above the line that says so was signed",
  closed: "not checked; this message could not be opened",
};

/** Between what was encrypted and text that stood after it, which anybody on the way can add. */
export const OUTSIDE = "[The text below this line was not encrypted, and no signature covers it.]";

/** Fields a mail server adds, which people trust. Where the outside has one, it stays and the inside's of that name goes. */
const TRACE = /^(authentication-results|arc-.*|received|received-spf|dkim-signature|return-path|x-kypost-.*)$/;

export class KeptError extends Error {
  constructor(readonly why: Kept) {
    super(why);
  }
}

const BEGIN = "-----BEGIN PGP MESSAGE-----";
const END = "-----END PGP MESSAGE-----";
// A message sealed on arrival can itself be one the sender encrypted.
const MAX_LAYERS = 4;
const SMIME = /^application\/(x-)?pkcs7-mime$/;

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
 * opened stays as stored, and kept says why. digest is the SHA-256 the server took of the message
 * when it came.
 *
 * A signature inside the ciphertext covers the whole decrypted text, not a part a mail app could
 * check, so it can't be in the copy. NOTE_HEADER says when it was wrong, missing or not checked.
 */
export async function readableMessage(raw: Uint8Array, open: OpenMessage | null, digest: string): Promise<{ bytes: Uint8Array; kept?: Kept }> {
  let text = binaryString(raw);
  // Of the layers the sender encrypted. The server's own isn't signed and says nothing about them.
  const notes = new Set<string | undefined>();
  let kept: Kept | undefined;
  try {
    for (let layer = 0; ; layer++) {
      const next = await openLayer(text, open, layer === 0 ? digest : "");
      if (next === null) {
        if (!notes.size) notes.add(carriesSignature(text) ? NOTES.beside : NOTES.clear);
        break;
      }
      if (layer === MAX_LAYERS) throw new KeptError("other");
      text = next.text;
      if (!next.sealed) notes.add(next.note);
    }
  } catch (e) {
    if (!(e instanceof KeptError)) throw e;
    // An outer layer that opened stays open: what is left is what the sender encrypted.
    kept = e.why;
    notes.add(NOTES.closed);
  }
  return { bytes: binaryBytes([...notes].map(n => n ? `${NOTE_HEADER}: ${n}\r\n` : "").join("") + withoutNotes(text)), kept };
}

/** The message without header fields that look like ours, and every other byte of it. */
function withoutNotes(text: string): string {
  const gap = /(^|\n)\r?\n/.exec(text);
  const end = gap ? gap.index + gap[1]!.length : text.length;
  return text.slice(0, end).replace(/^x-kypost-signature[ \t]*:.*(?:\r?\n[ \t].*)*(?:\r?\n|\r|$)/gim, "") + text.slice(end);
}

/** Whether a signature over all of its content lies in the message, for a mail app to check. */
function carriesSignature(text: string): boolean {
  const { headers, body } = splitHeaders(text);
  const type = headers.get("content-type") ?? "";
  const kind = mediaType(type);
  return kind === "multipart/signed" || SMIME.test(kind) && contentTypeParam(type, "smime-type").toLowerCase() === "signed-data" || (kind === "" || kind === "text/plain") && /^\s*-----BEGIN PGP SIGNED MESSAGE-----/.test(plainText(headers, body));
}

/** A text part's bytes, whatever they were encoded in for the way. */
function plainText(headers: Map<string, string>, body: string): string {
  const encoding = headers.get("content-transfer-encoding")?.trim().toLowerCase() ?? "";
  const decoded = encoding === "base64" || encoding === "quoted-printable" ? decodePartBytes(body, encoding) : null;
  return decoded ? binaryString(decoded) : body;
}

/** The message one layer further in, or null when nothing in it is encrypted. sealed: it was the server that encrypted this one. */
async function openLayer(text: string, open: OpenMessage | null, digest: string): Promise<{ text: string; note?: string; sealed?: boolean } | null> {
  const { headers, body } = splitHeaders(text);
  const type = headers.get("content-type") ?? "";
  const kind = mediaType(type);
  const recipients = listAddressesFromText(["to", "cc", "delivered-to", "x-original-to"].map(name => headers.get(name)).filter(Boolean).join(", "));
  const mustOpen = async (armored: string) => {
    if (!open) throw new KeptError("no-key");
    const { bytes, signature } = await open(armored, sender(text), recipients);
    return { inner: binaryString(bytes), signature };
  };
  if (kind === "multipart/encrypted") {
    const { inner, signature } = await mustOpen(onlyBlock(body, contentTypeParam(type, "boundary")));
    const original = digest && signature === "none" ? await sealedOriginal(text, inner, digest) : null;
    return original !== null ? { text: original, sealed: true } : { text: withContent(text, headers, inner), note: noteFor(signature, inner) };
  }
  if (SMIME.test(kind) && contentTypeParam(type, "smime-type").toLowerCase() !== "signed-data") throw new KeptError("other");
  if (kind === "" || kind === "text/plain") {
    const plain = plainText(headers, body);
    const armored = armoredBlock(plain);
    // Armor in the middle of a text is a message about one, or a quote: only a text that starts with it is one.
    if (!armored || plain.slice(0, armored.at).trim()) return null;
    const { inner, signature } = await mustOpen(armored.block);
    const note = noteFor(signature, inner);
    let after = plain.slice(armored.at + armored.block.length);
    if (startsEntity(inner)) {
      // The content has no place for that text, so nothing is left out: the message stays as stored.
      if (after.trim()) throw new KeptError("other");
      return { text: withContent(text, headers, inner), note };
    }
    if (after.trim()) after = `\r\n\r\n${OUTSIDE}\r\n${after}`;
    return { text: replaceContent(text, `Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${inner}${after}`), note: note ?? (after.trim() ? NOTES.part : undefined) };
  }
  // Not opened: a part in a larger message. ponytail: open these too when somebody has such mail.
  if (kind.startsWith("multipart/") && /(^|\n)-----BEGIN PGP MESSAGE-----\r?\n/.test(body)) throw new KeptError("other");
  return null;
}

/**
 * The block of a multipart/encrypted body made as RFC 3156 says: a control part, then the block.
 * Anything more would be missing from the copy, so such a message stays as stored. Only text
 * before the first part may be there: mail programs write a line for old readers, and none shows it.
 */
function onlyBlock(body: string, boundary: string): string {
  const [control = "", data = ""] = splitParts(body, boundary).map(splitHeaders);
  const block = data && data.body.trim();
  // From its first place on, so nothing after it, a further part included, can pass for its end.
  const after = block && body.slice(body.indexOf(block) + block.length).trim();
  if (!control || mediaType(control.headers.get("content-type") ?? "") !== "application/pgp-encrypted" || !/^version: 1$/i.test(control.body.trim())
    || !block || armoredBlock(block)?.block !== block || (after && after !== `--${boundary}--`)) throw new KeptError("other");
  return block;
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

/** What to say about a signature; nothing about a valid one. */
function noteFor(signature: SignatureState, entity: string): string | undefined {
  if (signature === "valid") return undefined;
  if (signature === "none" && startsEntity(entity) && carriesSignature(entity)) return NOTES.beside;
  return NOTES[signature];
}

/**
 * The message as it came, from mail this server encrypted when it arrived or was stored, or null.
 * It is the better copy: trace headers and the sender's own signatures are complete. The digest
 * the server took before it encrypted is the proof: anyone can put another message, with any
 * sender and any trace header, in one they encrypt themselves.
 */
async function sealedOriginal(outer: string, entity: string, digest: string): Promise<string | null> {
  const { headers, body } = splitHeaders(entity);
  const type = headers.get("content-type") ?? "";
  const parts = mediaType(type) === "multipart/mixed" ? splitParts(body, contentTypeParam(type, "boundary")).map(p => p.replace(/^\r?\n/, "")) : [];
  if (parts.length === 2 && mediaType(splitHeaders(parts[0]!).headers.get("content-type") ?? "") === "text/rfc822-headers") parts.shift();
  for (const candidate of parts.length === 1 ? [parts[0]!, entity] : [entity]) {
    // The server's own line about the delivery went on after the digest was taken.
    for (const came of new Set([candidate, candidate.replace(/^X-KyPost-Receipt:.*\r\n/, "")])) {
      if (await sha256(came) === digest) return withTrace(outer, candidate);
    }
  }
  return null;
}

async function sha256(text: string): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", binaryBytes(text)));
  return Array.from(hash, b => b.toString(16).padStart(2, "0")).join("");
}

function withTrace(outer: string, message: string): string {
  const { head, rest } = splitAt(message);
  const trace = fields(splitAt(outer).head).filter(f => TRACE.test(f.name));
  if (!trace.length) return message;
  return `${[...trace, ...fields(head).filter(f => !trace.some(t => t.name === f.name))].map(f => f.field).join("\r\n")}\r\n\r\n${rest}`;
}

/**
 * The message around a decrypted MIME entity. Of its header fields only the content's own come
 * along, the real subject, and recipients the outside doesn't name (a draft keeps them inside).
 */
function withContent(outer: string, outerHeaders: Map<string, string>, entity: string): string {
  if (!startsEntity(entity)) return replaceContent(outer, `Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${entity}`);
  const { head, rest } = splitAt(entity);
  const inside = fields(head);
  const content = inside.filter(f => f.name.startsWith("content-")).map(f => f.field).join("\r\n");
  const first = (f: { name: string }, i: number) => inside.findIndex(o => o.name === f.name) === i;
  return replaceContent(outer, `${content}\r\n\r\n${rest}`, inside.filter((f, i) => first(f, i) && (f.name === "subject" || /^(to|cc|bcc)$/.test(f.name) && !outerHeaders.get(f.name))));
}

/** The outer headers with other content under them, and with the given fields in place of their own. */
function replaceContent(outer: string, content: string, instead: { name: string; field: string }[] = []): string {
  const kept = fields(splitAt(outer).head).filter(f => !f.name.startsWith("content-") && f.name !== "mime-version" && !instead.some(i => i.name === f.name));
  return [...kept, ...instead].map(f => f.field).join("\r\n") + `\r\nMIME-Version: 1.0\r\n${content}`;
}

// One mailbox: a name with quoted or bracketed parts before <address>, or an address with at most a
// comment after it. For a trimmed value: no two parts match the same blanks, so a long one is read once.
const ADDRESS = /([^\s@"<>(),;:\\]+@[^\s@"<>(),;:\\]+)/.source;
const COMMENT = /\([^()<>"\\]*\)/.source;
const MAILBOX = new RegExp(`^(?:(?:"(?:[^"\\\\]|\\\\.)*"|${COMMENT}|[^"()<>,;\\\\])*<${ADDRESS}>|${ADDRESS}(?:\\s*${COMMENT})?)$`);

/**
 * The address in a message's From, or "" when mail programs could show somebody else: a second
 * From or mailbox, or an address where a name or comment is. Nobody's key counts for "", so its
 * signature is "not checked".
 */
function sender(message: string): string {
  const { head } = splitAt(message);
  const [from, ...more] = fields(head).filter(f => f.name === "from");
  if (!from || more.length || /\r(?!\n)/.test(head)) return "";
  const found = MAILBOX.exec(from.field.slice(from.field.indexOf(":") + 1).replace(/\r?\n(?=[ \t])/g, "").trim());
  return (found?.[1] ?? found?.[2] ?? "").toLowerCase();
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
