import { HttpError, SessionExpiredError, toErrorMessage } from "../api/client";
import { AddressListError, MoreAddressKeysError, openWithAddressKeys } from "./addressKeys";
import { KeptError, mboxEntry, readableMessage, type Kept, type OpenMessage } from "./readableMail";
import type { Progress } from "./exportProgress";
import type { Signers } from "./exportSigners";
import { VaultLockedError } from "./keyVault";
import { NoMessageKeyError, pgpEngine, type KeyInfo } from "./pgpEngine";
import type { ParsedKeyring } from "./pgpKeyring";
import { zip, ZipFile } from "./zipStore";

export type KeptMessage = { folder: string; at: Date; sender: string; why: Kept };

/** A stored message may be 25 MiB, and its decrypted form carries a second set of headers. */
const MAX_OPENED_BYTES = 64 << 20;
/** One saved file. Phones hold less. */
export const FILE_BYTES = () => matchMedia("(pointer: coarse)").matches ? 64 << 20 : 250 << 20;
/** The server sends at most 256 MiB at once; less, so another member's export gets its turn. */
const REQUEST_BYTES = 64 << 20;
const BUSY_WAIT_MS = 10_000;
const BROKEN_TRIES = 5;

export const WHY: Record<Kept, string> = {
  "no-key": "encrypted for a key that isn't yours or that you no longer have",
  "address-key": "encrypted for one of your private addresses, with a key this page could not work out",
  damaged: "damaged, or encrypted in a way this page can't read",
  "too-large": "too large to open in a browser",
  other: "encrypted in another way, such as S/MIME, or only in one part",
};

/**
 * Opens messages with every key of the ring, then with the keys of the account's private
 * addresses. A verdict about the message is a KeptError; anything else is about this page.
 */
export function opener(ring: ParsedKeyring, signers: Signers, maxBytes = MAX_OPENED_BYTES): OpenMessage {
  const infos = new Map<string, KeyInfo | null>();
  return async (armoredMessage, sender, addresses) => {
    const engine = await pgpEngine();
    const verificationKeys: string[] = [];
    for (const key of await signers(sender)) {
      // One unreadable key must not cost the message.
      if (!infos.has(key)) infos.set(key, await engine.inspect(key).catch(() => null));
      if (infos.get(key)) verificationKeys.push(key);
    }
    const open = async (decryptionKeys: string[]) => {
      const { data: bytes, signatures } = await engine.decryptBytes({ armoredMessage, decryptionKeys, verificationKeys, maxBytes }).catch(e => { throw verdict(e); });
      const known = verificationKeys.map(k => infos.get(k)!);
      const signature = !signatures.length ? "none" : signatures.some(s => s.valid) ? "valid"
        : signatures.some(s => known.some(k => k.keyIDs.includes(s.keyID) || k.fingerprints.includes(s.fingerprint))) ? "wrong" : "unknown";
      return { bytes, signature } as const;
    };
    try {
      return await open(ring.keys.map(k => k.armored));
    } catch (e) {
      if (!(e instanceof NoMessageKeyError)) throw e;
    }
    // ponytail: a message that hides its recipients tries every address of the account, 20 at a
    // time. Remember the ones that fitted if somebody has thousands.
    for (let from = 0; ;) {
      try {
        return await openWithAddressKeys(ring, armoredMessage, open, { addresses, from });
      } catch (e) {
        if (e instanceof MoreAddressKeysError) {
          from = e.next;
          continue;
        }
        if (e instanceof NoMessageKeyError) throw new KeptError("no-key");
        // Neither says anything about the message. Asking for it again also tells whether access has ended.
        if (e instanceof AddressListError && (refusal(e.reason) || otherAccount(e.reason))) throw e.reason;
        if (e instanceof AddressListError) throw new CutOff("The list of your private addresses could not be loaded. Check your connection, then continue.");
        if (e instanceof VaultLockedError) throw new CutOff("Your encryption key was locked. Unlock it, then continue.");
        if (!(e instanceof Error) || e.constructor !== Error) throw e;
        // It also says that a key could not be calculated when the engine is gone, and then this fails.
        await engine.inspect(ring.activeKey.armored);
        throw new KeptError("address-key");
      }
    }
  };
}

/** Whether a request was refused because the session (401) or the right to export (403) ended. */
function refusal(e: unknown): 401 | 403 | undefined {
  if (e instanceof SessionExpiredError) return 401;
  return e instanceof HttpError && (e.status === 401 || e.status === 403) ? e.status : undefined;
}

/** Whether another account now holds this browser's sign-in. */
const otherAccount = (e: unknown) => e instanceof HttpError && Boolean((e.body as { sessionChanged?: unknown } | null)?.sessionChanged);

/** What a failed opening says about the message, for a KeptError. Without a verdict from the engine nothing is known: stop, don't count it. */
function verdict(e: unknown): unknown {
  const message = e instanceof Error && e.constructor === Error ? e.message : "";
  if (!message || /already exited/.test(message)) return e;
  return new KeptError(/exceeds|too large/.test(message) ? "too-large" : "damaged");
}

export type Stop =
  /** With what the mailbox or folder holds at the end, to compare with what was written. */
  | { why: "done"; inMailbox: number }
  /** The session or its confirmation ran out; what was read is saved, and the copy can go on. */
  | { why: "ended" }
  /** The right to export ended; what was read is saved, and nothing follows. */
  | { why: "closed" }
  | { why: "failed"; message: string }
  | { why: "cancelled" };

export type RunOptions = {
  url: string;
  from: Progress;
  open: OpenMessage | null;
  fileBytes: number;
  /** getStream (api/client). */
  get: (path: string, signal: AbortSignal) => Promise<Response>;
  /** Hands a file to the browser. One that throws was not saved, and ends the run. */
  save: (file: Blob, name: string) => void;
  /** After each file handed over, with what to remember. */
  saved: (p: Progress) => void;
  /** Often: messages read so far, and whether this run waits for another export. */
  progress: (messages: number, waiting: "" | "organization" | "server") => void;
  kept: (m: KeptMessage) => void;
  /** The server no longer lets this session read, whichever request said so: forget the keys. */
  refused: (status: 401 | 403) => void;
  /** Aborted with STOP_AND_SAVE by the person. For any other reason nothing more is saved: the page or its session is going away. */
  signal: AbortSignal;
};

export const STOP_AND_SAVE = "stop";

type Head = { id: number; folder: string; sender: string; at: string; size: number; digest: string; end?: undefined };
type End = { end: true; more: boolean; messages?: number };
type Left = { left: Record<string, number>; end?: undefined };

/**
 * Takes the mailbox in parts, opens each message here and saves a zip with one mbox per folder
 * whenever fileBytes are together. It goes by message number, which a move doesn't change, so
 * nothing is skipped or taken twice. Memory holds one file and one message. Whatever stops it, the
 * complete messages read so far are saved first, so the next run goes on after them.
 */
export async function runReadableExport(o: RunOptions): Promise<Stop> {
  try {
    return await run(o);
  } catch (e) {
    if (e instanceof NotSaved) return { why: "failed", message: e.message };
    throw e;
  }
}

async function run(o: RunOptions): Promise<Stop> {
  const at = { ...o.from, kept: { ...o.from.kept } };
  let saved = o.from;
  // By folder: two folders can have names that only differ in what a file name can't hold.
  let files = new Map<string, ZipFile>();
  let size = 0;
  let encrypted: KeptMessage[] = [];
  // By folder, what the server counted at the start of the last part, less what was read since.
  let missing = new Map<string, number>();
  let last: Head | null = null;
  // A file saved because the run stopped must not pass for the end of a complete copy: its name
  // says whether another can follow, and a text in it what is missing. Without anything new to
  // save it holds only the text, as the files before it have ordinary names.
  const flush = (stopped: "" | "to-be-continued" | "incomplete" = "") => {
    if (!files.size && (!stopped || at.files === o.from.files)) return;
    const now = new Date();
    const contents = [...files.values()];
    const text = (name: string, body: string) => {
      const file = new ZipFile(name);
      file.add(new TextEncoder().encode(body));
      contents.push(file);
    };
    if (encrypted.length) text("messages-still-encrypted.txt", keptList(encrypted));
    if (stopped) text("messages-missing.txt", missingList(missing, last, now, stopped === "to-be-continued"));
    contents.sort((a, b) => a.name < b.name ? -1 : 1);
    const name = `mail-${now.toISOString().slice(0, 10)}-${String(at.files + 1).padStart(3, "0")}${stopped && `-${stopped}`}.zip`;
    try {
      o.save(zip(contents, now), name);
    } catch {
      throw new NotSaved(name);
    }
    const { after, files: before, messages, kept } = saved;
    at.files++;
    at.unconfirmed = [...at.unconfirmed, { name, after, files: before, messages, kept }];
    files = new Map();
    size = 0;
    encrypted = [];
    o.saved(saved = { ...at, kept: { ...at.kept } });
  };
  const stop = (s: Stop, goesOn = true): Stop => {
    flush(s.why === "done" ? "" : goesOn ? "to-be-continued" : "incomplete");
    return s;
  };

  const refused = (status: 401 | 403): Stop => {
    o.refused(status);
    return status === 401 ? stop({ why: "ended" }) : stop({ why: "closed" }, false);
  };

  const cancelled = (): Stop => o.signal.reason === STOP_AND_SAVE ? stop({ why: "cancelled" }) : { why: "cancelled" };

  let broken = 0;
  for (;;) {
    const before = at.after;
    try {
      const query = new URLSearchParams({ after: String(at.after), limit: String(Math.min(REQUEST_BYTES, o.fileBytes)) });
      const response = await o.get(`${o.url}/messages?${query}`, o.signal);
      if (response.status === 401 || response.status === 403) return refused(response.status);
      // The hour of the confirmation is over: confirming again goes on.
      if (response.status === 410) return stop({ why: "ended" });
      if (response.status === 404) throw new HttpError("The folder or mailbox is no longer there.", 404, null);
      if (response.status === 409) {
        const { busy } = await response.json() as { busy?: "organization" | "server" };
        if (!busy) throw new HttpError("The export was refused. Try again later.", 409, null);
        o.progress(at.messages, busy);
        await wait(BUSY_WAIT_MS, o.signal);
        continue;
      }
      if (!response.ok || !response.body) throw new HttpError(`request failed: ${response.status}`, response.status, null);
      const end = await readPart(response.body, left => { missing = new Map(Object.entries(left)); }, async (head, raw) => {
        const { bytes, kept } = await readableMessage(raw, o.open, head.digest);
        o.signal.throwIfAborted();
        const sent = new Date(head.at);
        let file = files.get(head.folder);
        if (!file) {
          const taken = new Set([...files.values()].map(f => sameFile(f.name)));
          let name = fileName(head.folder, at.files + 1);
          for (let apart = 1; taken.has(sameFile(name)); apart++) name = fileName(head.folder, at.files + 1, apart);
          files.set(head.folder, file = new ZipFile(name));
        }
        file.add(mboxEntry(bytes, head.sender, sent));
        size += bytes.length;
        at.after = head.id;
        at.messages++;
        last = head;
        missing.set(head.folder, (missing.get(head.folder) ?? 0) - 1);
        if (kept) {
          at.kept[kept] = (at.kept[kept] ?? 0) + 1;
          const m = { folder: head.folder, at: sent, sender: head.sender, why: kept };
          encrypted.push(m);
          o.kept(m);
        }
        o.progress(at.messages, "");
        if (size >= o.fileBytes) flush();
      });
      if (!end.more) return stop({ why: "done", inMailbox: end.messages ?? at.messages });
      broken = 0;
    } catch (e) {
      if (e instanceof NotSaved) throw e;
      if (o.signal.aborted) return cancelled();
      // Another account now holds this browser's sign-in: nothing of the first one's is saved.
      if (otherAccount(e)) return { why: "failed", message: toErrorMessage(e, "The export stopped.") };
      // The list of private addresses, asked for in the middle of a part.
      const status = refusal(e);
      if (status) return refused(status);
      // A part that was cut off goes on after its last whole message.
      if (at.after > before) broken = 0;
      if (!(e instanceof CutOff || e instanceof TypeError || e instanceof HttpError && e.status >= 500) || ++broken >= BROKEN_TRIES) {
        // A refusal (the folder or mailbox is gone) stays one; anything else can be tried again.
        return stop({ why: "failed", message: toErrorMessage(e, "The export stopped.") }, !(e instanceof HttpError && e.status < 500));
      }
      try {
        await wait(1000 * 2 ** broken, o.signal);
      } catch {
        return cancelled();
      }
    }
  }
}

class CutOff extends Error {
  constructor(message = "The connection was interrupted. Check it, then continue.") {
    super(message);
  }
}

/** The browser refused a file, so nothing after the one before it counts as saved. */
class NotSaved extends Error {
  constructor(name: string) {
    super(`Your browser could not save ${name}. Check that there is enough free space, then try again.`);
  }
}

/** Reads one part: a line with what is left by folder, a JSON line and its bytes for each message, then the last line, which it resolves to. */
async function readPart(body: ReadableStream<Uint8Array>, counted: (left: Left["left"]) => void, each: (head: Head, raw: Uint8Array) => Promise<void>): Promise<End> {
  const reader = body.getReader();
  let chunks: Uint8Array[] = [];
  let have = 0;
  const pull = async () => {
    const { done, value } = await reader.read();
    if (done) throw new CutOff();
    chunks.push(value);
    have += value.length;
  };
  const take = async (n: number) => {
    while (have < n) await pull();
    const all = join(chunks, have);
    chunks = [all.subarray(n)];
    have -= n;
    return all.subarray(0, n);
  };
  const line = async () => {
    for (;;) {
      const all = join(chunks, have);
      chunks = [all];
      const n = all.indexOf(10);
      if (n >= 0) return new TextDecoder().decode(await take(n + 1));
      if (have > 64 << 10) throw new Error("The server sent something unexpected.");
      await pull();
    }
  };
  try {
    for (;;) {
      const head = JSON.parse(await line()) as Head | End | Left;
      if (head.end) return head;
      if ("left" in head) {
        counted(head.left);
        continue;
      }
      await each(head, await take(head.size));
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}

function join(chunks: Uint8Array[], length: number): Uint8Array {
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(length);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

function wait(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => { clearTimeout(timer); reject(signal.reason); }, { once: true });
  });
}

/** Names some file systems take for the same file. */
const sameFile = (name: string) => name.normalize("NFC").toLowerCase();

/**
 * A folder's mbox inside file number n: no name climbs out, is a Windows device, or repeats in
 * the next file. A name that had to be changed, or has to be told apart, gets a "~" and a number
 * made from the whole folder name, and from apart = 2 on that count too, for two folders with one
 * number. Neither "~" nor "(" is left of a folder's own name.
 */
export function fileName(folder: string, n: number, apart = 0): string {
  const path = folder.split("/").map((part, i, all) => {
    const clean = part.replace(/[^\p{L}\p{N} _.-]/gu, "_").slice(0, 60).replace(/^[. ]+|[. ]+$/g, "") || "_";
    // A folder "a" is the file a.mbox, which can't also be a directory.
    const open = i < all.length - 1 ? clean.replace(/\.mbox$/i, "_mbox") : clean;
    return /^(con|prn|aux|nul|com\d|lpt\d)( *\.|$)/i.test(open) ? `_${open}` : open;
  }).join("/");
  let hash = 0x811c9dc5; // FNV-1a
  for (const byte of new TextEncoder().encode(folder)) hash = Math.imul(hash ^ byte, 0x01000193) >>> 0;
  return `${path}${apart || path !== folder ? `~${hash.toString(16).padStart(8, "0")}${apart > 1 ? `-${apart}` : ""}` : ""}${n > 1 ? ` (${n})` : ""}.mbox`;
}

const minute = (at: Date) => at.toISOString().slice(0, 16).replace("T", " ");

function missingList(missing: Map<string, number>, last: Head | null, now: Date, goesOn: boolean): string {
  const rows = [...missing].filter(([, n]) => n > 0).sort(([a], [b]) => a < b ? -1 : 1).map(([folder, n]) => `${folder}\t${n}`);
  const list = rows.length ? `These messages are missing, as the server last counted them:\r\n\r\nFolder\tMessages\r\n${rows.join("\r\n")}`
    : "No missing message is known, but the server did not confirm the end of the mailbox.";
  const order = last ? `A copy takes messages in the order they were stored in the mailbox, whatever their folder is. The missing ones were stored after the last one in this copy, which is in ${last.folder}, dated ${minute(new Date(last.at))} UTC, from ${last.sender || "an unknown sender"}.\r\n\r\n` : "";
  const next = goesOn ? "To get them, sign in as the same person in the same browser, open the export page again and choose Continue."
    : "The mailbox could not be read any further, so no other file follows this one.";
  return `This copy is not complete. It stopped on ${minute(now)} UTC.\r\n\r\n${list}\r\n\r\n${order}${next}\r\n`;
}

function keptList(messages: KeptMessage[]): string {
  const rows = messages.map(m => `${m.folder}\t${minute(m.at)}\t${m.sender || "unknown sender"}\t${WHY[m.why]}`);
  return `These messages are in the mbox files as they were stored, under a line that says so, because they could not be opened.\r\n\r\nFolder\tDate (UTC)\tSender\tReason\r\n${rows.join("\r\n")}\r\n`;
}
