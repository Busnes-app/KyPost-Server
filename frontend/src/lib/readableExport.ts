import { HttpError, toErrorMessage } from "../api/client";
import { KeptError, mboxEntry, readableMessage, type Kept, type OpenMessage } from "./readableMail";
import type { Progress } from "./exportProgress";
import type { Signers } from "./exportSigners";
import { pgpEngine, type KeyInfo } from "./pgpEngine";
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
  damaged: "damaged, or encrypted in a way this page can't read",
  "too-large": "too large to open in a browser",
  other: "encrypted in another way, such as S/MIME, or only in one part",
};

/** Opens messages with every key of the ring. A verdict about the message is a KeptError; anything else is about this page. */
export function opener(keys: string[], signers: Signers, maxBytes = MAX_OPENED_BYTES): OpenMessage {
  const infos = new Map<string, KeyInfo | null>();
  return async (armoredMessage, sender) => {
    const engine = await pgpEngine();
    const verificationKeys: string[] = [];
    for (const key of await signers(sender)) {
      // One unreadable key must not cost the message.
      if (!infos.has(key)) infos.set(key, await engine.inspect(key).catch(() => null));
      if (infos.get(key)) verificationKeys.push(key);
    }
    try {
      const { data: bytes, signatures } = await engine.decryptBytes({ armoredMessage, decryptionKeys: keys, verificationKeys, maxBytes });
      const known = verificationKeys.map(k => infos.get(k)!);
      const signature = !signatures.length ? "none" : signatures.some(s => s.valid) ? "valid"
        : signatures.some(s => known.some(k => k.keyIDs.includes(s.keyID) || k.fingerprints.includes(s.fingerprint))) ? "wrong" : "unknown";
      return { bytes, signature };
    } catch (e) {
      const message = e instanceof Error && e.constructor === Error ? e.message : "";
      // Without a verdict from the engine nothing is known about the message: stop, don't count it.
      if (!message || /already exited/.test(message)) throw e;
      throw new KeptError(/incorrect key/.test(message) ? "no-key" : /exceeds|too large/.test(message) ? "too-large" : "damaged");
    }
  };
}

export type Stop =
  /** With what the mailbox or folder holds at the end, to compare with what was written. */
  | { why: "done"; inMailbox: number }
  /** The session, its confirmation or the right to export ended; what was read is saved. */
  | { why: "ended" }
  | { why: "failed"; message: string }
  | { why: "cancelled" };

export type RunOptions = {
  url: string;
  from: Progress;
  open: OpenMessage | null;
  fileBytes: number;
  /** getStream (api/client). */
  get: (path: string, signal: AbortSignal) => Promise<Response>;
  save: (file: Blob, name: string) => void;
  /** After each saved file, with what to remember. */
  saved: (p: Progress) => void;
  /** Often: messages read so far, and whether this run waits for another export. */
  progress: (messages: number, waiting: "" | "organization" | "server") => void;
  kept: (m: KeptMessage) => void;
  /** Aborted with STOP_AND_SAVE by the person. For any other reason nothing more is saved: the page or its session is going away. */
  signal: AbortSignal;
};

export const STOP_AND_SAVE = "stop";

type Head = { id: number; folder: string; sender: string; at: string; size: number; end?: undefined };
type End = { end: true; more: boolean; messages?: number };

/**
 * Takes the mailbox in parts, opens each message here and saves a zip with one mbox per folder
 * whenever fileBytes are together. It goes by message number, which a move doesn't change, so
 * nothing is skipped or taken twice. Memory holds one file and one message. Whatever stops it, the
 * complete messages read so far are saved first, so the next run goes on after them.
 */
export async function runReadableExport(o: RunOptions): Promise<Stop> {
  const at = { ...o.from, kept: { ...o.from.kept } };
  let files: ZipFile[] = [];
  let size = 0;
  let left: KeptMessage[] = [];
  // A file saved because the run stopped must not pass for the end of a complete copy.
  const flush = (stopped = false) => {
    if (!files.length) return;
    at.files++;
    if (left.length) {
      const list = new ZipFile("messages-still-encrypted.txt");
      list.add(new TextEncoder().encode(keptList(left)));
      files.push(list);
    }
    const now = new Date();
    files.sort((a, b) => a.name < b.name ? -1 : 1);
    o.save(zip(files, now), `mail-${now.toISOString().slice(0, 10)}-${String(at.files).padStart(3, "0")}${stopped ? "-to-be-continued" : ""}.zip`);
    files = [];
    size = 0;
    left = [];
    o.saved({ ...at, kept: { ...at.kept } });
  };
  const stop = (s: Stop): Stop => {
    flush(s.why !== "done");
    return s;
  };

  const cancelled = (): Stop => o.signal.reason === STOP_AND_SAVE ? stop({ why: "cancelled" }) : { why: "cancelled" };

  let broken = 0;
  for (;;) {
    const before = at.after;
    try {
      const query = new URLSearchParams({ after: String(at.after), limit: String(Math.min(REQUEST_BYTES, o.fileBytes)) });
      const response = await o.get(`${o.url}/messages?${query}`, o.signal);
      if (response.status === 401 || response.status === 403 || response.status === 410) return stop({ why: "ended" });
      if (response.status === 404) throw new HttpError("The folder or mailbox is no longer there.", 404, null);
      if (response.status === 409) {
        const { busy } = await response.json() as { busy?: "organization" | "server" };
        if (!busy) throw new HttpError("The export was refused. Try again later.", 409, null);
        o.progress(at.messages, busy);
        await wait(BUSY_WAIT_MS, o.signal);
        continue;
      }
      if (!response.ok || !response.body) throw new HttpError(`request failed: ${response.status}`, response.status, null);
      const end = await readPart(response.body, async (head, raw) => {
        const { bytes, kept } = await readableMessage(raw, o.open);
        o.signal.throwIfAborted();
        const sent = new Date(head.at);
        const name = fileName(head.folder, at.files + 1);
        let file = files.find(f => f.name === name);
        if (!file) files.push(file = new ZipFile(name));
        file.add(mboxEntry(bytes, head.sender, sent));
        size += bytes.length;
        at.after = head.id;
        at.messages++;
        if (kept) {
          at.kept[kept] = (at.kept[kept] ?? 0) + 1;
          const m = { folder: head.folder, at: sent, sender: head.sender, why: kept };
          left.push(m);
          o.kept(m);
        }
        o.progress(at.messages, "");
        if (size >= o.fileBytes) flush();
      });
      if (!end.more) return stop({ why: "done", inMailbox: end.messages ?? at.messages });
      broken = 0;
    } catch (e) {
      if (o.signal.aborted) return cancelled();
      // Another account now holds this browser's sign-in: nothing of the first one's is saved.
      if (e instanceof HttpError && (e.body as { sessionChanged?: unknown } | null)?.sessionChanged) return { why: "failed", message: e.message };
      // A part that was cut off goes on after its last whole message.
      if (at.after > before) broken = 0;
      if (!(e instanceof CutOff || e instanceof TypeError || e instanceof HttpError && e.status >= 500) || ++broken >= BROKEN_TRIES) return stop({ why: "failed", message: toErrorMessage(e, "The export stopped.") });
      try {
        await wait(1000 * 2 ** broken, o.signal);
      } catch {
        return cancelled();
      }
    }
  }
}

class CutOff extends Error {
  constructor() {
    super("The connection was interrupted. Check it, then continue.");
  }
}

/** Reads one part: a JSON line and its bytes for each message, then the last line, which it resolves to. */
async function readPart(body: ReadableStream<Uint8Array>, each: (head: Head, raw: Uint8Array) => Promise<void>): Promise<End> {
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
      const head = JSON.parse(await line()) as Head | End;
      if (head.end) return head;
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

/** A folder's mbox inside file number n: no name climbs out, is a Windows device, or repeats in the next file. */
export function fileName(folder: string, n: number): string {
  const path = folder.split("/").map(part => {
    const clean = part.replace(/[^\p{L}\p{N} _.-]/gu, "_").slice(0, 60).replace(/^[. ]+|[. ]+$/g, "") || "_";
    return /^(con|prn|aux|nul|com\d|lpt\d)( *\.|$)/i.test(clean) ? `_${clean}` : clean;
  }).join("/");
  return `${path}${n > 1 ? `-${n}` : ""}.mbox`;
}

function keptList(messages: KeptMessage[]): string {
  const rows = messages.map(m => `${m.folder}\t${m.at.toISOString().slice(0, 16).replace("T", " ")}\t${m.sender || "unknown sender"}\t${WHY[m.why]}`);
  return `These messages are in the mbox files as they were stored, because they could not be opened.\r\n\r\nFolder\tDate (UTC)\tSender\tReason\r\n${rows.join("\r\n")}\r\n`;
}
