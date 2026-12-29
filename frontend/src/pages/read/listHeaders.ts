import { useEffect, useSyncExternalStore } from "react";
import { HttpError, getJSON, mailboxHeaders } from "../../api/client";
import { firstAddressFromText } from "../../lib/addressText";
import { NAME_HEADER_MAX, displayName, senderName } from "./format";
import { isUnlocked, onVaultChange } from "../../lib/keyVault";
import { decryptForList } from "../../lib/pgpClient";
import { isClientProtected, needsUnlock } from "../../lib/pgpSession";
import type { InboxEmail } from "./types";

// The inbox row of a client-protected message: its real Subject, a protected
// From and a snippet, out of the ciphertext this browser opens. The server
// lists only the outer placeholder Subject and sends no preview for encrypted
// mail, and must never see these.
//
// Held in this module's memory only, never in storage: gone on reload,
// cleared the moment the vault locks (which sign-out does), and when the
// list moves to another mailbox or account. Folders of one mailbox share it. A row shows the
// placeholder while it waits, when it failed, and above LIST_DECRYPT_MAX.

export type ListHeaders = { subject?: string; from?: string; snippet: string };

/** Distinct entries kept; the oldest go first. Five pages of 500 rows. */
const MAX_ENTRIES = 2500;
/** Payloads fetched at once; decrypts still run one at a time. */
const FETCHES = 4;
/**
 * ponytail: the engine is synchronous WebAssembly on the main thread, about
 * 22 ms per armored MiB on an M-series laptop. Bigger payloads (attachments)
 * keep the placeholder until the reader opens them, which fills the row.
 * Upgrade path: run the engine in a Worker and drop this cap.
 */
export const LIST_DECRYPT_MAX = 2 << 20;
const SNIPPET_RUNES = 200;
const SNIPPET_INPUT = 32 << 10;

const cache = new Map<string, ListHeaders | null>();
let version = 0;
const listeners = new Set<() => void>();
let notifyTimer: ReturnType<typeof setTimeout> | undefined;

type Job = { key: string; folder: string; box: string; messageId: string; retries?: number };
let pending: Job[] = [];
/** The rows on screen; one that waits in `retrying` is asked for again only while it is here. */
let onScreen = new Set<string>();
/** Rows a busy server refused (503), each asked for again after RETRY_MS, at most RETRIES times. */
const retrying = new Map<string, ReturnType<typeof setTimeout>>();
const RETRY_MS = 5000;
const RETRIES = 6;
/**
 * Jobs in flight, as generation + key, with the controller that cancels them.
 * A job outdated by forget() or no longer on screen is aborted and removed at
 * once, so it frees its FETCHES slot; the same row's new job is a different
 * entry and is neither blocked by it nor removed by its settling.
 */
const running = new Map<string, AbortController>();
let generation = 0;
let decrypting: Promise<unknown> = Promise.resolve();

function notify() {
  // One render for a burst of rows, not one per row.
  notifyTimer ??= setTimeout(() => {
    notifyTimer = undefined;
    version++;
    for (const l of listeners) l();
  }, 16);
}

/** Forgets every row and outdates every decrypt still running. */
function forget() {
  cache.clear();
  pending = [];
  stopRetrying();
  generation++;
  abortRunning(() => true);
  notify();
}

onVaultChange((unlocked) => {
  if (!unlocked) forget();
});

/** The account and mailbox the cache holds rows for. */
let scope: string | undefined;
/** How many lists are mounted; the last one to go aborts what is still running. */
let mounted = 0;

/**
 * The row's key: UIDs are folder-local and can be reused, so time and sender pin the message.
 * ponytail: list rows carry no UIDVALIDITY or content id, so a reused UID with the same
 * sender and second-precision time would show the old row's headers. The server's mail
 * cache makes the same assumption (mailcache/store.go, warm-state carry-over); plumbing
 * UIDVALIDITY through the adapter and the list response would fix both.
 */
export function listKey(box: string, folder: string, item: Pick<InboxEmail, "messageId" | "atUtc" | "sender">): string {
  return [box, folder, item.messageId, item.atUtc, item.sender].join("\u0000");
}

function remember(key: string, value: ListHeaders | null) {
  // The cache holds only what a row can show, however long the sender made the headers.
  if (value) value = { ...value, subject: value.subject?.slice(0, NAME_HEADER_MAX), from: value.from?.slice(0, NAME_HEADER_MAX) };
  cache.delete(key);
  cache.set(key, value);
  if (cache.size > MAX_ENTRIES) cache.delete(cache.keys().next().value!);
  notify();
}

/** What the row should show instead of the outer envelope; undefined while unknown or failed. */
export function listHeaders(key: string): ListHeaders | undefined {
  return cache.get(key) ?? undefined;
}

// Elements whose content is not text to show, skipped to their end tag.
// Not <head>: its end tag is optional, and what it holds (title, style,
// script) is skipped here anyway.
const SKIPPED = new Map(["style", "script", "template", "noscript", "title", "textarea", "xmp"].map((name) => [name, new RegExp(`</${name}\\b`, "gi")]));
// Blocks and breaks end a word: "there" and "you" must not glue together.
const BLOCKS = new Set("address article aside blockquote br dd div dl dt footer h1 h2 h3 h4 h5 h6 header hr li ol p pre section table td th tr ul".split(" "));
const TAG_NAME = /\/?([a-z][a-z0-9-]*)?/iy;

/**
 * The text of an HTML body with every tag left out and every remaining "<"
 * and ">" escaped, for DOMParser to decode entities in and nothing more.
 * One pass that only appends: each search starts past the last, and a
 * missing end ends the input, so sender-written markup stays linear.
 */
function htmlText(html: string): string {
  let out = "";
  let i = 0;
  while (i < html.length) {
    const lt = html.indexOf("<", i);
    out += html.slice(i, lt < 0 ? html.length : lt).replaceAll(">", "&gt;");
    if (lt < 0) break;
    if (html.startsWith("<!--", lt)) {
      const end = html.indexOf("-->", lt + 4);
      out += " ";
      i = end < 0 ? html.length : end + 3;
      continue;
    }
    if (!/[a-z/!?]/i.test(html[lt + 1] ?? "")) {
      out += "&lt;";
      i = lt + 1;
      continue;
    }
    TAG_NAME.lastIndex = lt + 1;
    const [opened, rawName] = TAG_NAME.exec(html) ?? [""];
    const name = rawName?.toLowerCase() ?? "";
    const gt = html.indexOf(">", lt + 1);
    i = gt < 0 ? html.length : gt + 1;
    const close = opened.startsWith("/") ? undefined : SKIPPED.get(name);
    if (close) {
      close.lastIndex = i;
      const at = close.exec(html)?.index ?? -1;
      const closeEnd = at < 0 ? -1 : html.indexOf(">", at);
      i = closeEnd < 0 ? html.length : closeEnd + 1;
      out += " ";
    } else if (BLOCKS.has(name)) {
      out += " ";
    }
  }
  return out;
}

/**
 * A tag of a common HTML element: how a body whose type nobody declared is
 * told to be HTML here, by pattern, never by parsing it (the reader's
 * looksLikeHtml does parse). The name must end at a space, "/" or ">", so a
 * bare address like <a@example.com> or text like "a < b" stays plain.
 */
const HTML_TAG = /<\/?(?:!doctype|a|b|body|blockquote|br|center|div|em|font|h[1-6]|head|hr|html|i|img|li|meta|ol|p|pre|span|strong|style|table|td|th|title|tr|u|ul)(?=[\s/>])/i;

/** One line of plain text, like the server's inboxPreview: HTML reduced to its text, no markup kept. */
export function listSnippet(body: string, mode?: string): string {
  let text = body.slice(0, SNIPPET_INPUT);
  if (mode === "html" || (mode !== "plain" && HTML_TAG.test(text))) {
    // The message's markup never becomes elements here, so nothing in it
    // (an <img>, a srcset, a stylesheet) is fetched before the user opens it
    // and allows remote images: DOMParser only ever gets htmlText's
    // tag-free text, and only decodes its entities.
    text = new DOMParser().parseFromString(htmlText(text), "text/html").body?.textContent ?? "";
  }
  return Array.from(text.replace(/\p{Cc}/gu, " ").split(/\s+/).filter(Boolean).join(" ")).slice(0, SNIPPET_RUNES).join("");
}

/** The name in a protected From, only when its address is the outer sender's: over another one it would let a sender pose as someone else. */
export function protectedSenderName(fullOuter: string, fullFrom: string | undefined): string {
  // Sender-written headers are capped before any parsing: no real name is this long.
  const from = fullFrom?.slice(0, NAME_HEADER_MAX);
  const address = firstAddressFromText(fullOuter.slice(0, NAME_HEADER_MAX)).toLowerCase();
  return from && address && firstAddressFromText(from).toLowerCase() === address ? displayName(from) : "";
}

/**
 * The name a row shows for its sender, best first: a protected From name
 * (protectedSenderName), the outer display name, the user's own contact name
 * for that address, then the address.
 */
export function listSenderName(fullOuter: string, fullFrom: string | undefined, contactName: (address: string) => string | undefined): string {
  const outer = fullOuter.slice(0, NAME_HEADER_MAX);
  const address = firstAddressFromText(outer).toLowerCase();
  return protectedSenderName(fullOuter, fullFrom) || displayName(outer) || (address && contactName(address)) || senderName(outer);
}

/** The vault generation: a decrypt started under an older one must not fill the cache. */
export function listGeneration(): number {
  return generation;
}

/**
 * Fills the cache from a message the reader just decrypted, so its row
 * matches. `gen` is listGeneration() from before the decrypt started: a lock
 * since then cleared the cache, and this late result must not refill it.
 */
export function rememberDecrypted(key: string, gen: number, headers: { subject?: string; from?: string }, body: string, mode?: string) {
  if (gen !== generation || !isUnlocked()) return;
  remember(key, { subject: headers.subject, from: headers.from, snippet: listSnippet(body, mode) });
}

/** Aborts the running jobs whose key matches, freeing their slots now rather than when they settle. */
function abortRunning(stale: (key: string) => boolean) {
  for (const [entry, controller] of running) {
    if (!stale(entry.slice(entry.indexOf("\u0000") + 1))) continue;
    controller.abort();
    running.delete(entry);
  }
}

function stopRetrying() {
  for (const timer of retrying.values()) clearTimeout(timer);
  retrying.clear();
}

/** The row stays unknown, not failed: after the last try the next list asks for it again. */
function retryLater(job: Job) {
  const retries = (job.retries ?? 0) + 1;
  if (retries > RETRIES || retrying.has(job.key)) return;
  retrying.set(job.key, setTimeout(() => {
    retrying.delete(job.key);
    if (!onScreen.has(job.key)) return;
    pending.push({ ...job, retries });
    pump();
  }, RETRY_MS));
}

function pump() {
  while (running.size < FETCHES && pending.length > 0) {
    const job = pending.shift()!;
    const entry = `${generation}\u0000${job.key}`;
    if (cache.has(job.key) || running.has(entry)) continue;
    const controller = new AbortController();
    running.set(entry, controller);
    void run(job, generation, controller.signal).finally(() => {
      if (running.get(entry) === controller) running.delete(entry);
      pump();
    });
  }
}

async function run(job: Job, gen: number, signal: AbortSignal) {
  // An aborted job's row left the list or the vault locked: it must not fill the cache.
  const stale = () => gen !== generation || signal.aborted;
  try {
    const params = new URLSearchParams({ mailbox: job.folder, messageId: job.messageId });
    const { encryptedPayload } = await getJSON<{ encryptedPayload: string }>(`/api/mail/pgp-payload?${params}`, mailboxHeaders(job.box), signal);
    if (stale()) return;
    if (encryptedPayload.length > LIST_DECRYPT_MAX) return remember(job.key, null);
    // Decrypts queue behind each other and yield between, so the list stays responsive.
    const task = decrypting.then(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
      if (stale()) return;
      const out = await decryptForList(encryptedPayload);
      if (stale()) return;
      remember(job.key, {
        subject: out.protectedHeaders.subject,
        from: out.protectedHeaders.from,
        snippet: listSnippet(out.body, out.bodyMode)
      });
    });
    decrypting = task.catch(() => {});
    await task;
  } catch (err) {
    if (stale()) return;
    if (err instanceof HttpError && err.status === 503) return retryLater(job);
    // The placeholder stays; reloading the page tries again.
    remember(job.key, null);
  }
}

/**
 * Decrypts the given rows' headers, in order, replacing whatever earlier rows
 * were still waiting: only what is on screen is worth the work. Encrypted rows
 * only, and only while the vault is open; nothing prompts for an unlock.
 * `account` is the signed-in user: another one, or another `box`, starts empty.
 */
export function useListHeaders(account: string, box: string, folder: string, items: InboxEmail[], unlocked: boolean): number {
  const seen = useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => version
  );
  const wanted = unlocked && isClientProtected() && !needsUnlock()
    ? items.filter((item) => item.pgpEncrypted && !item.pgpDecryptError)
    : [];
  const signature = wanted.map((item) => listKey(box, folder, item)).join("\n");
  const owner = [account, box].join("\u0000");
  useEffect(() => {
    if (scope !== undefined && scope !== owner) forget();
    scope = owner;
    const jobs = wanted.map((item) => ({ key: listKey(box, folder, item), folder, box, messageId: item.messageId }));
    // A job for a row that left the list is aborted so the new rows get its slot.
    const keys = new Set(jobs.map((job) => job.key));
    abortRunning((key) => !keys.has(key));
    onScreen = keys;
    pending = jobs.filter((job) => !cache.has(job.key) && !retrying.has(job.key));
    pump();
    return () => {
      pending = [];
      onScreen = new Set();
    };
    // signature names exactly the rows in `wanted`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signature, owner]);
  useEffect(() => {
    mounted++;
    return () => {
      // With no list on screen, nothing running is wanted: free the slots for the next one.
      if (--mounted === 0) abortRunning(() => true);
    };
  }, []);
  return seen;
}

/** Test hook: forget every row. */
export function resetListHeaders() {
  cache.clear();
  pending = [];
  stopRetrying();
  abortRunning(() => true);
  decrypting = Promise.resolve();
  scope = undefined;
  generation++;
}
