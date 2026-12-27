import type { Kept } from "./readableMail";

/** A point between two saved files. */
type Point = {
  /** The number of the last message in a saved file: everything up to it is done. */
  after: number;
  /** Files saved. */
  files: number;
  messages: number;
  kept: Partial<Record<Kept, number>>;
};

/** How far a run came. The only thing about it this browser keeps: no address, subject or text. */
export type Progress = Point & {
  mailbox: string;
  /** The folder asked for, "" for all. */
  only: string;
  /**
   * Files handed to the browser that the person hasn't said are there: no browser tells a page
   * whether a download arrived. Each with the point before it, where a copy goes on if it isn't.
   */
  unconfirmed: (Point & { name: string })[];
  /** Set once the mailbox was read to its end: the page may be gone by then, and says so when it is opened again. */
  done?: { inMailbox: number };
};

const PREFIX = "kypost-mail-export:";
/** Written and removed at a sign-out, so a run in another tab hears of it. */
const SIGNED_OUT = PREFIX + "signed-out";
const key = (userId: string, mailbox: string) => `${PREFIX}${userId}:${mailbox}`;

export function loadProgress(userId: string, mailbox: string): Progress | null {
  try {
    const p = JSON.parse(localStorage.getItem(key(userId, mailbox)) ?? "null") as Progress | null;
    return p && p.mailbox === mailbox && typeof p.only === "string" && Number.isSafeInteger(p.after) && Number.isSafeInteger(p.files) && Array.isArray(p.unconfirmed) ? p : null;
  } catch {
    return null;
  }
}

/** Where to go on: after the last file, or before the first one that is missing, with everything up to there confirmed. */
export function goOn(p: Progress, missing?: string): Progress {
  const point = p.unconfirmed.find(u => u.name === missing) ?? p;
  return { mailbox: p.mailbox, only: p.only, after: point.after, files: point.files, messages: point.messages, kept: point.kept, unconfirmed: [] };
}

export function storeProgress(userId: string, mailbox: string, p: Progress | null): void {
  try {
    if (p) localStorage.setItem(key(userId, mailbox), JSON.stringify(p));
    else localStorage.removeItem(key(userId, mailbox));
  } catch { /* no site storage: the run goes on, and a later one starts over */ }
}

/** At every sign-out (hostedKeyring wipeForSignOut): no mark stays behind, whoever's it is. */
export function forgetProgress(): void {
  try {
    for (const k of Object.keys(localStorage)) if (k.startsWith(PREFIX)) localStorage.removeItem(k);
    localStorage.setItem(SIGNED_OUT, String(Date.now()));
    localStorage.removeItem(SIGNED_OUT);
  } catch { /* no site storage, so no mark */ }
}

/** Calls back when another tab signs out. */
export function onSignOutElsewhere(callback: () => void): () => void {
  const hear = (e: StorageEvent) => { if (e.key === SIGNED_OUT && e.newValue) callback(); };
  window.addEventListener("storage", hear);
  return () => window.removeEventListener("storage", hear);
}
