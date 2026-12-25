import type { Kept } from "./readableMail";

/** How far a run came. The only thing about it this browser keeps: no address, subject or text. */
export type Progress = {
  mailbox: string;
  /** The folder asked for, "" for all. */
  only: string;
  /** Everything before this folder is in a saved file, and this one up to and including the message after. */
  folder: string;
  after: number;
  /** Files saved. */
  files: number;
  messages: number;
  kept: Partial<Record<Kept, number>>;
  /** Set once the copy is complete: the page may be gone by then, and says so when it is opened again. */
  done?: boolean;
};

const KEY = "kypost-mail-export:";

export function loadProgress(userId: string): Progress | null {
  try {
    const p = JSON.parse(localStorage.getItem(KEY + userId) ?? "null") as Progress | null;
    return p && typeof p.folder === "string" && Number.isSafeInteger(p.after) && Number.isSafeInteger(p.files) && p.files > 0 ? p : null;
  } catch {
    return null;
  }
}

export function storeProgress(userId: string, p: Progress | null): void {
  try {
    if (p) localStorage.setItem(KEY + userId, JSON.stringify(p));
    else localStorage.removeItem(KEY + userId);
  } catch { /* no site storage: the run goes on, and a later one starts over */ }
}
