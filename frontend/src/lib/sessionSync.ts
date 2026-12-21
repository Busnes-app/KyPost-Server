import { getJSON, HttpError } from "../api/client";

// Tabs of one browser share the session cookie, but each keeps its own vault,
// account and decrypted mail in memory. When one tab signs in, signs out or
// becomes another account, the others must not go on showing the old
// account's mail while their requests already carry the new cookie.
//
// A tab whose signed-in account changes writes a random marker to
// localStorage; no user data. Other tabs (the writer gets no storage event)
// ask the server who is signed in now and act only when it is not who they
// show. A tab reloaded that way writes the marker again, but every other tab
// already shows the same account, so nothing loops.

const MARK = "kypost-session-changed";

/** The account a tab shows: a user ID, "" for one without, null when signed out. */
export type SessionIdentity = string | null;

export function announceSessionChange(): void {
  try {
    localStorage.setItem(MARK, crypto.randomUUID());
  } catch {
    // Storage off: tabs fall back to finding out on their next refused request.
  }
}

/** Who the server says is signed in, or undefined when it did not say (offline, 5xx). */
async function serverIdentity(): Promise<SessionIdentity | undefined> {
  try {
    const me = await getJSON<{ authenticated: boolean; userId?: string; exportOnly?: boolean }>("/api/auth/me");
    return me.authenticated && !me.exportOnly ? (me.userId ?? "") : null;
  } catch (e) {
    return e instanceof HttpError && e.status < 500 && e.status !== 429 ? null : undefined;
  }
}

/** Calls `changed` when another tab's change leaves this tab showing an account that is no longer signed in. */
export function watchSessionChanges(shown: () => SessionIdentity | undefined, changed: () => void): () => void {
  const onStorage = (e: StorageEvent) => {
    if (e.key !== MARK) return;
    void serverIdentity().then((now) => {
      const mine = shown();
      if (now !== undefined && mine !== undefined && now !== mine) changed();
    });
  };
  window.addEventListener("storage", onStorage);
  return () => window.removeEventListener("storage", onStorage);
}
