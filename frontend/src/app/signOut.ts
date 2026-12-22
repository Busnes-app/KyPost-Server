import { getJSON, HttpError, isSessionChanged, postSignOut } from "../api/client";

// A sign-out is done only when the server confirms it: a 2xx, or a 401 that
// /api/auth/me confirms (something in front of KyPost can answer 401 while
// the session lives). Until then the session may still be live, so
// nothing shared (the cached hosted key, sign-in seeds, the draft snapshot) is
// wiped and the tab never says signed out.
//
// While one is unfinished, a cookie set by the page holds the session's mark
// (from /api/auth/me; not a credential), so a reload or another tab shows
// "Not signed out yet" and finishes it instead of opening the live mailbox. A
// cookie, not localStorage: it works whenever the session cookie works, and
// every tab sees it. The mark tells one sign-in from the next, the same
// person's included, so the flag never signs out a later sign-in. It holds a
// list: each sign-out adds its own mark and removes only that one, so a late
// answer about one session never drops another's unfinished sign-out, which
// another tab may have started meanwhile.
// On HTTPS the name carries the __Host- prefix: only this origin, over HTTPS,
// at Path=/, can set it, so a neighbouring subdomain cannot plant or shadow it.
// ponytail: tabs read and rewrite the list without a lock; two sign-outs in
// the same instant could drop one mark (that tab then opens on reload instead
// of finishing). Web Locks around the rewrite would be the upgrade.
// The longest a session lives (backend sessionMaxLifetime).
const FLAG_MAX_AGE = 7 * 24 * 60 * 60;
const FLAG_MAX_MARKS = 8;
const isMark = (m: string) => /^[0-9a-f]+$/.test(m);
const flagName = () => (window.location.protocol === "https:" ? "__Host-kypost_signout" : "kypost_signout");

/** The marks of this browser's unfinished sign-outs, oldest first. */
export function signOutFlags(): string[] {
  const prefix = `${flagName()}=`;
  const cookie = document.cookie.split("; ").find((c) => c.startsWith(prefix));
  return cookie ? cookie.slice(prefix.length).split(".").filter(isMark) : [];
}

function writeFlags(marks: string[]) {
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${flagName()}=${marks.join(".")}; Path=/; Max-Age=${marks.length ? FLAG_MAX_AGE : 0}; SameSite=Strict${secure}`;
}

export function setSignOutFlag(mark: string) {
  if (isMark(mark)) writeFlags([...signOutFlags().filter((m) => m !== mark), mark].slice(-FLAG_MAX_MARKS));
}

/** Drops mark only; another sign-out's mark stays. */
export function clearSignOutFlag(mark: string) {
  const marks = signOutFlags();
  if (marks.includes(mark)) writeFlags(marks.filter((m) => m !== mark));
}

export type SignOutResult = "signedOut" | "refused" | "notYet";

// The longest the sign-out (its CSRF read, the request, the check after a 401)
// may take before it counts as not yet: in an outage it can otherwise hang for
// minutes with nobody watching.
export const SIGN_OUT_LIMIT_MS = 10_000;

// requestSignOut asks the server to end the session named by mark. "refused"
// is a 409 sessionChanged (this browser is signed in as another account, or
// signed in again, since); "notYet" is any other failure, the time limit
// included. The flag is cleared on a confirmed answer and kept otherwise.
export async function requestSignOut(mark: string): Promise<SignOutResult> {
  setSignOutFlag(mark);
  const limit = new AbortController();
  const timer = setTimeout(() => limit.abort(), SIGN_OUT_LIMIT_MS);
  // Raced as well as aborted: a request that ignores the signal still ends.
  const timedOut = new Promise<never>((_, reject) => limit.signal.addEventListener("abort", () => reject(new Error("sign-out timed out"))));
  try {
    const result = await Promise.race([signOutWithin(mark, limit.signal), timedOut]);
    if (result !== "notYet") clearSignOutFlag(mark);
    return result;
  } catch {
    return "notYet";
  } finally {
    clearTimeout(timer);
  }
}

async function signOutWithin(mark: string, signal: AbortSignal): Promise<SignOutResult> {
  try {
    await postSignOut(mark, signal);
    return "signedOut";
  } catch (e) {
    if (isSessionChanged(e)) return "refused";
    if (!(e instanceof HttpError && e.status === 401)) return "notYet";
  }
  // KyPost's own answer for no session is a 200 saying authenticated: false
  // (handleMe); anything else, another 401 included, is not that.
  try {
    const me = await getJSON<{ authenticated?: unknown }>("/api/auth/me", undefined, signal);
    return me.authenticated === false ? "signedOut" : "notYet";
  } catch {
    return "notYet";
  }
}
