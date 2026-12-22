import { HttpError, isSessionChanged, postSignOut } from "../api/client";

// A sign-out is done only when the server confirms it: a 2xx, or a 401 saying
// the session is already gone. Until then the session may still be live, so
// nothing shared (the cached hosted key, sign-in seeds, the draft snapshot) is
// wiped and the tab never says signed out.
//
// While one is unfinished, a cookie set by the page holds the session's mark
// (from /api/auth/me; not a credential), so a reload or another tab shows
// "Not signed out yet" and finishes it instead of opening the live mailbox. A
// cookie, not localStorage: it works whenever the session cookie works, and
// every tab sees it. The mark tells one sign-in from the next, the same
// person's included, so the flag never signs out a later sign-in.
const FLAG = "kypost_signout";
// The longest a session lives (backend sessionMaxLifetime).
const FLAG_MAX_AGE = 7 * 24 * 60 * 60;

export function signOutFlag(): string {
  const match = document.cookie.match(/(?:^|; )kypost_signout=([0-9a-f]+)/);
  return match ? match[1] : "";
}

function writeFlag(value: string, maxAge: number) {
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${FLAG}=${value}; Path=/; Max-Age=${maxAge}; SameSite=Strict${secure}`;
}

export function setSignOutFlag(mark: string) {
  if (/^[0-9a-f]+$/.test(mark)) writeFlag(mark, FLAG_MAX_AGE);
}

export function clearSignOutFlag() {
  writeFlag("", 0);
}

export type SignOutResult = "signedOut" | "refused" | "notYet";

// requestSignOut asks the server to end the session named by mark. "refused"
// is a 409 sessionChanged (this browser is signed in as another account, or
// signed in again, since); "notYet" is any other failure. The flag is cleared
// on an answer (2xx, 401, 409) and kept otherwise.
export async function requestSignOut(mark: string): Promise<SignOutResult> {
  setSignOutFlag(mark);
  try {
    await postSignOut(mark);
  } catch (e) {
    if (isSessionChanged(e)) {
      clearSignOutFlag();
      return "refused";
    }
    if (!(e instanceof HttpError && e.status === 401)) return "notYet";
  }
  clearSignOutFlag();
  return "signedOut";
}
