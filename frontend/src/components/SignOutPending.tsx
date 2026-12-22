import { useState } from "react";
import { APP_NAME } from "../brand";
import { AppMark } from "../pages/read/icons";
import { LegalFooter } from "./LegalFooter";

// "signing": the sign-out is under way; "notYet": the server has not confirmed
// it; "moved": it was refused because this browser has signed in again since.
export type SignOutScreen = "signing" | "notYet" | "moved";

/**
 * Shown from the moment a sign-out starts until the server confirms it, in
 * place of the app: this tab's mail and decrypted key are already closed, and
 * since the session may still be live it never says signed out. On "notYet",
 * Try again finishes the sign-out.
 */
export function SignOutPending({ screen = "notYet", onRetry }: { screen?: SignOutScreen; onRetry: () => Promise<unknown> }) {
  const [trying, setTrying] = useState(false);
  const [tried, setTried] = useState(false);
  async function retry() {
    if (trying) return;
    setTrying(true);
    try {
      await onRetry();
    } finally {
      setTrying(false);
      setTried(true);
    }
  }
  let body;
  if (screen === "signing") {
    body = (
      <div role="status">
        <h2>Signing out…</h2>
        <p>Your mail is closed in this tab.</p>
      </div>
    );
  } else if (screen === "moved") {
    body = (
      <>
        <div role="alert">
          <h2>Not signed out.</h2>
          <p>This browser has signed in again since this tab opened, possibly as a different account, so nothing was signed out. Your mail is closed in this tab. Reload to continue as the account signed in now.</p>
        </div>
        <button type="button" className="ky-auth-submit" onClick={() => window.location.reload()}>Reload</button>
      </>
    );
  } else {
    body = (
      <>
        <div role="alert">
          <h2>Not signed out yet.</h2>
          <p>{APP_NAME} could not confirm the sign-out, so your session may still be active. Your mail is closed in this tab. Try again to finish signing out.</p>
        </div>
        {/* aria-disabled, not disabled: focus stays on the button while it retries. */}
        <button type="button" className="ky-auth-submit" aria-disabled={trying} onClick={() => void retry()}>
          {trying ? "Trying…" : "Try again"}
        </button>
        <p role="status">{tried && !trying ? "Still not signed out." : ""}</p>
      </>
    );
  }
  return (
    <main className="ky-auth">
      <div className="ky-auth-theme" />
      <div className="ky-auth-body">
        <div className="ky-auth-brand">
          <AppMark size={56} />
          <h1>{APP_NAME}</h1>
        </div>
        <div className="ky-auth-card ky-unavailable">{body}</div>
      </div>
      <LegalFooter />
    </main>
  );
}
