import { useState } from "react";
import { APP_NAME } from "../brand";
import { AppMark } from "../pages/read/icons";
import { LegalFooter } from "./LegalFooter";

/**
 * Shown while a sign-out the server has not confirmed is unfinished: the
 * session may still be live, so it never says signed out. This tab's mail and
 * decrypted key are already closed; Try again finishes the sign-out.
 */
export function SignOutPending({ onRetry }: { onRetry: () => Promise<unknown> }) {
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
  return (
    <main className="ky-auth">
      <div className="ky-auth-theme" />
      <div className="ky-auth-body">
        <div className="ky-auth-brand">
          <AppMark size={56} />
          <h1>{APP_NAME}</h1>
        </div>
        <div className="ky-auth-card ky-unavailable">
          <div role="alert">
            <h2>Not signed out yet.</h2>
            <p>{APP_NAME} could not confirm the sign-out, so your session may still be active. Your mail is closed in this tab. Try again to finish signing out.</p>
          </div>
          {/* aria-disabled, not disabled: focus stays on the button while it retries. */}
          <button type="button" className="ky-auth-submit" aria-disabled={trying} onClick={() => void retry()}>
            {trying ? "Trying…" : "Try again"}
          </button>
          <p role="status">{tried && !trying ? "Still not signed out." : ""}</p>
        </div>
      </div>
      <LegalFooter />
    </main>
  );
}
