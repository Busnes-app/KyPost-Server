import { useEffect, useRef, useState } from "react";
import { Navigate } from "react-router";
import { type AuthState } from "../auth";
import { ACCOUNT_NAME } from "../brand";
import {
  bringUpHostedKeyring,
  forgetHostedKeyring,
  retryHostedSetup,
  startHostedSignIn,
  subscribeKeyring,
  type KeyringScope,
  type KeyringStatus,
} from "../lib/hostedKeyring";

/** The hosted member's key state, or null for every other session. Runs the bring-up once per scope. */
export function useHostedKeyring(auth: AuthState | null): KeyringStatus | null {
  const [status, setStatus] = useState<KeyringStatus>({ status: "checking" });
  useEffect(() => subscribeKeyring(setStatus), []);
  const scope = auth?.authenticated ? auth.keyring : undefined;
  const key = scope ? JSON.stringify(scope) : "";
  const started = useRef("");
  useEffect(() => {
    // Signed out: the key went with the session, so the next sign-in brings it up again.
    if (!scope) started.current = "";
    if (!scope || started.current === key) return;
    started.current = key;
    void bringUpHostedKeyring(scope);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return scope ? status : null;
}

/** Sign-out, back-channel logout or a scope change: the cached key goes with the session. */
export const forgetKeyring = forgetHostedKeyring;

const LOCKED_TEXT: Record<string, string> = {
  downgrade_refused: "The sign-in did not use the required encryption. Restart sign-in.",
  binding_expired: "Finish unlocking to open your mail.",
  seed_missing: "Your browser lost the sign-in it needed. Retry sign-in.",
  decrypt_failed: "Your mail key could not be opened. Restart sign-in; nothing was changed.",
  rate_limited: "Too many attempts. Wait a moment, then try again.",
  storage_unavailable: "Allow site storage for this page, then try again.",
  continued_without_key: `Your mail stays locked until you unlock it with your ${ACCOUNT_NAME} account.`,
  no_key: `Your mail is locked in this browser. Unlock it with your ${ACCOUNT_NAME} account.`,
};

/** The locked gate: no mail, no plaintext writes, never a passphrase form. */
export function KeyringLockedPage({ code, scope, onSignOut }: { code: string; scope: KeyringScope; onSignOut: () => void }) {
  const [error, setError] = useState("");
  async function unlock() {
    setError("");
    try {
      await startHostedSignIn(location.pathname + location.search + location.hash, scope.issuer);
    } catch {
      setError("Could not start unlocking. Try again.");
    }
  }
  return (
    <section className="panel sec-page" aria-labelledby="keyring-locked-heading">
      <h2 id="keyring-locked-heading">Unlock your mail</h2>
      <p role="status">{LOCKED_TEXT[code] ?? LOCKED_TEXT.no_key}</p>
      {error ? <p className="notice notice-error" role="alert">{error}</p> : null}
      <div className="actions">
        <button type="button" className="btn" onClick={() => void unlock()}>Unlock with {ACCOUNT_NAME} Account</button>
        <button type="button" className="btn" onClick={onSignOut}>Sign out</button>
      </div>
    </section>
  );
}

/** A new member whose mailbox is still being set up; the bring-up asks again and goes on by itself. */
export function MailboxWaitPage({ onSignOut }: { onSignOut: () => void }) {
  return (
    <section className="panel sec-page" aria-labelledby="mailbox-wait-heading">
      <h2 id="mailbox-wait-heading">Setting up your mailbox</h2>
      <p role="status">This page opens your mail by itself when it is ready.</p>
      <div className="actions">
        <button type="button" className="btn" onClick={onSignOut}>Sign out</button>
      </div>
    </section>
  );
}

/**
 * The retry-only /setup/encryption screen for a hosted member whose key setup did not finish.
 * `owed` is the server's last answer: while it still wants setup, the mail pages send the member
 * here, so this page must not send them back. App asks again once the key is ready.
 */
export function KeyringRetryPage({ status, scope, owed, onRefresh }: { status: KeyringStatus; scope: KeyringScope; owed: boolean; onRefresh: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  if (status.status === "ready" && !owed) return <Navigate to="/read" replace />;
  if (status.status === "ready") {
    return (
      <section className="panel sec-page">
        <p role="status">Opening your mailbox…</p>
        <div className="actions">
          <button type="button" className="btn" disabled={busy} onClick={() => { setBusy(true); void onRefresh().finally(() => setBusy(false)); }}>
            Check again
          </button>
        </div>
      </section>
    );
  }
  if (status.status === "checking") return <p role="status">Setting up email encryption…</p>;
  return (
    <section className="panel sec-page" aria-labelledby="encryption-setup-heading">
      <h2 id="encryption-setup-heading">Finish email encryption setup</h2>
      <p role="alert">{status.status === "retry" ? status.message : LOCKED_TEXT.no_key}</p>
      <div className="actions">
        <button type="button" className="btn" disabled={busy} onClick={() => { setBusy(true); void retryHostedSetup(scope).finally(() => setBusy(false)); }}>
          Finish email encryption setup
        </button>
      </div>
    </section>
  );
}
