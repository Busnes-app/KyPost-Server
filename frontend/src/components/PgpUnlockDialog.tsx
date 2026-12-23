import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useDialogOpen } from "../hooks/useDialogOpen";
import { unlockPGPSession } from "../lib/pgpSession";
import { toErrorMessage } from "../api/client";
import { useAuth } from "../auth";

type Props = {
  open: boolean;
  /** Why the key is needed, e.g. "to read this message". Shown to the user. */
  reason?: string;
  onUnlocked: () => void;
  onCancel: () => void;
};

/**
 * Prompts for the account password to unwrap the PGP private key — or, on an
 * SSO-only account, the encryption passphrase that stands in for it.
 *
 * This appears on demand rather than at login: a user who never opens an
 * encrypted message should never be asked. It also appears again after every
 * reload, because the unwrapped key is held in page memory only — that is the
 * cost of the server not being able to read your mail, and the copy says so
 * rather than leaving people wondering why they keep being asked.
 */
export function PgpUnlockDialog({ open, reason, onUnlocked, onCancel }: Props) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  // Read and compose each mount their own dialog, so a fixed id would repeat.
  const passwordId = useId();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const auth = useAuth();
  const secretName = auth.hasPassword === false ? "encryption passphrase" : "account password";
  // A hosted member's key opens from the suite keyring, never from a typed secret.
  const hostedKeyring = Boolean(auth.keyring);
  useEffect(() => { if (open && hostedKeyring) onCancel(); }, [open, hostedKeyring, onCancel]);

  useDialogOpen(dialogRef, open);
  // Each submit is one attempt. Cancelling or closing ends it, so an unlock
  // that finishes afterwards calls nobody: by then the caller may be waiting
  // on something else.
  const attempt = useRef(0);
  const cancel = () => { attempt.current++; onCancel(); };
  // So does the page going away: the next one may be another account's.
  useEffect(() => () => { attempt.current++; }, []);

  // Never leave a typed password sitting in component state once the dialog
  // is dismissed, however it was dismissed.
  useEffect(() => {
    if (!open) {
      attempt.current++;
      setPassword("");
      setError("");
    }
  }, [open]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const mine = ++attempt.current;
    setBusy(true);
    setError("");
    try {
      await unlockPGPSession(password);
      if (mine !== attempt.current) return;
      setPassword("");
      onUnlocked();
    } catch (e) {
      if (mine === attempt.current) setError(toErrorMessage(e, "could not unlock the key"));
    } finally {
      setBusy(false);
    }
  }

  if (hostedKeyring) return null;
  return (
    <dialog
      ref={dialogRef}
      className="rules-help-backdrop"
      aria-label="Unlock your PGP key"
      onCancel={(event) => {
        event.preventDefault();
        cancel();
      }}
      onClick={(event) => {
        if (event.target === dialogRef.current) {
          cancel();
        }
      }}
    >
      <div className="rules-help-window rules-help-compact" onClick={(event) => event.stopPropagation()}>
        <div className="rules-help-head">
          <h3>Unlock your PGP key</h3>
        </div>
        <div className="rules-help-body">
          <p className="contacts-muted">
            {reason ? `Your ${secretName} is needed ${reason}. ` : ""}
            Your private key is encrypted with your {secretName}, and this server cannot open it — so it has to be
            unlocked here each time the page loads.
          </p>
          <form onSubmit={submit}>
            <label htmlFor={passwordId} style={{ display: "block", marginBottom: 4 }}>
              {secretName === "account password" ? "Account password" : "Encryption passphrase"}
            </label>
            <input
              id={passwordId}
              type="password"
              autoFocus
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              style={{ width: "100%" }}
            />
            {error ? (
              <p className="notice notice-error" style={{ marginTop: 8 }} role="alert">
                {error}
              </p>
            ) : null}
            <div style={{ display: "flex", gap: 8, marginTop: 16, justifyContent: "flex-end" }}>
              <button type="button" className="contacts-action" onClick={cancel} disabled={busy}>
                Cancel
              </button>
              <button type="submit" disabled={busy || password.length === 0}>
                {busy ? "Unlocking…" : "Unlock"}
              </button>
            </div>
          </form>
        </div>
      </div>
    </dialog>
  );
}
