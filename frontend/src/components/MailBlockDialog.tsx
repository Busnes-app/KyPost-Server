import { useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { HttpError, SessionExpiredError } from "../api/client";
import { changeMailBlock, mailBlockMFAEnabled, mailBlockScopeNote, UnverifiedMailBlockChange, type MailBlockAction, type MailBlockSession } from "../api/mailBlocks";
import { visible } from "../lib/visibleText";

export function MailBlockDialog({ action, session, onSaved, onDismiss }: {
  action: MailBlockAction;
  session: MailBlockSession;
  onSaved: () => void;
  onDismiss: (uncertain: boolean) => void;
}) {
  const titleId = useId();
  const descriptionId = useId();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const lifetime = useRef<AbortController | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [mfa, setMFA] = useState<"loading" | "off" | "on" | "error">("loading");
  const [statusAttempt, setStatusAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [error, setError] = useState("");
  const { userId, kySignOn } = session;
  const adding = action.type === "add";
  const { kind, value } = action.target;
  const title = adding ? `Block ${kind}` : "Remove block";
  const explanation = adding
    ? `Matching new mail on supported receiving paths is silently discarded and cannot be recovered. Existing messages are not changed. ${mailBlockScopeNote}${kind === "domain" ? " Only this exact domain matches, not its subdomains." : ""}`
    : "Previously discarded mail cannot be recovered. Other blocks or spam controls can still apply to new mail.";

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    const dialog = dialogRef.current;
    dialog?.showModal();
    return () => {
      controller.abort();
      if (dialog?.open) dialog.close();
    };
  }, []);

  useEffect(() => {
    if (kySignOn) return;
    let live = true;
    void mailBlockMFAEnabled(userId).then((enabled) => {
      if (live) setMFA(enabled ? "on" : "off");
    }, () => {
      if (live) setMFA("error");
    });
    return () => { live = false; };
  }, [kySignOn, userId, statusAttempt]);

  function dismiss() {
    if (busy) return;
    dialogRef.current?.close();
    onDismiss(uncertain);
  }

  const ready = !uncertain && (kySignOn || (password.length > 0 && (mfa === "off" || (mfa === "on" && code.trim().length > 0))));

  async function submit(event: FormEvent) {
    event.preventDefault();
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy || !ready) return;
    setBusy(true);
    setError("");
    const confirmation: Parameters<typeof changeMailBlock>[0]["confirmation"] = kySignOn
      ? { kind: "sso" }
      : { kind: "local", password, code: mfa === "on" ? code.trim() : "" };
    setPassword("");
    setCode("");
    try {
      await changeMailBlock({ userId, action, confirmation, signal, purpose: `${title}: ${visible(value)}. ${explanation}` });
      if (signal.aborted) return;
      dialogRef.current?.close();
      onSaved();
    } catch (e) {
      if (signal.aborted || e instanceof SessionExpiredError) return;
      if (e instanceof UnverifiedMailBlockChange) {
        setUncertain(true);
        setError("Could not verify whether the change was saved. Check Settings → Mail → Blocked senders before trying again.");
      } else if (e instanceof HttpError && typeof e.body === "object" && e.body !== null && "sessionChanged" in e.body && e.body.sessionChanged === true) {
        setUncertain(true);
        setError("This tab is signed in to a different account. Reload the page before making changes.");
      } else {
        setError(e instanceof Error ? visible(e.message) : "Could not confirm the change. Try again.");
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  return (
    <dialog ref={dialogRef} className="rules-help-backdrop" aria-labelledby={titleId} aria-describedby={descriptionId}
      onCancel={(event) => { event.preventDefault(); event.stopPropagation(); dismiss(); }}>
      <div className="rules-help-window rules-help-compact">
        <div className="rules-help-head"><h3 id={titleId}>{title}</h3></div>
        <div className="rules-help-body">
          <p id={descriptionId}><strong className="mail-block-value" dir="ltr">{visible(value)}</strong><br />{explanation}</p>
          <form className="auth-form" onSubmit={(event) => void submit(event)}>
            {!kySignOn && !uncertain && <>
              <label>
                <div>Account password</div>
                <input type="password" autoFocus autoComplete="current-password" value={password} disabled={busy}
                  onChange={(event) => setPassword(event.target.value)} required />
              </label>
              {mfa === "on" && <label>
                <div>Two-factor or recovery code</div>
                <input type="text" autoComplete="one-time-code" spellCheck={false} autoCorrect="off" autoCapitalize="off"
                  value={code} disabled={busy} onChange={(event) => setCode(event.target.value)} required />
              </label>}
              {mfa === "loading" && <p role="status" className="config-muted">Checking two-factor settings…</p>}
              {mfa === "error" && <div>
                <p role="alert" className="notice notice-error">Could not check your two-factor settings.</p>
                <button type="button" onClick={() => { setMFA("loading"); setStatusAttempt((attempt) => attempt + 1); }}>Try again</button>
              </div>}
            </>}
            {error && <p role="alert" className="notice notice-error">{error}</p>}
            <div className="sec-actions">
              <button type="button" className="contacts-action" disabled={busy} autoFocus={kySignOn} onClick={dismiss}>{uncertain ? "Close" : "Cancel"}</button>
              {!uncertain && <button type="submit" disabled={busy || !ready}>
                {busy ? "Confirming…" : kySignOn ? "Confirm with KySignOn" : title}
              </button>}
            </div>
          </form>
        </div>
      </div>
    </dialog>
  );
}
