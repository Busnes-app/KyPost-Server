import { useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { HttpError, SessionExpiredError } from "../api/client";
import { changeMailBlock, mailBlockMFAEnabled, mailBlockScopeNote, UnverifiedMailBlockChange, type MailActionProof, type MailBlockAction, type MailBlockSession } from "../api/mailBlocks";
import { visible } from "../lib/visibleText";
import { ACCOUNT_NAME } from "../brand";

type MailActionDialogProps = {
  title: string;
  target: string;
  explanation: string;
  consentLabel?: string;
  session: MailBlockSession;
  change: (proof: MailActionProof) => Promise<void>;
  refreshMessage: (error: unknown) => string | undefined;
  onSaved: () => void;
  onDismiss: (needsRefresh: boolean) => void;
};

export function MailBlockDialog({ action, ...dialog }: { action: MailBlockAction } & Pick<MailActionDialogProps, "session" | "onSaved" | "onDismiss">) {
  const adding = action.type === "add";
  const { kind, value } = action.target;
  const explanation = adding
    ? `Matching new mail on supported receiving paths is silently discarded and cannot be recovered. Existing messages are not changed. ${mailBlockScopeNote}${kind === "domain" ? " Only this exact domain matches, not its subdomains." : ""}`
    : "Previously discarded mail cannot be recovered. Other blocks or spam controls can still apply to new mail.";
  return <MailActionDialog {...dialog} title={adding ? `Block ${kind}` : "Remove block"} target={value} explanation={explanation}
    change={(proof) => changeMailBlock({ action, ...proof })}
    refreshMessage={(error) => error instanceof UnverifiedMailBlockChange
      ? "Could not verify whether the change was saved. Check Settings → Mail → Blocked senders before trying again."
      : undefined} />;
}

export function MailActionDialog({ title, target, explanation, consentLabel, session, change, refreshMessage, onSaved, onDismiss }: MailActionDialogProps) {
  const titleId = useId();
  const descriptionId = useId();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const lifetime = useRef<AbortController | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [mfa, setMFA] = useState<"loading" | "off" | "on" | "error">("loading");
  const [statusAttempt, setStatusAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [needsRefresh, setNeedsRefresh] = useState(false);
  const [consented, setConsented] = useState(false);
  const [error, setError] = useState("");
  const { userId, kySignOn } = session;
  const busyRef = useRef(false);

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
    if (busyRef.current) return;
    dialogRef.current?.close();
    onDismiss(needsRefresh);
  }

  const ready = !needsRefresh && (!consentLabel || consented) &&
    (kySignOn || (password.length > 0 && (mfa === "off" || (mfa === "on" && code.trim().length > 0))));

  async function submit(event: FormEvent) {
    event.preventDefault();
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current || !ready) return;
    busyRef.current = true;
    setBusy(true);
    setError("");
    const confirmation: MailActionProof["confirmation"] = kySignOn
      ? { kind: "sso" }
      : { kind: "local", password, code: mfa === "on" ? code.trim() : "" };
    setPassword("");
    setCode("");
    setConsented(false);
    try {
      await change({ userId, confirmation, signal, purpose: `${title}: ${visible(target)}. ${explanation}` });
      if (signal.aborted) return;
      dialogRef.current?.close();
      onSaved();
    } catch (e) {
      if (signal.aborted || e instanceof SessionExpiredError) return;
      const message = refreshMessage(e) ?? (e instanceof HttpError && typeof e.body === "object" && e.body !== null &&
        "sessionChanged" in e.body && e.body.sessionChanged === true
        ? "This tab is signed in to a different account. Reload the page before making changes."
        : undefined);
      setNeedsRefresh(message !== undefined);
      setError(message ?? (e instanceof Error ? visible(e.message) : "Could not confirm the change. Try again."));
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return (
    <dialog ref={dialogRef} className="rules-help-backdrop" aria-labelledby={titleId} aria-describedby={descriptionId}
      onCancel={(event) => { event.preventDefault(); event.stopPropagation(); dismiss(); }}>
      <div className="rules-help-window rules-help-compact">
        <div className="rules-help-head"><h3 id={titleId}>{title}</h3></div>
        <div className="rules-help-body">
          <p id={descriptionId} className="mail-block-value">{target && <><strong><bdi dir="ltr">{visible(target)}</bdi></strong><br /></>}{explanation}</p>
          <form className="auth-form" onSubmit={(event) => void submit(event)}>
            {consentLabel && !needsRefresh && <label className="config-checkbox">
              <input type="checkbox" checked={consented} disabled={busy} required
                onChange={(event) => setConsented(event.target.checked)} />
              {consentLabel}
            </label>}
            {!kySignOn && !needsRefresh && <>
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
              <button type="button" className="contacts-action" disabled={busy} autoFocus={kySignOn} onClick={dismiss}>{needsRefresh ? "Close" : "Cancel"}</button>
              {!needsRefresh && <button type="submit" disabled={busy || !ready}>
                {busy ? "Confirming…" : kySignOn ? `Confirm with ${ACCOUNT_NAME}` : title}
              </button>}
            </div>
          </form>
        </div>
      </div>
    </dialog>
  );
}
