import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { HttpError, mailboxHeaders, postJSON } from "../../api/client";
import { mailUserHeaders } from "../../api/mailBlocks";
import { APP_NAME, profile } from "../../brand";
import { visible } from "../../lib/visibleText";

const reports = "/api/mail/spam-reports";
type Summary = { cancellation_pending?: boolean; move_state?: string; intent_status: "active" | "none" | "canceled"; next_expected_generation: number | null; reactivation_remaining: number };
type Stamp = { receipt: string; nonce: string; sender: string; internal: boolean; expired: boolean };

// Display hints only. The API authenticates the original signed bytes.
export function readStamp(receipt?: string): Stamp | undefined {
  if (!receipt || receipt.length > 2046) return;
  const encoded = /^X-KyPost-Receipt: v=1; p=([\w-]+); s=[\w-]{86}$/.exec(receipt)?.[1];
  if (!encoded) return;
  try {
    const raw = atob(encoded.replaceAll("-", "+").replaceAll("_", "/"));
    const bytes = Uint8Array.from(raw, (b) => b.charCodeAt(0));
    const view = new DataView(bytes.buffer);
    let pos = 0;
    const field = () => {
      const size = view.getUint16(pos);
      pos += 2;
      const value = bytes.slice(pos, pos + size);
      pos += size;
      return value;
    };
    for (let i = 0; i < 5; i++) field();
    const at = Number(view.getBigUint64(pos));
    pos += 8;
    field(); // binary peer address
    pos++;
    const sender = new TextDecoder("utf-8", { fatal: true }).decode(field());
    field();
    pos += 8;
    const count = view.getUint8(pos++);
    if (count > 8 || sender.length > 320) return;
    for (let i = 0; i < count; i++) field();
    pos++;
    const cell = field(), delivery = field();
    if (pos + 32 + 8 + 12 !== bytes.length || !Number.isSafeInteger(at)) return;
    return { receipt, sender, nonce: btoa(raw.slice(-12)).replaceAll("+", "-").replaceAll("/", "_"),
      internal: cell.length > 0 && delivery.length === 48, expired: at * 1000 < Date.now() - 30 * 86400000 };
  } catch { return; }
}

function reportState(box: string, userId: string, messageRef: string, nonce: string) {
  return postJSON<Summary>(reports + "/state", { messageRef, nonce }, { ...mailboxHeaders(box), ...mailUserHeaders(userId) });
}

// A revoked delegate can still withdraw their own intent. Never carry a
// positive answer across a switch of account, mailbox, message or stamp.
export function useCanWithdrawOwnIntent(box: string, userId: string | undefined, messageRef: string | undefined, receipt: string | undefined) {
  const nonce = readStamp(receipt)?.nonce;
  const [allowed, setAllowed] = useState<string>();
  const key = JSON.stringify([box, userId, messageRef, nonce]);
  useEffect(() => {
    setAllowed(undefined);
    if (!messageRef || !userId || !nonce) return;
    let live = true;
    void reportState(box, userId, messageRef, nonce).then((data) => {
      if (live && data.next_expected_generation === null && (data.intent_status === "active" ||
          (data.intent_status === "canceled" && data.cancellation_pending === true))) setAllowed(key);
    }, () => { /* No own intent (403) or unavailable. Keep the action hidden. */ });
    return () => { live = false; };
  }, [box, userId, messageRef, nonce, key]);
  return allowed === key;
}

type Props = {
  messageRef: string; box: string; userId: string; shared: boolean; undo: boolean; receipt?: string;
  dismiss: () => void; moveOnly: () => Promise<void>; saved: () => void;
};

export function SpamDialog({ messageRef, box, userId, shared, undo, receipt, dismiss, moveOnly, saved }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const stamp = readStamp(receipt);
  const nonce = stamp?.nonce;
  const [fallback, setFallback] = useState(!stamp || (!undo && stamp.expired));
  const [summary, setSummary] = useState<Summary>();
  const [future, setFuture] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const title = undo ? "Not Spam" : "Mark as Spam";
  const offer = !fallback && !undo && !shared && stamp?.sender;
  useLayoutEffect(() => {
    const el = dialog.current;
    el?.showModal();
    return () => { if (el?.open) el.close(); };
  }, []);
  useEffect(() => {
    if (!nonce || fallback) return;
    let live = true;
    void reportState(box, userId, messageRef, nonce).then((data) => {
      if (!live) return;
      setSummary(data);
      setFuture(data.intent_status === "none");
      if (!undo && data.next_expected_generation === null) setError("This report is already active or you no longer have permission to report.");
      if (!undo && data.reactivation_remaining === 0) setError("The limit for reporting this message again has been reached.");
    }, () => { if (live) setError("Report status is unavailable. Close this dialog and try again."); });
    return () => { live = false; };
  }, [box, messageRef, nonce, fallback, undo, userId]);

  async function confirm() {
    if (busy) return;
    setBusy(true);
    try {
      if (fallback) { await moveOnly(); return; }
      const body = { messageRef, receipt };
      const result = await postJSON<Summary>(reports + (undo ? "/cancel" : ""), undo ? body :
        { ...body, expected_generation: summary?.next_expected_generation, junkFuture: Boolean(offer && future) }, { ...mailboxHeaders(box), ...mailUserHeaders(userId) });
      if (!undo && (result.move_state === "canceled" || (result.intent_status === "canceled" && result.move_state !== "done"))) {
        setError("This report was canceled. Reopen the message to report it again.");
        return;
      }
      saved();
    } catch (e) {
      const code = e instanceof HttpError ? (e.body as { code?: string } | null)?.code : undefined;
      if (e instanceof HttpError && ((e.status === 422 && code === "receipt_expired") ||
          (!undo && e.status === 400 && code === "invalid_receipt"))) {
        setFallback(true);
        setFuture(false);
        setError("");
        setNotice("");
      } else if (code === "junk_sender_limit") {
        setFuture(false);
        setNotice("Your Junk list has 500 addresses. Confirm again to report without adding this sender.");
      } else if (code === "cancellation_cleanup_pending") {
        setError("Not Spam is still being applied. Close this dialog and try again shortly.");
      } else {
        setError("The change could not be confirmed. Close this dialog and check the message before trying again.");
      }
    } finally { setBusy(false); }
  }

  return <dialog ref={dialog} className="rules-help-backdrop" aria-labelledby="spam-title" onCancel={(e) => { e.preventDefault(); if (!busy) dismiss(); }}>
    <div className="rules-help-window rules-help-compact">
      <div className="rules-help-head"><h3 id="spam-title">{title}</h3></div>
      <div className="rules-help-body">
        <p>{undo ? shared ? "Withdraw your report. The message stays in Junk if another member still has an active report." :
          "Move this message back to Inbox and remove its link to your Junk list." : "Move this message to Junk."}</p>
        {fallback && <p role="status">Reporting and sender-list changes are unavailable for this message. Confirm to move it only.</p>}
        {offer && summary && <label className="config-checkbox"><input type="checkbox" checked={future} disabled={busy} onChange={(e) => setFuture(e.target.checked)} />
          Send future mail from <bdi>{visible(offer)}</bdi> to Junk</label>}
        {!fallback && stamp?.internal && profile !== "ky" && <p>Marking this message as spam files an internal complaint with {APP_NAME}. Not Spam cannot undo that complaint.</p>}
        {notice && <p role="status">{notice}</p>}
        {error && <p role="alert" className="notice notice-error">{error}</p>}
        <div className="sec-actions">
          <button type="button" className="contacts-action" disabled={busy} onClick={dismiss}>Cancel</button>
          <button type="button" disabled={busy || Boolean(error) || (!fallback && !summary)} onClick={() => void confirm()}>
            {fallback ? (undo ? "Move to Inbox only" : "Move to Junk only") : title}
          </button>
        </div>
      </div>
    </div>
  </dialog>;
}
