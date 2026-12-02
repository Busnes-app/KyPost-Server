import { useEffect, useRef, useState, type FormEvent } from "react";
import { BrowserSessionChanged, captureBrowserSession, HttpError } from "../../api/client";
import { isBlockValue, type MailBlockSession } from "../../api/mailBlocks";
import { changeMailForwarding, maxForwardingDestinations, readMailForwarding, UnverifiedForwardingChange, type ForwardingAction, type MailForwarding } from "../../api/mailForwarding";
import { useAuth } from "../../auth";
import { MailActionDialog } from "../../components/MailBlockDialog";
import { visible } from "../../lib/visibleText";
import { ACCOUNT_NAME, APP_NAME } from "../../brand";

type View = { state: "loading" | "unavailable" | "error" | "session-changed" } | { state: "ready"; data: MailForwarding };
type Action = { request: ForwardingAction; title: string; target: string; explanation: string };
const stopNote = "Turning forwarding off does not recall mail already sent or in flight.";
const sessionChangedNote = "Your sign-in changed. Reload the page before changing forwarding settings.";

export function Forwarding() {
  const { authenticated, userId, ssoSession, hasPassword, mustChangePassword, exportOnly } = useAuth();
  if (!authenticated || !userId || mustChangePassword || exportOnly) return null;
  const session = { userId, kySignOn: ssoSession === true, hasPassword: hasPassword !== false };
  return <ForwardingSettings key={JSON.stringify(session)} session={session} />;
}

function ForwardingSettings({ session }: { session: MailBlockSession }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const { userId } = session;
  const canChange = session.kySignOn || session.hasPassword;
  const [browserSession] = useState(captureBrowserSession);
  const { isCurrent } = browserSession;
  const [view, setView] = useState<View>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [action, setAction] = useState<Action | null>(null);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    if (!isCurrent()) return;
    let live = true;
    const show = (next: View) => {
      if (live) setView(isCurrent() ? next : { state: "session-changed" });
    };
    void readMailForwarding(userId).then((data) => show(data === null ? { state: "unavailable" } : { state: "ready", data }),
      () => show({ state: "error" }));
    return () => { live = false; };
  }, [userId, attempt, isCurrent]);

  function reload() {
    heading.current?.focus();
    setView({ state: "loading" });
    setAttempt((n) => n + 1);
  }

  function start(next: Action) {
    if (view.state !== "ready" || !canChange || action) return;
    if (!isCurrent()) {
      setView({ state: "session-changed" });
      return;
    }
    setNotice("");
    setAction(next);
  }

  const sessionChanged = view.state === "session-changed" || !isCurrent();
  const activating = action?.request.kind === "update" && action.request.settings.enabled;
  return <div className="config-section">
    <h3 ref={heading} tabIndex={-1}>Forwarding</h3>
    <div role="status" className="config-muted">{sessionChanged ? "" : notice}</div>
    {sessionChanged ? <p role="alert" className="notice notice-error">{sessionChangedNote}</p> : <>
      {view.state === "loading" && <p role="status">Loading forwarding settings…</p>}
      {view.state === "unavailable" && <p>Forwarding is unavailable for this mail profile.</p>}
      {view.state === "error" && <p role="alert" className="notice notice-error">Could not load forwarding settings. Refresh to see the current settings.</p>}
      {view.state === "ready" && <ForwardingView data={view.data} canChange={canChange} start={start} />}
      {(view.state === "ready" || view.state === "error") &&
        <button type="button" className="btn-ghost" onClick={reload}>Refresh forwarding settings</button>}
      {action && <MailActionDialog title={action.title} target={action.target} explanation={action.explanation}
        consentLabel={activating ? `I understand that forwarded mail is not end-to-end encrypted by ${APP_NAME}.` : undefined}
        session={session} change={(proof) => changeMailForwarding({ ...proof, action: action.request, browserSession })}
        refreshMessage={(error) => {
          if (error instanceof BrowserSessionChanged) return sessionChangedNote;
          if (error instanceof UnverifiedForwardingChange) return "Could not verify whether the change was saved. Check the current settings before trying again.";
          if (error instanceof HttpError && (error.status === 409 || error.status === 404)) {
            return "The change was refused. Review the current forwarding settings before trying again.";
          }
        }} onDismiss={(needsRefresh) => { setAction(null); if (needsRefresh) reload(); }} onSaved={() => {
          const kind = action.request.kind;
          setNotice(kind === "add" || kind === "resend" ? "Verification email requested. Follow the link at the destination, then refresh these settings."
            : kind === "remove" ? "Destination removed." : "Forwarding settings saved.");
          setAction(null);
          reload();
        }} />}
    </>}
  </div>;
}

function ForwardingView({ data, canChange, start }: { data: MailForwarding; canChange: boolean; start: (action: Action) => void }) {
  const verified = data.destinations.filter((destination) => destination.verified);
  const savedDestination = data.destinations.find(({ id }) => id === data.destinationId);
  const active = data.available && data.enabled && savedDestination?.verified ? savedDestination : undefined;
  const [destinationId, setDestinationId] = useState(savedDestination?.verified ? savedDestination.id : "");
  const [keepCopy, setKeepCopy] = useState(data.enabled ? data.keepCopy : true);
  const [address, setAddress] = useState("");
  const [addressError, setAddressError] = useState("");
  const selected = verified.find(({ id }) => id === destinationId);

  function enable(event: FormEvent) {
    event.preventDefault();
    if (!data.available || !selected || (active?.id === selected.id && keepCopy === data.keepCopy)) return;
    start({ request: { kind: "update", settings: { destinationId: selected.id, enabled: true, keepCopy, revision: data.revision } },
      title: active ? "Save forwarding changes" : "Enable forwarding", target: selected.address,
      explanation: `${APP_NAME} will send matching incoming mail, including attachments, to ${visible(selected.address)} before encrypting your ${APP_NAME} copy. The other mail service can read it. This does not forward old mail. If you turn off ‘Keep a copy’, mail accepted by the relay might not be recoverable in ${APP_NAME}. A later delivery failure notice cannot restore a copy discarded after relay acceptance. ${stopNote} ${keepCopy ? "Keep a copy is on." : "Keep a copy is off for this change."}` });
  }

  function verify(event: FormEvent) {
    event.preventDefault();
    const target = address.trim();
    if (!isBlockValue("address", target)) {
      setAddressError("Enter one email address without a display name.");
      return;
    }
    start({ request: { kind: "add", address: target }, title: "Send verification email", target,
      explanation: "Open the confirmation link at this address to verify it. Verification does not turn on forwarding." });
  }

  return <>
    <h4>Forward all incoming mail</h4>
    {active ? <p>On — forwarding to <strong className="mail-block-value"><bdi dir="ltr">{visible(active.address)}</bdi></strong>. {data.keepCopy ? `Keeping a copy in ${APP_NAME}.` : "Keeping a copy only if forwarding fails or acceptance is uncertain."}</p>
      : <p>Off.{data.available && data.enabled && " The saved destination is not verified."}</p>}
    {!data.available && <p className="notice notice-warning mail-block-value">Forwarding is unavailable. {data.reason ? visible(data.reason) : "The current policy or mail transport does not allow it."}</p>}
    {!active && savedDestination && <p>Saved destination: <bdi className="mail-block-value" dir="ltr">{visible(savedDestination.address)}</bdi>.</p>}
    {canChange && data.enabled && <button type="button" onClick={() => start({
      request: { kind: "update", settings: { destinationId: data.destinationId, enabled: false, keepCopy: data.keepCopy, revision: data.revision } },
      title: "Disable forwarding", target: savedDestination?.address ?? "", explanation: stopNote,
    })}>Disable forwarding…</button>}
    {canChange && data.available && (verified.length === 0 ? <p>Verify an address below before enabling forwarding.</p> :
      <form className="config-grid" onSubmit={enable}>
        <fieldset className="auth-form">
          <legend>Forwarding destination</legend>
          {verified.map(({ id, address }) => <label key={id} className="config-checkbox mail-block-value">
            <input type="radio" name="forwarding-destination" value={id} checked={destinationId === id}
              onChange={() => setDestinationId(id)} required />
            <bdi dir="ltr">{visible(address)}</bdi>
          </label>)}
        </fieldset>
        <label className="config-checkbox"><input type="checkbox" checked={keepCopy} onChange={(event) => setKeepCopy(event.target.checked)} />Keep a copy in {APP_NAME}</label>
        <div><button type="submit" disabled={!selected || (selected.id === active?.id && keepCopy === data.keepCopy)}>
          {active ? "Save forwarding changes…" : "Enable forwarding…"}
        </button></div>
      </form>)}
    <h4>Destinations</h4>
    {!canChange && <p>Sign in with {ACCOUNT_NAME} or an account password to change forwarding settings.</p>}
    {data.destinations.length === 0 ? <p>No forwarding destinations.</p> : <ul className="mail-block-list">
      {data.destinations.map(({ id, address, verified }) => <li key={id}>
        <span className="mail-block-value"><bdi dir="ltr">{visible(address)}</bdi> <span className="config-muted">· {id === active?.id ? "Verified, forwarding" : verified ? "Verified, not forwarding" : "Awaiting verification"}</span></span>
        {canChange && <div className="sec-actions">
          {data.available && !verified && <button type="button" aria-label={`Resend verification to ${visible(address)}`} onClick={() => start({
            request: { kind: "resend", id }, title: "Resend verification email", target: address,
            explanation: "The previous confirmation link stops working. Verification does not turn on forwarding.",
          })}>Resend…</button>}
          <button type="button" aria-label={`Remove destination ${visible(address)}`} onClick={() => start({
            request: { kind: "remove", id }, title: "Remove destination", target: address,
            explanation: `Removing this address stops future forwarding to it. ${stopNote} To use it again, verify it again.`,
          })}>Remove…</button>
        </div>}
      </li>)}
    </ul>}
    {canChange && data.available && (data.destinations.length >= maxForwardingDestinations ? <p>Remove a destination to verify a new one. You can have up to three.</p> :
      <form className="config-actions mail-block-form" onSubmit={verify}>
        <label><div>Destination email address</div>
          <input type="text" dir="ltr" autoComplete="off" spellCheck={false} autoCorrect="off" autoCapitalize="off"
            maxLength={320} value={address} required onChange={(event) => { setAddress(event.target.value); setAddressError(""); }} />
        </label>
        <button type="submit">Send verification email…</button>
      </form>)}
    {addressError && <p role="alert" className="notice notice-error">{addressError}</p>}
    {data.outcomes && <details>
      <summary>Forwarding outcomes (last 30 days)</summary>
      <p>Relay acceptance does not guarantee delivery to the destination inbox.</p>
      <table className="mail-block-days">
        <thead><tr><th scope="col">Outcome</th><th scope="col">Messages</th></tr></thead>
        <tbody>{data.outcomes.map(({ key, label, count }) => <tr key={key}>
          <th scope="row">{label}</th><td>{count.toLocaleString()}</td>
        </tr>)}</tbody>
      </table>
    </details>}
  </>;
}
