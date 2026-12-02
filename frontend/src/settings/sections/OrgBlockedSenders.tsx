import { useRef, useState, type FormEvent } from "react";
import { HttpError, SessionExpiredError } from "../../api/client";
import { isBlockValue, type BlockTarget, type MailBlock, type MailBlockAction, type MailBlockSession } from "../../api/mailBlocks";
import { finishOrgBlock, stageOrgBlock, type PendingOrgBlock } from "../../api/orgMailBlocks";
import { MailActionDialog } from "../../components/MailBlockDialog";
import { visible } from "../../lib/visibleText";

export function OrgBlockedSenders({ session }: { session: MailBlockSession }) {
  const { userId } = session;
  const heading = useRef<HTMLHeadingElement>(null);
  const [blocks, setBlocks] = useState<MailBlock[] | null>(null);
  const [kind, setKind] = useState<BlockTarget["kind"]>("address");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<MailBlockAction | null>(null);
  const [pending, setPending] = useState<PendingOrgBlock | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function load() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      setPending(await stageOrgBlock({ type: "list" }, userId));
    } catch (e) {
      if (!(e instanceof SessionExpiredError)) setError("Could not start approval. Try loading the list again.");
    } finally {
      setBusy(false);
    }
  }

  async function complete() {
    if (!pending) return;
    setBusy(true);
    setError("");
    try {
      setBlocks(await finishOrgBlock(pending, userId, blocks ?? []));
      if (pending.action.type === "add") setValue("");
      setNotice(pending.action.type === "list" ? "Organization list loaded." :
        pending.action.type === "add" ? "Organization block added." : "Organization block removed.");
      setPending(null);
      heading.current?.focus();
    } catch (e) {
      if (e instanceof SessionExpiredError) return;
      if (e instanceof HttpError && e.status === 403) {
        setError("Approval is not available. Approve in the customer portal, or cancel and start again if the request expired.");
      } else {
        setBlocks(null);
        setPending(null);
        setError("Could not confirm the result. Load the organization list before trying again.");
      }
    } finally {
      setBusy(false);
    }
  }

  function add(event: FormEvent) {
    event.preventDefault();
    const target = value.trim();
    if (!isBlockValue(kind, target)) {
      setError(kind === "address" ? "Enter one email address without a display name." : "Enter one exact domain without an @ or wildcard.");
      return;
    }
    setError("");
    setNotice("");
    setAction({ type: "add", target: { kind, value: target } });
  }

  return <section className="config-section" aria-label="Organization blocked senders">
    <h3 ref={heading} tabIndex={-1}>Organization blocked senders</h3>
    <p>Only the verified account holder can view or change this list. Matching new mail to any member or shared mailbox is discarded without recovery, even if a member would otherwise receive it.</p>
    {error && <p role="alert" className="notice notice-error">{error}</p>}
    <div role="status" className="config-muted">{busy ? "Working…" : notice}</div>
    {pending ? <>
      <p>Approve this request in the customer portal, then return to Mail to finish. Each request needs its own approval.</p>
      <div className="config-actions">
        <a href={pending.portalUrl} target="_blank" rel="noopener noreferrer">Open customer portal (new tab)</a>
        <button type="button" disabled={busy} onClick={() => void complete()}>Finish approved request</button>
        <button type="button" className="btn-ghost" disabled={busy} onClick={() => { setPending(null); setError(""); heading.current?.focus(); }}>Cancel request</button>
      </div>
    </> : <>
      {blocks !== null && <>
        <form className="config-actions mail-block-form" onSubmit={add}>
          <label>
            <div>Match</div>
            <select disabled={busy} value={kind} onChange={(event) => { setKind(event.target.value === "domain" ? "domain" : "address"); setError(""); }}>
              <option value="address">Email address</option>
              <option value="domain">Exact domain</option>
            </select>
          </label>
          <label>
            <div>{kind === "address" ? "Organization sender address" : "Organization sender domain"}</div>
            <input type="text" dir="ltr" autoComplete="off" spellCheck={false} autoCorrect="off" autoCapitalize="off"
              maxLength={320} value={value} disabled={busy} required onChange={(event) => { setValue(event.target.value); setError(""); }} />
          </label>
          <button type="submit" disabled={busy}>Add organization block…</button>
        </form>
        {blocks.length === 0 ? <p>No organization blocks.</p> : <ul className="mail-block-list">
          {blocks.map((block) => <li key={block.id}>
            <span className="mail-block-value"><bdi dir="ltr">{visible(block.value)}</bdi> <span className="config-muted">· {block.kind === "address" ? "Address" : "Domain"}</span></span>
            <button type="button" disabled={busy} aria-label={`Remove organization block for ${visible(block.value)}`}
              onClick={() => { setError(""); setNotice(""); setAction({ type: "remove", target: block }); }}>Remove…</button>
          </li>)}
        </ul>}
      </>}
      <button type="button" className="btn-ghost" disabled={busy} onClick={() => void load()}>{blocks ? "Reload organization list" : "Load organization list"}</button>
    </>}
    {action && <MailActionDialog session={session} target={action.target.value}
      title={action.type === "add" ? "Add organization block" : "Remove organization block"}
      explanation={action.type === "add"
        ? "Matching new mail is permanently discarded across this organization. Existing mail is not changed. Domains match exactly, not by subdomain."
        : "Previously discarded mail cannot be recovered. Other blocks or spam controls can still apply to new mail."}
      change={async (proof) => { setPending(await stageOrgBlock(action, userId, proof)); }}
      onSaved={() => { setAction(null); heading.current?.focus(); }} onDismiss={() => setAction(null)} refreshMessage={() => undefined} />}
  </section>;
}
