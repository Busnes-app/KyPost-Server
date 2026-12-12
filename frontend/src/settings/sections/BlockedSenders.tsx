import { useEffect, useRef, useState, type FormEvent } from "react";
import { isBlockValue, listMailBlocks, mailBlockScopeNote, type BlockTarget, type MailBlockAction, type MailBlocks, type MailBlockSession } from "../../api/mailBlocks";
import { useAuth } from "../../auth";
import { MailBlockDialog } from "../../components/MailBlockDialog";
import { visible } from "../../lib/visibleText";
import { ACCOUNT_NAME } from "../../brand";
import { OrgBlockedSenders } from "./OrgBlockedSenders";
import { JunkSenders } from "./JunkSenders";

type List = { state: "loading" | "unavailable" | "error" } | { state: "ready"; data: MailBlocks };

export function BlockedSenders() {
  const { authenticated, userId, ssoSession, hasPassword, orgSenderBlocks } = useAuth();
  if (!authenticated || !userId) return null;
  const session = { userId, kySignOn: ssoSession === true, hasPassword: hasPassword !== false };
  return <>
    <SenderBlockSettings key={JSON.stringify(session)} session={session} />
    <JunkSenders userId={userId} key={userId + "-junk"} />
    {orgSenderBlocks === true && session.kySignOn && <OrgBlockedSenders key={userId} session={session} />}
  </>;
}

function SenderBlockSettings({ session }: { session: MailBlockSession }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const { userId } = session;
  const canChange = session.kySignOn || session.hasPassword;
  const [list, setList] = useState<List>({ state: "loading" });
  const [listAttempt, setListAttempt] = useState(0);
  const [kind, setKind] = useState<BlockTarget["kind"]>("address");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<MailBlockAction | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let live = true;
    void listMailBlocks(userId).then((data) => {
      if (live) setList(data === null ? { state: "unavailable" } : { state: "ready", data });
    }, () => {
      if (live) setList({ state: "error" });
    });
    return () => { live = false; };
  }, [userId, listAttempt]);

  function reload() {
    setList({ state: "loading" });
    setListAttempt((attempt) => attempt + 1);
  }

  function add(event: FormEvent) {
    event.preventDefault();
    if (!canChange || list.state !== "ready") return;
    const target = value.trim();
    if (!isBlockValue(kind, target)) {
      setError(kind === "address" ? "Enter one email address without a display name." : "Enter one exact domain without an @ or wildcard.");
      return;
    }
    setError("");
    setNotice("");
    setAction({ type: "add", target: { kind, value: target } });
  }

  return <div className="config-section">
    <h3 ref={heading} tabIndex={-1}>Blocked senders</h3>
    <div role="status" className="config-muted">{notice}</div>
    {list.state === "loading" && <p role="status">Loading blocked senders…</p>}
    {list.state === "unavailable" && <p>Sender blocks are unavailable for this account. They apply only to supported mailboxes hosted on this server.</p>}
    {list.state === "error" && <>
      <p role="alert" className="notice notice-error">Could not load blocked senders. Reload the list to try again.</p>
      <button type="button" onClick={() => { heading.current?.focus(); reload(); }}>Reload list</button>
    </>}
    {list.state === "ready" && <>
      <p>Matching mail is silently discarded, with no recovery. {mailBlockScopeNote}</p>
      {canChange ? <form className="config-actions mail-block-form" onSubmit={add}>
        <label>
          <div>Match</div>
          <select value={kind} onChange={(event) => { setKind(event.target.value === "domain" ? "domain" : "address"); setError(""); }}>
            <option value="address">Email address</option>
            <option value="domain">Exact domain</option>
          </select>
        </label>
        <label>
          <div>{kind === "address" ? "Sender address" : "Sender domain"}</div>
          <input type="text" dir="ltr" autoComplete="off" spellCheck={false} autoCorrect="off" autoCapitalize="off"
            maxLength={320} value={value} required onChange={(event) => { setValue(event.target.value); setError(""); }} />
        </label>
        <button type="submit">Add block…</button>
      </form> : <p>Sign in with {ACCOUNT_NAME} or an account password to change these blocks.</p>}
      {error && <p role="alert" className="notice notice-error">{error}</p>}
      {list.data.blocks.length === 0 ? <p>No blocked senders.</p> : <ul className="mail-block-list">
        {list.data.blocks.map((block) => <li key={block.id}>
          <span className="mail-block-value"><bdi dir="ltr">{visible(block.value)}</bdi> <span className="config-muted">· {block.kind === "address" ? "Address" : "Domain"}</span></span>
          {canChange && <button type="button" aria-label={`Remove block for ${visible(block.value)}`}
            onClick={() => { setError(""); setNotice(""); setAction({ type: "remove", target: block }); }}>Remove…</button>}
        </li>)}
      </ul>}
      <details>
        <summary>Discarded mail by day · Last 30 days (UTC)</summary>
        <table className="mail-block-days">
          <thead><tr><th scope="col">Date (UTC)</th><th scope="col">Discarded</th></tr></thead>
          <tbody>{[...list.data.days].reverse().map(({ date, count }) => <tr key={date}>
            <th scope="row"><time dateTime={date}>{date}</time></th><td>{count.toLocaleString()}</td>
          </tr>)}</tbody>
        </table>
      </details>
      <button type="button" className="btn-ghost" onClick={() => { heading.current?.focus(); reload(); }}>Reload list</button>
    </>}
    {action && <MailBlockDialog action={action} session={session} onSaved={() => {
      setNotice(action.type === "add" ? "Sender block added." : "Sender block removed.");
      if (action.type === "add") setValue("");
      setAction(null);
      heading.current?.focus();
      reload();
    }} onDismiss={(uncertain) => {
      setAction(null);
      if (uncertain) { heading.current?.focus(); reload(); }
    }} />}
  </div>;
}
