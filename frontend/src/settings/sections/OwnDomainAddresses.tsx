import { useEffect, useRef, useState } from "react";
import { useAuth } from "../../auth";
import { ACCOUNT_NAME, APP_NAME } from "../../brand";
import { deleteJSON, getJSON, HttpError, postJSON, toErrorMessage } from "../../api/client";
import { domainChange, readDomainAddresses, readMailAddressChange, type DomainAddresses, type DomainMailbox, type MailAddress } from "../../api/nativeMail";
import { confirmedAccount } from "../../api/stepup";
import { visible } from "../../lib/visibleText";

type Change = { action: "add" | "reassign"; address: string; mailbox: string } | { action: "release"; address: string; mailbox: string; generation: number };

const PATH = "/api/domain-addresses";

const label = (m: DomainMailbox) => visible(m.name && m.address ? `${m.name} (${m.address})` : m.name || m.address || m.mailbox);

const failure = (e: unknown, fallback: string) =>
  e instanceof HttpError && (e.body as { error?: unknown } | null)?.error === "account_holder_only"
    ? "Only your organisation's account holder can manage these addresses."
    : toErrorMessage(e, fallback);

// Only a 4xx says that nothing was changed: a gateway's 5xx or timeout can hide a change that was made.
const refused = (e: unknown) => e instanceof HttpError && e.status >= 400 && e.status < 500 && e.status !== 408;

/** The account holder's page for the addresses on the organisation's own mail domains (hosted only). */
export function OwnDomainAddresses() {
  const ssoSession = useAuth().ssoSession === true;
  const live = useRef(false);
  const inFlight = useRef(false);
  const [page, setPage] = useState<DomainAddresses | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [warning, setWarning] = useState("");
  const [busy, setBusy] = useState(false);
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [domain, setDomain] = useState("");
  const [mailbox, setMailbox] = useState("");
  const [targets, setTargets] = useState<Record<string, string>>({});

  async function refresh() {
    const next = readDomainAddresses(await getJSON<unknown>(PATH));
    if (live.current) setPage(next);
  }
  useEffect(() => {
    live.current = true;
    if (domainChange.unsettled) {
      setError("The result of an earlier change is not known.");
      return () => { live.current = false; };
    }
    refresh().catch((e: unknown) => { if (live.current) setError(failure(e, "Could not read your organisation's addresses.")); });
    return () => { live.current = false; };
  }, []);

  async function act(change: Change, question: string, done: string) {
    if (!page || inFlight.current) return;
    const accountPassword = password;
    setPassword(""); // a cancelled confirmation forgets it too
    if (!window.confirm(question)) return;
    inFlight.current = true;
    setBusy(true); setError(""); setNotice(""); setWarning("");
    const one = `${PATH}/${encodeURIComponent(change.address)}`;
    let committed = false;
    try {
      const answer = await confirmedAccount<unknown>({ ssoSession, accountPassword },
        change.action === "add" ? { mailbox: change.mailbox, address: change.address }
          // so a list that is out of date can't take the address from a new holder
          : change.action === "release" ? { generation: change.generation } : { mailbox: change.mailbox },
        (body, headers) => {
          if (!live.current) throw new Error("This page was closed; open it again to continue.");
          domainChange.unsettled = true;
          return (change.action === "add" ? postJSON<unknown>(PATH, body, headers)
            : change.action === "reassign" ? postJSON<unknown>(`${one}/reassign`, body, headers)
            : deleteJSON<unknown>(one, body, headers)).catch((e: unknown) => {
            if (refused(e)) domainChange.unsettled = false;
            throw e;
          });
        }, question);
      const { record, warning: pending } = readMailAddressChange(answer, change.address);
      if (record.kind !== "alias" || record.mailbox !== change.mailbox || (record.state === "reserved") !== (change.action === "release")) {
        throw new Error("The answer does not match the request; reload before trying again.");
      }
      committed = true;
      domainChange.unsettled = false;
      if (!live.current) return;
      setWarning(pending);
      if (change.action === "add") setName("");
      // An unreadable list after a saved change must not leave old buttons in place.
      setPage(null);
      await refresh();
      if (live.current) setNotice(done);
    } catch (e: unknown) {
      if (!live.current) return;
      const message = failure(e, "Could not change that address.");
      setError(committed ? `Saved. Reload to see the addresses. ${message}` : message);
      if (committed || domainChange.unsettled) setPage(null);
      // Nothing was changed: the list still holds if it can't be read again, unless that is refused.
      else await refresh().catch((again: unknown) => { if (live.current && refused(again)) setPage(null); });
    } finally {
      inFlight.current = false;
      if (live.current) setBusy(false);
    }
  }

  const boxes = page?.mailboxes ?? [];
  const locked = busy || !(ssoSession || password);
  const nameOf = (id: string) => { const m = boxes.find((x) => x.mailbox === id); return m ? label(m) : id; };
  const local = name.trim().toLowerCase();
  const to = mailbox || boxes[0]?.mailbox || "";
  const at = page?.domains.find((d) => d === domain) ?? page?.domains[0] ?? "";

  const row = (m: DomainMailbox, a: MailAddress) => {
    const target = targets[a.address] ?? m.mailbox;
    const released = a.state === "reserved";
    return <div key={a.address} style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "6px 0" }}>
      <strong style={{ overflowWrap: "anywhere" }}>{a.address}</strong>
      <span style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        <span className="ky-status" data-ky-status={a.state === "active" ? "success" : "warning"}>{a.state === "active" ? "Active" : released ? "Released" : "Off"}</span>
        {released ? <>
          <select aria-label={`Mailbox for ${a.address}`} value={target} disabled={busy} onChange={(e) => setTargets({ ...targets, [a.address]: e.target.value })}>
            {boxes.map((x) => <option key={x.mailbox} value={x.mailbox}>{label(x)}</option>)}
          </select>
          <button type="button" disabled={locked} aria-label={`Use ${a.address} again`} onClick={() => void act({ action: "reassign", address: a.address, mailbox: target },
            `Use ${a.address} again for ${nameOf(target)}? New mail to it arrives in that mailbox. Mail that arrived earlier stays where it is.`,
            `${a.address} belongs to ${nameOf(target)} now.`)}>Use again</button>
        </> : <button type="button" disabled={locked} aria-label={`Release ${a.address}`} onClick={() => void act({ action: "release", address: a.address, mailbox: m.mailbox, generation: a.generation },
          `Release ${a.address}? Mail to it is refused and nothing can be sent from it until you use it again. Mail that has already arrived stays in the mailbox of ${label(m)}.`,
          `${a.address} is released. Mail to it is refused.`)}>Release</button>}
      </span>
    </div>;
  };

  return <div className="config-section">
    <h3>Addresses on your own domain</h3>
    {error && <p className="notice notice-error" role="alert">{error}</p>}
    {notice && <p className="notice" role="status">{notice}</p>}
    {warning && <p className="notice notice-warning" role="status">Saved with a warning: {warning}</p>}
    {!page && <p>{busy || !error ? "Loading…" : "Reload this page before you make changes."}</p>}
    {page && page.domains.length === 0 && <p>Your organisation has no mail domain of its own in {APP_NAME} yet. Add one in {ACCOUNT_NAME}. It appears here once it is confirmed as yours.</p>}
    {page && page.domains.length > 0 && <>
      <p className="config-muted">As the account holder you give the mailboxes of your organisation extra addresses on {page.domains.join(", ")}. A mailbox can have up to 20, released ones included, and keeps its own {APP_NAME} address.</p>
      <p className="notice" role="note">Your members can send from these addresses once the domain's DNS records are complete and your plan is paid. In the first 7 days after a domain can send, all its members together reach at most 200 recipients outside {APP_NAME} a day.</p>
      {!ssoSession && <label>
        <div>Account password (confirms each change)</div>
        <input type="password" autoComplete="current-password" value={password} disabled={busy} onChange={(e) => setPassword(e.target.value)} />
      </label>}

      <h4>New address</h4>
      <div className="config-actions">
        <label>
          <div>Name before the @</div>
          <input type="text" maxLength={64} autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="info" value={name} disabled={busy} onChange={(e) => setName(e.target.value)} />
        </label>
        <label>
          <div>Domain</div>
          <select value={at} disabled={busy} onChange={(e) => setDomain(e.target.value)}>
            {page.domains.map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
        </label>
        <label>
          <div>Mailbox</div>
          <select value={to} disabled={busy} onChange={(e) => setMailbox(e.target.value)}>
            {boxes.map((m) => <option key={m.mailbox} value={m.mailbox}>{label(m)}</option>)}
          </select>
        </label>
        <button type="button" disabled={locked || !to || !local || local.includes("@")} onClick={() => void act({ action: "add", address: `${local}@${at}`, mailbox: to },
          `Give ${local}@${at} to ${nameOf(to)}? Mail to it arrives in that mailbox, and its owner can choose it as sender once the domain may send.`,
          `${local}@${at} belongs to ${nameOf(to)} now.`)}>Add address</button>
      </div>
      <p className="config-muted">Someone who writes to one of these addresses can also see the mailbox&apos;s own address, because it is part of the encryption key. Mail to <code>postmaster@</code> and <code>abuse@</code> comes to you until you give those addresses to a mailbox.</p>

      <h4>Addresses in use</h4>
      {boxes.every((m) => m.addresses.length === 0) && <p>None yet.</p>}
      {boxes.filter((m) => m.addresses.length > 0).map((m) => <section key={m.mailbox} className="config-status-card" aria-label={label(m)}>
        <p style={{ overflowWrap: "anywhere" }}>{label(m)}</p>
        {m.addresses.map((a) => row(m, a))}
      </section>)}
    </>}
  </div>;
}
