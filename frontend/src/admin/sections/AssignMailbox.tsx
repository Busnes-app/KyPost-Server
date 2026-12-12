import { useEffect, useState } from "react";
import { toErrorMessage } from "../../api/client";
import {
  deleteUserIMAPConfig,
  getUserIMAPConfig,
  putUserIMAPConfig,
  type AdminConfirm,
  type ManagedUser,
  type UserIMAPInput
} from "../../api/users";

const EMPTY_IMAP: UserIMAPInput = {
  host: "", port: 993, username: "", password: "", mailbox: "INBOX", smtpHost: "", smtpPort: 587, managed: false
};

/**
 * Admin editor for one user's mailbox and contacts-sync credentials. A blank
 * password keeps whatever is stored, so an admin can flip the lock without
 * knowing the secret. Lives inline under the user's row in Manage Users.
 */
export function AssignMailbox({ user, unlocked, takeConfirm, onClose }: {
  user: ManagedUser;
  unlocked: boolean;
  takeConfirm: () => AdminConfirm;
  onClose: () => void;
}) {
  const [imap, setImap] = useState<UserIMAPInput>(EMPTY_IMAP);
  const [imapConfigured, setImapConfigured] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  async function refreshImap() {
    const i = await getUserIMAPConfig(user.id);
    setImapConfigured(i.configured);
    if (i.configured) {
      setImap({
        host: i.host ?? "", port: i.port ?? 993, username: i.username ?? "", password: "",
        mailbox: i.mailbox ?? "INBOX", smtpHost: i.smtpHost ?? "", smtpPort: i.smtpPort ?? 587, managed: i.managed === true
      });
    }
  }

  useEffect(() => {
    void refreshImap().catch((e: unknown) =>
      setMessage(`Failed to load: ${toErrorMessage(e, "unknown error")}`)
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user.id]);

  async function run(label: string, action: (confirm: AdminConfirm) => Promise<unknown>, after: () => Promise<void>) {
    const confirm = takeConfirm();
    setBusy(true);
    setMessage("");
    try {
      await action(confirm);
      await after();
      setMessage(label);
    } catch (e: unknown) {
      setMessage(`Failed: ${toErrorMessage(e, "unknown error")}`);
    } finally {
      setBusy(false);
    }
  }

  const tone = message.startsWith("Failed") ? "notice notice-error" : "notice notice-success";

  return (
    <div className="config-card">
      <h3>Mailbox for {user.username}</h3>
      <p className="config-muted">
        Leave the password blank to keep the stored one. Each change needs your account password above. Locking makes the user&apos;s tab read-only; they can still see
        the host and username.
      </p>

      <div className="config-grid config-grid-two">
        <label><div>IMAP Host</div><input value={imap.host} onChange={(e) => setImap((p) => ({ ...p, host: e.target.value }))} /></label>
        <label><div>IMAP Port</div><input type="number" value={imap.port} onChange={(e) => setImap((p) => ({ ...p, port: Number(e.target.value) || 993 }))} /></label>
        <label><div>IMAP Username</div><input value={imap.username} onChange={(e) => setImap((p) => ({ ...p, username: e.target.value }))} /></label>
        <label><div>IMAP Password</div><input type="password" value={imap.password} placeholder={imapConfigured ? "Blank keeps stored password" : "Required"} onChange={(e) => setImap((p) => ({ ...p, password: e.target.value }))} /></label>
        <label><div>Mailbox</div><input value={imap.mailbox} onChange={(e) => setImap((p) => ({ ...p, mailbox: e.target.value }))} /></label>
        <label><div>SMTP Host (optional)</div><input value={imap.smtpHost} onChange={(e) => setImap((p) => ({ ...p, smtpHost: e.target.value }))} /></label>
        <label><div>SMTP Port (optional)</div><input type="number" value={imap.smtpPort} onChange={(e) => setImap((p) => ({ ...p, smtpPort: Number(e.target.value) || 587 }))} /></label>
        <label className="config-checkbox">
          <input type="checkbox" checked={imap.managed} onChange={(e) => setImap((p) => ({ ...p, managed: e.target.checked }))} />
          <span>Lock mail settings (user cannot change them)</span>
        </label>
      </div>
      <div className="config-actions">
        <button type="button" className="btn-primary" disabled={busy || !unlocked} onClick={() => void run("Mailbox saved.", (c) => putUserIMAPConfig(c, user.id, imap), refreshImap)}>Save Mailbox</button>
        {imapConfigured ? (
          <button type="button" disabled={busy || !unlocked} onClick={() => {
            if (window.confirm(`Remove ${user.username}'s stored mailbox credentials?`)) {
              void run("Mailbox removed.", (c) => deleteUserIMAPConfig(c, user.id), refreshImap);
            }
          }}>Remove Mailbox</button>
        ) : null}
      </div>

      <div className="config-actions">
        <button type="button" onClick={onClose}>Close</button>
      </div>
      {message ? <p className={tone}>{message}</p> : null}
    </div>
  );
}
