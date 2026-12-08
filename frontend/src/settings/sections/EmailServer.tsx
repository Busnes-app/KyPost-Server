import { useEffect, useState } from "react";
import { deleteJSON, getJSON, postJSON, toErrorMessage } from "../../api/client";
import { getMailDefaults } from "../../api/mailDefaults";
import { useAuth } from "../../auth";
import type { IMAPConfigStatus, IMAPForm } from "../../pages/config/settings";

function isNotFound(error: unknown): boolean {
  return typeof error === "object" && error !== null && "status" in error && (error as { status?: unknown }).status === 404;
}

/** onSaved: called after the account is saved (encryption setup reloads its addresses). */
export function EmailServer({ onSaved }: { onSaved?: () => void } = {}) {
  const { nativeOnly } = useAuth();
  const [imapUnavailable, setImapUnavailable] = useState(false);
  const [imapStatus, setImapStatus] = useState<IMAPConfigStatus | null>(null);
  const [imapForm, setImapForm] = useState<IMAPForm>({
    host: "",
    port: 993,
    username: "",
    password: "",
    mailbox: "INBOX",
    smtpHost: "",
    smtpPort: 587
  });
  const [imapMessage, setImapMessage] = useState("");
  const [imapBusy, setImapBusy] = useState(false);

  async function refreshIMAPStatus() {
    const status = await getJSON<IMAPConfigStatus>("/api/imap/config");
    setImapStatus(status);
    if (status.configured) {
      setImapForm((prev) => ({
        host: status.host ?? prev.host,
        port: status.port ?? prev.port,
        username: status.username ?? prev.username,
        password: "",
        mailbox: status.mailbox ?? prev.mailbox,
        smtpHost: status.smtpHost ?? prev.smtpHost,
        smtpPort: status.smtpPort ?? prev.smtpPort
      }));
    } else {
      const d = await getMailDefaults().catch(() => null);
      if (d) {
        setImapForm((prev) => ({
          ...prev,
          host: prev.host || d.host,
          port: d.port || prev.port,
          smtpHost: prev.smtpHost || d.smtpHost,
          smtpPort: d.smtpPort || prev.smtpPort
        }));
      }
    }
  }

  useEffect(() => {
    if (nativeOnly) {
      return;
    }
    void refreshIMAPStatus().catch((error: unknown) => {
      if (isNotFound(error)) {
        setImapUnavailable(true);
      }
    });
  }, [nativeOnly]);

  async function saveIMAPConfig() {
    setImapBusy(true);
    setImapMessage("");
    try {
      const result = await postJSON<IMAPConfigStatus>("/api/imap/config", imapForm);
      setImapStatus(result);
      setImapForm((prev) => ({ ...prev, password: "" }));
      setImapMessage("IMAP configuration saved.");
      onSaved?.();
    } catch (error: unknown) {
      const message = toErrorMessage(error, "unknown error");
      setImapMessage(`Failed to save IMAP config: ${message}`);
    } finally {
      setImapBusy(false);
    }
  }

  async function testIMAPConfig() {
    setImapBusy(true);
    setImapMessage("");
    try {
      // A managed user's password field is disabled and always blank, so
      // posting the full form would trip the server's all-or-nothing rule.
      // Send only the mailbox and let the server test the stored credentials.
      const useStoredCredentials = imapStatus?.configured === true && imapForm.password === "";
      const body = useStoredCredentials ? { mailbox: imapForm.mailbox } : imapForm;
      const result = await postJSON<{ ok: boolean; error?: string; host?: string; port?: number; mailbox?: string }>(
        "/api/imap/test",
        body
      );
      if (result.ok) {
        setImapMessage(`IMAP test passed (${result.host}:${result.port} ${result.mailbox}).`);
      } else {
        setImapMessage(`IMAP test failed: ${result.error ?? "unknown error"}`);
      }
    } catch (error: unknown) {
      const message = toErrorMessage(error, "unknown error");
      setImapMessage(`IMAP test failed: ${message}`);
    } finally {
      setImapBusy(false);
    }
  }

  async function deleteIMAPConfig() {
    setImapBusy(true);
    setImapMessage("");
    try {
      await deleteJSON<{ ok: boolean; configured: boolean }>("/api/imap/config");
      setImapStatus({ configured: false });
      setImapForm({ host: "", port: 993, username: "", password: "", mailbox: "INBOX", smtpHost: "", smtpPort: 587 });
      setImapMessage("Stored IMAP configuration removed.");
    } catch (error: unknown) {
      const message = toErrorMessage(error, "unknown error");
      setImapMessage(`Failed to delete IMAP config: ${message}`);
    } finally {
      setImapBusy(false);
    }
  }

  if (nativeOnly || imapUnavailable) {
    return (
      <div className="config-card">
        <p className="notice" role="status">
          Your mailbox is managed automatically. External IMAP and SMTP server settings are not used here.
        </p>
      </div>
    );
  }

  const managed = imapStatus?.managed === true;

  return (
    <div className="config-card">
      <p className="config-muted">Stored mail credentials are encrypted at rest. SMTP host/port are optional overrides.</p>
      {managed ? (
        <p className="notice notice-success">
          These settings are managed by your administrator. You can see where mail is fetched from and sent through, but
          not change it.
        </p>
      ) : null}
      <div className="config-grid config-grid-two">
        <label>
          <div>Host</div>
          <input
            value={imapForm.host}
            disabled={managed}
            onChange={(event) => setImapForm((prev) => ({ ...prev, host: event.target.value }))}
          />
        </label>
        <label>
          <div>Port</div>
          <input
            type="number"
            value={imapForm.port}
            disabled={managed}
            onChange={(event) => setImapForm((prev) => ({ ...prev, port: Number(event.target.value) || 993 }))}
          />
        </label>
        <label>
          <div>Username</div>
          <input
            value={imapForm.username}
            disabled={managed}
            onChange={(event) => setImapForm((prev) => ({ ...prev, username: event.target.value }))}
          />
        </label>
        <label>
          <div>Password or App Password</div>
          <input
            type="password"
            value={imapForm.password}
            disabled={managed}
            onChange={(event) => setImapForm((prev) => ({ ...prev, password: event.target.value }))}
            placeholder="Required when saving changes"
          />
        </label>
        <label>
          <div>Mailbox</div>
          <input
            value={imapForm.mailbox}
            disabled={managed}
            onChange={(event) => setImapForm((prev) => ({ ...prev, mailbox: event.target.value }))}
          />
        </label>
        <label>
          <div>SMTP Host (optional)</div>
          <input
            value={imapForm.smtpHost}
            disabled={managed}
            onChange={(event) => setImapForm((prev) => ({ ...prev, smtpHost: event.target.value }))}
            placeholder="Defaults to IMAP-derived host"
          />
        </label>
        <label>
          <div>SMTP Port (optional)</div>
          <input
            type="number"
            value={imapForm.smtpPort}
            disabled={managed}
            onChange={(event) => setImapForm((prev) => ({ ...prev, smtpPort: Number(event.target.value) || 587 }))}
          />
        </label>
      </div>
      <div className="config-actions">
        {managed ? null : (
          <button type="button" className="btn-primary" onClick={saveIMAPConfig} disabled={imapBusy}>
            {imapBusy ? "Saving…" : "Save"}
          </button>
        )}
        <button type="button" onClick={testIMAPConfig} disabled={imapBusy}>
          {imapBusy ? "Testing…" : "Test connection"}
        </button>
        {managed ? null : (
          <button type="button" className="btn-ghost btn-danger" onClick={deleteIMAPConfig} disabled={imapBusy}>
            Delete stored settings
          </button>
        )}
      </div>

      {imapStatus ? <p className="config-status-line">{imapStatusLine(imapStatus)}</p> : null}

      {imapMessage ? <p className="config-muted">{imapMessage}</p> : null}
    </div>
  );
}

/** One line for the stored settings: what is saved and when, with a readable date. */
function imapStatusLine(status: IMAPConfigStatus): string {
  if (!status.configured) return "No mail account saved.";
  const where = [status.username, status.host ? `${status.host}${status.port ? `:${status.port}` : ""}` : ""].filter(Boolean).join(" on ");
  const smtp = status.smtpHost ? `, sending through ${status.smtpHost}${status.smtpPort ? `:${status.smtpPort}` : ""}` : "";
  const updated = status.updatedAt && !Number.isNaN(new Date(status.updatedAt).getTime())
    ? ` Updated ${new Date(status.updatedAt).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}.`
    : "";
  return `Saved: ${where || "mail account"}${status.mailbox ? `, ${status.mailbox}` : ""}${smtp}.${updated}`;
}
